//! The request pipeline shared by the HTTP and HTTPS listeners.

use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Instant;

use arc_swap::ArcSwap;
use bytes::Bytes;
use http::header::{self, HeaderValue};
use http::{Request, Response, StatusCode};
use hyper::body::Body;

use crate::config::{normalize_host, Config};
use crate::controlplane::tls::TlsManager;
use crate::dataplane::cache::Cache;
use crate::dataplane::metrics::Metrics;
use crate::dataplane::proxy::{self, ProxyClient, ProxyContext};
use crate::dataplane::ratelimit::RateLimiter;
use crate::dataplane::router::Router;
use crate::dataplane::static_files;
use crate::dataplane::{body_empty, body_full, text_response, ResponseBody};

/// Whether the current connection arrived over plain HTTP or TLS.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scheme {
    Http,
    Https,
}

impl Scheme {
    pub fn as_str(&self) -> &'static str {
        match self {
            Scheme::Http => "http",
            Scheme::Https => "https",
        }
    }
}

/// Everything the data plane needs, shared by all connections.
pub struct AppState {
    pub router: Arc<ArcSwap<Router>>,
    pub tls: Arc<TlsManager>,
    pub metrics: Arc<Metrics>,
    pub cache: Arc<Cache>,
    pub limiter: Arc<RateLimiter>,
    pub client: Arc<ProxyClient>,
    pub body_limit: u64,
    pub auto_https: bool,
    pub https_port: u16,
    pub access_log: bool,
}

impl AppState {
    /// Compiles the configuration and builds the shared state.
    pub fn build(config: &Config) -> anyhow::Result<Arc<Self>> {
        let router = Router::build(config)?;
        let tls = Arc::new(TlsManager::with_acme(
            config.global.cert_dir.clone(),
            config.global.acme_ca.clone(),
            config.global.email.clone(),
        )?);
        tls.sync(&router)?;
        Ok(Arc::new(Self {
            router: Arc::new(ArcSwap::from_pointee(router)),
            tls,
            metrics: Arc::new(Metrics::new()),
            cache: Arc::new(Cache::new(64 * 1024 * 1024)),
            limiter: Arc::new(RateLimiter::new()),
            client: Arc::new(ProxyClient::new()?),
            body_limit: config.global.body_limit,
            auto_https: config.global.auto_https,
            https_port: config.global.https_port,
            access_log: config.global.access_log,
        }))
    }

    /// Handles one request, recording latency and status metrics.
    pub async fn handle<B>(
        &self,
        req: Request<B>,
        scheme: Scheme,
        remote: SocketAddr,
    ) -> Response<ResponseBody>
    where
        B: Body<Data = Bytes> + Send + 'static,
        B::Error: Into<crate::dataplane::BoxError>,
    {
        self.metrics.record_request();
        let started = Instant::now();
        let method = req.method().clone();
        let path = req.uri().path().to_string();
        let host = request_host(&req);
        let response = self.dispatch(req, scheme, remote).await;
        self.metrics
            .record_latency_us(started.elapsed().as_micros() as u64);
        self.metrics.record_status(response.status().as_u16());
        if self.access_log {
            tracing::info!(
                target: "access",
                remote = %remote,
                host = %host,
                method = %method,
                path = %path,
                status = response.status().as_u16(),
                latency_us = started.elapsed().as_micros() as u64,
                "request"
            );
        }
        response
    }

    async fn dispatch<B>(
        &self,
        req: Request<B>,
        scheme: Scheme,
        remote: SocketAddr,
    ) -> Response<ResponseBody>
    where
        B: Body<Data = Bytes> + Send + 'static,
        B::Error: Into<crate::dataplane::BoxError>,
    {
        let host = request_host(&req);
        let path = req.uri().path().to_string();

        if scheme == Scheme::Http {
            if let Some(token) = acme_token(&path) {
                return serve_challenge(self.tls.challenge_dir(), token).await;
            }
        }

        let router = self.router.load_full();
        let Some(site) = router.resolve(&host) else {
            return text_response(StatusCode::NOT_FOUND, "unknown virtual host");
        };

        if scheme == Scheme::Http && self.auto_https && site.tls.enabled() {
            return redirect_to_https(&host, req.uri(), self.https_port);
        }

        let Some(route) = site.match_route(&path) else {
            return text_response(StatusCode::NOT_FOUND, "no matching route");
        };

        if let Some(limit) = site.rate_limit {
            let key = format!(
                "{}|{}|{}",
                normalize_host(&site.name),
                route.prefix,
                remote.ip()
            );
            if !self.limiter.check(key, limit.rate, limit.burst) {
                self.metrics.record_rate_limited();
                let mut response =
                    text_response(StatusCode::TOO_MANY_REQUESTS, "rate limit exceeded");
                response
                    .headers_mut()
                    .insert(header::RETRY_AFTER, HeaderValue::from_static("1"));
                return response;
            }
        }

        let mut response = match &route.action {
            crate::dataplane::router::CompiledAction::Static(static_route) => {
                let adjusted = if route.strip_prefix {
                    crate::dataplane::router::strip_prefix(&route.prefix, &path)
                } else {
                    path.clone()
                };
                let mut clone = req;
                if adjusted != path {
                    let (mut parts, body) = clone.into_parts();
                    if let Ok(uri) = adjusted.parse::<http::Uri>() {
                        parts.uri = uri;
                    }
                    clone = Request::from_parts(parts, body);
                }
                static_files::serve(&site, static_route, &clone, &self.cache, &self.metrics).await
            }
            crate::dataplane::router::CompiledAction::Proxy(proxy_route) => {
                let context = ProxyContext {
                    client: &self.client,
                    site: &site,
                    route: proxy_route,
                    cache: &self.cache,
                    metrics: &self.metrics,
                    remote,
                    scheme: scheme.as_str(),
                    strip: if route.strip_prefix {
                        Some(route.prefix.as_str())
                    } else {
                        None
                    },
                    body_limit: self.body_limit,
                };
                proxy::serve(context, req).await
            }
        };

        apply_site_headers(&mut response, &site, route);
        response
    }
}

fn apply_site_headers(
    response: &mut Response<ResponseBody>,
    site: &crate::dataplane::router::CompiledSite,
    route: &crate::dataplane::router::CompiledRoute,
) {
    for (name, value) in site.headers.iter().chain(route_headers(route)) {
        if let (Ok(name), Ok(value)) = (
            header::HeaderName::from_bytes(name.as_bytes()),
            HeaderValue::from_str(value),
        ) {
            response.headers_mut().entry(name).or_insert(value);
        }
    }
}

fn route_headers(route: &crate::dataplane::router::CompiledRoute) -> &[(String, String)] {
    match &route.action {
        crate::dataplane::router::CompiledAction::Static(static_route) => &static_route.headers,
        crate::dataplane::router::CompiledAction::Proxy(_) => &[],
    }
}

/// Extracts the hostname from `Host`/`:authority`, stripping a port.
pub fn request_host<B>(req: &Request<B>) -> String {
    if let Some(authority) = req.uri().authority() {
        return normalize_host(authority.as_str());
    }
    req.headers()
        .get(header::HOST)
        .and_then(|value| value.to_str().ok())
        .map(normalize_host)
        .filter(|host| !host.is_empty())
        .unwrap_or_else(|| "localhost".to_string())
}

fn acme_token(path: &str) -> Option<&str> {
    path.strip_prefix("/.well-known/acme-challenge/")
        .filter(|token| {
            !token.is_empty()
                && token
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
        })
}

async fn serve_challenge(dir: &Path, token: &str) -> Response<ResponseBody> {
    let path = dir.join(token);
    match tokio::fs::read_to_string(path).await {
        Ok(key_authorization) => {
            let mut response = Response::new(body_full(key_authorization));
            response.headers_mut().insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("text/plain; charset=utf-8"),
            );
            response
        }
        Err(_) => text_response(StatusCode::NOT_FOUND, "unknown challenge"),
    }
}

fn redirect_to_https(host: &str, uri: &http::Uri, https_port: u16) -> Response<ResponseBody> {
    let hostname = host.split(':').next().unwrap_or(host);
    let authority = if https_port == 443 {
        hostname.to_string()
    } else {
        format!("{hostname}:{https_port}")
    };
    let path = uri
        .path_and_query()
        .map(|value| value.as_str())
        .unwrap_or("/");
    let location = format!("https://{authority}{path}");

    let mut response = Response::new(body_empty());
    *response.status_mut() = StatusCode::PERMANENT_REDIRECT;
    if let Ok(value) = HeaderValue::from_str(&location) {
        response.headers_mut().insert(header::LOCATION, value);
    }
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_valid_acme_tokens_are_accepted() {
        assert_eq!(
            acme_token("/.well-known/acme-challenge/abc-123_X"),
            Some("abc-123_X")
        );
        assert!(acme_token("/.well-known/acme-challenge/..%2f").is_none());
        assert!(acme_token("/other").is_none());
    }
}
