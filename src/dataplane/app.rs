//! The request pipeline shared by the HTTP and HTTPS listeners.

use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use arc_swap::ArcSwap;
use bytes::Bytes;
use http::header::{self, HeaderValue};
use http::{Request, Response, StatusCode};
use hyper::body::Body;

use crate::config::{normalize_host, Config, IpNet};
use crate::controlplane::tls::TlsManager;
use crate::dataplane::cache::Cache;
use crate::dataplane::forwarded;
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
    pub limiter: Arc<RateLimiter>,
    pub client: Arc<ProxyClient>,
    /// Hot-reloadable global settings.
    pub body_limit: Arc<AtomicU64>,
    pub auto_https: Arc<AtomicBool>,
    pub https_port: u16,
    pub trusted_proxies: Arc<ArcSwap<Vec<IpNet>>>,
    /// Whether per-request access lines are emitted (off by default).
    pub access_log: Arc<AtomicBool>,
    /// Set while the server is draining in-flight requests on shutdown.
    pub draining: Arc<AtomicBool>,
    pub cache: Arc<ArcSwap<Cache>>,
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
            cache: Arc::new(ArcSwap::from_pointee(Cache::new(config.global.cache_size))),
            limiter: Arc::new(RateLimiter::new()),
            client: Arc::new(ProxyClient::new()?),
            body_limit: Arc::new(AtomicU64::new(config.global.body_limit)),
            auto_https: Arc::new(AtomicBool::new(config.global.auto_https)),
            https_port: config.global.https_port,
            trusted_proxies: Arc::new(ArcSwap::from_pointee(config.global.trusted_proxies.clone())),
            access_log: Arc::new(AtomicBool::new(config.global.access_log)),
            draining: Arc::new(AtomicBool::new(false)),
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
        // Only materialised when access logging is on: the log call is a no-op
        // otherwise, so a disabled log costs no allocation here.
        let access_log = self.access_log.load(Ordering::Relaxed);
        let path = if access_log {
            req.uri().path().to_string()
        } else {
            String::new()
        };
        let request_id = request_id(req.headers());

        let request_path = req.uri().path();
        if request_path == "/healthz" {
            let response = text_response(StatusCode::OK, "ok");
            self.metrics.record_status(StatusCode::OK.as_u16());
            return attach_identifiers(response, &request_id);
        }
        if request_path == "/readyz" {
            let draining = self.draining.load(Ordering::Relaxed);
            let (status, body) = if draining {
                (StatusCode::SERVICE_UNAVAILABLE, "not ready")
            } else {
                (StatusCode::OK, "ready")
            };
            let response = text_response(status, body);
            self.metrics.record_status(status.as_u16());
            return attach_identifiers(response, &request_id);
        }

        let trusted = self.trusted_proxies.load_full();
        let client = forwarded::client_ip(remote.ip(), req.headers(), &trusted);

        let response = self.dispatch(req, scheme, remote, client).await;
        let elapsed = started.elapsed();

        self.metrics.record_latency_us(elapsed.as_micros() as u64);
        self.metrics.record_status(response.status().as_u16());
        log_access(
            access_log,
            &AccessLine {
                request_id: &request_id,
                method: &method,
                path: &path,
                scheme,
                status: response.status().as_u16(),
                latency_us: elapsed.as_micros() as u64,
                client,
            },
        );
        attach_identifiers(response, &request_id)
    }

    async fn dispatch<B>(
        &self,
        req: Request<B>,
        scheme: Scheme,
        remote: SocketAddr,
        client: IpAddr,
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

        if scheme == Scheme::Http && self.auto_https.load(Ordering::Relaxed) && site.tls.enabled() {
            return redirect_to_https(&host, req.uri(), self.https_port);
        }

        let Some(route) = site.match_route(&path) else {
            return text_response(StatusCode::NOT_FOUND, "no matching route");
        };

        if let Some(limit) = site.rate_limit {
            let key = format!("{}|{}|{}", normalize_host(&site.name), route.prefix, client);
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
                let cache = self.cache.load_full();
                static_files::serve(&site, static_route, &clone, &cache, &self.metrics).await
            }
            crate::dataplane::router::CompiledAction::Proxy(proxy_route) => {
                let cache = self.cache.load_full();
                let trusted = self.trusted_proxies.load_full();
                let context = ProxyContext {
                    client: &self.client,
                    site: &site,
                    route: proxy_route,
                    cache: &cache,
                    metrics: &self.metrics,
                    remote,
                    client_ip: client,
                    trusted: trusted.as_slice(),
                    scheme: scheme.as_str(),
                    strip: if route.strip_prefix {
                        Some(route.prefix.as_str())
                    } else {
                        None
                    },
                    body_limit: self.body_limit.load(Ordering::Relaxed),
                };
                proxy::serve(context, req).await
            }
        };

        apply_site_headers(&mut response, &site, route);
        response
    }
}

/// Accepts a client-supplied request id when it is safe to echo, otherwise
/// mints one. Ids are cheap to generate and correlate logs with responses.
fn request_id(headers: &http::HeaderMap) -> HeaderValue {
    const NAME: &str = "x-request-id";
    if let Some(value) = headers.get(NAME) {
        let bytes = value.as_bytes();
        let safe = !bytes.is_empty()
            && bytes.len() <= 64
            && bytes.iter().all(|b| (0x21..=0x7e).contains(b));
        if safe {
            return value.clone();
        }
    }
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_nanos() as u64)
        .unwrap_or_default();
    HeaderValue::from_str(&format!("{nanos:016x}{seq:08x}"))
        .unwrap_or_else(|_| HeaderValue::from_static("0"))
}

fn attach_identifiers(
    mut response: Response<ResponseBody>,
    request_id: &HeaderValue,
) -> Response<ResponseBody> {
    response.headers_mut().insert(
        header::HeaderName::from_static("x-request-id"),
        request_id.clone(),
    );
    response
        .headers_mut()
        .entry(header::SERVER)
        .or_insert_with(|| HeaderValue::from_static("gungnir"));
    response
}

/// One structured access-log line.
struct AccessLine<'a> {
    request_id: &'a HeaderValue,
    method: &'a http::Method,
    path: &'a str,
    scheme: Scheme,
    status: u16,
    latency_us: u64,
    client: IpAddr,
}

fn log_access(enabled: bool, line: &AccessLine<'_>) {
    if !enabled {
        return;
    }
    let AccessLine {
        request_id,
        method,
        path,
        scheme,
        status,
        latency_us,
        client,
    } = *line;
    tracing::info!(
        target: "gungnir::access",
        request_id = %request_id.to_str().unwrap_or("-"),
        method = %method,
        path = %path,
        scheme = %scheme.as_str(),
        status,
        latency_us,
        client = %client,
        "request"
    );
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

    /// Counts emitted tracing events so the access-log switch can be tested
    /// without a real log sink.
    #[derive(Clone, Default)]
    struct EventCounter(Arc<std::sync::atomic::AtomicUsize>);

    impl tracing::Subscriber for EventCounter {
        fn enabled(&self, _metadata: &tracing::Metadata<'_>) -> bool {
            true
        }

        fn new_span(&self, _span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }

        fn record(&self, _span: &tracing::span::Id, _values: &tracing::span::Record<'_>) {}

        fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {}

        fn event(&self, _event: &tracing::Event<'_>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }

        fn enter(&self, _span: &tracing::span::Id) {}

        fn exit(&self, _span: &tracing::span::Id) {}
    }

    fn access_events(enabled: bool) -> usize {
        let counter = EventCounter::default();
        let dispatch = tracing::Dispatch::new(counter.clone());
        tracing::dispatcher::with_default(&dispatch, || {
            log_access(
                enabled,
                &AccessLine {
                    request_id: &HeaderValue::from_static("req-1"),
                    method: &http::Method::GET,
                    path: "/hello",
                    scheme: Scheme::Http,
                    status: 200,
                    latency_us: 42,
                    client: IpAddr::from([127, 0, 0, 1]),
                },
            );
        });
        counter.0.load(Ordering::SeqCst)
    }

    #[test]
    fn access_log_is_off_unless_the_config_enables_it() {
        assert_eq!(access_events(false), 0);
        assert_eq!(access_events(true), 1);
    }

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
