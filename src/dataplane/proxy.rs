//! High-performance reverse proxy: connection pooling, header rewriting,
//! retries/failover and bidirectional WebSocket tunnelling.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::header::{self, HeaderName, HeaderValue};
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::client::legacy::Client;
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::config::IpNet;
use crate::dataplane::balancer::BackendGuard;
use crate::dataplane::cache::{Cache, CachedResponse};
use crate::dataplane::forwarded;
use crate::dataplane::metrics::Metrics;
use crate::dataplane::router::{CompiledSite, ProxyRoute};
use crate::dataplane::{body_empty, body_full, text_response, BoxError, ResponseBody};

const UPSTREAM_TIMEOUT: Duration = Duration::from_secs(60);
const UPSTREAM_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const BODY_READ_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_CACHED_PROXY_BODY: usize = 8 * 1024 * 1024;
const RESPONSE_HEAD_LIMIT: usize = 16 * 1024;

/// Shared upstream HTTP client with a keep-alive connection pool.
#[derive(Clone, Debug)]
pub struct ProxyClient {
    inner: Client<HttpConnector, Full<Bytes>>,
}

impl ProxyClient {
    pub fn new() -> anyhow::Result<Self> {
        let mut connector = HttpConnector::new();
        connector.set_nodelay(true);
        connector.set_connect_timeout(Some(UPSTREAM_CONNECT_TIMEOUT));
        connector.set_keepalive(Some(Duration::from_secs(60)));
        connector.enforce_http(true);
        let inner = Client::builder(TokioExecutor::new())
            .pool_idle_timeout(Duration::from_secs(90))
            .pool_max_idle_per_host(64)
            .build(connector);
        Ok(Self { inner })
    }
}

/// The context needed to proxy one request.
pub struct ProxyContext<'a> {
    pub client: &'a ProxyClient,
    pub site: &'a CompiledSite,
    pub route: &'a ProxyRoute,
    pub cache: &'a Cache,
    pub metrics: &'a Metrics,
    pub remote: SocketAddr,
    /// Client address after honouring `X-Forwarded-For` from trusted peers.
    pub client_ip: IpAddr,
    pub trusted: &'a [IpNet],
    pub scheme: &'a str,
    pub strip: Option<&'a str>,
    pub body_limit: u64,
}

/// Handles a proxied request (including WebSocket upgrades).
pub async fn serve<B>(ctx: ProxyContext<'_>, req: Request<B>) -> Response<ResponseBody>
where
    B: hyper::body::Body<Data = Bytes> + Send + 'static,
    B::Error: Into<BoxError>,
{
    if is_websocket_upgrade(req.headers()) {
        return websocket::tunnel(ctx, req).await;
    }

    let (parts, body) = req.into_parts();
    let body = match collect_limited(body, ctx.body_limit).await {
        Ok(body) => body,
        Err(status) => return text_response(status, "request body too large"),
    };

    let path = match ctx.strip {
        Some(prefix) => crate::dataplane::router::strip_prefix(prefix, parts.uri.path()),
        None => parts.uri.path().to_string(),
    };
    let path_and_query = match parts.uri.query() {
        Some(query) => format!("{path}?{query}"),
        None => path,
    };

    let accept_encoding = parts
        .headers
        .get(header::ACCEPT_ENCODING)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("");
    let cache_key = format!(
        "proxy|{}|{}|{}|{}",
        ctx.site.name, parts.method, path_and_query, accept_encoding
    );
    if parts.method == Method::GET {
        if let Some(entry) = ctx.cache.get(&cache_key) {
            ctx.metrics.record_cache(true);
            return cached_response(entry);
        }
        ctx.metrics.record_cache(false);
    }

    let host_header = parts
        .headers
        .get(header::HOST)
        .and_then(|value| value.to_str().ok())
        .unwrap_or(&ctx.site.name)
        .to_string();

    // Retrying a request that already reached an upstream may repeat its side
    // effects, so only idempotent methods fail over. Everything else gets one
    // attempt on the upstream the balancer picked.
    let attempts = if is_retryable(&parts.method) {
        ctx.route.balancer.backends().len().max(1)
    } else {
        1
    };
    let mut last_status = StatusCode::BAD_GATEWAY;

    for _ in 0..attempts {
        let Some(guard) = ctx.route.balancer.pick() else {
            return text_response(StatusCode::SERVICE_UNAVAILABLE, "no upstream available");
        };
        let backend = Arc::clone(guard.backend());
        let uri = backend.request_uri(&path_and_query);
        let request = match build_upstream_request(
            &parts,
            body.clone(),
            uri,
            &backend.host_header(),
            &host_header,
            &ctx,
        ) {
            Ok(request) => request,
            Err(err) => {
                tracing::warn!(error = %err, "failed to build upstream request");
                return text_response(StatusCode::BAD_REQUEST, "invalid request");
            }
        };

        let outcome = tokio::time::timeout(UPSTREAM_TIMEOUT, async {
            if backend.is_plain_http() {
                ctx.client
                    .inner
                    .request(request)
                    .await
                    .map_err(|err| -> BoxError { Box::new(err) })
            } else {
                upstream_request_once(&backend, request).await
            }
        })
        .await;
        match outcome {
            Ok(Ok(response)) => {
                backend.report_success();
                return forward_response(response, &cache_key, &ctx).await;
            }
            Ok(Err(err)) => {
                ctx.metrics.record_upstream_failure();
                backend.report_failure();
                tracing::warn!(upstream = %backend.address(), error = %err, "upstream request failed");
                last_status = StatusCode::BAD_GATEWAY;
                drop(guard);
                continue;
            }
            Err(_) => {
                ctx.metrics.record_upstream_failure();
                backend.report_failure();
                tracing::warn!(upstream = %backend.address(), "upstream timed out");
                last_status = StatusCode::GATEWAY_TIMEOUT;
                drop(guard);
                continue;
            }
        }
    }

    text_response(last_status, "upstream unavailable")
}

fn build_upstream_request(
    parts: &http::request::Parts,
    body: Bytes,
    uri: String,
    backend: &str,
    host_header: &str,
    ctx: &ProxyContext<'_>,
) -> Result<Request<Full<Bytes>>, http::Error> {
    let mut builder = Request::builder().method(parts.method.clone()).uri(uri);

    let forwarded_for = forwarded::forwarded_for(&parts.headers, ctx.remote.ip(), ctx.trusted);

    for (name, value) in parts.headers.iter() {
        if is_hop_by_hop(name)
            || name == header::HOST
            || name == header::CONTENT_LENGTH
            || is_forwarding_header(name)
        {
            continue;
        }
        builder = builder.header(name.clone(), value.clone());
    }
    builder = builder.header(header::HOST, backend);
    if let Ok(value) = HeaderValue::from_str(&forwarded_for) {
        builder = builder.header(HeaderName::from_static("x-forwarded-for"), value);
    }
    if let Ok(value) = HeaderValue::from_str(ctx.scheme) {
        builder = builder.header("x-forwarded-proto", value);
    }
    if let Ok(value) = HeaderValue::from_str(host_header) {
        builder = builder.header("x-forwarded-host", value);
    }

    for (name, value) in &ctx.route.header_up {
        let substituted = value
            .replace("{remote_host}", &ctx.client_ip.to_string())
            // Behind a trusted proxy the peer port belongs to the proxy, so
            // `{remote_addr}` pairs the resolved client IP with it.
            .replace(
                "{remote_addr}",
                &SocketAddr::new(ctx.client_ip, ctx.remote.port()).to_string(),
            )
            .replace("{host}", host_header)
            .replace("{scheme}", ctx.scheme);
        if let (Ok(name), Ok(value)) = (
            HeaderName::from_bytes(name.as_bytes()),
            HeaderValue::from_str(&substituted),
        ) {
            builder = builder.header(name, value);
        }
    }

    builder.body(Full::new(body))
}

async fn forward_response(
    response: Response<Incoming>,
    cache_key: &str,
    ctx: &ProxyContext<'_>,
) -> Response<ResponseBody> {
    let (parts, body) = response.into_parts();
    // Only cache bodies whose size is declared and small enough to buffer:
    // guessing by draining a larger stream would turn a working response into
    // an error after the body had already been consumed.
    let declared_length = parts
        .headers
        .get(header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<u64>().ok());
    let cacheable = parts.status == StatusCode::OK
        && !parts.headers.contains_key(header::SET_COOKIE)
        && cacheable_ttl(&parts.headers).is_some()
        && declared_length.is_some_and(|len| len <= MAX_CACHED_PROXY_BODY as u64);

    if cacheable {
        match collect_limited(body, MAX_CACHED_PROXY_BODY as u64).await {
            Ok(bytes) => {
                let ttl = cacheable_ttl(&parts.headers).unwrap_or(Duration::from_secs(5));
                ctx.cache.insert(
                    cache_key.to_string(),
                    CachedResponse::new(parts.status, bytes.clone(), &parts.headers, ttl),
                );
                let mut out = Response::new(body_full(bytes));
                *out.status_mut() = parts.status;
                copy_response_headers(out.headers_mut(), &parts.headers);
                return out;
            }
            Err(_) => {
                return text_response(StatusCode::BAD_GATEWAY, "upstream response too large");
            }
        }
    }

    let mut out = Response::new(body.map_err(BoxError::from).boxed());
    *out.status_mut() = parts.status;
    copy_response_headers(out.headers_mut(), &parts.headers);
    if ctx.cache.get(cache_key).is_some() {
        ctx.metrics.record_cache(false);
    }
    out
}

fn cached_response(entry: CachedResponse) -> Response<ResponseBody> {
    let mut out = Response::new(body_full(entry.body));
    *out.status_mut() = entry.status;
    if let Some(value) = entry.content_type {
        out.headers_mut().insert(header::CONTENT_TYPE, value);
    }
    if let Some(value) = entry.cache_control {
        out.headers_mut().insert(header::CACHE_CONTROL, value);
    }
    if let Some(value) = entry.etag {
        out.headers_mut().insert(header::ETAG, value);
    }
    if let Some(value) = entry.content_encoding {
        out.headers_mut().insert(header::CONTENT_ENCODING, value);
    }
    if let Some(value) = entry.vary {
        out.headers_mut().insert(header::VARY, value);
    }
    out.headers_mut().insert(
        HeaderName::from_static("x-gungnir-cache"),
        HeaderValue::from_static("HIT"),
    );
    out
}

fn copy_response_headers(target: &mut http::HeaderMap, source: &http::HeaderMap) {
    for (name, value) in source.iter() {
        if is_hop_by_hop(name) {
            continue;
        }
        target.insert(name.clone(), value.clone());
    }
    target.insert(
        HeaderName::from_static("x-gungnir-cache"),
        HeaderValue::from_static("MISS"),
    );
}

fn cacheable_ttl(headers: &http::HeaderMap) -> Option<Duration> {
    let control = headers.get(header::CACHE_CONTROL)?.to_str().ok()?;
    if control.contains("no-store") || control.contains("private") {
        return None;
    }
    for directive in control.split(',') {
        let directive = directive.trim();
        if let Some(raw) = directive.strip_prefix("max-age=") {
            if let Ok(seconds) = raw.trim().parse::<u64>() {
                if seconds > 0 {
                    return Some(Duration::from_secs(seconds.min(3600)));
                }
            }
        }
    }
    None
}

/// Forwarding headers are rebuilt from scratch: copying the client's own copy
/// alongside ours would let it appear first in the upstream's view.
fn is_forwarding_header(name: &HeaderName) -> bool {
    matches!(
        name.as_str(),
        "x-forwarded-for" | "x-forwarded-proto" | "x-forwarded-host"
    )
}

pub fn is_hop_by_hop(name: &HeaderName) -> bool {
    matches!(
        name.as_str(),
        "connection"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "proxy-connection"
            | "te"
            | "trailer"
            | "transfer-encoding"
            | "upgrade"
    )
}

fn is_websocket_upgrade(headers: &http::HeaderMap) -> bool {
    let upgrade = headers
        .get(header::UPGRADE)
        .and_then(|value| value.to_str().ok())
        .map(|value| value.eq_ignore_ascii_case("websocket"))
        .unwrap_or(false);
    let connection = headers
        .get(header::CONNECTION)
        .and_then(|value| value.to_str().ok())
        .map(|value| {
            value
                .split(',')
                .any(|token| token.trim().eq_ignore_ascii_case("upgrade"))
        })
        .unwrap_or(false);
    upgrade && connection
}

async fn collect_limited<B>(body: B, limit: u64) -> Result<Bytes, StatusCode>
where
    B: hyper::body::Body,
    B::Error: Into<crate::dataplane::BoxError>,
{
    let collected = http_body_util::Limited::new(body, limit as usize).collect();
    // A client that stalls mid-body must not pin a connection (and its buffered
    // bytes) forever.
    let collected = tokio::time::timeout(BODY_READ_TIMEOUT, collected)
        .await
        .map_err(|_| StatusCode::REQUEST_TIMEOUT)?
        .map_err(|err| {
            if err.is::<http_body_util::LengthLimitError>() {
                StatusCode::PAYLOAD_TOO_LARGE
            } else {
                StatusCode::BAD_REQUEST
            }
        })?;
    Ok(collected.to_bytes())
}

/// Issues one request to a non-plain (TLS or Unix socket) upstream using a
/// fresh HTTP/1.1 connection.
async fn upstream_request_once(
    backend: &crate::dataplane::balancer::Backend,
    request: Request<Full<Bytes>>,
) -> Result<Response<Incoming>, BoxError> {
    let stream = backend.connect().await?;
    stream.set_nodelay(true);
    let io = TokioIo::new(stream);
    let (mut sender, connection) = hyper::client::conn::http1::handshake(io).await?;
    tokio::spawn(async move {
        let _ = connection.await;
    });
    sender.send_request(request).await.map_err(Into::into)
}

/// Methods that may safely be replayed on another upstream after a transport
/// failure (RFC 9110 section 9.2.2).
fn is_retryable(method: &Method) -> bool {
    matches!(
        *method,
        Method::GET | Method::HEAD | Method::PUT | Method::DELETE | Method::OPTIONS | Method::TRACE
    )
}

/// Bidirectional WebSocket tunnelling. The handshake is forwarded verbatim to
/// the upstream and, after `101 Switching Protocols`, both directions are
/// spliced with `copy_bidirectional`.
mod websocket {
    use super::*;

    pub async fn tunnel<B>(ctx: ProxyContext<'_>, mut req: Request<B>) -> Response<ResponseBody>
    where
        B: hyper::body::Body<Data = Bytes> + Send + 'static,
        B::Error: Into<BoxError>,
    {
        let Some(guard) = ctx.route.balancer.pick() else {
            return text_response(StatusCode::SERVICE_UNAVAILABLE, "no upstream available");
        };
        let backend = Arc::clone(guard.backend());
        let address = backend.address();

        // Working on the extension directly keeps this path body-agnostic: HTTP/3
        // requests have no `OnUpgrade`, so the handshake is rejected below.
        let Some(client_upgrade) = req.extensions_mut().remove::<hyper::upgrade::OnUpgrade>()
        else {
            return text_response(
                StatusCode::NOT_IMPLEMENTED,
                "websocket upgrades require HTTP/1.1 or HTTP/2",
            );
        };

        let mut stream =
            match tokio::time::timeout(Duration::from_secs(10), backend.connect()).await {
                Ok(Ok(stream)) => stream,
                _ => {
                    ctx.metrics.record_upstream_failure();
                    backend.report_failure();
                    return text_response(StatusCode::BAD_GATEWAY, "cannot reach upstream");
                }
            };
        stream.set_nodelay(true);

        let path = match ctx.strip {
            Some(prefix) => crate::dataplane::router::strip_prefix(prefix, req.uri().path()),
            None => req.uri().path().to_string(),
        };
        let target = match req.uri().query() {
            Some(query) => format!("{path}?{query}"),
            None => path,
        };

        let mut handshake = format!("GET {target} HTTP/1.1\r\nHost: {address}\r\n");
        for (name, value) in req.headers() {
            if name == header::HOST
                || name == header::CONTENT_LENGTH
                || matches!(name.as_str(), "proxy-connection")
            {
                continue;
            }
            if let Ok(value) = value.to_str() {
                handshake.push_str(&format!("{name}: {value}\r\n"));
            }
        }
        handshake.push_str("\r\n");

        if stream.write_all(handshake.as_bytes()).await.is_err() {
            ctx.metrics.record_upstream_failure();
            backend.report_failure();
            return text_response(StatusCode::BAD_GATEWAY, "upstream handshake failed");
        }

        let (status, headers, leftover) = match read_head(&mut stream).await {
            Some(parts) => parts,
            None => {
                ctx.metrics.record_upstream_failure();
                backend.report_failure();
                return text_response(StatusCode::BAD_GATEWAY, "invalid upstream handshake");
            }
        };
        if status != 101 {
            return text_response(StatusCode::BAD_GATEWAY, "upstream rejected the upgrade");
        }

        let mut response = Response::new(body_empty());
        *response.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
        for (name, value) in headers {
            response.headers_mut().insert(name, value);
        }

        tokio::spawn(async move {
            let _guard: BackendGuard = guard;
            let Ok(upgraded) = client_upgrade.await else {
                return;
            };
            let mut client_io = TokioIo::new(upgraded);
            if !leftover.is_empty() && client_io.write_all(&leftover).await.is_err() {
                return;
            }
            let _ = tokio::io::copy_bidirectional(&mut client_io, &mut stream).await;
        });

        response
    }

    async fn read_head(
        stream: &mut crate::dataplane::balancer::UpstreamStream,
    ) -> Option<(u16, Vec<(HeaderName, HeaderValue)>, Vec<u8>)> {
        let mut buffer = Vec::with_capacity(1024);
        let mut chunk = [0u8; 1024];
        let mut header_end = None;
        while header_end.is_none() {
            let read = tokio::time::timeout(Duration::from_secs(10), stream.read(&mut chunk))
                .await
                .ok()?
                .ok()?;
            if read == 0 {
                return None;
            }
            buffer.extend_from_slice(&chunk[..read]);
            if buffer.len() > RESPONSE_HEAD_LIMIT {
                return None;
            }
            header_end = buffer.windows(4).position(|window| window == b"\r\n\r\n");
        }
        let header_end = header_end? + 4;
        let leftover = buffer[header_end..].to_vec();
        let head = String::from_utf8_lossy(&buffer[..header_end]).to_string();
        let mut lines = head.split("\r\n").filter(|line| !line.is_empty());
        let status_line = lines.next()?;
        let status = status_line.split_whitespace().nth(1)?.parse().ok()?;
        let mut headers = Vec::new();
        for line in lines {
            if let Some((name, value)) = line.split_once(':') {
                if let (Ok(name), Ok(value)) = (
                    HeaderName::from_bytes(name.trim().as_bytes()),
                    HeaderValue::from_str(value.trim()),
                ) {
                    headers.push((name, value));
                }
            }
        }
        Some((status, headers, leftover))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_websocket_upgrade() {
        let mut headers = http::HeaderMap::new();
        headers.insert(header::UPGRADE, HeaderValue::from_static("websocket"));
        headers.insert(
            header::CONNECTION,
            HeaderValue::from_static("keep-alive, Upgrade"),
        );
        assert!(is_websocket_upgrade(&headers));
        headers.insert(header::CONNECTION, HeaderValue::from_static("keep-alive"));
        assert!(!is_websocket_upgrade(&headers));
    }

    #[test]
    fn retries_only_idempotent_methods() {
        for method in [Method::GET, Method::HEAD, Method::PUT, Method::DELETE] {
            assert!(is_retryable(&method), "{method} must be retryable");
        }
        for method in [Method::POST, Method::PATCH] {
            assert!(!is_retryable(&method), "{method} must not be retried");
        }
    }

    #[test]
    fn parses_cache_ttl() {
        let mut headers = http::HeaderMap::new();
        headers.insert(
            header::CACHE_CONTROL,
            HeaderValue::from_static("public, max-age=120"),
        );
        assert_eq!(cacheable_ttl(&headers), Some(Duration::from_secs(120)));
        headers.insert(
            header::CACHE_CONTROL,
            HeaderValue::from_static("no-store, max-age=120"),
        );
        assert_eq!(cacheable_ttl(&headers), None);
    }
}
