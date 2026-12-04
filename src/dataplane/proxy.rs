//! High-performance reverse proxy: connection pooling, header rewriting,
//! retries/failover and bidirectional WebSocket tunnelling.

use std::net::SocketAddr;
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
use tokio::net::TcpStream;

use crate::dataplane::balancer::BackendGuard;
use crate::dataplane::cache::{Cache, CachedResponse};
use crate::dataplane::metrics::Metrics;
use crate::dataplane::router::{CompiledSite, ProxyRoute};
use crate::dataplane::{body_empty, body_full, text_response, BoxError, ResponseBody};

const UPSTREAM_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_CACHED_PROXY_BODY: usize = 8 * 1024 * 1024;
const RESPONSE_HEAD_LIMIT: usize = 16 * 1024;
/// A client must finish uploading the request body within this window; slow
/// uploads are rejected instead of holding a connection (and an upstream
/// connection slot) open indefinitely.
const REQUEST_BODY_TIMEOUT: Duration = Duration::from_secs(30);

/// Shared upstream HTTP client with a keep-alive connection pool.
#[derive(Clone, Debug)]
pub struct ProxyClient {
    inner: Client<HttpConnector, Full<Bytes>>,
}

impl ProxyClient {
    pub fn new() -> anyhow::Result<Self> {
        let mut connector = HttpConnector::new();
        connector.set_nodelay(true);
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
        Err(StatusCode::REQUEST_TIMEOUT) => {
            return text_response(StatusCode::REQUEST_TIMEOUT, "request body timed out")
        }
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

    let attempts = ctx.route.balancer.backends().len().max(1);
    let mut last_status = StatusCode::BAD_GATEWAY;

    for _ in 0..attempts {
        let Some(guard) = ctx.route.balancer.pick() else {
            return text_response(StatusCode::SERVICE_UNAVAILABLE, "no upstream available");
        };
        let backend = Arc::clone(guard.backend());
        let uri = format!("http://{}{}", backend.address(), path_and_query);
        let request = match build_upstream_request(
            &parts,
            body.clone(),
            uri,
            &backend.address(),
            &host_header,
            &ctx,
        ) {
            Ok(request) => request,
            Err(err) => {
                tracing::warn!(error = %err, "failed to build upstream request");
                return text_response(StatusCode::BAD_REQUEST, "invalid request");
            }
        };

        let outcome =
            tokio::time::timeout(UPSTREAM_TIMEOUT, ctx.client.inner.request(request)).await;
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

    let mut remote_ip = ctx.remote.ip().to_string();
    if let Some(forwarded) = parts
        .headers
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
    {
        remote_ip = format!("{forwarded}, {remote_ip}");
    }

    for (name, value) in parts.headers.iter() {
        if is_hop_by_hop(name) || name == header::HOST || name == header::CONTENT_LENGTH {
            continue;
        }
        builder = builder.header(name.clone(), value.clone());
    }
    builder = builder.header(header::HOST, backend);
    builder = builder.header(HeaderName::from_static("x-forwarded-for"), remote_ip);
    if let Ok(value) = HeaderValue::from_str(ctx.scheme) {
        builder = builder.header("x-forwarded-proto", value);
    }
    if let Ok(value) = HeaderValue::from_str(host_header) {
        builder = builder.header("x-forwarded-host", value);
    }

    for (name, value) in &ctx.route.header_up {
        let substituted = value
            .replace("{remote_host}", &ctx.remote.ip().to_string())
            .replace("{remote_addr}", &ctx.remote.to_string())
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
    let cacheable = parts.status == StatusCode::OK
        && !parts.headers.contains_key(header::SET_COOKIE)
        && cacheable_ttl(&parts.headers).is_some();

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
    collect_limited_within(body, limit, REQUEST_BODY_TIMEOUT).await
}

async fn collect_limited_within<B>(
    body: B,
    limit: u64,
    timeout: Duration,
) -> Result<Bytes, StatusCode>
where
    B: hyper::body::Body,
    B::Error: Into<crate::dataplane::BoxError>,
{
    let limit = usize::try_from(limit).unwrap_or(usize::MAX);
    let collected = tokio::time::timeout(
        timeout,
        http_body_util::Limited::new(body, limit).collect(),
    )
    .await;
    let collected = match collected {
        Ok(collected) => collected,
        Err(_) => return Err(StatusCode::REQUEST_TIMEOUT),
    };
    let collected = collected.map_err(|err| {
        if err.is::<http_body_util::LengthLimitError>() {
            StatusCode::PAYLOAD_TOO_LARGE
        } else {
            StatusCode::BAD_REQUEST
        }
    })?;
    Ok(collected.to_bytes())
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
            match tokio::time::timeout(Duration::from_secs(10), TcpStream::connect(&address)).await
            {
                Ok(Ok(stream)) => stream,
                _ => {
                    ctx.metrics.record_upstream_failure();
                    backend.report_failure();
                    return text_response(StatusCode::BAD_GATEWAY, "cannot reach upstream");
                }
            };
        let _ = stream.set_nodelay(true);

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
        stream: &mut TcpStream,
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

    /// A body that never yields: used to prove slow uploads are cut off.
    struct PendingBody;

    impl hyper::body::Body for PendingBody {
        type Data = Bytes;
        type Error = crate::dataplane::BoxError;

        fn poll_frame(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Option<Result<hyper::body::Frame<Bytes>, Self::Error>>> {
            std::task::Poll::Pending
        }
    }

    #[tokio::test]
    async fn slow_body_is_rejected_with_timeout() {
        let outcome =
            collect_limited_within(PendingBody, 1_000, Duration::from_millis(50)).await;
        assert_eq!(outcome, Err(StatusCode::REQUEST_TIMEOUT));
    }

    #[tokio::test]
    async fn oversized_body_is_rejected() {
        let body = Full::new(Bytes::from(vec![0u8; 64]));
        let outcome = collect_limited_within(body, 16, Duration::from_secs(5)).await;
        assert_eq!(outcome, Err(StatusCode::PAYLOAD_TOO_LARGE));
    }
}
