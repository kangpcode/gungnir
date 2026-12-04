//! Static file engine: path sanitisation, SPA `try_files`, ETag/304,
//! single-range `Range`/`If-Range` (206/416), pre-compressed sidecars and
//! on-the-fly gzip/brotli.

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use bytes::Bytes;
use flate2::write::GzEncoder;
use flate2::Compression;
use futures_util::StreamExt;
use http::header::{self, HeaderValue};
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, StreamBody};
use percent_encoding::percent_decode_str;
use tokio::io::{AsyncReadExt as _, AsyncSeekExt as _, SeekFrom};

use crate::dataplane::cache::{Cache, CachedResponse};
use crate::dataplane::metrics::Metrics;
use crate::dataplane::router::{CompiledSite, StaticRoute};
use crate::dataplane::{body_empty, body_full, text_response, ResponseBody};

const DEFAULT_CACHE_TTL: Duration = Duration::from_secs(30);
const MIN_COMPRESS_BYTES: usize = 256;
/// Files larger than this are streamed from disk: buffering them (and
/// compressing them, and caching the result) would let a handful of requests
/// exhaust memory.
const MAX_BUFFERED_FILE: u64 = 8 * 1024 * 1024;
const STREAM_CHUNK: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Encoding {
    Gzip,
    Brotli,
}

impl Encoding {
    fn as_str(self) -> &'static str {
        match self {
            Encoding::Gzip => "gzip",
            Encoding::Brotli => "br",
        }
    }
}

/// Serves a static request. Never panics: every failure maps to a status code.
pub async fn serve<B>(
    site: &CompiledSite,
    route: &StaticRoute,
    req: &Request<B>,
    cache: &Cache,
    metrics: &Metrics,
) -> Response<ResponseBody> {
    let method = req.method();
    if *method != Method::GET && *method != Method::HEAD {
        let mut response = text_response(StatusCode::METHOD_NOT_ALLOWED, "method not allowed");
        response
            .headers_mut()
            .insert(header::ALLOW, HeaderValue::from_static("GET, HEAD"));
        return response;
    }

    let accept_encoding = req
        .headers()
        .get(header::ACCEPT_ENCODING)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("");
    let cache_key = format!(
        "static|{}|{}|{}",
        site.name,
        req.uri()
            .path_and_query()
            .map(|p| p.as_str())
            .unwrap_or("/"),
        accept_encoding
    );

    let if_none_match = req
        .headers()
        .get(header::IF_NONE_MATCH)
        .and_then(|value| value.to_str().ok())
        .map(str::to_string);
    let range_header = req
        .headers()
        .get(header::RANGE)
        .and_then(|value| value.to_str().ok())
        .map(str::to_string);
    let if_range = req
        .headers()
        .get(header::IF_RANGE)
        .and_then(|value| value.to_str().ok())
        .map(str::to_string);

    // Cached entries hold whole representations, so a request that carries a
    // `Range` header never reads from (and never writes to) the cache.
    if range_header.is_none() && (*method == Method::GET || *method == Method::HEAD) {
        if let Some(entry) = cache.get(&cache_key) {
            metrics.record_cache(true);
            return cached_response(&entry, *method == Method::HEAD, if_none_match.as_deref());
        }
    }
    metrics.record_cache(false);

    let decoded = match decode_path(req.uri().path()) {
        Some(path) => path,
        None => return text_response(StatusCode::NOT_FOUND, "not found"),
    };

    let Some(found) = resolve_file(route, &decoded).await else {
        return text_response(StatusCode::NOT_FOUND, "not found");
    };

    let etag = format!("W/\"{}-{}\"", found.modified_secs, found.len);
    let content_type = content_type_for(&found.path);
    let compressible = is_compressible(&content_type);
    let mut headers = Vec::new();
    headers.push((
        header::CONTENT_TYPE,
        HeaderValue::from_str(&content_type).ok(),
    ));
    headers.push((
        header::ACCEPT_RANGES,
        Some(HeaderValue::from_static("bytes")),
    ));
    if let Ok(value) = HeaderValue::from_str(&etag) {
        headers.push((header::ETAG, Some(value)));
    }
    if let Some(control) = &route.cache_control {
        if let Ok(value) = HeaderValue::from_str(control) {
            headers.push((header::CACHE_CONTROL, Some(value)));
        }
    }
    if compressible {
        headers.push((
            header::VARY,
            Some(HeaderValue::from_static("Accept-Encoding")),
        ));
    }
    for (name, value) in &route.headers {
        if let (Ok(name), Ok(value)) = (
            header::HeaderName::from_bytes(name.as_bytes()),
            HeaderValue::from_str(value),
        ) {
            headers.push((name, Some(value)));
        }
    }

    // 304 short-circuit.
    if let Some(condition) = if_none_match.as_deref() {
        if condition
            .split(',')
            .any(|candidate| candidate.trim() == etag)
        {
            let mut response = Response::new(body_empty());
            *response.status_mut() = StatusCode::NOT_MODIFIED;
            apply_headers(response.headers_mut(), &headers);
            return response;
        }
    }

    // `If-Range` only allows the range through when the validator still
    // matches; otherwise the client gets the complete representation.
    let requested_range = match range_header.as_deref() {
        Some(raw)
            if if_range
                .as_deref()
                .map(|validator| if_range_matches(validator, &etag))
                .unwrap_or(true) =>
        {
            Some(parse_range(raw, found.len))
        }
        _ => None,
    };

    match requested_range {
        Some(RangeOutcome::Satisfiable(range)) => {
            return serve_partial(&found, &headers, *method == Method::HEAD, range, metrics).await;
        }
        Some(RangeOutcome::Unsatisfiable) => {
            return range_not_satisfiable(found.len, &headers);
        }
        Some(RangeOutcome::Ignore) | None => {}
    }

    if found.len > MAX_BUFFERED_FILE {
        return serve_streamed(&found, &headers, *method == Method::HEAD, metrics).await;
    }

    let body = match tokio::fs::read(&found.path).await {
        Ok(body) => body,
        Err(err) => {
            tracing::warn!(path = %found.path.display(), error = %err, "failed to read static file");
            return text_response(StatusCode::INTERNAL_SERVER_ERROR, "internal server error");
        }
    };

    // Pre-compressed sidecars take priority over dynamic compression.
    let mut encoding: Option<Encoding> = None;
    let mut payload = Bytes::from(body);
    if compressible {
        if prefers(accept_encoding, "br") {
            let sidecar = sidecar_path(&found.path, "br");
            if let Ok(compressed) = tokio::fs::read(&sidecar).await {
                payload = Bytes::from(compressed);
                encoding = Some(Encoding::Brotli);
            }
        }
        if encoding.is_none() && prefers(accept_encoding, "gzip") {
            let sidecar = sidecar_path(&found.path, "gz");
            if let Ok(compressed) = tokio::fs::read(&sidecar).await {
                payload = Bytes::from(compressed);
                encoding = Some(Encoding::Gzip);
            }
        }
    }

    if encoding.is_none() && site.compress && compressible && payload.len() >= MIN_COMPRESS_BYTES {
        let chosen = if prefers(accept_encoding, "br") {
            Some(Encoding::Brotli)
        } else if prefers(accept_encoding, "gzip") {
            Some(Encoding::Gzip)
        } else {
            None
        };
        if let Some(chosen) = chosen {
            let source = payload.clone();
            let compressed = tokio::task::spawn_blocking(move || compress_bytes(&source, chosen))
                .await
                .ok()
                .flatten();
            if let Some(compressed) = compressed {
                payload = Bytes::from(compressed);
                encoding = Some(chosen);
            }
        }
    }

    let mut response = Response::new(if *method == Method::HEAD {
        body_empty()
    } else {
        metrics.record_bytes_out(payload.len() as u64);
        body_full(payload.clone())
    });
    *response.status_mut() = StatusCode::OK;
    apply_headers(response.headers_mut(), &headers);
    if let Some(encoding) = encoding {
        response.headers_mut().insert(
            header::CONTENT_ENCODING,
            HeaderValue::from_static(encoding.as_str()),
        );
    }
    response.headers_mut().insert(
        header::HeaderName::from_static("x-gungnir-cache"),
        HeaderValue::from_static("MISS"),
    );
    if *method == Method::GET {
        let ttl = cache_control_ttl(route.cache_control.as_deref()).unwrap_or(DEFAULT_CACHE_TTL);
        cache.insert(
            cache_key,
            CachedResponse::new(StatusCode::OK, payload, response.headers(), ttl),
        );
    }
    response
}

fn cached_response(
    entry: &CachedResponse,
    head_only: bool,
    if_none_match: Option<&str>,
) -> Response<ResponseBody> {
    if let (Some(condition), Some(etag)) = (if_none_match, entry.etag.as_ref()) {
        if let Ok(etag) = etag.to_str() {
            if condition
                .split(',')
                .any(|candidate| candidate.trim() == etag)
            {
                let mut response = Response::new(body_empty());
                *response.status_mut() = StatusCode::NOT_MODIFIED;
                copy_common_headers(&mut response, entry);
                response.headers_mut().insert(
                    header::HeaderName::from_static("x-gungnir-cache"),
                    HeaderValue::from_static("HIT"),
                );
                return response;
            }
        }
    }
    let body = if head_only {
        body_empty()
    } else {
        body_full(entry.body.clone())
    };
    let mut response = Response::new(body);
    *response.status_mut() = entry.status;
    copy_common_headers(&mut response, entry);
    response.headers_mut().insert(
        header::HeaderName::from_static("x-gungnir-cache"),
        HeaderValue::from_static("HIT"),
    );

    if let Some(value) = &entry.content_encoding {
        response
            .headers_mut()
            .insert(header::CONTENT_ENCODING, value.clone());
    }
    response
}

fn copy_common_headers(response: &mut Response<ResponseBody>, entry: &CachedResponse) {
    let headers = response.headers_mut();
    if let Some(value) = &entry.content_type {
        headers.insert(header::CONTENT_TYPE, value.clone());
    }
    if let Some(value) = &entry.cache_control {
        headers.insert(header::CACHE_CONTROL, value.clone());
    }
    if let Some(value) = &entry.etag {
        headers.insert(header::ETAG, value.clone());
    }
    if let Some(value) = &entry.vary {
        headers.insert(header::VARY, value.clone());
    }
    headers.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
}

fn apply_headers(
    target: &mut http::HeaderMap,
    headers: &[(header::HeaderName, Option<HeaderValue>)],
) {
    for (name, value) in headers {
        if let Some(value) = value {
            target.insert(name.clone(), value.clone());
        }
    }
}

/// Serves a large file straight from disk in fixed-size chunks, with a
/// `Content-Length` so clients can see progress and resume downloads.
async fn serve_streamed(
    found: &FoundFile,
    headers: &[(header::HeaderName, Option<HeaderValue>)],
    head_only: bool,
    metrics: &Metrics,
) -> Response<ResponseBody> {
    let mut response = if head_only {
        Response::new(body_empty())
    } else {
        let file = match tokio::fs::File::open(&found.path).await {
            Ok(file) => file,
            Err(err) => {
                tracing::warn!(path = %found.path.display(), error = %err, "failed to open static file");
                return text_response(StatusCode::INTERNAL_SERVER_ERROR, "internal server error");
            }
        };
        let reader = tokio::io::BufReader::with_capacity(STREAM_CHUNK, file);
        metrics.record_bytes_out(found.len);
        Response::new(chunked_body(reader))
    };
    *response.status_mut() = StatusCode::OK;
    apply_headers(response.headers_mut(), headers);
    if let Ok(value) = HeaderValue::from_str(&found.len.to_string()) {
        response.headers_mut().insert(header::CONTENT_LENGTH, value);
    }
    response.headers_mut().insert(
        header::HeaderName::from_static("x-gungnir-cache"),
        HeaderValue::from_static("MISS"),
    );
    response
}

/// Wraps a reader into a chunked response body that never buffers the whole
/// file.
fn chunked_body<R>(reader: R) -> ResponseBody
where
    R: tokio::io::AsyncRead + Unpin + Send + Sync + 'static,
{
    let stream = futures_util::stream::unfold(reader, |mut reader| async move {
        let mut buffer = vec![0u8; STREAM_CHUNK];
        match reader.read(&mut buffer).await {
            Ok(0) => None,
            Ok(read) => {
                buffer.truncate(read);
                Some((
                    Ok::<_, crate::dataplane::BoxError>(Bytes::from(buffer)),
                    reader,
                ))
            }
            Err(err) => Some((Err(crate::dataplane::BoxError::from(err)), reader)),
        }
    });
    BodyExt::boxed(StreamBody::new(
        stream.map(|chunk| chunk.map(hyper::body::Frame::data)),
    ))
}

/// An inclusive byte range of a representation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ByteRange {
    start: u64,
    end: u64,
}

impl ByteRange {
    fn len(self) -> u64 {
        self.end.saturating_sub(self.start) + 1
    }
}

/// Result of interpreting a `Range` header against a known length.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RangeOutcome {
    /// Unsupported (multi-range, unknown unit) or malformed: serve the full file.
    Ignore,
    Satisfiable(ByteRange),
    Unsatisfiable,
}

/// Parses a single `bytes=` range. Multiple ranges are intentionally ignored
/// (the full representation is sent) because multipart/byteranges bodies are
/// not worth the complexity here.
fn parse_range(value: &str, len: u64) -> RangeOutcome {
    let Some(spec) = value.trim().strip_prefix("bytes=") else {
        return RangeOutcome::Ignore;
    };
    let mut specs = spec
        .split(',')
        .map(str::trim)
        .filter(|part| !part.is_empty());
    let Some(first) = specs.next() else {
        return RangeOutcome::Ignore;
    };
    if specs.next().is_some() {
        return RangeOutcome::Ignore;
    }
    let Some((raw_start, raw_end)) = first.split_once('-') else {
        return RangeOutcome::Ignore;
    };
    let (raw_start, raw_end) = (raw_start.trim(), raw_end.trim());
    if len == 0 {
        return RangeOutcome::Unsatisfiable;
    }

    if raw_start.is_empty() {
        // Suffix range: the last N bytes.
        let Ok(suffix) = raw_end.parse::<u64>() else {
            return RangeOutcome::Ignore;
        };
        if suffix == 0 {
            return RangeOutcome::Unsatisfiable;
        }
        return RangeOutcome::Satisfiable(ByteRange {
            start: len.saturating_sub(suffix),
            end: len - 1,
        });
    }

    let Ok(start) = raw_start.parse::<u64>() else {
        return RangeOutcome::Ignore;
    };
    if start >= len {
        return RangeOutcome::Unsatisfiable;
    }
    let end = if raw_end.is_empty() {
        len - 1
    } else {
        match raw_end.parse::<u64>() {
            // Clamp a last-byte-pos past the end, as RFC 9110 allows.
            Ok(end) if end >= start => end.min(len - 1),
            // `last-byte-pos` before `first-byte-pos` is an invalid spec.
            Ok(_) => return RangeOutcome::Ignore,
            Err(_) => return RangeOutcome::Ignore,
        }
    };
    RangeOutcome::Satisfiable(ByteRange { start, end })
}

/// Compares an `If-Range` validator against the current (weak) ETag. Weak
/// comparison is used deliberately: the ETag is `W/"mtime-size"`, so a strict
/// comparison would make resume-with-ETag impossible for every client.
fn if_range_matches(validator: &str, etag: &str) -> bool {
    fn opaque(value: &str) -> &str {
        let value = value.trim();
        value.strip_prefix("W/").unwrap_or(value).trim()
    }
    let validator = opaque(validator);
    !validator.is_empty() && validator == opaque(etag)
}

/// Serves `206 Partial Content` for a validated, satisfiable range.
///
/// The slice is always streamed from a seek, never read whole: `bytes=0-0` on an
/// 8 MiB file must not pull 8 MiB into memory.
async fn serve_partial(
    found: &FoundFile,
    headers: &[(header::HeaderName, Option<HeaderValue>)],
    head_only: bool,
    range: ByteRange,
    metrics: &Metrics,
) -> Response<ResponseBody> {
    let length = range.len();
    let body = if head_only {
        body_empty()
    } else {
        let mut file = match tokio::fs::File::open(&found.path).await {
            Ok(file) => file,
            Err(err) => {
                tracing::warn!(path = %found.path.display(), error = %err, "failed to open static file");
                return text_response(StatusCode::INTERNAL_SERVER_ERROR, "internal server error");
            }
        };
        if let Err(err) = file.seek(SeekFrom::Start(range.start)).await {
            tracing::warn!(path = %found.path.display(), error = %err, "failed to seek static file");
            return text_response(StatusCode::INTERNAL_SERVER_ERROR, "internal server error");
        }
        metrics.record_bytes_out(length);
        let reader = tokio::io::BufReader::with_capacity(STREAM_CHUNK, file.take(length));
        chunked_body(reader)
    };

    let mut response = Response::new(body);
    *response.status_mut() = StatusCode::PARTIAL_CONTENT;
    apply_headers(response.headers_mut(), headers);
    let target = response.headers_mut();
    if let Ok(value) = HeaderValue::from_str(&length.to_string()) {
        target.insert(header::CONTENT_LENGTH, value);
    }
    if let Ok(value) = HeaderValue::from_str(&format!(
        "bytes {}-{}/{}",
        range.start, range.end, found.len
    )) {
        target.insert(header::CONTENT_RANGE, value);
    }
    target.insert(
        header::HeaderName::from_static("x-gungnir-cache"),
        HeaderValue::from_static("MISS"),
    );
    response
}

/// `416 Range Not Satisfiable`, with the unsatified-range form of
/// `Content-Range`.
fn range_not_satisfiable(
    len: u64,
    headers: &[(header::HeaderName, Option<HeaderValue>)],
) -> Response<ResponseBody> {
    let payload = Bytes::from_static(b"range not satisfiable");
    let payload_len = payload.len();
    let mut response = Response::new(body_full(payload));
    *response.status_mut() = StatusCode::RANGE_NOT_SATISFIABLE;
    apply_headers(response.headers_mut(), headers);
    let target = response.headers_mut();
    target.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    if let Ok(value) = HeaderValue::from_str(&format!("bytes */{len}")) {
        target.insert(header::CONTENT_RANGE, value);
    }
    if let Ok(value) = HeaderValue::from_str(&payload_len.to_string()) {
        target.insert(header::CONTENT_LENGTH, value);
    }
    target.insert(
        header::HeaderName::from_static("x-gungnir-cache"),
        HeaderValue::from_static("MISS"),
    );
    response
}

/// A resolved file on disk plus its metadata used for the ETag.
struct FoundFile {
    path: PathBuf,
    modified_secs: u64,
    len: u64,
}

async fn resolve_file(route: &StaticRoute, decoded: &str) -> Option<FoundFile> {
    for candidate in expand_try_files(&route.try_files, decoded) {
        let trimmed = candidate.trim_start_matches('/');
        if trimmed.is_empty() || candidate.ends_with('/') {
            let dir = route.root.join(trimmed.trim_end_matches('/'));
            for index in ["index.html", "index.htm"] {
                let path = dir.join(index);
                if let Some(found) = file_metadata(route, &path).await {
                    return Some(found);
                }
            }
            continue;
        }
        let path = route.root.join(trimmed);
        if let Some(found) = file_metadata(route, &path).await {
            return Some(found);
        }
        // `{path}/` style candidate pointing at a directory serves its index.
        if let Some(found) = async {
            let dir = path.clone();
            if tokio::fs::metadata(&dir).await.ok()?.is_dir() {
                let index = dir.join("index.html");
                file_metadata(route, &index).await
            } else {
                None
            }
        }
        .await
        {
            return Some(found);
        }
    }
    None
}

async fn file_metadata(route: &StaticRoute, path: &Path) -> Option<FoundFile> {
    let metadata = tokio::fs::metadata(path).await.ok()?;
    if !metadata.is_file() {
        return None;
    }
    let canonical = tokio::fs::canonicalize(path).await.ok()?;
    // Prefix guard: the resolved (symlink-free) path must live under the root.
    if !canonical.starts_with(&route.root) {
        tracing::warn!(path = %path.display(), "rejected path escaping the document root");
        return None;
    }
    let modified_secs = metadata
        .modified()
        .ok()
        .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|duration| duration.as_secs())
        .unwrap_or(0);
    Some(FoundFile {
        path: path.to_path_buf(),
        modified_secs,
        len: metadata.len(),
    })
}

/// Percent-decodes a request path and rejects traversal attempts.
pub fn decode_path(path: &str) -> Option<String> {
    let decoded = percent_decode_str(path).decode_utf8().ok()?;
    let decoded = decoded.as_ref();
    if decoded.contains('\0') {
        return None;
    }
    for segment in decoded.split('/') {
        if segment == ".." {
            return None;
        }
    }
    Some(decoded.trim_start_matches('/').to_string())
}

fn expand_try_files(candidates: &[String], decoded: &str) -> Vec<String> {
    candidates
        .iter()
        .map(|candidate| {
            let replaced = candidate.replace("{path}", decoded);
            if replaced.is_empty() {
                "/".to_string()
            } else if replaced.starts_with('/') {
                replaced
            } else {
                format!("/{replaced}")
            }
        })
        .collect()
}

fn sidecar_path(path: &Path, extension: &str) -> PathBuf {
    PathBuf::from(format!("{}.{extension}", path.display()))
}

fn content_type_for(path: &Path) -> String {
    let guessed = mime_guess::from_path(path).first_or_octet_stream();
    let mut value = guessed.to_string();
    let essence = guessed.essence_str();
    if (essence.starts_with("text/")
        || essence == "application/javascript"
        || essence == "application/json"
        || essence == "application/manifest+json")
        && !value.contains("charset")
    {
        value.push_str("; charset=utf-8");
    }
    value
}

fn is_compressible(content_type: &str) -> bool {
    let essence = content_type
        .split(';')
        .next()
        .unwrap_or(content_type)
        .trim();
    essence.starts_with("text/")
        || matches!(
            essence,
            "application/javascript"
                | "application/json"
                | "application/xml"
                | "application/wasm"
                | "application/manifest+json"
                | "image/svg+xml"
                | "font/ttf"
                | "font/otf"
        )
}

fn prefers(accept_encoding: &str, encoding: &str) -> bool {
    accept_encoding.split(',').any(|part| {
        let mut bits = part.trim().split(';');
        let name = bits.next().unwrap_or("").trim();
        if name != encoding && !(encoding == "br" && name == "*") {
            return false;
        }
        let q = bits
            .find_map(|bit| bit.trim().strip_prefix("q="))
            .and_then(|value| value.parse::<f32>().ok())
            .unwrap_or(1.0);
        q > 0.0
    })
}

fn cache_control_ttl(value: Option<&str>) -> Option<Duration> {
    let value = value?;
    for directive in value.split(',') {
        let directive = directive.trim();
        if let Some(raw) = directive.strip_prefix("max-age=") {
            if let Ok(seconds) = raw.trim().parse::<u64>() {
                return Some(Duration::from_secs(seconds));
            }
        }
    }
    None
}

fn compress_bytes(source: &[u8], encoding: Encoding) -> Option<Vec<u8>> {
    match encoding {
        Encoding::Gzip => {
            let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
            encoder.write_all(source).ok()?;
            encoder.finish().ok()
        }
        Encoding::Brotli => {
            let mut output = Vec::new();
            {
                let mut writer = brotli::CompressorWriter::new(&mut output, 4096, 5, 22);
                writer.write_all(source).ok()?;
                writer.flush().ok()?;
            }
            Some(output)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_traversal_and_nul() {
        assert!(decode_path("/../etc/passwd").is_none());
        assert!(decode_path("/%2e%2e/etc/passwd").is_none());
        assert!(decode_path("/a%00b").is_none());
        assert_eq!(
            decode_path("/assets/app.js").as_deref(),
            Some("assets/app.js")
        );
    }

    #[test]
    fn negotiates_encodings_with_q_values() {
        assert!(prefers("gzip, deflate, br", "br"));
        assert!(!prefers("br;q=0, gzip", "br"));
        assert!(prefers("gzip", "gzip"));
        assert!(!prefers("identity", "gzip"));
    }

    #[test]
    fn parses_single_byte_ranges() {
        assert_eq!(
            parse_range("bytes=0-4", 10),
            RangeOutcome::Satisfiable(ByteRange { start: 0, end: 4 })
        );
        assert_eq!(
            parse_range("bytes=5-", 10),
            RangeOutcome::Satisfiable(ByteRange { start: 5, end: 9 })
        );
        assert_eq!(
            parse_range("bytes=-3", 10),
            RangeOutcome::Satisfiable(ByteRange { start: 7, end: 9 })
        );
        assert_eq!(
            parse_range("bytes=-30", 10),
            RangeOutcome::Satisfiable(ByteRange { start: 0, end: 9 })
        );
        assert_eq!(
            parse_range("bytes=0-999", 10),
            RangeOutcome::Satisfiable(ByteRange { start: 0, end: 9 })
        );
        assert_eq!(parse_range("bytes=10-", 10), RangeOutcome::Unsatisfiable);
        assert_eq!(parse_range("bytes=-0", 10), RangeOutcome::Unsatisfiable);
        assert_eq!(parse_range("bytes=0-", 0), RangeOutcome::Unsatisfiable);
        assert_eq!(parse_range("bytes=abc", 10), RangeOutcome::Ignore);
        assert_eq!(parse_range("bytes=5-2", 10), RangeOutcome::Ignore);
        assert_eq!(parse_range("bytes=0-1,3-4", 10), RangeOutcome::Ignore);
        assert_eq!(parse_range("items=0-1", 10), RangeOutcome::Ignore);
    }

    #[test]
    fn if_range_compares_weak_validators() {
        let etag = "W/\"17-42\"";
        assert!(if_range_matches(etag, etag));
        assert!(if_range_matches("\"17-42\"", etag));
        assert!(if_range_matches(" W/\"17-42\" ", etag));
        assert!(!if_range_matches("W/\"18-42\"", etag));
        assert!(!if_range_matches("", etag));
        assert!(!if_range_matches("Wed, 21 Oct 2015 07:28:00 GMT", etag));
    }

    #[test]
    fn gzip_round_trip_is_smaller() {
        let source = "hello world ".repeat(200);
        let compressed = compress_bytes(source.as_bytes(), Encoding::Gzip).unwrap();
        assert!(compressed.len() < source.len());
        let mut decoder = flate2::read::GzDecoder::new(&compressed[..]);
        let mut decoded = String::new();
        std::io::Read::read_to_string(&mut decoder, &mut decoded).unwrap();
        assert_eq!(decoded, source);
    }
}
