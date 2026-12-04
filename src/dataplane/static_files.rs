//! Static file engine: path sanitisation, SPA `try_files`, ETag/Last-Modified
//! validation, byte-range requests, pre-compressed sidecars and on-the-fly
//! gzip/brotli.

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use bytes::Bytes;
use flate2::write::GzEncoder;
use flate2::Compression;
use http::header::{self, HeaderValue};
use http::{Method, Request, Response, StatusCode};
use percent_encoding::percent_decode_str;

use crate::dataplane::cache::{http_date_from_secs, secs_from_http_date, Cache, CachedResponse};
use crate::dataplane::metrics::Metrics;
use crate::dataplane::router::{CompiledSite, StaticRoute};
use crate::dataplane::{body_empty, body_full, text_response, ResponseBody};

const DEFAULT_CACHE_TTL: Duration = Duration::from_secs(30);
const MIN_COMPRESS_BYTES: usize = 256;

/// How a `Range` header maps onto a representation of `len` bytes.
enum RangeOutcome {
    /// No usable range: serve the whole representation.
    Full,
    /// A satisfiable inclusive range `[start, end]`.
    Partial(u64, u64),
    /// A syntactically valid but unsatisfiable range (HTTP 416).
    Unsatisfiable,
}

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
    let if_modified_since = req
        .headers()
        .get(header::IF_MODIFIED_SINCE)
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

    if *method == Method::GET || *method == Method::HEAD {
        if let Some(entry) = cache.get(&cache_key) {
            metrics.record_cache(true);
            return cached_response(
                &entry,
                *method == Method::HEAD,
                if_none_match.as_deref(),
                if_modified_since.as_deref(),
                range_header.as_deref(),
                if_range.as_deref(),
            );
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

    let body = match tokio::fs::read(&found.path).await {
        Ok(body) => body,
        Err(err) => {
            tracing::warn!(path = %found.path.display(), error = %err, "failed to read static file");
            return text_response(StatusCode::INTERNAL_SERVER_ERROR, "internal server error");
        }
    };

    let full = Bytes::from(body);
    let total = full.len() as u64;
    let etag = format!("W/\"{}-{}\"", found.modified_secs, full.len());
    let content_type = content_type_for(&found.path);
    let compressible = is_compressible(&content_type);
    let mut headers = Vec::new();
    headers.push((
        header::CONTENT_TYPE,
        HeaderValue::from_str(&content_type).ok(),
    ));
    if let Ok(value) = HeaderValue::from_str(&etag) {
        headers.push((header::ETAG, Some(value)));
    }
    if found.modified_secs > 0 {
        if let Some(value) = http_date_from_secs(found.modified_secs) {
            headers.push((header::LAST_MODIFIED, Some(value)));
        }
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
    headers.push((
        header::HeaderName::from_static("accept-ranges"),
        Some(HeaderValue::from_static("bytes")),
    ));
    headers.push((
        header::HeaderName::from_static("x-content-type-options"),
        Some(HeaderValue::from_static("nosniff")),
    ));
    for (name, value) in &route.headers {
        if let (Ok(name), Ok(value)) = (
            header::HeaderName::from_bytes(name.as_bytes()),
            HeaderValue::from_str(value),
        ) {
            headers.push((name, Some(value)));
        }
    }

    // Conditional requests: `If-None-Match` takes precedence over
    // `If-Modified-Since` (RFC 7232 §6).
    let not_modified = if let Some(condition) = if_none_match.as_deref() {
        condition
            .split(',')
            .any(|candidate| candidate.trim() == etag)
    } else if let Some(since) = if_modified_since.as_deref() {
        secs_from_http_date(since)
            .map(|time| found.modified_secs > 0 && found.modified_secs <= time)
            .unwrap_or(false)
    } else {
        false
    };
    if not_modified {
        let mut response = Response::new(body_empty());
        *response.status_mut() = StatusCode::NOT_MODIFIED;
        apply_headers(response.headers_mut(), &headers);
        return response;
    }

    // Byte ranges are served against the identity representation (no
    // content-encoding) so `Content-Range` is unambiguous.
    if (*method == Method::GET || *method == Method::HEAD)
        && range_header.is_some()
        && if_range
            .as_deref()
            .is_none_or(|value| if_range_matches(value, &etag, found.modified_secs))
    {
        let raw = range_header.as_deref().unwrap_or("");
        match parse_range(raw, total) {
            RangeOutcome::Unsatisfiable => {
                let mut response =
                    text_response(StatusCode::RANGE_NOT_SATISFIABLE, "range not satisfiable");
                if let Ok(value) = HeaderValue::from_str(&format!("bytes */{total}")) {
                    response.headers_mut().insert(header::CONTENT_RANGE, value);
                }
                response.headers_mut().insert(
                    header::HeaderName::from_static("accept-ranges"),
                    HeaderValue::from_static("bytes"),
                );
                return response;
            }
            RangeOutcome::Partial(start, end) => {
                let slice = full.slice(start as usize..=(end as usize));
                let mut response = Response::new(if *method == Method::HEAD {
                    body_empty()
                } else {
                    metrics.record_bytes_out(slice.len() as u64);
                    body_full(slice)
                });
                *response.status_mut() = StatusCode::PARTIAL_CONTENT;
                apply_headers(response.headers_mut(), &headers);
                if let Ok(value) = HeaderValue::from_str(&format!("bytes {start}-{end}/{total}")) {
                    response.headers_mut().insert(header::CONTENT_RANGE, value);
                }
                response.headers_mut().insert(
                    header::HeaderName::from_static("x-gungnir-cache"),
                    HeaderValue::from_static("MISS"),
                );
                return response;
            }
            RangeOutcome::Full => {}
        }
    }

    // Pre-compressed sidecars take priority over dynamic compression.
    let mut encoding: Option<Encoding> = None;
    let mut payload = full;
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
    if_modified_since: Option<&str>,
    range: Option<&str>,
    if_range: Option<&str>,
) -> Response<ResponseBody> {
    let etag = entry.etag.as_ref().and_then(|value| value.to_str().ok());

    let not_modified = if let Some(condition) = if_none_match {
        etag.is_some_and(|etag| {
            condition
                .split(',')
                .any(|candidate| candidate.trim() == etag)
        })
    } else if let Some(since) = if_modified_since {
        secs_from_http_date(since)
            .map(|time| entry.last_modified_secs > 0 && entry.last_modified_secs <= time)
            .unwrap_or(false)
    } else {
        false
    };
    if not_modified {
        let mut response = Response::new(body_empty());
        *response.status_mut() = StatusCode::NOT_MODIFIED;
        copy_common_headers(&mut response, entry);
        response.headers_mut().insert(
            header::HeaderName::from_static("x-gungnir-cache"),
            HeaderValue::from_static("HIT"),
        );
        return response;
    }

    // Ranges are only honoured for identity (uncompressed) cached entries.
    if let Some(raw) = range {
        let range_ok = if_range.is_none_or(|value| {
            etag.is_some_and(|etag| if_range_matches(value, etag, entry.last_modified_secs))
        });
        if range_ok && entry.content_encoding.is_none() {
            let total = entry.body.len() as u64;
            match parse_range(raw, total) {
                RangeOutcome::Unsatisfiable => {
                    let mut response =
                        text_response(StatusCode::RANGE_NOT_SATISFIABLE, "range not satisfiable");
                    if let Ok(value) = HeaderValue::from_str(&format!("bytes */{total}")) {
                        response.headers_mut().insert(header::CONTENT_RANGE, value);
                    }
                    return response;
                }
                RangeOutcome::Partial(start, end) => {
                    let slice = entry.body.slice(start as usize..=(end as usize));
                    let body = if head_only {
                        body_empty()
                    } else {
                        body_full(slice)
                    };
                    let mut response = Response::new(body);
                    *response.status_mut() = StatusCode::PARTIAL_CONTENT;
                    copy_common_headers(&mut response, entry);
                    if let Ok(value) =
                        HeaderValue::from_str(&format!("bytes {start}-{end}/{total}"))
                    {
                        response.headers_mut().insert(header::CONTENT_RANGE, value);
                    }
                    response.headers_mut().insert(
                        header::HeaderName::from_static("x-gungnir-cache"),
                        HeaderValue::from_static("HIT"),
                    );
                    return response;
                }
                RangeOutcome::Full => {}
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
    if entry.last_modified_secs > 0 {
        if let Some(value) = http_date_from_secs(entry.last_modified_secs) {
            headers.insert(header::LAST_MODIFIED, value);
        }
    }
    headers.insert(
        header::HeaderName::from_static("accept-ranges"),
        HeaderValue::from_static("bytes"),
    );
    headers.insert(
        header::HeaderName::from_static("x-content-type-options"),
        HeaderValue::from_static("nosniff"),
    );
}

/// Parses a single-range `Range` header against a representation of `len` bytes.
/// Multiple ranges are collapsed to the first; anything unparseable is ignored.
fn parse_range(header: &str, len: u64) -> RangeOutcome {
    let trimmed = header.trim();
    let spec = if trimmed.len() >= 6 && trimmed[..6].eq_ignore_ascii_case("bytes=") {
        &trimmed[6..]
    } else {
        return RangeOutcome::Full;
    };
    let first = spec.split(',').next().unwrap_or("").trim();
    if first.is_empty() {
        return RangeOutcome::Full;
    }
    // Suffix range: `bytes=-N` (the final N bytes).
    if let Some(suffix_raw) = first.strip_prefix('-') {
        let suffix: u64 = match suffix_raw.parse() {
            Ok(value) => value,
            Err(_) => return RangeOutcome::Full,
        };
        if suffix == 0 || len == 0 {
            return RangeOutcome::Unsatisfiable;
        }
        let start = len.saturating_sub(suffix);
        return RangeOutcome::Partial(start, len - 1);
    }
    let (start_raw, end_raw) = match first.split_once('-') {
        Some(parts) => parts,
        None => return RangeOutcome::Full,
    };
    let start: u64 = match start_raw.parse() {
        Ok(value) => value,
        Err(_) => return RangeOutcome::Full,
    };
    if start >= len {
        return RangeOutcome::Unsatisfiable;
    }
    let end = if end_raw.is_empty() {
        len - 1
    } else {
        match end_raw.parse::<u64>() {
            Ok(value) => value.min(len - 1),
            Err(_) => return RangeOutcome::Full,
        }
    };
    if start > end {
        return RangeOutcome::Full;
    }
    RangeOutcome::Partial(start, end)
}

/// Evaluates an `If-Range` validator against the current ETag / mtime.
fn if_range_matches(if_range: &str, etag: &str, last_modified_secs: u64) -> bool {
    let value = if_range.trim();
    if value == etag {
        return true;
    }
    match secs_from_http_date(value) {
        Some(time) => last_modified_secs > 0 && last_modified_secs <= time,
        None => false,
    }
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

/// A resolved file on disk plus its metadata used for the ETag.
struct FoundFile {
    path: PathBuf,
    modified_secs: u64,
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
    fn gzip_round_trip_is_smaller() {
        let source = "hello world ".repeat(200);
        let compressed = compress_bytes(source.as_bytes(), Encoding::Gzip).unwrap();
        assert!(compressed.len() < source.len());
        let mut decoder = flate2::read::GzDecoder::new(&compressed[..]);
        let mut decoded = String::new();
        std::io::Read::read_to_string(&mut decoder, &mut decoded).unwrap();
        assert_eq!(decoded, source);
    }

    #[test]
    fn parses_single_byte_ranges() {
        assert!(matches!(
            parse_range("bytes=0-4", 10),
            RangeOutcome::Partial(0, 4)
        ));
        assert!(matches!(
            parse_range("bytes=2-", 10),
            RangeOutcome::Partial(2, 9)
        ));
        assert!(matches!(
            parse_range("bytes=-3", 10),
            RangeOutcome::Partial(7, 9)
        ));
        // End beyond the representation is clamped.
        assert!(matches!(
            parse_range("bytes=8-99", 10),
            RangeOutcome::Partial(8, 9)
        ));
        // Only the first of multiple ranges is honoured.
        assert!(matches!(
            parse_range("bytes=0-1,4-5", 10),
            RangeOutcome::Partial(0, 1)
        ));
    }

    #[test]
    fn rejects_unsatisfiable_and_malformed_ranges() {
        assert!(matches!(
            parse_range("bytes=10-20", 10),
            RangeOutcome::Unsatisfiable
        ));
        assert!(matches!(
            parse_range("bytes=-0", 10),
            RangeOutcome::Unsatisfiable
        ));
        // Not a `bytes=` unit and non-numeric specs fall back to the full body.
        assert!(matches!(parse_range("items=0-4", 10), RangeOutcome::Full));
        assert!(matches!(
            parse_range("bytes=abc-def", 10),
            RangeOutcome::Full
        ));
    }

    #[test]
    fn if_range_validators() {
        let etag = "W/\"1-10\"";
        assert!(if_range_matches(etag, etag, 1_700_000_000));
        // A matching Last-Modified date keeps the range.
        let date =
            httpdate::fmt_http_date(std::time::UNIX_EPOCH + Duration::from_secs(1_700_000_000));
        assert!(if_range_matches(&date, etag, 1_700_000_000));
        // A stale date or unknown validator falls back to the full body.
        let old =
            httpdate::fmt_http_date(std::time::UNIX_EPOCH + Duration::from_secs(1_600_000_000));
        assert!(!if_range_matches(&old, etag, 1_700_000_000));
        assert!(!if_range_matches("\"other\"", etag, 1_700_000_000));
    }
}
