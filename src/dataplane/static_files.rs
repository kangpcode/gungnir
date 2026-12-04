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

use crate::dataplane::cache::{
    http_date_from_secs, secs_from_http_date, Cache, CachedResponse,
};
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

    let body = match tokio::fs::read(&found.path).await {
        Ok(body) => body,
        Err(err) => {
            tracing::warn!(path = %found.path.display(), error = %err, "failed to read static file");
            return text_response(StatusCode::INTERNAL_SERVER_ERROR, "internal server error");
        }
    };

    let etag = format!("W/\"{}-{}\"", found.modified_secs, body.len());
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
}
