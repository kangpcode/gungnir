//! In-memory W-TinyLFU response cache backed by `moka`.

use std::time::{Duration, Instant};

use bytes::Bytes;
use http::{HeaderMap, HeaderValue, StatusCode};

/// A response stored in the cache. Only a small, safe header set is kept.
#[derive(Debug, Clone)]
pub struct CachedResponse {
    pub status: StatusCode,
    pub body: Bytes,
    pub content_type: Option<HeaderValue>,
    pub cache_control: Option<HeaderValue>,
    pub etag: Option<HeaderValue>,
    pub content_encoding: Option<HeaderValue>,
    pub vary: Option<HeaderValue>,
    expires_at: Instant,
}

impl CachedResponse {
    pub fn new(status: StatusCode, body: Bytes, headers: &HeaderMap, ttl: Duration) -> Self {
        Self {
            status,
            body,
            content_type: headers.get(http::header::CONTENT_TYPE).cloned(),
            cache_control: headers.get(http::header::CACHE_CONTROL).cloned(),
            etag: headers.get(http::header::ETAG).cloned(),
            content_encoding: headers.get(http::header::CONTENT_ENCODING).cloned(),
            vary: headers.get(http::header::VARY).cloned(),
            expires_at: Instant::now() + ttl,
        }
    }

    fn is_fresh(&self) -> bool {
        Instant::now() < self.expires_at
    }
}

/// Bounded response cache with byte-size-based eviction.
#[derive(Clone)]
pub struct Cache {
    inner: moka::sync::Cache<String, CachedResponse>,
}

impl std::fmt::Debug for Cache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Cache")
            .field("entries", &self.inner.entry_count())
            .finish()
    }
}

impl Cache {
    pub fn new(max_bytes: u64) -> Self {
        let inner = moka::sync::Cache::builder()
            .max_capacity(max_bytes)
            .weigher(|_key: &String, value: &CachedResponse| {
                value.body.len().min(u32::MAX as usize) as u32
            })
            .build();
        Self { inner }
    }

    pub fn get(&self, key: &str) -> Option<CachedResponse> {
        let entry = self.inner.get(key)?;
        if entry.is_fresh() {
            Some(entry)
        } else {
            self.inner.invalidate(key);
            None
        }
    }

    pub fn insert(&self, key: String, response: CachedResponse) {
        if !response.body.is_empty() {
            self.inner.insert(key, response);
        }
    }

    /// Drops every entry; called when the routing table is reloaded so stale
    /// content cannot outlive its configuration.
    pub fn clear(&self) {
        self.inner.invalidate_all();
        self.inner.run_pending_tasks();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stores_and_expires_entries() {
        let cache = Cache::new(1024 * 1024);
        let headers = HeaderMap::new();
        cache.insert(
            "k".into(),
            CachedResponse::new(
                StatusCode::OK,
                Bytes::from_static(b"hello"),
                &headers,
                Duration::from_millis(20),
            ),
        );
        assert!(cache.get("k").is_some());
        std::thread::sleep(Duration::from_millis(40));
        assert!(cache.get("k").is_none());
    }
}
