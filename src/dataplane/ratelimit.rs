//! Lock-free token-bucket rate limiting keyed by client and route.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use dashmap::DashMap;

/// A single token bucket. Tokens are stored as milli-tokens in an atomic so
/// refills use a compare-and-swap loop instead of a mutex.
#[derive(Debug)]
struct Bucket {
    tokens_milli: AtomicU64,
    last_refill_ms: AtomicU64,
}

impl Bucket {
    fn new(burst: u32) -> Self {
        Self {
            tokens_milli: AtomicU64::new(u64::from(burst) * 1_000),
            last_refill_ms: AtomicU64::new(now_ms()),
        }
    }

    /// Attempts to take one token. `rate` is sustained tokens per second.
    fn try_take(&self, rate: f64, burst: u32) -> bool {
        let capacity = u64::from(burst) * 1_000;
        let now = now_ms();
        loop {
            let last = self.last_refill_ms.load(Ordering::Relaxed);
            let elapsed = now.saturating_sub(last);
            let current = self.tokens_milli.load(Ordering::Relaxed);
            let refill = (elapsed as f64 * rate) as u64;
            let available = current.saturating_add(refill).min(capacity);
            if available < 1_000 {
                // Still record the refill time so bursts cannot accumulate
                // forever after a long idle period.
                if elapsed >= 10 {
                    let _ = self.last_refill_ms.compare_exchange(
                        last,
                        now,
                        Ordering::Relaxed,
                        Ordering::Relaxed,
                    );
                }
                return false;
            }
            if self
                .tokens_milli
                .compare_exchange(
                    current,
                    available - 1_000,
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                )
                .is_ok()
            {
                let _ = self.last_refill_ms.compare_exchange(
                    last,
                    now,
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                );
                return true;
            }
        }
    }
}

/// Keyed token buckets. Keys are `host|route_prefix|client_ip`.
#[derive(Debug, Default)]
pub struct RateLimiter {
    buckets: DashMap<String, Arc<Bucket>>,
    operations: AtomicU64,
}

impl RateLimiter {
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns `true` when the request is allowed.
    pub fn check(&self, key: String, rate: f64, burst: u32) -> bool {
        self.maybe_evict();
        let bucket = self
            .buckets
            .entry(key)
            .or_insert_with(|| Arc::new(Bucket::new(burst)))
            .clone();
        bucket.try_take(rate, burst)
    }

    /// Bounds memory by occasionally dropping idle buckets.
    fn maybe_evict(&self) {
        let ops = self.operations.fetch_add(1, Ordering::Relaxed);
        if ops.is_multiple_of(4096) && self.buckets.len() > 100_000 {
            let cutoff = now_ms().saturating_sub(10 * 60 * 1_000);
            self.buckets
                .retain(|_, bucket| bucket.last_refill_ms.load(Ordering::Relaxed) >= cutoff);
        }
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limits_burst_then_rejects() {
        let limiter = RateLimiter::new();
        for _ in 0..3 {
            assert!(limiter.check("a".into(), 1.0, 3));
        }
        assert!(!limiter.check("a".into(), 1.0, 3));
    }

    #[test]
    fn keys_are_independent() {
        let limiter = RateLimiter::new();
        assert!(limiter.check("a".into(), 1.0, 1));
        assert!(!limiter.check("a".into(), 1.0, 1));
        assert!(limiter.check("b".into(), 1.0, 1));
    }

    #[test]
    fn refills_over_time() {
        let limiter = RateLimiter::new();
        assert!(limiter.check("a".into(), 100.0, 1));
        assert!(!limiter.check("a".into(), 100.0, 1));
        std::thread::sleep(std::time::Duration::from_millis(30));
        assert!(limiter.check("a".into(), 100.0, 1));
    }
}
