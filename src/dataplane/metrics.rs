//! Prometheus-compatible metrics with atomic counters and a latency histogram.

use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::dataplane::router::Router;

const LATENCY_BUCKETS_US: [u64; 10] = [
    1_000, 5_000, 10_000, 25_000, 50_000, 100_000, 250_000, 500_000, 1_000_000, 5_000_000,
];

/// Process-wide metrics registry.
#[derive(Debug, Default)]
pub struct Metrics {
    requests_total: AtomicU64,
    responses_1xx: AtomicU64,
    responses_2xx: AtomicU64,
    responses_3xx: AtomicU64,
    responses_4xx: AtomicU64,
    responses_5xx: AtomicU64,
    bytes_out: AtomicU64,
    active_connections: AtomicU64,
    tls_handshakes: AtomicU64,
    cache_hits: AtomicU64,
    cache_misses: AtomicU64,
    rate_limited: AtomicU64,
    upstream_connect_failures: AtomicU64,
    latency_buckets: [AtomicU64; LATENCY_BUCKETS_US.len()],
    latency_sum_us: AtomicU64,
    latency_count: AtomicU64,
}

impl Metrics {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn record_request(&self) {
        self.requests_total.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_status(&self, status: u16) {
        let counter = match status / 100 {
            1 => &self.responses_1xx,
            2 => &self.responses_2xx,
            3 => &self.responses_3xx,
            4 => &self.responses_4xx,
            _ => &self.responses_5xx,
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_latency_us(&self, micros: u64) {
        self.latency_sum_us.fetch_add(micros, Ordering::Relaxed);
        self.latency_count.fetch_add(1, Ordering::Relaxed);
        for (index, bound) in LATENCY_BUCKETS_US.iter().enumerate() {
            if micros <= *bound {
                self.latency_buckets[index].fetch_add(1, Ordering::Relaxed);
                return;
            }
        }
    }

    pub fn record_bytes_out(&self, bytes: u64) {
        self.bytes_out.fetch_add(bytes, Ordering::Relaxed);
    }

    pub fn connection_opened(&self) {
        self.active_connections.fetch_add(1, Ordering::Relaxed);
    }

    pub fn connection_closed(&self) {
        // Saturate at zero so a mismatched close can never wrap the gauge to a
        // huge value.
        let _ = self
            .active_connections
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |value| {
                Some(value.saturating_sub(1))
            });
    }

    pub fn record_tls_handshake(&self) {
        self.tls_handshakes.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_cache(&self, hit: bool) {
        if hit {
            self.cache_hits.fetch_add(1, Ordering::Relaxed);
        } else {
            self.cache_misses.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn record_rate_limited(&self) {
        self.rate_limited.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_upstream_failure(&self) {
        self.upstream_connect_failures
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Renders the Prometheus exposition text, including live upstream health
    /// gauges read from the currently active router.
    pub fn render(&self, router: &Router) -> String {
        let mut out = String::with_capacity(2048);
        metric_header(
            &mut out,
            "gungnir_requests_total",
            "counter",
            "Total HTTP requests",
        );
        let _ = writeln!(
            out,
            "gungnir_requests_total {}",
            self.requests_total.load(Ordering::Relaxed)
        );

        metric_header(
            &mut out,
            "gungnir_responses_total",
            "counter",
            "Responses by status class",
        );
        let classes = [
            ("1xx", &self.responses_1xx),
            ("2xx", &self.responses_2xx),
            ("3xx", &self.responses_3xx),
            ("4xx", &self.responses_4xx),
            ("5xx", &self.responses_5xx),
        ];
        for (class, counter) in classes {
            let _ = writeln!(
                out,
                "gungnir_responses_total{{class=\"{class}\"}} {}",
                counter.load(Ordering::Relaxed)
            );
        }

        metric_header(
            &mut out,
            "gungnir_active_connections",
            "gauge",
            "Open client connections",
        );
        let _ = writeln!(
            out,
            "gungnir_active_connections {}",
            self.active_connections.load(Ordering::Relaxed)
        );

        metric_header(
            &mut out,
            "gungnir_bytes_out_total",
            "counter",
            "Response body bytes",
        );
        let _ = writeln!(
            out,
            "gungnir_bytes_out_total {}",
            self.bytes_out.load(Ordering::Relaxed)
        );

        metric_header(
            &mut out,
            "gungnir_tls_handshakes_total",
            "counter",
            "Completed TLS handshakes",
        );
        let _ = writeln!(
            out,
            "gungnir_tls_handshakes_total {}",
            self.tls_handshakes.load(Ordering::Relaxed)
        );

        metric_header(
            &mut out,
            "gungnir_cache_requests_total",
            "counter",
            "Cache lookups",
        );
        let _ = writeln!(
            out,
            "gungnir_cache_requests_total{{result=\"hit\"}} {}",
            self.cache_hits.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "gungnir_cache_requests_total{{result=\"miss\"}} {}",
            self.cache_misses.load(Ordering::Relaxed)
        );

        metric_header(
            &mut out,
            "gungnir_rate_limited_total",
            "counter",
            "Requests rejected by rate limiting",
        );
        let _ = writeln!(
            out,
            "gungnir_rate_limited_total {}",
            self.rate_limited.load(Ordering::Relaxed)
        );

        metric_header(
            &mut out,
            "gungnir_upstream_connect_failures_total",
            "counter",
            "Upstream connection failures",
        );
        let _ = writeln!(
            out,
            "gungnir_upstream_connect_failures_total {}",
            self.upstream_connect_failures.load(Ordering::Relaxed)
        );

        metric_header(
            &mut out,
            "gungnir_request_duration_seconds",
            "histogram",
            "Request latency in seconds",
        );
        let mut cumulative = 0u64;
        for (index, bound) in LATENCY_BUCKETS_US.iter().enumerate() {
            cumulative += self.latency_buckets[index].load(Ordering::Relaxed);
            let _ = writeln!(
                out,
                "gungnir_request_duration_seconds_bucket{{le=\"{}\"}} {cumulative}",
                *bound as f64 / 1_000_000.0
            );
        }
        let count = self.latency_count.load(Ordering::Relaxed);
        let _ = writeln!(
            out,
            "gungnir_request_duration_seconds_bucket{{le=\"+Inf\"}} {count}"
        );
        let _ = writeln!(
            out,
            "gungnir_request_duration_seconds_sum {}",
            self.latency_sum_us.load(Ordering::Relaxed) as f64 / 1_000_000.0
        );
        let _ = writeln!(out, "gungnir_request_duration_seconds_count {count}");

        metric_header(
            &mut out,
            "gungnir_upstream_healthy",
            "gauge",
            "Upstream health (1 healthy, 0 unhealthy)",
        );
        for backend in router.backends() {
            let _ = writeln!(
                out,
                "gungnir_upstream_healthy{{upstream=\"{}\"}} {}",
                backend.label(),
                u8::from(backend.is_healthy())
            );
        }

        metric_header(
            &mut out,
            "gungnir_upstream_active_connections",
            "gauge",
            "In-flight requests per upstream",
        );
        for backend in router.backends() {
            let _ = writeln!(
                out,
                "gungnir_upstream_active_connections{{upstream=\"{}\"}} {}",
                backend.label(),
                backend.active_connections()
            );
        }

        out
    }
}

fn metric_header(out: &mut String, name: &str, kind: &str, help: &str) {
    let _ = writeln!(out, "# HELP {name} {help}");
    let _ = writeln!(out, "# TYPE {name} {kind}");
}
