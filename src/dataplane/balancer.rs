//! Lock-free load balancing with active health checking and passive
//! circuit breaking.

use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, Context, Result};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::task::JoinHandle;

use crate::config::{split_upstream, HealthCheck, LbPolicy};

/// A single upstream target and its live health/connection counters.
#[derive(Debug)]
pub struct Backend {
    pub host: String,
    pub port: u16,
    active: AtomicUsize,
    healthy: AtomicBool,
    failures: AtomicU32,
}

impl Backend {
    pub fn new(host: String, port: u16) -> Arc<Self> {
        Arc::new(Self {
            host,
            port,
            active: AtomicUsize::new(0),
            healthy: AtomicBool::new(true),
            failures: AtomicU32::new(0),
        })
    }

    /// Parses an upstream specification such as `10.0.0.1:8080`.
    pub fn parse(upstream: &str) -> Result<Arc<Self>> {
        let (host, port) = split_upstream(upstream)
            .ok_or_else(|| anyhow!("invalid upstream `{upstream}` (expected host:port)"))?;
        Ok(Self::new(host, port))
    }

    pub fn address(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }

    pub fn label(&self) -> &str {
        &self.host
    }

    pub fn is_healthy(&self) -> bool {
        self.healthy.load(Ordering::Relaxed)
    }

    pub fn active_connections(&self) -> usize {
        self.active.load(Ordering::Relaxed)
    }

    pub fn report_failure(&self) {
        let failures = self.failures.fetch_add(1, Ordering::Relaxed) + 1;
        if failures >= 3 {
            self.healthy.store(false, Ordering::Relaxed);
        }
    }

    pub fn report_success(&self) {
        self.failures.store(0, Ordering::Relaxed);
        self.healthy.store(true, Ordering::Relaxed);
    }

    fn acquire(self: &Arc<Self>) -> BackendGuard {
        self.active.fetch_add(1, Ordering::Relaxed);
        BackendGuard {
            backend: Arc::clone(self),
        }
    }
}

/// RAII guard: dropping it decrements the upstream's active connection count.
#[derive(Debug)]
pub struct BackendGuard {
    backend: Arc<Backend>,
}

impl BackendGuard {
    pub fn backend(&self) -> &Arc<Backend> {
        &self.backend
    }
}

impl Drop for BackendGuard {
    fn drop(&mut self) {
        self.backend.active.fetch_sub(1, Ordering::Relaxed);
    }
}

/// A set of upstreams plus the policy used to choose among them.
pub struct Balancer {
    policy: LbPolicy,
    backends: Vec<Arc<Backend>>,
    counter: AtomicUsize,
    health_tasks: Vec<JoinHandle<()>>,
}

impl Drop for Balancer {
    fn drop(&mut self) {
        for task in &self.health_tasks {
            task.abort();
        }
    }
}

impl std::fmt::Debug for Balancer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Balancer")
            .field("policy", &self.policy)
            .field("backends", &self.backends)
            .finish()
    }
}

impl Balancer {
    /// Builds a balancer and spawns one health-check task per upstream.
    pub fn build(
        policy: LbPolicy,
        upstreams: &[String],
        health_check: Option<&HealthCheck>,
    ) -> Result<Self> {
        let mut backends = Vec::with_capacity(upstreams.len());
        for upstream in upstreams {
            backends.push(Backend::parse(upstream).with_context(|| upstream.clone())?);
        }
        if backends.is_empty() {
            return Err(anyhow!("balancer needs at least one upstream"));
        }
        let health_tasks = match health_check {
            Some(check) => backends
                .iter()
                .map(|backend| spawn_health_check(Arc::clone(backend), check.clone()))
                .collect(),
            None => Vec::new(),
        };
        Ok(Self {
            policy,
            backends,
            counter: AtomicUsize::new(0),
            health_tasks,
        })
    }

    pub fn backends(&self) -> &[Arc<Backend>] {
        &self.backends
    }

    /// Picks a live upstream. When every upstream is marked unhealthy the
    /// balancer fails open rather than returning 503 forever.
    pub fn pick(&self) -> Option<BackendGuard> {
        let count = self.backends.len();
        if count == 0 {
            return None;
        }
        let start = self.counter.fetch_add(1, Ordering::Relaxed) % count;
        match self.policy {
            LbPolicy::RoundRobin => {
                for offset in 0..count {
                    let backend = &self.backends[(start + offset) % count];
                    if backend.is_healthy() {
                        return Some(backend.acquire());
                    }
                }
                Some(self.backends[start].acquire())
            }
            LbPolicy::LeastConn => {
                let mut best_any = 0usize;
                let mut best_healthy: Option<usize> = None;
                for (index, backend) in self.backends.iter().enumerate() {
                    if backend.active_connections() < self.backends[best_any].active_connections() {
                        best_any = index;
                    }
                    if backend.is_healthy()
                        && best_healthy.is_none_or(|best| {
                            backend.active_connections() < self.backends[best].active_connections()
                        })
                    {
                        best_healthy = Some(index);
                    }
                }
                Some(self.backends[best_healthy.unwrap_or(best_any)].acquire())
            }
        }
    }
}

fn spawn_health_check(backend: Arc<Backend>, check: HealthCheck) -> JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            if probe(&backend, &check.path).await {
                backend.report_success();
            } else {
                backend.healthy.store(false, Ordering::Relaxed);
            }
            tokio::time::sleep(check.interval).await;
        }
    })
}

async fn probe(backend: &Backend, path: &str) -> bool {
    let address = backend.address();
    let connect = tokio::time::timeout(Duration::from_secs(2), TcpStream::connect(&address)).await;
    let Ok(Ok(mut stream)) = connect else {
        return false;
    };
    let request = format!("GET {path} HTTP/1.1\r\nHost: {address}\r\nConnection: close\r\n\r\n");
    if stream.write_all(request.as_bytes()).await.is_err() {
        return false;
    }
    let mut buffer = [0u8; 256];
    let read = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut buffer)).await;
    let Ok(Ok(read)) = read else {
        return false;
    };
    let response = String::from_utf8_lossy(&buffer[..read]);
    let Some(status_line) = response.lines().next() else {
        return false;
    };
    let Some(code) = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|c| c.parse::<u16>().ok())
    else {
        return false;
    };
    code < 500
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn round_robin_alternates() {
        let balancer = Balancer::build(
            LbPolicy::RoundRobin,
            &["127.0.0.1:9001".into(), "127.0.0.1:9002".into()],
            None,
        )
        .unwrap();
        let first = balancer.pick().unwrap();
        let second = balancer.pick().unwrap();
        let third = balancer.pick().unwrap();
        assert_ne!(first.backend().port, second.backend().port);
        assert_eq!(first.backend().port, third.backend().port);
    }

    #[tokio::test]
    async fn least_conn_prefers_idle_backend() {
        let balancer = Balancer::build(
            LbPolicy::LeastConn,
            &["127.0.0.1:9001".into(), "127.0.0.1:9002".into()],
            None,
        )
        .unwrap();
        let busy = balancer.pick().unwrap();
        let idle = balancer.pick().unwrap();
        assert_ne!(busy.backend().port, idle.backend().port);
        drop(busy);
        let next = balancer.pick().unwrap();
        assert_eq!(next.backend().active_connections(), 1);
    }

    #[tokio::test]
    async fn unhealthy_backends_are_skipped() {
        let balancer = Balancer::build(
            LbPolicy::RoundRobin,
            &["127.0.0.1:9001".into(), "127.0.0.1:9002".into()],
            None,
        )
        .unwrap();
        balancer.backends()[0]
            .healthy
            .store(false, Ordering::Relaxed);
        for _ in 0..5 {
            let guard = balancer.pick().unwrap();
            assert_eq!(guard.backend().port, 9002);
        }
    }

    #[test]
    fn invalid_upstream_is_rejected() {
        assert!(Balancer::build(LbPolicy::RoundRobin, &["nope".into()], None).is_err());
    }
}
