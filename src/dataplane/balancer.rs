//! Lock-free load balancing with active health checking and passive
//! circuit breaking.

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, Context, Result};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UnixStream};
use tokio::task::JoinHandle;

use crate::config::{split_upstream, HealthCheck, LbPolicy};

/// A single upstream target and its live health/connection counters.
#[derive(Debug)]
pub struct Backend {
    pub host: String,
    pub port: u16,
    /// Whether the upstream is reached over TLS (`https://`).
    pub tls: bool,
    /// Whether the upstream TLS certificate is verified (ignored for non-TLS).
    pub tls_verify: bool,
    /// Unix domain socket path, when the upstream is a `unix:` target.
    pub unix_socket: Option<PathBuf>,
    active: AtomicUsize,
    healthy: AtomicBool,
    failures: AtomicU32,
}

impl Backend {
    pub fn new(host: String, port: u16) -> Arc<Self> {
        Self::new_tcp(host, port, false, true)
    }

    pub fn new_tcp(host: String, port: u16, tls: bool, tls_verify: bool) -> Arc<Self> {
        Arc::new(Self {
            host,
            port,
            tls,
            tls_verify,
            unix_socket: None,
            active: AtomicUsize::new(0),
            healthy: AtomicBool::new(true),
            failures: AtomicU32::new(0),
        })
    }

    pub fn new_unix(path: PathBuf) -> Arc<Self> {
        Arc::new(Self {
            host: path.display().to_string(),
            port: 0,
            tls: false,
            tls_verify: true,
            unix_socket: Some(path),
            active: AtomicUsize::new(0),
            healthy: AtomicBool::new(true),
            failures: AtomicU32::new(0),
        })
    }

    /// Parses an upstream specification such as `10.0.0.1:8080`,
    /// `https://10.0.0.1:8443` or `unix:/run/app.sock`.
    pub fn parse(upstream: &str, tls_verify: bool) -> Result<Arc<Self>> {
        let raw = upstream.trim();
        if let Some(rest) = raw.strip_prefix("unix:") {
            let path = rest.strip_prefix("//").unwrap_or(rest);
            if path.is_empty() {
                return Err(anyhow!(
                    "invalid upstream `{upstream}` (empty unix socket path)"
                ));
            }
            return Ok(Self::new_unix(PathBuf::from(path)));
        }
        let tls = raw.starts_with("https://");
        let (host, port) = split_upstream(raw)
            .ok_or_else(|| anyhow!("invalid upstream `{upstream}` (expected host:port)"))?;
        Ok(Self::new_tcp(host, port, tls, tls_verify))
    }

    pub fn address(&self) -> String {
        if let Some(path) = &self.unix_socket {
            return path.display().to_string();
        }
        if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }

    /// Value suitable for the HTTP `Host` header.
    pub fn host_header(&self) -> String {
        if self.unix_socket.is_some() {
            "localhost".to_string()
        } else {
            self.address()
        }
    }

    /// Absolute origin used to build the upstream request URI.
    pub fn request_uri(&self, path_and_query: &str) -> String {
        if self.unix_socket.is_some() {
            format!("http://localhost{path_and_query}")
        } else if self.tls {
            format!("https://{}{path_and_query}", self.address())
        } else {
            format!("http://{}{path_and_query}", self.address())
        }
    }

    /// Whether the fast pooled HTTP/1.1 client can be used as-is.
    pub fn is_plain_http(&self) -> bool {
        !self.tls && self.unix_socket.is_none()
    }

    pub async fn connect(
        &self,
    ) -> Result<UpstreamStream, Box<dyn std::error::Error + Send + Sync>> {
        if let Some(path) = &self.unix_socket {
            let stream = UnixStream::connect(path).await?;
            return Ok(UpstreamStream::Unix(stream));
        }
        let tcp = tokio::time::timeout(
            Duration::from_secs(5),
            TcpStream::connect((self.host.as_str(), self.port)),
        )
        .await
        .map_err(|_| "upstream connect timed out")??;
        let _ = tcp.set_nodelay(true);
        if self.tls {
            let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
            let config = if self.tls_verify {
                let root_store = rustls::RootCertStore::from_iter(
                    webpki_roots::TLS_SERVER_ROOTS.iter().cloned(),
                );
                rustls::ClientConfig::builder_with_provider(provider.clone())
                    .with_safe_default_protocol_versions()
                    .map_err(|err| format!("tls protocol versions: {err}"))?
                    .with_root_certificates(root_store)
                    .with_no_client_auth()
            } else {
                rustls::ClientConfig::builder_with_provider(provider.clone())
                    .with_safe_default_protocol_versions()
                    .map_err(|err| format!("tls protocol versions: {err}"))?
                    .dangerous()
                    .with_custom_certificate_verifier(std::sync::Arc::new(NoVerify {
                        provider: provider.clone(),
                    }))
                    .with_no_client_auth()
            };
            let connector = tokio_rustls::TlsConnector::from(std::sync::Arc::new(config));
            let server_name = if let Ok(ip) = self.host.parse::<std::net::IpAddr>() {
                rustls::pki_types::ServerName::IpAddress(ip.into())
            } else {
                rustls::pki_types::ServerName::try_from(self.host.clone())
                    .map_err(|_| format!("invalid server name `{}`", self.host))?
            };
            let tls = connector.connect(server_name, tcp).await?;
            Ok(UpstreamStream::Tls(Box::new(tls.into())))
        } else {
            Ok(UpstreamStream::Tcp(tcp))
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
        tls_verify: bool,
    ) -> Result<Self> {
        let mut backends = Vec::with_capacity(upstreams.len());
        for upstream in upstreams {
            backends.push(Backend::parse(upstream, tls_verify).with_context(|| upstream.clone())?);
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
    let host = backend.host_header();
    let Ok(mut stream) = backend.connect().await else {
        return false;
    };
    let request = format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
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

/// Certificate verifier that accepts any server certificate. This is the
/// *insecure* mode used only when `tls_verify off` is configured for an
/// upstream; it provides transport encryption but no authenticity.
#[derive(Debug)]
struct NoVerify {
    provider: std::sync::Arc<rustls::crypto::CryptoProvider>,
}

impl rustls::client::danger::ServerCertVerifier for NoVerify {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// A transport stream to an upstream, regardless of how it was reached.
pub enum UpstreamStream {
    Tcp(TcpStream),
    Tls(Box<tokio_rustls::TlsStream<TcpStream>>),
    Unix(UnixStream),
}

impl UpstreamStream {
    pub fn set_nodelay(&self, value: bool) {
        match self {
            UpstreamStream::Tcp(stream) => {
                let _ = stream.set_nodelay(value);
            }
            UpstreamStream::Tls(stream) => {
                let (tcp, _) = stream.get_ref();
                let _ = tcp.set_nodelay(value);
            }
            UpstreamStream::Unix(_) => {}
        }
    }
}

impl tokio::io::AsyncRead for UpstreamStream {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            UpstreamStream::Tcp(stream) => std::pin::Pin::new(stream).poll_read(cx, buf),
            UpstreamStream::Tls(stream) => std::pin::Pin::new(stream).poll_read(cx, buf),
            UpstreamStream::Unix(stream) => std::pin::Pin::new(stream).poll_read(cx, buf),
        }
    }
}

impl tokio::io::AsyncWrite for UpstreamStream {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        match self.get_mut() {
            UpstreamStream::Tcp(stream) => std::pin::Pin::new(stream).poll_write(cx, buf),
            UpstreamStream::Tls(stream) => std::pin::Pin::new(stream).poll_write(cx, buf),
            UpstreamStream::Unix(stream) => std::pin::Pin::new(stream).poll_write(cx, buf),
        }
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            UpstreamStream::Tcp(stream) => std::pin::Pin::new(stream).poll_flush(cx),
            UpstreamStream::Tls(stream) => std::pin::Pin::new(stream).poll_flush(cx),
            UpstreamStream::Unix(stream) => std::pin::Pin::new(stream).poll_flush(cx),
        }
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            UpstreamStream::Tcp(stream) => std::pin::Pin::new(stream).poll_shutdown(cx),
            UpstreamStream::Tls(stream) => std::pin::Pin::new(stream).poll_shutdown(cx),
            UpstreamStream::Unix(stream) => std::pin::Pin::new(stream).poll_shutdown(cx),
        }
    }
}

impl hyper::rt::Read for UpstreamStream {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: hyper::rt::ReadBufCursor<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        // Delegate to tokio's AsyncRead via a temporary buffer is not trivial;
        // instead rely on TokioIo at call sites, so this impl is unused.
        let _ = (cx, buf);
        std::task::Poll::Pending
    }
}

impl hyper::rt::Write for UpstreamStream {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
        _buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::task::Poll::Pending
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Pending
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Pending
    }
}

impl hyper_util::client::legacy::connect::Connection for UpstreamStream {
    fn connected(&self) -> hyper_util::client::legacy::connect::Connected {
        hyper_util::client::legacy::connect::Connected::new()
    }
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
            true,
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
            true,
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
            true,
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
        assert!(Balancer::build(LbPolicy::RoundRobin, &["nope".into()], None, true).is_err());
    }
}
