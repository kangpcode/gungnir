//! Typed configuration AST for `Gungnirfile`.

use std::path::PathBuf;
use std::time::Duration;

/// A fully parsed and structurally validated configuration.
#[derive(Debug, Clone, PartialEq)]
pub struct Config {
    pub global: GlobalConfig,
    pub sites: Vec<SiteConfig>,
}

/// Settings for the whole server instance.
#[derive(Debug, Clone, PartialEq)]
pub struct GlobalConfig {
    pub http_port: u16,
    pub https_port: u16,
    pub auto_https: bool,
    /// Serve HTTP/3 over QUIC on `https_port` and advertise it with `Alt-Svc`.
    pub http3: bool,
    pub email: Option<String>,
    /// ACME v2 directory URL used by `tls acme` sites.
    pub acme_ca: String,
    pub cert_dir: PathBuf,
    pub pid_file: Option<PathBuf>,
    pub admin_port: Option<u16>,
    pub body_limit: u64,
    /// Maximum time to receive the request headers (slowloris defence).
    pub read_timeout: Duration,
    /// Maximum time to receive a proxied request body from the client.
    pub write_timeout: Duration,
    /// HTTP/2 keep-alive interval used to detect dead peers.
    pub idle_timeout: Duration,
}

impl Default for GlobalConfig {
    fn default() -> Self {
        Self {
            http_port: 80,
            https_port: 443,
            auto_https: true,
            http3: true,
            email: None,
            acme_ca: DEFAULT_ACME_CA.to_string(),
            cert_dir: PathBuf::from("/var/lib/gungnir/certs"),
            pid_file: None,
            admin_port: Some(9180),
            body_limit: 10 * 1024 * 1024,
            read_timeout: Duration::from_secs(15),
            write_timeout: Duration::from_secs(60),
            idle_timeout: Duration::from_secs(120),
        }
    }
}

/// Let's Encrypt production ACME v2 directory, used unless `acme_ca` overrides it.
pub const DEFAULT_ACME_CA: &str = "https://acme-v02.api.letsencrypt.org/directory";

/// How TLS is provisioned for a site.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum TlsMode {
    /// Automatic: custom PEMs if present, otherwise a locally generated
    /// ECDSA P-256 certificate.
    #[default]
    Auto,
    /// Locally generated self-signed certificate (`tls internal`).
    Internal,
    /// ACME v2 issuance over HTTP-01 (`tls acme`), cached under
    /// `<cert_dir>/acme/` and renewed in the background.
    Acme,
    /// No TLS for this site.
    Off,
    /// User supplied PEM certificate chain and private key.
    Cert { cert: PathBuf, key: PathBuf },
}

impl TlsMode {
    pub fn enabled(&self) -> bool {
        !matches!(self, TlsMode::Off)
    }
}

/// A virtual host.
#[derive(Debug, Clone, PartialEq)]
pub struct SiteConfig {
    pub host: String,
    pub tls: TlsMode,
    pub compress: bool,
    pub headers: Vec<(String, String)>,
    pub rate_limit: Option<RateLimitConfig>,
    pub routes: Vec<Route>,
    pub line: usize,
}

/// One `handle` / `handle_path` block (or the site-level catch-all).
#[derive(Debug, Clone, PartialEq)]
pub struct Route {
    pub prefix: String,
    pub strip_prefix: bool,
    pub action: RouteAction,
}

#[derive(Debug, Clone, PartialEq)]
pub enum RouteAction {
    Proxy(ProxyConfig),
    Static(StaticConfig),
}

#[derive(Debug, Clone, PartialEq)]
pub struct StaticConfig {
    pub root: PathBuf,
    pub try_files: Vec<String>,
    pub cache_control: Option<String>,
    pub headers: Vec<(String, String)>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ProxyConfig {
    pub upstreams: Vec<String>,
    pub lb_policy: LbPolicy,
    pub health_check: Option<HealthCheck>,
    /// Per-probe timeout for the active health checker (`health_timeout`).
    pub health_timeout: Option<Duration>,
    pub header_up: Vec<(String, String)>,
}

impl Default for ProxyConfig {
    fn default() -> Self {
        Self {
            upstreams: Vec::new(),
            lb_policy: LbPolicy::RoundRobin,
            health_check: None,
            health_timeout: None,
            header_up: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LbPolicy {
    RoundRobin,
    LeastConn,
}

impl LbPolicy {
    pub fn as_str(&self) -> &'static str {
        match self {
            LbPolicy::RoundRobin => "round_robin",
            LbPolicy::LeastConn => "least_conn",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HealthCheck {
    pub path: String,
    pub interval: Duration,
    /// Maximum time a single probe may take before it counts as a failure.
    pub timeout: Duration,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct RateLimitConfig {
    /// Sustained requests per second.
    pub rate: f64,
    /// Maximum bucket capacity (burst).
    pub burst: u32,
}

/// Lower-cases a host and strips a trailing dot and an optional port.
pub fn normalize_host(host: &str) -> String {
    let host = host.trim();
    let host = host.strip_prefix("https://").unwrap_or(host);
    let host = host.strip_prefix("http://").unwrap_or(host);
    let host = host.split('/').next().unwrap_or(host);
    let host = if let Some(rest) = host.strip_prefix('[') {
        // IPv6 literal: [::1]:8080
        rest.split(']').next().unwrap_or(rest).to_string()
    } else {
        host.rsplit_once(':')
            .map(|(h, _)| h)
            .unwrap_or(host)
            .to_string()
    };
    host.trim_end_matches('.').to_ascii_lowercase()
}

/// Splits an upstream specification (`10.0.1.10:8080` or `http://host:8080`)
/// into its host and port.
pub fn split_upstream(upstream: &str) -> Option<(String, u16)> {
    let raw = upstream
        .trim()
        .strip_prefix("http://")
        .or_else(|| upstream.trim().strip_prefix("https://"))
        .unwrap_or(upstream.trim());
    let raw = raw.split('/').next().unwrap_or(raw);
    if let Some(rest) = raw.strip_prefix('[') {
        let (host, tail) = rest.split_once(']')?;
        let port = tail.strip_prefix(':')?;
        return Some((host.to_string(), port.parse().ok()?));
    }
    let (host, port) = raw.rsplit_once(':')?;
    if host.is_empty() {
        return None;
    }
    Some((host.to_string(), port.parse().ok()?))
}
