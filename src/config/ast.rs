//! Typed configuration AST for `Gungnirfile`.

use std::net::IpAddr;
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
    /// Response cache capacity in bytes.
    pub cache_size: u64,
    /// Peers allowed to set `X-Forwarded-For`. Empty means "trust nobody".
    pub trusted_proxies: Vec<IpNet>,
    /// Emit one access-log line per request. Off by default so a busy server
    /// does not flood its log output.
    pub access_log: bool,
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
            cache_size: 64 * 1024 * 1024,
            trusted_proxies: Vec::new(),
            access_log: false,
        }
    }
}

/// An IPv4/IPv6 address block (`10.0.0.0/8`, `::1`, `[2001:db8::]/32`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpNet {
    addr: IpAddr,
    prefix: u8,
}

impl IpNet {
    pub fn parse(raw: &str) -> Option<Self> {
        let raw = raw.trim();
        let raw = raw
            .strip_prefix('[')
            .and_then(|rest| rest.strip_suffix(']'))
            .unwrap_or(raw);
        let (addr, prefix) = match raw.split_once('/') {
            Some((addr, prefix)) => (addr, Some(prefix)),
            None => (raw, None),
        };
        let addr: IpAddr = addr.trim().parse().ok()?;
        let bits = if addr.is_ipv4() { 32 } else { 128 };
        let prefix = match prefix {
            Some(prefix) => prefix.trim().parse::<u8>().ok()?,
            None => bits,
        };
        (prefix <= bits).then_some(Self { addr, prefix })
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        match (canonical(self.addr), canonical(ip)) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => {
                mask32(u32::from(net), self.prefix) == mask32(u32::from(ip), self.prefix)
            }
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                mask128(u128::from(net), self.prefix) == mask128(u128::from(ip), self.prefix)
            }
            _ => false,
        }
    }
}

impl std::fmt::Display for IpNet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let bits = if self.addr.is_ipv4() { 32 } else { 128 };
        if self.prefix == bits {
            write!(f, "{}", self.addr)
        } else {
            write!(f, "{}/{}", self.addr, self.prefix)
        }
    }
}

/// Folds IPv4-mapped IPv6 addresses (`::ffff:10.0.0.1`) into plain IPv4 so a
/// trusted `10.0.0.0/8` matches dual-stack peers.
fn canonical(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        other => other,
    }
}

fn mask32(value: u32, prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else {
        value & (u32::MAX << (32 - prefix))
    }
}

fn mask128(value: u128, prefix: u8) -> u128 {
    if prefix == 0 {
        0
    } else {
        value & (u128::MAX << (128 - prefix))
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
    pub header_up: Vec<(String, String)>,
    /// Verify upstream TLS certificates (on by default). Disable only for
    /// trusted local/self-signed upstreams.
    pub upstream_tls_verify: bool,
}

impl Default for ProxyConfig {
    fn default() -> Self {
        Self {
            upstreams: Vec::new(),
            lb_policy: LbPolicy::RoundRobin,
            health_check: None,
            header_up: Vec::new(),
            upstream_tls_verify: true,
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
