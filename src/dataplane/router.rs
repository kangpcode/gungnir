//! Immutable routing table: virtual hosts, longest-prefix paths, balanced
//! proxy upstreams. Swapped atomically by the control plane.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{anyhow, Context, Result};

use crate::config::{
    normalize_host, Config, ProxyConfig, RateLimitConfig, RouteAction, SiteConfig, TlsMode,
};
use crate::dataplane::balancer::{Backend, Balancer};

/// The whole compiled routing table. Never mutated after construction.
#[derive(Debug)]
pub struct Router {
    sites: Vec<Arc<CompiledSite>>,
    /// Exact host names, including `localhost` and IP literals.
    exact: HashMap<String, Arc<CompiledSite>>,
    /// `*.example.com` patterns keyed by suffix, longest suffix first.
    wildcards: Vec<(String, Arc<CompiledSite>)>,
    /// Serves requests whose host matches nothing (the `*` site, if any).
    default: Option<Arc<CompiledSite>>,
}

#[derive(Debug)]
pub struct CompiledSite {
    pub name: String,
    pub tls: TlsMode,
    pub compress: bool,
    pub headers: Vec<(String, String)>,
    pub rate_limit: Option<RateLimitConfig>,
    pub routes: Vec<CompiledRoute>,
}

#[derive(Debug)]
pub struct CompiledRoute {
    pub prefix: String,
    pub strip_prefix: bool,
    pub action: CompiledAction,
}

#[derive(Debug)]
pub enum CompiledAction {
    Static(StaticRoute),
    Proxy(ProxyRoute),
}

#[derive(Debug, Clone)]
pub struct StaticRoute {
    pub root: PathBuf,
    pub try_files: Vec<String>,
    pub cache_control: Option<String>,
    pub headers: Vec<(String, String)>,
}

#[derive(Debug)]
pub struct ProxyRoute {
    pub balancer: Arc<Balancer>,
    pub header_up: Vec<(String, String)>,
}

impl Router {
    /// Compiles the configuration into an immutable router. Spawns background
    /// health checkers for proxy routes.
    pub fn build(config: &Config) -> Result<Self> {
        if config.sites.is_empty() {
            return Err(anyhow!("configuration defines no site"));
        }

        let mut sites = Vec::with_capacity(config.sites.len());
        let mut exact = HashMap::with_capacity(config.sites.len());
        let mut wildcards = Vec::new();
        for site in &config.sites {
            let compiled = Arc::new(compile_site(site)?);
            let name = normalize_host(&compiled.name);
            if let Some(suffix) = name.strip_prefix("*.") {
                // Store the leading dot so `notexample.com` cannot match
                // `*.example.com`.
                wildcards.push((format!(".{suffix}"), Arc::clone(&compiled)));
            } else if name != "*" {
                exact.insert(name, Arc::clone(&compiled));
            }
            sites.push(compiled);
        }
        wildcards.sort_by_key(|(suffix, _)| std::cmp::Reverse(suffix.len()));

        let default = sites
            .iter()
            .find(|site| normalize_host(&site.name) == "*")
            .or_else(|| sites.first())
            .cloned();

        Ok(Self {
            sites,
            exact,
            wildcards,
            default,
        })
    }

    /// Resolves a `Host` header to a virtual host. Exact names beat the most
    /// specific wildcard, which beats the default site.
    pub fn resolve(&self, host: &str) -> Option<Arc<CompiledSite>> {
        let host = normalize_host(host);
        if let Some(site) = self.exact.get(&host) {
            return Some(Arc::clone(site));
        }
        for (suffix, site) in &self.wildcards {
            if host.len() > suffix.len() && host.ends_with(suffix.as_str()) {
                return Some(Arc::clone(site));
            }
        }
        self.default.clone()
    }

    pub fn backends(&self) -> impl Iterator<Item = &Arc<Backend>> {
        self.sites
            .iter()
            .flat_map(|site| site.routes.iter())
            .filter_map(|route| match &route.action {
                CompiledAction::Proxy(proxy) => Some(proxy.balancer.backends()),
                CompiledAction::Static(_) => None,
            })
            .flatten()
    }

    pub fn sites(&self) -> impl Iterator<Item = &Arc<CompiledSite>> {
        self.sites.iter()
    }
}

impl CompiledSite {
    pub fn match_route(&self, path: &str) -> Option<&CompiledRoute> {
        self.routes
            .iter()
            .find(|route| prefix_matches(&route.prefix, path))
    }
}

/// Longest-prefix matching. `/*` and `*` suffixes are supported; a plain
/// prefix only matches whole path segments.
pub fn prefix_matches(prefix: &str, path: &str) -> bool {
    if prefix == "/" || prefix == "*" || prefix == "/*" {
        return true;
    }
    if let Some(base) = prefix.strip_suffix("/*") {
        let base = base.trim_end_matches('/');
        if base.is_empty() {
            return true;
        }
        return path == base || path.starts_with(&format!("{base}/"));
    }
    if let Some(base) = prefix.strip_suffix('*') {
        return path.starts_with(base);
    }
    let trimmed = prefix.trim_end_matches('/');
    path == trimmed || path.starts_with(&format!("{trimmed}/"))
}

/// Returns the leftover path once the route prefix is consumed (used by
/// `handle_path` to strip a prefix before proxying or serving files).
pub fn strip_prefix(prefix: &str, path: &str) -> String {
    let base = prefix
        .strip_suffix("/*")
        .or_else(|| prefix.strip_suffix('*'))
        .unwrap_or(prefix)
        .trim_end_matches('/');
    if base.is_empty() {
        return path.to_string();
    }
    let stripped = path.strip_prefix(base).unwrap_or(path);
    if stripped.is_empty() {
        "/".to_string()
    } else if stripped.starts_with('/') {
        stripped.to_string()
    } else {
        format!("/{stripped}")
    }
}

fn compile_site(site: &SiteConfig) -> Result<CompiledSite> {
    let mut routes = Vec::with_capacity(site.routes.len());
    for route in &site.routes {
        let action = match &route.action {
            RouteAction::Proxy(proxy) => CompiledAction::Proxy(
                compile_proxy(proxy)
                    .with_context(|| format!("site `{}` route `{}`", site.host, route.prefix))?,
            ),
            RouteAction::Static(static_config) => {
                let root = std::fs::canonicalize(&static_config.root).with_context(|| {
                    format!(
                        "site `{}` route `{}` root `{}`",
                        site.host,
                        route.prefix,
                        static_config.root.display()
                    )
                })?;
                CompiledAction::Static(StaticRoute {
                    root,
                    try_files: static_config.try_files.clone(),
                    cache_control: static_config.cache_control.clone(),
                    headers: static_config.headers.clone(),
                })
            }
        };
        routes.push(CompiledRoute {
            prefix: route.prefix.clone(),
            strip_prefix: route.strip_prefix,
            action,
        });
    }

    // Longest prefix first; stable within equal lengths.
    routes.sort_by_key(|route| std::cmp::Reverse(route.prefix.len()));

    Ok(CompiledSite {
        name: site.host.clone(),
        tls: site.tls.clone(),
        compress: site.compress,
        headers: site.headers.clone(),
        rate_limit: site.rate_limit,
        routes,
    })
}

fn compile_proxy(proxy: &ProxyConfig) -> Result<ProxyRoute> {
    if proxy.upstreams.is_empty() {
        return Err(anyhow!("reverse_proxy needs at least one upstream"));
    }
    let policy = proxy.lb_policy;
    let mut health_check = proxy.health_check.clone();
    if let (Some(check), Some(timeout)) = (health_check.as_mut(), proxy.health_timeout) {
        check.timeout = timeout;
    }
    let balancer = Balancer::build(policy, &proxy.upstreams, health_check.as_ref())
        .map_err(|err| anyhow!("{err}"))?;
    Ok(ProxyRoute {
        balancer: Arc::new(balancer),
        header_up: proxy.header_up.clone(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::parse;

    #[test]
    fn prefix_matching_semantics() {
        assert!(prefix_matches("/", "/anything"));
        assert!(prefix_matches("/api/*", "/api"));
        assert!(prefix_matches("/api/*", "/api/users"));
        assert!(!prefix_matches("/api/*", "/apiv2"));
        assert!(prefix_matches("/assets", "/assets/app.js"));
        assert!(!prefix_matches("/assets", "/assetsx"));
    }

    #[test]
    fn strip_handles_prefix_boundaries() {
        assert_eq!(strip_prefix("/api/*", "/api/users"), "/users");
        assert_eq!(strip_prefix("/legacy/*", "/legacy"), "/");
        assert_eq!(strip_prefix("/", "/x"), "/x");
    }

    #[tokio::test]
    async fn resolves_hosts_and_longest_prefix() {
        let dir = tempfile::tempdir().unwrap();
        let source = format!(
            r#"
            a.test {{
                tls off
                root {}
                try_files {{path}} /index.html
                file_server
                handle /api/* {{
                    reverse_proxy 127.0.0.1:9999
                }}
            }}
            "#,
            dir.path().display()
        );
        let config = parse(&source).unwrap();
        let router = Router::build(&config).unwrap();
        let site = router.resolve("A.TEST:8080").expect("site");
        assert_eq!(site.name, "a.test");
        assert!(matches!(
            site.match_route("/api/users").map(|r| &r.action),
            Some(CompiledAction::Proxy(_))
        ));
        assert!(matches!(
            site.match_route("/app.js").map(|r| &r.action),
            Some(CompiledAction::Static(_))
        ));
    }

    #[tokio::test]
    async fn host_resolution_prefers_exact_then_longest_wildcard() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().display();
        let source = format!(
            "api.example.com {{\n tls off\n root {root}\n file_server\n}}\n\
             *.example.com {{\n tls off\n root {root}\n file_server\n}}\n\
             *.sub.example.com {{\n tls off\n root {root}\n file_server\n}}\n"
        );
        let router = Router::build(&parse(&source).unwrap()).unwrap();
        let name = |host: &str| router.resolve(host).map(|site| site.name.clone());
        assert_eq!(name("api.example.com").as_deref(), Some("api.example.com"));
        assert_eq!(
            name("a.sub.example.com").as_deref(),
            Some("*.sub.example.com")
        );
        assert_eq!(name("www.example.com").as_deref(), Some("*.example.com"));
        // A wildcard must not swallow look-alike hosts or the apex domain;
        // those fall through to the default site.
        assert_eq!(name("notexample.com").as_deref(), Some("api.example.com"));
        assert_eq!(name("example.com").as_deref(), Some("api.example.com"));
    }
}
