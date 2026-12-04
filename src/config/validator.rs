//! Semantic validation of a parsed `Gungnirfile`.

use std::collections::HashSet;

use super::ast::{normalize_host, split_upstream, Config, RouteAction, SiteConfig, TlsMode};
use super::{ConfigError, GlobalConfig};

/// Validates cross-directive semantics and returns the first error found.
pub fn validate(config: &Config) -> Result<(), ConfigError> {
    validate_global(&config.global)?;

    if config.sites.is_empty() {
        return Err(ConfigError::global("configuration defines no site"));
    }

    let mut hosts = HashSet::new();
    for site in &config.sites {
        let host = normalize_host(&site.host);
        if host.is_empty() {
            return Err(ConfigError::new(
                site.line,
                1,
                "site address must not be empty",
            ));
        }
        if site.host.contains('/') || site.host.contains("://") {
            return Err(ConfigError::new(
                site.line,
                1,
                format!("invalid site address `{}`", site.host),
            ));
        }
        if !hosts.insert(host.clone()) {
            return Err(ConfigError::new(
                site.line,
                1,
                format!("duplicate host `{host}`"),
            ));
        }
        validate_site(site)?;
    }

    if config.global.admin_port == Some(config.global.http_port)
        || config.global.admin_port == Some(config.global.https_port)
    {
        return Err(ConfigError::global(
            "admin_port must differ from http_port and https_port",
        ));
    }

    Ok(())
}

fn validate_global(global: &GlobalConfig) -> Result<(), ConfigError> {
    if global.auto_https {
        if global.https_port == 0 {
            return Err(ConfigError::global(
                "https_port must be non-zero when auto_https is on",
            ));
        }
        if global.http_port == global.https_port {
            return Err(ConfigError::global(
                "http_port and https_port must differ when auto_https is on",
            ));
        }
    }
    if global.http3 && global.https_port == 0 {
        return Err(ConfigError::global(
            "https_port must be non-zero when http3 is on",
        ));
    }
    if global.cert_dir.as_os_str().is_empty() {
        return Err(ConfigError::global("cert_dir must not be empty"));
    }
    if global.body_limit == 0 {
        return Err(ConfigError::global("body_limit must be greater than zero"));
    }
    if global.cache_size == 0 {
        return Err(ConfigError::global("cache_size must be greater than zero"));
    }
    if !(global.acme_ca.starts_with("https://") || global.acme_ca.starts_with("http://")) {
        return Err(ConfigError::global(format!(
            "invalid acme_ca `{}` (expected an http(s) directory URL)",
            global.acme_ca
        )));
    }
    if let Some(email) = &global.email {
        if !email.contains('@') {
            return Err(ConfigError::global(format!("invalid email `{email}`")));
        }
    }
    Ok(())
}

fn validate_site(site: &SiteConfig) -> Result<(), ConfigError> {
    let err = |msg: String| ConfigError::new(site.line, 1, msg);

    if let TlsMode::Cert { cert, key } = &site.tls {
        if !cert.is_file() {
            return Err(err(format!(
                "tls certificate `{}` does not exist",
                cert.display()
            )));
        }
        if !key.is_file() {
            return Err(err(format!("tls key `{}` does not exist", key.display())));
        }
    }

    if matches!(site.tls, TlsMode::Acme) {
        let host = normalize_host(&site.host);
        if host.starts_with("*.") || host == "localhost" || host.parse::<std::net::IpAddr>().is_ok()
        {
            return Err(err(format!(
                "`tls acme` needs a public DNS name; `{host}` cannot be validated over HTTP-01"
            )));
        }
    }

    if let Some(limit) = &site.rate_limit {
        if !limit.rate.is_finite() || limit.rate <= 0.0 {
            return Err(err("rate_limit rate must be greater than zero".into()));
        }
        if limit.burst == 0 {
            return Err(err("rate_limit burst must be greater than zero".into()));
        }
    }

    for (name, _) in &site.headers {
        validate_header_name(name)?;
    }

    for route in &site.routes {
        match &route.action {
            RouteAction::Proxy(proxy) => {
                if proxy.upstreams.is_empty() {
                    return Err(err(format!("route `{}` has no upstream", route.prefix)));
                }
                for upstream in &proxy.upstreams {
                    if let Some(rest) = upstream.strip_prefix("unix:") {
                        let path = rest.strip_prefix("//").unwrap_or(rest);
                        if path.trim().is_empty() {
                            return Err(err(format!(
                                "invalid upstream `{upstream}` (empty unix socket path)"
                            )));
                        }
                        continue;
                    }
                    let (host, port) = split_upstream(upstream).ok_or_else(|| {
                        err(format!(
                            "invalid upstream `{upstream}` (expected host:port or unix:/path)"
                        ))
                    })?;
                    if host.is_empty() || port == 0 {
                        return Err(err(format!("invalid upstream `{upstream}`")));
                    }
                }
                if let Some(check) = &proxy.health_check {
                    if !check.path.starts_with('/') {
                        return Err(err(format!(
                            "health_check path `{}` must start with `/`",
                            check.path
                        )));
                    }
                    if check.interval.is_zero() {
                        return Err(err("health_check interval must be greater than zero".into()));
                    }
                }
                for (name, _) in &proxy.header_up {
                    validate_header_name(name)?;
                }
            }
            RouteAction::Static(static_config) => {
                if static_config.root.as_os_str().is_empty() {
                    return Err(err(format!(
                        "static route `{}` requires a root",
                        route.prefix
                    )));
                }
                if static_config.try_files.is_empty() {
                    return Err(err(format!(
                        "static route `{}` needs at least one try_files candidate",
                        route.prefix
                    )));
                }
                for candidate in &static_config.try_files {
                    validate_try_files(candidate)?;
                }
                if let Some(value) = &static_config.cache_control {
                    if value.contains('\n') || value.contains('\r') {
                        return Err(err("cache_control must be a single line".into()));
                    }
                }
                for (name, _) in &static_config.headers {
                    validate_header_name(name)?;
                }
            }
        }
    }

    Ok(())
}

fn validate_header_name(name: &str) -> Result<(), ConfigError> {
    let valid = !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));
    if !valid {
        return Err(ConfigError::global(format!("invalid header name `{name}`")));
    }
    Ok(())
}

fn validate_try_files(candidate: &str) -> Result<(), ConfigError> {
    let mut rest = candidate;
    while let Some(start) = rest.find('{') {
        let after = &rest[start + 1..];
        let end = after.find('}').ok_or_else(|| {
            ConfigError::global(format!("unbalanced placeholder in try_files `{candidate}`"))
        })?;
        let placeholder = &after[..end];
        if placeholder != "path" {
            return Err(ConfigError::global(format!(
                "unknown try_files placeholder `{{{placeholder}}}`"
            )));
        }
        rest = &after[end + 1..];
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::parse;

    #[test]
    fn accepts_valid_config() {
        let src = r#"
        {
            http_port 8080
            https_port 8443
            admin_port 9181
            cert_dir /tmp/certs
        }
        a.test {
            tls internal
            root /tmp
            try_files {path} {path}/ /index.html
            file_server
        }
        "#;
        validate(&parse(src).unwrap()).unwrap();
    }

    #[test]
    fn rejects_invalid_upstream() {
        let src = r#"
        a.test { tls off
            handle /api/* { reverse_proxy not-a-host }
        }
        "#;
        let err = validate(&parse(src).unwrap()).unwrap_err();
        assert!(err.message.contains("invalid upstream"), "{}", err.message);
    }

    #[test]
    fn rejects_duplicate_host_case_insensitively() {
        let src = r#"
        a.test { tls off
            handle /api/* { reverse_proxy 127.0.0.1:9000 }
        }
        A.TEST { tls off
            handle /api/* { reverse_proxy 127.0.0.1:9000 }
        }
        "#;
        let err = validate(&parse(src).unwrap()).unwrap_err();
        assert!(err.message.contains("duplicate host"));
    }

    #[test]
    fn rejects_invalid_try_files_placeholder() {
        let src = r#"
        a.test { tls off
            root /tmp
            try_files {nope} /index.html
            file_server
        }
        "#;
        let err = validate(&parse(src).unwrap()).unwrap_err();
        assert!(err.message.contains("unknown try_files placeholder"));
    }

    #[test]
    fn rejects_wildcard_free_static_without_root() {
        let err = parse("a.test {\n tls off\n file_server\n}\n").unwrap_err();
        assert!(err.message.contains("no `root`"), "{}", err.message);
    }

    #[test]
    fn rejects_same_ports() {
        let src = r#"
        { http_port 8443
          https_port 8443
          admin_port 9181 }
        a.test { tls internal
            root /tmp
            file_server
        }
        "#;
        let err = validate(&parse(src).unwrap()).unwrap_err();
        assert!(err.message.contains("must differ"));
    }
}
