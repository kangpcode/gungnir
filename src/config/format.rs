//! Canonical pretty-printer for `Gungnirfile` (`gungnir fmt`).

use std::fmt::Write as _;

use super::ast::{Config, LbPolicy, ProxyConfig, Route, RouteAction, SiteConfig, TlsMode};

/// Renders a configuration in canonical form. The output parses back to an
/// equivalent AST, which makes `gungnir fmt` idempotent.
pub fn format(config: &Config) -> String {
    let mut out = String::new();
    out.push_str("{\n");
    let g = &config.global;
    let _ = writeln!(out, "    http_port {}", g.http_port);
    let _ = writeln!(out, "    https_port {}", g.https_port);
    let _ = writeln!(out, "    auto_https {}", on_off(g.auto_https));
    let _ = writeln!(out, "    http3 {}", on_off(g.http3));
    if let Some(email) = &g.email {
        let _ = writeln!(out, "    email {email}");
    }
    let _ = writeln!(out, "    acme_ca {}", g.acme_ca);
    let _ = writeln!(out, "    cert_dir {}", g.cert_dir.display());
    if let Some(pid) = &g.pid_file {
        let _ = writeln!(out, "    pid_file {}", pid.display());
    }
    if let Some(port) = g.admin_port {
        let _ = writeln!(out, "    admin_port {port}");
    }
    let _ = writeln!(out, "    body_limit {}", g.body_limit);
    let _ = writeln!(out, "    read_timeout {}", fmt_duration(g.read_timeout));
    let _ = writeln!(out, "    write_timeout {}", fmt_duration(g.write_timeout));
    let _ = writeln!(out, "    idle_timeout {}", fmt_duration(g.idle_timeout));
    out.push_str("}\n");

    for site in &config.sites {
        out.push('\n');
        format_site(&mut out, site);
    }
    out
}

fn format_site(out: &mut String, site: &SiteConfig) {
    let _ = writeln!(out, "{} {{", site.host);
    match &site.tls {
        TlsMode::Auto => out.push_str("    tls auto\n"),
        TlsMode::Internal => out.push_str("    tls internal\n"),
        TlsMode::Acme => out.push_str("    tls acme\n"),
        TlsMode::Off => out.push_str("    tls off\n"),
        TlsMode::Cert { cert, key } => {
            let _ = writeln!(out, "    tls cert {} {}", cert.display(), key.display());
        }
    }
    if site.compress {
        out.push_str("    compress\n");
    }
    for (name, value) in &site.headers {
        let _ = writeln!(out, "    header {name} {}", quote_if_needed(value));
    }
    if let Some(limit) = &site.rate_limit {
        let rate = if limit.rate.fract() == 0.0 {
            format!("{}", limit.rate as u64)
        } else {
            format!("{}", limit.rate)
        };
        let _ = writeln!(out, "    rate_limit {rate} burst {}", limit.burst);
    }

    let mut emitted_static_header = false;
    let mut needs_file_server = false;

    for route in &site.routes {
        match &route.action {
            RouteAction::Static(static_config) if route.prefix == "/" => {
                let _ = writeln!(out, "    root {}", static_config.root.display());
                if !emitted_static_header {
                    let try_files = static_config.try_files.join(" ");
                    let _ = writeln!(out, "    try_files {try_files}");
                    if let Some(value) = &static_config.cache_control {
                        let _ = writeln!(out, "    cache_control {}", quote_if_needed(value));
                    }
                    for (name, value) in &static_config.headers {
                        let _ = writeln!(out, "    header {name} {}", quote_if_needed(value));
                    }
                    emitted_static_header = true;
                }
                needs_file_server = true;
            }
            RouteAction::Proxy(proxy) if route.prefix == "/" => {
                out.push('\n');
                format_proxy(out, "    ", proxy);
            }
            _ => {
                out.push('\n');
                format_route(out, route);
            }
        }
    }

    if needs_file_server {
        out.push('\n');
        out.push_str("    file_server\n");
    }
    out.push_str("}\n");
}

fn format_route(out: &mut String, route: &Route) {
    let keyword = if route.strip_prefix {
        "handle_path"
    } else {
        "handle"
    };
    let _ = writeln!(out, "    {keyword} {} {{", route.prefix);
    match &route.action {
        RouteAction::Proxy(proxy) => format_proxy(out, "        ", proxy),
        RouteAction::Static(static_config) => {
            let _ = writeln!(out, "        root {}", static_config.root.display());
            let _ = writeln!(
                out,
                "        try_files {}",
                static_config.try_files.join(" ")
            );
            if let Some(value) = &static_config.cache_control {
                let _ = writeln!(out, "        cache_control {}", quote_if_needed(value));
            }
            for (name, value) in &static_config.headers {
                let _ = writeln!(out, "        header {name} {}", quote_if_needed(value));
            }
            out.push_str("        file_server\n");
        }
    }
    out.push_str("    }\n");
}

fn format_proxy(out: &mut String, indent: &str, proxy: &ProxyConfig) {
    let _ = write!(out, "{indent}reverse_proxy {}", proxy.upstreams.join(" "));
    let has_block = proxy.lb_policy != LbPolicy::RoundRobin
        || proxy.health_check.is_some()
        || proxy.health_timeout.is_some()
        || !proxy.header_up.is_empty();
    if !has_block {
        out.push('\n');
        return;
    }
    out.push_str(" {\n");
    let inner = format!("{indent}    ");
    let _ = writeln!(out, "{inner}lb_policy {}", proxy.lb_policy.as_str());
    if let Some(check) = &proxy.health_check {
        let _ = writeln!(
            out,
            "{inner}health_check {} {}s",
            check.path,
            check.interval.as_secs()
        );
    }
    if let Some(timeout) = proxy.health_timeout {
        let _ = writeln!(out, "{inner}health_timeout {}", fmt_duration(timeout));
    }
    for (name, value) in &proxy.header_up {
        let _ = writeln!(out, "{inner}header_up {name} {}", quote_if_needed(value));
    }
    let _ = writeln!(out, "{indent}}}");
}

fn on_off(value: bool) -> &'static str {
    if value {
        "on"
    } else {
        "off"
    }
}

/// Renders a duration as a whole number of seconds when possible, otherwise ms.
fn fmt_duration(value: std::time::Duration) -> String {
    if value.subsec_millis() == 0 {
        format!("{}s", value.as_secs())
    } else {
        format!("{}ms", value.as_millis())
    }
}

fn quote_if_needed(value: &str) -> String {
    if value.is_empty()
        || value
            .chars()
            .any(|c| c.is_whitespace() || matches!(c, '"' | '#' | '{' | '}'))
    {
        format!("\"{}\"", value.replace('"', "\\\""))
    } else {
        value.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::parse;

    const SAMPLE: &str = r#"
{
    http_port 8080
    https_port 8443
    auto_https off
    cert_dir /tmp/certs
    admin_port 9181
}

app.example.com {
    tls internal
    compress
    root /srv/app
    try_files {path} {path}/ /index.html
    cache_control "public, max-age=3600"

    handle /api/* {
        reverse_proxy 10.0.0.1:8080 10.0.0.2:8080 {
            lb_policy least_conn
            health_check /healthz 10s
            header_up X-Real-IP {remote_host}
        }
    }

    file_server
}
"#;

    #[test]
    fn formatting_is_idempotent_and_round_trips() {
        let config = parse(SAMPLE).unwrap();
        let once = format(&config);
        let reparsed = parse(&once).expect("formatted config must parse");
        let twice = format(&reparsed);
        assert_eq!(once, twice, "formatter is not idempotent:\n{once}");
        assert_eq!(config, reparsed);
    }
}
