//! Recursive-descent parser for `Gungnirfile`.
//!
//! Parsing happens in two layers: the token stream becomes a tree of generic
//! [`Directive`]s, which is then compiled into the typed AST. Keeping the tree
//! generic makes error positions accurate and the formatter trivial.

use std::path::PathBuf;
use std::time::Duration;

use super::ast::{
    Config, GlobalConfig, HealthCheck, LbPolicy, ProxyConfig, RateLimitConfig, Route, RouteAction,
    SiteConfig, StaticConfig, TlsMode,
};
use super::lexer::{lex, Token, TokenKind};
use super::ConfigError;

/// One directive (and its optional block body) with source position.
#[derive(Debug, Clone, PartialEq)]
pub struct Directive {
    pub name: String,
    pub args: Vec<String>,
    pub body: Option<Vec<Directive>>,
    pub line: usize,
    pub col: usize,
}

/// One site block: the address plus its directive list.
type SiteBlock = (String, Vec<Directive>);

struct Parser {
    tokens: Vec<Token>,
    pos: usize,
}

impl Parser {
    fn new(src: &str) -> Result<Self, ConfigError> {
        Ok(Self {
            tokens: lex(src)?,
            pos: 0,
        })
    }

    fn peek(&self) -> &Token {
        self.tokens
            .get(self.pos)
            .unwrap_or_else(|| self.tokens.last().expect("lexer always emits EOF"))
    }

    fn bump(&mut self) -> Token {
        let token = self
            .tokens
            .get(self.pos)
            .cloned()
            .unwrap_or_else(|| self.peek().clone());
        if self.pos + 1 < self.tokens.len() {
            self.pos += 1;
        }
        token
    }

    fn skip_newlines(&mut self) {
        while matches!(self.peek().kind, TokenKind::Newline) {
            self.bump();
        }
    }

    fn parse_top(&mut self) -> Result<(Vec<Directive>, Vec<SiteBlock>), ConfigError> {
        let mut global = Vec::new();
        let mut sites = Vec::new();
        loop {
            self.skip_newlines();
            match self.peek().kind.clone() {
                TokenKind::Eof => break,
                TokenKind::LBrace => {
                    self.bump();
                    let body = self.parse_block()?;
                    global.extend(body);
                }
                TokenKind::Word(addr) | TokenKind::Str(addr) => {
                    let token = self.bump();
                    match self.peek().kind {
                        TokenKind::LBrace => {
                            self.bump();
                            let body = self.parse_block()?;
                            sites.push((addr, body));
                        }
                        _ => {
                            return Err(ConfigError::new(
                                token.line,
                                token.col,
                                format!("expected `{{` after site address `{addr}`"),
                            ))
                        }
                    }
                }
                _ => {
                    let token = self.peek().clone();
                    return Err(ConfigError::new(
                        token.line,
                        token.col,
                        "expected a site address or global block",
                    ));
                }
            }
        }
        Ok((global, sites))
    }

    fn parse_block(&mut self) -> Result<Vec<Directive>, ConfigError> {
        let mut out = Vec::new();
        loop {
            self.skip_newlines();
            match self.peek().kind.clone() {
                TokenKind::RBrace => {
                    self.bump();
                    return Ok(out);
                }
                TokenKind::Eof => {
                    let token = self.peek().clone();
                    return Err(ConfigError::new(
                        token.line,
                        token.col,
                        "unexpected end of file, expected `}`",
                    ));
                }
                TokenKind::Word(name) | TokenKind::Str(name) => {
                    let token = self.bump();
                    let mut args = Vec::new();
                    while let Some(text) = self.peek().text().map(str::to_string) {
                        let arg_token = self.bump();
                        let _ = arg_token;
                        args.push(text);
                    }
                    let body = if matches!(self.peek().kind, TokenKind::LBrace) {
                        self.bump();
                        Some(self.parse_block()?)
                    } else {
                        None
                    };
                    if body.is_none() {
                        match self.peek().kind {
                            TokenKind::Newline => {
                                self.bump();
                            }
                            TokenKind::RBrace | TokenKind::Eof => {}
                            _ => {
                                let next = self.peek().clone();
                                return Err(ConfigError::new(
                                    next.line,
                                    next.col,
                                    format!("unexpected token after directive `{name}`"),
                                ));
                            }
                        }
                    }
                    out.push(Directive {
                        name,
                        args,
                        body,
                        line: token.line,
                        col: token.col,
                    });
                }
                _ => {
                    let token = self.peek().clone();
                    return Err(ConfigError::new(
                        token.line,
                        token.col,
                        "expected a directive name",
                    ));
                }
            }
        }
    }
}

/// Parses only the generic directive tree (used by the formatter and tests).
pub fn parse_directives(src: &str) -> Result<Vec<Directive>, ConfigError> {
    let mut parser = Parser::new(src)?;
    let (global, sites) = parser.parse_top()?;
    let mut out = global;
    for (addr, body) in sites {
        out.push(Directive {
            name: addr,
            args: Vec::new(),
            body: Some(body),
            line: 0,
            col: 0,
        });
    }
    Ok(out)
}

/// Parses and structurally compiles a `Gungnirfile`.
pub fn parse(src: &str) -> Result<Config, ConfigError> {
    let mut parser = Parser::new(src)?;
    let (global_dirs, site_dirs) = parser.parse_top()?;

    let mut global = GlobalConfig::default();
    for directive in &global_dirs {
        apply_global(&mut global, directive)?;
    }

    let mut sites = Vec::with_capacity(site_dirs.len());
    for (addr, body) in site_dirs {
        sites.push(build_site(&addr, &body)?);
    }

    Ok(Config { global, sites })
}

fn apply_global(global: &mut GlobalConfig, dir: &Directive) -> Result<(), ConfigError> {
    let pos = |msg: String| ConfigError::new(dir.line, dir.col, msg);
    match dir.name.as_str() {
        "http_port" => {
            global.http_port = parse_port(dir)?;
        }
        "https_port" => {
            global.https_port = parse_port(dir)?;
        }
        "auto_https" => {
            global.auto_https = parse_on_off(dir)?;
        }
        "http3" => {
            global.http3 = parse_on_off(dir)?;
        }
        "email" => {
            global.email = Some(expect_arg(dir, 0, "email <address>")?.to_string());
        }
        "acme_ca" => {
            global.acme_ca = expect_arg(dir, 0, "acme_ca <directory-url>")?.to_string();
        }
        "cert_dir" => {
            global.cert_dir = PathBuf::from(expect_arg(dir, 0, "cert_dir <path>")?);
        }
        "pid_file" => {
            global.pid_file = Some(PathBuf::from(expect_arg(dir, 0, "pid_file <path>")?));
        }
        "admin_port" => {
            let raw = expect_arg(dir, 0, "admin_port <port>")?;
            global.admin_port = Some(parse_u16(raw, dir, "admin_port")?);
        }
        "body_limit" => {
            let raw = expect_arg(dir, 0, "body_limit <bytes>")?;
            global.body_limit = raw
                .parse()
                .map_err(|_| pos(format!("invalid body_limit `{raw}`")))?;
        }
        "read_timeout" => {
            let raw = expect_arg(dir, 0, "read_timeout <duration>")?;
            global.read_timeout = parse_duration(raw).ok_or_else(|| {
                pos(format!(
                    "invalid read_timeout `{raw}` (expected e.g. `15s` or `500ms`)"
                ))
            })?;
        }
        "write_timeout" => {
            let raw = expect_arg(dir, 0, "write_timeout <duration>")?;
            global.write_timeout = parse_duration(raw).ok_or_else(|| {
                pos(format!(
                    "invalid write_timeout `{raw}` (expected e.g. `60s` or `500ms`)"
                ))
            })?;
        }
        "idle_timeout" => {
            let raw = expect_arg(dir, 0, "idle_timeout <duration>")?;
            global.idle_timeout = parse_duration(raw).ok_or_else(|| {
                pos(format!(
                    "invalid idle_timeout `{raw}` (expected e.g. `120s` or `500ms`)"
                ))
            })?;
        }
        other => return Err(pos(format!("unknown global directive `{other}`"))),
    }
    if dir.body.is_some() {
        return Err(pos(format!("`{}` does not accept a block", dir.name)));
    }
    Ok(())
}

fn parse_port(dir: &Directive) -> Result<u16, ConfigError> {
    let raw = expect_arg(dir, 0, &format!("{} <port>", dir.name))?;
    parse_u16(raw, dir, &dir.name)
}

fn parse_u16(raw: &str, dir: &Directive, what: &str) -> Result<u16, ConfigError> {
    raw.parse::<u16>().map_err(|_| {
        ConfigError::new(
            dir.line,
            dir.col,
            format!("invalid port `{raw}` for {what}"),
        )
    })
}

fn parse_on_off(dir: &Directive) -> Result<bool, ConfigError> {
    let raw = expect_arg(dir, 0, &format!("{} on|off", dir.name))?;
    match raw {
        "on" | "true" | "yes" => Ok(true),
        "off" | "false" | "no" => Ok(false),
        other => Err(ConfigError::new(
            dir.line,
            dir.col,
            format!("expected `on` or `off`, found `{other}`"),
        )),
    }
}

fn expect_arg<'a>(dir: &'a Directive, index: usize, usage: &str) -> Result<&'a str, ConfigError> {
    dir.args
        .get(index)
        .map(String::as_str)
        .ok_or_else(|| ConfigError::new(dir.line, dir.col, format!("expected `{usage}`")))
}

fn build_site(addr: &str, body: &[Directive]) -> Result<SiteConfig, ConfigError> {
    let mut site = SiteConfig {
        host: addr.trim().to_string(),
        tls: TlsMode::Auto,
        compress: false,
        headers: Vec::new(),
        rate_limit: None,
        routes: Vec::new(),
        line: 0,
    };

    let mut root: Option<PathBuf> = None;
    let mut try_files: Vec<String> = vec!["{path}".into()];
    let mut cache_control: Option<String> = None;
    let mut static_enabled = false;
    let mut site_proxy: Option<ProxyConfig> = None;

    for dir in body {
        match dir.name.as_str() {
            "tls" => site.tls = parse_tls(dir)?,
            "compress" => {
                site.compress = match dir.args.first().map(String::as_str) {
                    None | Some("on") | Some("true") => true,
                    Some("off") | Some("false") => false,
                    Some(other) => {
                        return Err(ConfigError::new(
                            dir.line,
                            dir.col,
                            format!("expected `compress on|off`, found `{other}`"),
                        ))
                    }
                }
            }
            "root" => root = Some(PathBuf::from(expect_arg(dir, 0, "root <path>")?)),
            "try_files" => {
                if dir.args.is_empty() {
                    return Err(ConfigError::new(
                        dir.line,
                        dir.col,
                        "try_files needs at least one candidate",
                    ));
                }
                try_files = dir.args.clone();
            }
            "cache_control" => {
                cache_control = Some(expect_arg(dir, 0, "cache_control \"<value>\"")?.to_string())
            }
            "header" => {
                let name = expect_arg(dir, 0, "header <name> <value>")?.to_string();
                let value = dir.args[1..].join(" ");
                if value.is_empty() {
                    return Err(ConfigError::new(dir.line, dir.col, "header needs a value"));
                }
                site.headers.push((name, value));
            }
            "rate_limit" => site.rate_limit = Some(parse_rate_limit(dir)?),
            "file_server" => static_enabled = true,
            "handle" | "handle_path" => {
                let prefix = expect_arg(dir, 0, "handle <prefix> { ... }")?.to_string();
                let block = dir.body.as_deref().ok_or_else(|| {
                    ConfigError::new(
                        dir.line,
                        dir.col,
                        format!("`{}` requires a block", dir.name),
                    )
                })?;
                let route = build_handle(
                    prefix,
                    dir.name == "handle_path",
                    block,
                    dir,
                    root.clone(),
                    &try_files,
                    cache_control.clone(),
                )?;
                site.routes.push(route);
            }
            "reverse_proxy" => site_proxy = Some(build_proxy(dir)?),
            "lb_policy" | "health_check" | "health_timeout" | "header_up" => {
                let proxy = site_proxy.as_mut().ok_or_else(|| {
                    ConfigError::new(
                        dir.line,
                        dir.col,
                        format!(
                            "`{}` is only valid after a site-level `reverse_proxy`",
                            dir.name
                        ),
                    )
                })?;
                apply_proxy_option(proxy, dir)?;
            }
            other => {
                return Err(ConfigError::new(
                    dir.line,
                    dir.col,
                    format!("unknown site directive `{other}`"),
                ))
            }
        }
    }

    if let Some(proxy) = site_proxy {
        site.routes.push(Route {
            prefix: "/".into(),
            strip_prefix: false,
            action: RouteAction::Proxy(proxy),
        });
    }

    let has_catch_all = site.routes.iter().any(|r| r.prefix == "/");
    if !has_catch_all && (static_enabled || root.is_some()) {
        let root = root.clone().ok_or_else(|| {
            ConfigError::new(
                0,
                0,
                format!("site `{}` serves files but has no `root`", site.host),
            )
        })?;
        site.routes.push(Route {
            prefix: "/".into(),
            strip_prefix: false,
            action: RouteAction::Static(StaticConfig {
                root,
                try_files: try_files.clone(),
                cache_control: cache_control.clone(),
                headers: Vec::new(),
            }),
        });
    }

    if site.routes.is_empty() {
        return Err(ConfigError::new(
            0,
            0,
            format!(
                "site `{}` has no `handle`, `reverse_proxy` or `file_server`",
                site.host
            ),
        ));
    }

    // Stable order: longest prefixes first so matching is a simple scan.
    site.routes
        .sort_by_key(|route| std::cmp::Reverse(route.prefix.len()));
    Ok(site)
}

fn build_handle(
    prefix: String,
    strip_prefix: bool,
    block: &[Directive],
    handle: &Directive,
    site_root: Option<PathBuf>,
    site_try_files: &[String],
    site_cache_control: Option<String>,
) -> Result<Route, ConfigError> {
    let mut proxy: Option<ProxyConfig> = None;
    let mut root = site_root;
    let mut try_files = site_try_files.to_vec();
    let mut cache_control = site_cache_control;
    let mut headers = Vec::new();
    let mut static_enabled = false;

    for dir in block {
        match dir.name.as_str() {
            "reverse_proxy" => proxy = Some(build_proxy(dir)?),
            "file_server" => static_enabled = true,
            "root" => root = Some(PathBuf::from(expect_arg(dir, 0, "root <path>")?)),
            "try_files" => try_files = dir.args.clone(),
            "cache_control" => {
                cache_control = Some(expect_arg(dir, 0, "cache_control \"<value>\"")?.to_string())
            }
            "header" => {
                let name = expect_arg(dir, 0, "header <name> <value>")?.to_string();
                headers.push((name, dir.args[1..].join(" ")));
            }
            "lb_policy" | "health_check" | "health_timeout" | "header_up" => {
                let proxy = proxy.as_mut().ok_or_else(|| {
                    ConfigError::new(
                        dir.line,
                        dir.col,
                        format!("`{}` is only valid inside `reverse_proxy`", dir.name),
                    )
                })?;
                apply_proxy_option(proxy, dir)?;
            }
            other => {
                return Err(ConfigError::new(
                    dir.line,
                    dir.col,
                    format!("unknown directive `{other}` in handle block"),
                ))
            }
        }
    }

    if let Some(proxy) = proxy {
        return Ok(Route {
            prefix,
            strip_prefix,
            action: RouteAction::Proxy(proxy),
        });
    }

    if static_enabled || root.is_some() {
        let root = root.ok_or_else(|| {
            ConfigError::new(
                handle.line,
                handle.col,
                format!("route `{prefix}` serves files but has no `root`"),
            )
        })?;
        return Ok(Route {
            prefix,
            strip_prefix,
            action: RouteAction::Static(StaticConfig {
                root,
                try_files,
                cache_control,
                headers,
            }),
        });
    }

    Err(ConfigError::new(
        handle.line,
        handle.col,
        format!("handle block `{prefix}` is empty"),
    ))
}

fn parse_tls(dir: &Directive) -> Result<TlsMode, ConfigError> {
    match dir.args.first().map(String::as_str) {
        None | Some("auto") => Ok(TlsMode::Auto),
        Some("internal") => Ok(TlsMode::Internal),
        Some("acme") => Ok(TlsMode::Acme),
        Some("off") => Ok(TlsMode::Off),
        Some("cert") => match (dir.args.get(1), dir.args.get(2)) {
            (Some(cert), Some(key)) => Ok(TlsMode::Cert {
                cert: PathBuf::from(cert),
                key: PathBuf::from(key),
            }),
            _ => Err(ConfigError::new(
                dir.line,
                dir.col,
                "expected `tls cert <cert.pem> <key.pem>`",
            )),
        },
        Some(other) => Err(ConfigError::new(
            dir.line,
            dir.col,
            format!("invalid tls mode `{other}` (expected auto, internal, acme, off or cert)"),
        )),
    }
}

fn build_proxy(dir: &Directive) -> Result<ProxyConfig, ConfigError> {
    if dir.args.is_empty() {
        return Err(ConfigError::new(
            dir.line,
            dir.col,
            "reverse_proxy needs at least one upstream",
        ));
    }
    let mut config = ProxyConfig {
        upstreams: dir.args.clone(),
        ..ProxyConfig::default()
    };
    if let Some(block) = &dir.body {
        for nested in block {
            if !apply_proxy_option(&mut config, nested)? {
                return Err(ConfigError::new(
                    nested.line,
                    nested.col,
                    format!("unknown reverse_proxy option `{}`", nested.name),
                ));
            }
        }
    }
    Ok(config)
}

/// Applies `lb_policy`, `health_check` and `header_up` to a proxy config.
/// Returns `false` when `dir` is not a proxy option.
fn apply_proxy_option(proxy: &mut ProxyConfig, dir: &Directive) -> Result<bool, ConfigError> {
    match dir.name.as_str() {
        "lb_policy" => proxy.lb_policy = parse_lb_policy(dir)?,
        "health_check" => proxy.health_check = Some(parse_health_check(dir)?),
        "health_timeout" => {
            let raw = expect_arg(dir, 0, "health_timeout <duration>")?;
            proxy.health_timeout = Some(parse_duration(raw).ok_or_else(|| {
                ConfigError::new(
                    dir.line,
                    dir.col,
                    format!("invalid health_timeout `{raw}` (expected e.g. `3s` or `500ms`)"),
                )
            })?);
        }
        "header_up" => {
            let name = expect_arg(dir, 0, "header_up <name> <value>")?.to_string();
            proxy.header_up.push((name, dir.args[1..].join(" ")));
        }
        _ => return Ok(false),
    }
    Ok(true)
}

fn parse_lb_policy(dir: &Directive) -> Result<LbPolicy, ConfigError> {
    match expect_arg(dir, 0, "lb_policy round_robin|least_conn")? {
        "round_robin" => Ok(LbPolicy::RoundRobin),
        "least_conn" => Ok(LbPolicy::LeastConn),
        other => Err(ConfigError::new(
            dir.line,
            dir.col,
            format!("invalid lb_policy `{other}` (expected round_robin or least_conn)"),
        )),
    }
}

fn parse_health_check(dir: &Directive) -> Result<HealthCheck, ConfigError> {
    let path = expect_arg(dir, 0, "health_check <path> [interval]")?.to_string();
    let interval = match dir.args.get(1) {
        Some(raw) => parse_duration(raw).ok_or_else(|| {
            ConfigError::new(
                dir.line,
                dir.col,
                format!("invalid health_check interval `{raw}` (expected e.g. `10s` or `500ms`)"),
            )
        })?,
        None => Duration::from_secs(10),
    };
    Ok(HealthCheck {
        path,
        interval,
        timeout: Duration::from_secs(3),
    })
}

fn parse_duration(raw: &str) -> Option<Duration> {
    if let Some(ms) = raw.strip_suffix("ms") {
        return ms.parse::<u64>().ok().map(Duration::from_millis);
    }
    raw.strip_suffix('s')?
        .parse::<u64>()
        .ok()
        .map(Duration::from_secs)
}

fn parse_rate_limit(dir: &Directive) -> Result<RateLimitConfig, ConfigError> {
    let rate_raw = expect_arg(dir, 0, "rate_limit <rate> burst <n>")?;
    let rate = rate_raw
        .parse::<f64>()
        .map_err(|_| ConfigError::new(dir.line, dir.col, format!("invalid rate `{rate_raw}`")))?;
    let mut burst = rate.ceil().max(1.0) as u32;
    if let Some(pos) = dir.args.iter().position(|a| a == "burst") {
        let raw = dir.args.get(pos + 1).ok_or_else(|| {
            ConfigError::new(dir.line, dir.col, "expected a number after `burst`")
        })?;
        burst = raw
            .parse()
            .map_err(|_| ConfigError::new(dir.line, dir.col, format!("invalid burst `{raw}`")))?;
    }
    Ok(RateLimitConfig { rate, burst })
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"
{
    http_port 8080
    https_port 8443
    auto_https off
    cert_dir /tmp/certs
    admin_port 9180
}

app.example.com {
    tls internal
    compress
    root /var/www/app/dist
    try_files {path} {path}/ /index.html
    cache_control "public, max-age=3600"

    handle /api/* {
        reverse_proxy 10.0.1.10:8080 10.0.1.11:8080 {
            lb_policy least_conn
            health_check /healthz 10s
            header_up X-Real-IP {remote_host}
        }
    }

    handle_path /legacy/* {
        reverse_proxy 10.0.1.30:9000
    }

    file_server
}
"#;

    #[test]
    fn parses_full_configuration() {
        let config = parse(SAMPLE).expect("sample must parse");
        assert_eq!(config.global.http_port, 8080);
        assert_eq!(config.global.https_port, 8443);
        assert!(!config.global.auto_https);
        assert_eq!(config.sites.len(), 1);

        let site = &config.sites[0];
        assert_eq!(site.host, "app.example.com");
        assert_eq!(site.tls, TlsMode::Internal);
        assert!(site.compress);
        assert_eq!(site.routes.len(), 3);

        let api = site
            .routes
            .iter()
            .find(|r| r.prefix == "/api/*")
            .expect("api route");
        match &api.action {
            RouteAction::Proxy(proxy) => {
                assert_eq!(proxy.upstreams.len(), 2);
                assert_eq!(proxy.lb_policy, LbPolicy::LeastConn);
                assert_eq!(
                    proxy.health_check.as_ref().map(|h| h.path.as_str()),
                    Some("/healthz")
                );
                assert_eq!(
                    proxy.health_check.as_ref().map(|h| h.interval),
                    Some(Duration::from_secs(10))
                );
            }
            other => panic!("expected proxy route, got {other:?}"),
        }

        let catch_all = site
            .routes
            .iter()
            .find(|r| r.prefix == "/")
            .expect("static");
        assert!(matches!(catch_all.action, RouteAction::Static(_)));
    }

    #[test]
    fn parses_timeouts_and_health_timeout() {
        let src = r#"
        {
            http_port 8080
            https_port 8443
            read_timeout 15s
            write_timeout 60s
            idle_timeout 500ms
        }
        a.test {
            tls off
            handle /api/* {
                reverse_proxy 127.0.0.1:9000 {
                    health_check /healthz 10s
                    health_timeout 3s
                }
            }
        }
        "#;
        let config = parse(src).expect("timeouts must parse");
        assert_eq!(config.global.read_timeout, Duration::from_secs(15));
        assert_eq!(config.global.write_timeout, Duration::from_secs(60));
        assert_eq!(config.global.idle_timeout, Duration::from_millis(500));
        let route = config.sites[0]
            .routes
            .iter()
            .find(|r| r.prefix == "/api/*")
            .expect("api route");
        match &route.action {
            RouteAction::Proxy(proxy) => {
                assert_eq!(proxy.health_timeout, Some(Duration::from_secs(3)));
                assert_eq!(
                    proxy.health_check.as_ref().map(|c| c.timeout),
                    Some(Duration::from_secs(3))
                );
            }
            other => panic!("expected proxy route, got {other:?}"),
        }
    }

    #[test]
    fn syntax_error_reports_line() {
        let err = parse("app.test {\n  tls auto\n  root\n}\n").unwrap_err();
        assert_eq!(err.line, 3);
        assert!(err.message.contains("root <path>"));
    }

    #[test]
    fn duplicate_host_is_rejected_by_validator() {
        let config = parse(
            "a.test {\n file_server\n root /tmp\n}\nb.test {\n tls off\n root /tmp\n file_server\n}\n",
        )
        .unwrap();
        let mut doubled = config.clone();
        let clone = doubled.sites[0].clone();
        doubled.sites.push(SiteConfig {
            host: "A.TEST".into(),
            ..clone
        });
        let err = super::super::validate(&doubled).unwrap_err();
        assert!(err.message.contains("duplicate"));
    }
}
