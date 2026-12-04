# Gungnir

A standalone web server written in Rust: Nginx-class execution with Caddy-class
simplicity. No `.htaccess`, no plugin zoo, no external reverse proxy in front.
One binary, one declarative `Gungnirfile`, automatic local TLS, native SPA
routing, a lock-free reverse proxy/load balancer, response caching, per-IP rate
limiting and Prometheus metrics.

```nginx
{
    http_port 80
    https_port 443
    auto_https on
    email ops@example.com
    cert_dir /var/lib/gungnir/certs
    admin_port 9180
}

app.example.com {
    tls auto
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

    handle /ws/* {
        reverse_proxy 10.0.1.20:9000 {
            lb_policy round_robin
        }
    }

    file_server
}
```

## Quick start

```bash
cargo build --release
./target/release/gungnir validate -c examples/Gungnirfile.local
./target/release/gungnir run -c examples/Gungnirfile.local
# http://localhost:8080  ->  308 ->  https://localhost:8443
curl -k https://localhost:8443/
curl -s http://127.0.0.1:9180/metrics
./target/release/gungnir reload --pid ./gungnir.pid   # SIGHUP, zero downtime
```

`make build test lint validate run reload bench clean` wraps the common tasks.

## CLI

| Command | Purpose |
| --- | --- |
| `gungnir run -c <Gungnirfile> [--pid <path>] [--json]` | Run the server; `--json` switches tracing to JSON |
| `gungnir reload [--pid <path>]` | Send `SIGHUP`; the router and certificates are swapped atomically |
| `gungnir validate -c <Gungnirfile>` | Parse + semantic validation with `line, column` errors |
| `gungnir fmt -c <Gungnirfile> [--write]` | Canonical formatting (idempotent) |
| `gungnir version` | Binary version, target triple and compiled features |

Exit codes: `0` success, `1` invalid configuration or runtime failure.

## Gungnirfile reference

### Global block

| Directive | Default | Meaning |
| --- | --- | --- |
| `http_port <n>` | `80` | Plain HTTP listener (ACME + redirects) |
| `https_port <n>` | `443` | TLS listener, ALPN `h2`, `http/1.1` |
| `auto_https on\|off` | `on` | Redirect HTTP to HTTPS and enable ACME challenge routing |
| `http3 on\|off` | `on` | QUIC/HTTP/3 listener on `https_port` plus `Alt-Svc` advertisement |
| `email <address>` | – | ACME account contact |
| `acme_ca <url>` | `https://acme-v02.api.letsencrypt.org/directory` | ACME v2 directory used by `tls acme` |
| `cert_dir <path>` | `/var/lib/gungnir/certs` | Certificate cache, `acme/` and `acme-challenges/` |
| `pid_file <path>` | – | PID file written on start, removed on exit |
| `admin_port <n>` | `9180` | Loopback-only Prometheus endpoint (`127.0.0.1`) |
| `body_limit <bytes>` | `10485760` | Maximum proxied request body (`413` above it) |
| `cache_size <bytes>` | `67108864` | In-memory response cache capacity |
| `access_log on\|off` | `off` | One access line per request under the `gungnir::access` target |
| `trusted_proxies <ip\|cidr> ...` | – | Peers whose `X-Forwarded-For` is believed (repeatable, `10.0.0.0/8`, `::1`) |

### Site block

```nginx
example.com {
    tls auto | internal | acme | off | cert <cert.pem> <key.pem>
    compress
    root /srv/www
    try_files {path} {path}/ /index.html
    cache_control "public, max-age=3600"
    header X-Content-Type-Options nosniff
    rate_limit 100 burst 200
    file_server
}
```

- `try_files` candidates: `{path}`, `{path}/` (directory index) and literals such
  as `/index.html`. The last existing candidate wins; otherwise `404`.
- `tls auto` uses a custom PEM when available, otherwise a locally generated
  ECDSA P-256 certificate; `tls internal` always generates; `tls off` disables.
- `tls acme` requests a publicly trusted certificate over ACME v2 HTTP-01
  (`instant_acme`), stores it in `<cert_dir>/acme/<host>/` and renews it in the
  background once less than 30 days of validity remain. The account key is kept
  in `<cert_dir>/acme/account.json`. Until the first issuance succeeds the site
  serves a self-signed certificate, and a failed renewal keeps the previous
  one. HTTP-01 requires a public DNS name and a reachable `http_port`; wildcards
  and IP addresses are rejected by the validator.
- A site with `root`/`file_server` and no catch-all route gets an implicit `/`
  static route. `reverse_proxy` at site level becomes the `/` route.

### handle blocks and proxying

```nginx
handle /api/* { reverse_proxy 10.0.0.1:8080 10.0.0.2:8080 { ... } }
handle_path /legacy/* { reverse_proxy 10.0.0.3:9000 }   # strips /legacy
```

`reverse_proxy` options: `lb_policy round_robin|least_conn`,
`health_check <path> <interval>`, `header_up <Name> <value>` where the value may
contain `{remote_host}`, `{remote_addr}`, `{host}` and `{scheme}`.
Upstream addresses may use `http://`, `https://` or `unix:` (for example
`reverse_proxy https://10.0.0.1:8443` or `reverse_proxy unix:/run/app.sock`);
bare `host:port` keeps the default plain HTTP/1.1 behaviour.
HTTPS upstreams verify certificates against the Mozilla root store by default;
add `tls_verify off` inside the `reverse_proxy` block only for trusted
local/self-signed upstreams.

`X-Forwarded-For`, `X-Forwarded-Proto` and `X-Forwarded-Host` are rebuilt on
every request. A client-supplied `X-Forwarded-For` is discarded unless the
connection peer is listed in `trusted_proxies`; with no `trusted_proxies` the
upstream always sees the peer address, and the same address is used for rate
limiting, `{remote_host}` and the access log.
Intervals use `ms` or `s` (for example `10s`). Without `health_check` no active
probe runs; an upstream is marked down after three consecutive connection
failures and recovers on the next successful request. With `health_check`, a
background probe of `<path>` runs every `<interval>`.

Requests are retried on another upstream only when the method is idempotent
(`GET`, `HEAD`, `PUT`, `DELETE`, `OPTIONS`, `TRACE`) and the failure happened
before a response arrived; `POST` and `PATCH` get exactly one attempt so a
retry can never duplicate a write.

## Architecture

```
src/config/        lexer -> directive tree -> typed AST -> semantic validator -> formatter
src/controlplane/  TlsManager (SNI, PEM, rcgen), ACME client (instant_acme, HTTP-01, renewal),
                   Controller (PID, signals, reload)
src/dataplane/     AppState pipeline, Router (ArcSwap), static_files, proxy, balancer,
                   cache, ratelimit, metrics, server (HTTP/HTTPS/admin listeners),
                   http3 (QUIC via quinn + h3)
```

- **Control plane**: parses and validates the `Gungnirfile`, loads or generates
  certificates, owns the PID file, translates `SIGHUP` into a new immutable
  `Router` and `ArcSwap::store()`, and drains connections on `SIGINT`/`SIGTERM`.
- **Data plane**: no configuration locks. Routing reads
  `Arc<ArcSwap<Router>>`; load balancing uses `AtomicUsize` (round robin) and
  `AtomicUsize` active counters (least connections); health state is
  `AtomicBool`; token buckets are CAS loops.
- **Zero-panic policy**: request handling never calls `unwrap`/`expect`/`panic!`.
  Every failure maps to `400`, `404`, `413`, `429`, `502`, `503` or `504`.

## Security defaults

- Path canonicalisation plus a canonical-root prefix guard blocks `..`,
  percent-encoded traversal, NUL bytes and symlink escapes.
- Header read timeout (15 s) per connection; HTTP/2 keep-alive pings and a
  64 KiB header-list cap; upstream connect timeout (5 s) and total upstream
  timeout (60 s); request body read timeout (30 s, `408`); request body limit
  (`413`); rate limiting (`429` + `Retry-After`).
- Static files larger than 8 MiB are streamed from disk in 64 KiB chunks with a
  `Content-Length`, so a large download never lands in memory, in the compressor
  or in the response cache.
- Static files advertise `Accept-Ranges: bytes` and answer single-range requests
  with `206 Partial Content` (`Content-Range`, exact `Content-Length`), on both
  the buffered and the streamed path. `If-Range` is honoured against the ETag
  (weak comparison, as the ETag itself is weak); a stale validator, a malformed
  range, a multi-range request or an unknown range unit falls back to the full
  `200`, and a range outside the file gets `416` with `Content-Range: bytes */<len>`.
  Partial responses are never compressed and never cached.
- Shutdown drains in-flight requests but gives up after 15 s, so a long-lived
  WebSocket cannot block a restart.
- TLS 1.2 minimum, TLS 1.3 preferred, rustls with the `ring` provider only
  (no OpenSSL). Certificate private keys stay under `cert_dir`.
- ACME tokens are validated against `[A-Za-z0-9_-]+` before touching disk.
- Hop-by-hop headers are stripped on both proxy directions.

## Observability

`GET http://127.0.0.1:<admin_port>/metrics` exposes Prometheus text:
`gungnir_requests_total`, `gungnir_responses_total{class}`,
`gungnir_active_connections`, `gungnir_bytes_out_total`,
`gungnir_tls_handshakes_total`, `gungnir_cache_requests_total{result}`,
`gungnir_rate_limited_total`, `gungnir_upstream_connect_failures_total`,
`gungnir_request_duration_seconds` (histogram) and
`gungnir_upstream_healthy{upstream}` / `gungnir_upstream_active_connections`.

Liveness and readiness probes are available on every listener and on the admin
port: `GET /healthz` always returns `200 ok`, while `GET /readyz` returns `200 ready`
normally and `503 not ready` once the process has started draining on shutdown.

Every response carries `Server: gungnir` and `X-Request-Id`. A client-supplied
`X-Request-Id` (up to 64 printable ASCII characters) is preserved, otherwise one
is generated.

Access logging is **off by default**, so a busy production server does not spend
log I/O on every request. Enable it in the global block of the `Gungnirfile` — no
code change. It applies on the next start and on a hot reload (`gungnir reload`),
like the other reloadable global directives:

```nginx
{
    access_log on
}
```

With it enabled, each request emits one structured line under the
`gungnir::access` target with method, path, scheme, status, latency in
microseconds and the resolved client address:

```text
INFO request request_id=18f2c3d4e5a6b7c800000001 method=GET path=/api/users scheme=https status=200 latency_us=812 client=198.51.100.7
```

The human-readable formatter omits the target; `--json` records include
`"target":"gungnir::access"`.

Access lines are emitted at `info`, so `RUST_LOG` still wins at runtime without
touching the configuration: `RUST_LOG=info,gungnir::access=off` silences them even
with `access_log on`, and `RUST_LOG=warn,gungnir::access=info` keeps access lines
plus warnings only. `--json` ships them as structured records.

## Verification

```bash
cargo fmt --all --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-targets
cargo build --release
```

The suite covers parser/validator/formatter round-trips, traversal rejection,
ETag/304, byte ranges (`206`, `If-Range`, `416`, streamed ranges), gzip + brotli,
SPA fallback, round robin, least connections, failover,
WebSocket tunnelling, `429`, cache `HIT`/`MISS`, body limits, metrics, HTTP→HTTPS
`308`, TLS 1.3 serving, ACME challenge serving and hot reload. Hardening is
covered too: `X-Forwarded-For` spoofing with and without `trusted_proxies`,
request-id stamping, idempotent-only retry classification and CIDR parsing. HTTP/3 is tested
with a real QUIC/h3 client on the same port as HTTPS, including the `Alt-Svc`
advertisement on HTTP/1.1; `http3 off` is covered as well. ACME issuance is
tested end-to-end against a local mock RFC 8555 CA: account creation, order,
HTTP-01 validation through the real listener, CSR signing, certificate cache
and the 30-day renewal path.

## Limitations (verified, not claimed around)

- **HTTP/3 is HTTP/3 only.** QUIC (`quinn` + `h3`) runs on `https_port` over
  UDP with `Alt-Svc: h3=":<port>"; ma=86400` advertised on HTTPS responses.
  Request bodies are buffered up to `body_limit` before dispatch, 0-RTT is
  disabled, and WebSocket upgrades stay on HTTP/1.1/HTTP/2 (RFC 9220 extended
  CONNECT over h3 is not implemented). If the UDP port cannot be bound the
  server logs a warning and keeps serving HTTPS.
- **ACME supports HTTP-01 only.** DNS-01 (wildcards), TLS-ALPN-01, ARI-driven
  renewal windows and certificate revocation are not implemented. Renewal uses a
  12-hour sweep plus a 5-minute retry after failures, and is due when less than
  30 days remain. Issuance is exercised against a local mock CA in the test
  suite; it has not been run against Let's Encrypt staging or production from
  this environment (no public domain or port 80 here).
- Reverse-proxy upstream connections use HTTP/1.1 keep-alive pools for plain
  HTTP upstreams; `https://` upstreams are tunnelled over TLS and `unix:`
  upstreams over a Unix domain socket (both without connection pooling).
  Downstream clients may use HTTP/2. Upstream HTTP/2 (`h2c`) is not negotiated.
- Competitor benchmarks and the container smoke test have not been run in this
  environment; see `BENCHMARK.md`.

## License

MIT.
