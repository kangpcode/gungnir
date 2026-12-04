//! End-to-end tests exercising the real listeners, TLS and proxy paths.

use std::convert::Infallible;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::header::{self, HeaderValue};
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::client::legacy::Client;
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::watch;

use gungnir::config::{parse, validate};
use gungnir::controlplane::controller::reload_from_disk;
use gungnir::dataplane::app::AppState;
use gungnir::dataplane::server::{run_with_drain, Server};

struct TestServer {
    http_port: u16,
    https_port: u16,
    admin_port: u16,
    state: Arc<AppState>,
    shutdown: watch::Sender<bool>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for TestServer {
    fn drop(&mut self) {
        let _ = self.shutdown.send(true);
        self.task.abort();
    }
}

fn free_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    listener.local_addr().expect("local addr").port()
}

async fn start(config_source: &str) -> TestServer {
    let config = parse(config_source).expect("config parses");
    validate(&config).expect("config validates");
    let http_port = config.global.http_port;
    let https_port = config.global.https_port;
    let admin_port = config.global.admin_port.unwrap_or(0);
    let state = AppState::build(&config).expect("state builds");
    let server = Server::new(Arc::clone(&state), &config);
    let (shutdown, receiver) = watch::channel(false);
    let task = tokio::spawn(async move {
        let _ = run_with_drain(server, receiver).await;
    });
    wait_for_port(http_port).await;
    TestServer {
        http_port,
        https_port,
        admin_port,
        state,
        shutdown,
        task,
    }
}

async fn wait_for_port(port: u16) {
    for _ in 0..200 {
        if tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .is_ok()
        {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("port {port} never opened");
}

fn client() -> Client<HttpConnector, Full<Bytes>> {
    Client::builder(TokioExecutor::new()).build(HttpConnector::new())
}

struct Reply {
    status: StatusCode,
    headers: http::HeaderMap,
    body: Bytes,
}

impl Reply {
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).to_string()
    }

    fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).and_then(|v| v.to_str().ok())
    }
}

async fn request(
    port: u16,
    method: &str,
    path: &str,
    host: &str,
    headers: &[(&str, &str)],
    body: Option<Vec<u8>>,
) -> Reply {
    let uri = format!("http://127.0.0.1:{port}{path}");
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::HOST, host);
    for (name, value) in headers {
        builder = builder.header(*name, *value);
    }
    let request = builder
        .body(Full::new(Bytes::from(body.unwrap_or_default())))
        .expect("request builds");
    let response = client()
        .request(request)
        .await
        .expect("upstream request succeeds");
    let status = response.status();
    let headers = response.headers().clone();
    let body = response
        .into_body()
        .collect()
        .await
        .expect("response body")
        .to_bytes();
    Reply {
        status,
        headers,
        body,
    }
}

/// Minimal HTTP upstream that reports its own label in the body.
async fn spawn_http_upstream(label: &'static str, cache_control: Option<&'static str>) -> u16 {
    let calls = Arc::new(AtomicUsize::new(0));
    let _ = calls;
    let listener = TcpListener::bind(("127.0.0.1", 0))
        .await
        .expect("upstream bind");
    let port = listener.local_addr().expect("addr").port();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let service = service_fn(move |req: Request<Incoming>| async move {
                    let path = req.uri().path().to_string();
                    if path == "/healthz" {
                        return Ok::<_, Infallible>(Response::new(Full::new(Bytes::from_static(
                            b"ok",
                        ))));
                    }
                    let body = format!("{label}:{path}");
                    let mut response = Response::new(Full::new(Bytes::from(body)));
                    response
                        .headers_mut()
                        .insert("x-upstream", HeaderValue::from_static(label));
                    if let Some(control) = cache_control {
                        response
                            .headers_mut()
                            .insert(header::CACHE_CONTROL, HeaderValue::from_static(control));
                    }
                    Ok(response)
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    });
    port
}

fn static_site(root: &Path, extra: &str) -> String {
    format!(
        "localhost {{\n tls off\n root {}\n try_files {{path}} {{path}}/ /index.html\n{extra}\n file_server\n}}\n",
        root.display()
    )
}

fn base_config(
    http: u16,
    https: u16,
    admin: u16,
    cert_dir: &Path,
    body_limit: u64,
    sites: &str,
) -> String {
    format!(
        "{{\n http_port {http}\n https_port {https}\n admin_port {admin}\n auto_https off\n cert_dir {}\n body_limit {body_limit}\n}}\n{sites}",
        cert_dir.display()
    )
}

fn write_tree(root: &Path) {
    std::fs::create_dir_all(root.join("assets")).expect("assets dir");
    std::fs::write(root.join("index.html"), "<html>spa-index</html>").expect("index");
    std::fs::write(root.join("hello.txt"), "hello-static").expect("hello");
    std::fs::write(root.join("assets/app.js"), "console.log('app');").expect("asset");
}

#[tokio::test]
async fn serves_files_spa_fallback_and_etag_304() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path().join("www");
    write_tree(&root);
    let certs = dir.path().join("certs");
    let http = free_port();
    let config = base_config(
        http,
        free_port(),
        free_port(),
        &certs,
        1_000_000,
        &static_site(&root, " cache_control \"public, max-age=60\""),
    );
    let server = start(&config).await;

    let hello = request(
        server.http_port,
        "GET",
        "/hello.txt",
        "localhost",
        &[],
        None,
    )
    .await;
    assert_eq!(hello.status, StatusCode::OK);
    assert_eq!(hello.text(), "hello-static");
    let etag = hello.header("etag").expect("etag").to_string();
    assert!(hello
        .header("cache-control")
        .unwrap()
        .contains("max-age=60"));

    let not_modified = request(
        server.http_port,
        "GET",
        "/hello.txt",
        "localhost",
        &[("if-none-match", &etag)],
        None,
    )
    .await;
    assert_eq!(not_modified.status, StatusCode::NOT_MODIFIED);

    let deep_route = request(
        server.http_port,
        "GET",
        "/dashboard/settings",
        "localhost",
        &[],
        None,
    )
    .await;
    assert_eq!(deep_route.status, StatusCode::OK);
    assert_eq!(deep_route.text(), "<html>spa-index</html>");

    let missing_asset = request(
        server.http_port,
        "GET",
        "/assets/nope.js",
        "localhost",
        &[],
        None,
    )
    .await;
    assert_eq!(missing_asset.status, StatusCode::OK);
    assert_eq!(missing_asset.text(), "<html>spa-index</html>");
}

#[tokio::test]
async fn rejects_directory_traversal() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path().join("www");
    write_tree(&root);
    std::fs::write(dir.path().join("secret.txt"), "top-secret").expect("secret");
    let http = free_port();
    let config = base_config(
        http,
        free_port(),
        free_port(),
        &dir.path().join("certs"),
        1_000_000,
        &static_site(&root, ""),
    );
    let server = start(&config).await;

    for path in [
        "/../secret.txt",
        "/%2e%2e/secret.txt",
        "/a/../../secret.txt",
    ] {
        let reply = request(server.http_port, "GET", path, "localhost", &[], None).await;
        assert_eq!(reply.status, StatusCode::NOT_FOUND, "path {path}");
        assert!(!reply.text().contains("top-secret"));
    }
}

#[tokio::test]
async fn compresses_static_payloads_with_gzip_and_brotli() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path().join("www");
    std::fs::create_dir_all(&root).expect("root");
    let big = "gungnir-compressible-payload ".repeat(100);
    std::fs::write(root.join("big.txt"), &big).expect("big file");
    let http = free_port();
    let config = base_config(
        http,
        free_port(),
        free_port(),
        &dir.path().join("certs"),
        1_000_000,
        &static_site(&root, " compress"),
    );
    let server = start(&config).await;

    let gzip = request(
        server.http_port,
        "GET",
        "/big.txt",
        "localhost",
        &[("accept-encoding", "gzip")],
        None,
    )
    .await;
    assert_eq!(gzip.header("content-encoding"), Some("gzip"));
    assert!(gzip.body.len() < big.len());
    let mut decoder = flate2::read::GzDecoder::new(&gzip.body[..]);
    let mut decoded = String::new();
    std::io::Read::read_to_string(&mut decoder, &mut decoded).expect("gunzip");
    assert_eq!(decoded, big);
    assert!(gzip.header("vary").unwrap().contains("Accept-Encoding"));

    let brotli = request(
        server.http_port,
        "GET",
        "/big.txt",
        "localhost",
        &[("accept-encoding", "br")],
        None,
    )
    .await;
    assert_eq!(brotli.header("content-encoding"), Some("br"));
    assert!(brotli.body.len() < big.len());
}

#[tokio::test]
async fn proxies_requests_and_balances_round_robin() {
    let upstream_a = spawn_http_upstream("a", None).await;
    let upstream_b = spawn_http_upstream("b", None).await;
    let dir = tempfile::tempdir().expect("tempdir");
    let http = free_port();
    let config = base_config(
        http,
        free_port(),
        free_port(),
        &dir.path().join("certs"),
        1_000_000,
        &format!(
            "localhost {{\n tls off\n handle /api/* {{\n  reverse_proxy 127.0.0.1:{upstream_a} 127.0.0.1:{upstream_b} {{\n   lb_policy round_robin\n  }}\n }}\n}}\n"
        ),
    );
    let server = start(&config).await;

    let mut seen = std::collections::HashSet::new();
    for _ in 0..6 {
        let reply = request(
            server.http_port,
            "GET",
            "/api/users",
            "localhost",
            &[],
            None,
        )
        .await;
        assert_eq!(reply.status, StatusCode::OK);
        let label = reply.header("x-upstream").expect("upstream header");
        assert_eq!(reply.text(), format!("{label}:/api/users"));
        seen.insert(label.to_string());
    }
    assert_eq!(seen.len(), 2, "both upstreams must receive traffic");
}

#[tokio::test]
async fn fails_over_when_one_upstream_is_down() {
    let upstream = spawn_http_upstream("alive", None).await;
    let dead = free_port();
    let dir = tempfile::tempdir().expect("tempdir");
    let http = free_port();
    let config = base_config(
        http,
        free_port(),
        free_port(),
        &dir.path().join("certs"),
        1_000_000,
        &format!(
            "localhost {{\n tls off\n handle /api/* {{\n  reverse_proxy 127.0.0.1:{dead} 127.0.0.1:{upstream}\n }}\n}}\n"
        ),
    );
    let server = start(&config).await;
    for _ in 0..4 {
        let reply = request(server.http_port, "GET", "/api/ping", "localhost", &[], None).await;
        assert_eq!(
            reply.status,
            StatusCode::OK,
            "failover must retry the live upstream"
        );
        assert_eq!(reply.text(), "alive:/api/ping");
    }
}

#[tokio::test]
async fn tunnels_websocket_upgrades() {
    let listener = TcpListener::bind(("127.0.0.1", 0))
        .await
        .expect("ws upstream");
    let upstream = listener.local_addr().expect("addr").port();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let mut head = Vec::new();
                let mut byte = [0u8; 1];
                while !head.ends_with(b"\r\n\r\n") {
                    match stream.read(&mut byte).await {
                        Ok(1) => head.push(byte[0]),
                        _ => return,
                    }
                }
                let _ = stream
                    .write_all(
                        b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
                    )
                    .await;
                let mut buffer = [0u8; 1024];
                loop {
                    match stream.read(&mut buffer).await {
                        Ok(0) | Err(_) => return,
                        Ok(read) => {
                            if stream.write_all(&buffer[..read]).await.is_err() {
                                return;
                            }
                        }
                    }
                }
            });
        }
    });

    let dir = tempfile::tempdir().expect("tempdir");
    let http = free_port();
    let config = base_config(
        http,
        free_port(),
        free_port(),
        &dir.path().join("certs"),
        1_000_000,
        &format!("localhost {{\n tls off\n handle /ws/* {{\n  reverse_proxy 127.0.0.1:{upstream}\n }}\n}}\n"),
    );
    let server = start(&config).await;

    let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", server.http_port))
        .await
        .expect("connect");
    let handshake = "GET /ws/echo HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n";
    stream
        .write_all(handshake.as_bytes())
        .await
        .expect("write handshake");

    let mut buffer = vec![0u8; 4096];
    let mut head = Vec::new();
    loop {
        let read = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut buffer))
            .await
            .expect("handshake timeout")
            .expect("read");
        if read == 0 {
            panic!("connection closed during handshake");
        }
        head.extend_from_slice(&buffer[..read]);
        if head.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
    }
    let head_text = String::from_utf8_lossy(&head);
    assert!(head_text.starts_with("HTTP/1.1 101"), "{head_text}");

    stream
        .write_all(b"ping-through-tunnel")
        .await
        .expect("write");
    let mut echoed = vec![0u8; 64];
    let read = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut echoed))
        .await
        .expect("echo timeout")
        .expect("echo read");
    assert_eq!(&echoed[..read], b"ping-through-tunnel");
}

#[tokio::test]
async fn rate_limits_with_429_and_retry_after() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path().join("www");
    write_tree(&root);
    let http = free_port();
    let config = base_config(
        http,
        free_port(),
        free_port(),
        &dir.path().join("certs"),
        1_000_000,
        &format!(
            "localhost {{\n tls off\n rate_limit 1 burst 1\n root {}\n file_server\n}}\n",
            root.display()
        ),
    );
    let server = start(&config).await;

    let first = request(
        server.http_port,
        "GET",
        "/hello.txt",
        "localhost",
        &[],
        None,
    )
    .await;
    assert_eq!(first.status, StatusCode::OK);
    let second = request(
        server.http_port,
        "GET",
        "/hello.txt",
        "localhost",
        &[],
        None,
    )
    .await;
    assert_eq!(second.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(second.header("retry-after"), Some("1"));
}

#[tokio::test]
async fn caches_static_and_proxy_responses() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path().join("www");
    write_tree(&root);
    let upstream = spawn_http_upstream("cacheable", Some("max-age=60")).await;
    let http = free_port();
    let config = base_config(
        http,
        free_port(),
        free_port(),
        &dir.path().join("certs"),
        1_000_000,
        &format!(
            "localhost {{\n tls off\n root {}\n file_server\n handle /api/* {{\n  reverse_proxy 127.0.0.1:{upstream}\n }}\n}}\n",
            root.display()
        ),
    );
    let server = start(&config).await;

    let first = request(
        server.http_port,
        "GET",
        "/hello.txt",
        "localhost",
        &[],
        None,
    )
    .await;
    assert_eq!(first.header("x-gungnir-cache"), Some("MISS"));
    let second = request(
        server.http_port,
        "GET",
        "/hello.txt",
        "localhost",
        &[],
        None,
    )
    .await;
    assert_eq!(second.header("x-gungnir-cache"), Some("HIT"));
    assert_eq!(second.text(), "hello-static");

    let proxy_first = request(server.http_port, "GET", "/api/data", "localhost", &[], None).await;
    assert_eq!(proxy_first.header("x-gungnir-cache"), Some("MISS"));
    let proxy_second = request(server.http_port, "GET", "/api/data", "localhost", &[], None).await;
    assert_eq!(proxy_second.header("x-gungnir-cache"), Some("HIT"));
    assert_eq!(proxy_second.text(), "cacheable:/api/data");
}

#[tokio::test]
async fn enforces_body_size_limit() {
    let upstream = spawn_http_upstream("limited", None).await;
    let dir = tempfile::tempdir().expect("tempdir");
    let http = free_port();
    let config = base_config(
        http,
        free_port(),
        free_port(),
        &dir.path().join("certs"),
        1024,
        &format!("localhost {{\n tls off\n handle /api/* {{\n  reverse_proxy 127.0.0.1:{upstream}\n }}\n}}\n"),
    );
    let server = start(&config).await;
    let reply = request(
        server.http_port,
        "POST",
        "/api/upload",
        "localhost",
        &[],
        Some(vec![b'x'; 4096]),
    )
    .await;
    assert_eq!(reply.status, StatusCode::PAYLOAD_TOO_LARGE);
}

#[tokio::test]
async fn reports_prometheus_metrics() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path().join("www");
    write_tree(&root);
    let http = free_port();
    let admin = free_port();
    let config = base_config(
        http,
        free_port(),
        admin,
        &dir.path().join("certs"),
        1_000_000,
        &static_site(&root, ""),
    );
    let server = start(&config).await;
    request(
        server.http_port,
        "GET",
        "/hello.txt",
        "localhost",
        &[],
        None,
    )
    .await;

    let reply = request(server.admin_port, "GET", "/metrics", "localhost", &[], None).await;
    assert_eq!(reply.status, StatusCode::OK);
    let text = reply.text();
    assert!(text.contains("gungnir_requests_total"));
    assert!(text.contains("gungnir_request_duration_seconds_bucket"));
    assert!(text.contains("gungnir_upstream_healthy"));
}

#[tokio::test]
async fn redirects_http_to_https_and_serves_tls() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path().join("www");
    write_tree(&root);
    let http = free_port();
    let https = free_port();
    let config = format!(
        "{{\n http_port {http}\n https_port {https}\n admin_port {}\n auto_https on\n cert_dir {}\n}}\nlocalhost {{\n tls auto\n root {}\n try_files {{path}} /index.html\n file_server\n}}\n",
        free_port(),
        dir.path().join("certs").display(),
        root.display()
    );
    let server = start(&config).await;

    let redirect = request(
        server.http_port,
        "GET",
        "/hello.txt",
        "localhost",
        &[],
        None,
    )
    .await;
    assert_eq!(redirect.status, StatusCode::PERMANENT_REDIRECT);
    let location = redirect.header("location").expect("location").to_string();
    assert_eq!(
        location,
        format!("https://localhost:{}/hello.txt", server.https_port)
    );

    let body = tls_get(server.https_port, "localhost", "/hello.txt").await;
    assert_eq!(body, "hello-static");
}

async fn tls_get(port: u16, server_name: &str, path: &str) -> String {
    use rustls::pki_types::{CertificateDer, ServerName, UnixTime};

    #[derive(Debug)]
    struct NoVerify(Arc<rustls::crypto::CryptoProvider>);

    impl rustls::client::danger::ServerCertVerifier for NoVerify {
        fn verify_server_cert(
            &self,
            _end_entity: &CertificateDer<'_>,
            _intermediates: &[CertificateDer<'_>],
            _server_name: &ServerName<'_>,
            _ocsp: &[u8],
            _now: UnixTime,
        ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            rustls::crypto::verify_tls12_signature(
                message,
                cert,
                dss,
                &self.0.signature_verification_algorithms,
            )
        }

        fn verify_tls13_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            rustls::crypto::verify_tls13_signature(
                message,
                cert,
                dss,
                &self.0.signature_verification_algorithms,
            )
        }

        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            self.0.signature_verification_algorithms.supported_schemes()
        }
    }

    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let _ = provider.as_ref().clone().install_default();
    let mut config = rustls::ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoVerify(Arc::clone(&provider))))
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("tls connect");
    let name = ServerName::try_from(server_name.to_string()).expect("server name");
    let mut stream = connector.connect(name, tcp).await.expect("tls handshake");
    assert_eq!(
        stream
            .get_ref()
            .1
            .protocol_version()
            .map(|v| format!("{v:?}")),
        Some("TLSv1_3".to_string())
    );

    let request =
        format!("GET {path} HTTP/1.1\r\nHost: {server_name}\r\nConnection: close\r\n\r\n");
    stream.write_all(request.as_bytes()).await.expect("write");
    let mut response = Vec::new();
    stream.read_to_end(&mut response).await.expect("read");
    let text = String::from_utf8_lossy(&response);
    let (_, body) = text.split_once("\r\n\r\n").expect("http head");
    body.to_string()
}

#[tokio::test]
async fn hot_reload_swaps_routes_without_dropping_connections() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root_a = dir.path().join("a");
    let root_b = dir.path().join("b");
    std::fs::create_dir_all(&root_a).expect("a");
    std::fs::create_dir_all(&root_b).expect("b");
    std::fs::write(root_a.join("index.html"), "version-a").expect("a index");
    std::fs::write(root_b.join("index.html"), "version-b").expect("b index");

    let http = free_port();
    let https = free_port();
    let admin = free_port();
    let certs = dir.path().join("certs");
    let config_path = dir.path().join("Gungnirfile");
    let source_a = base_config(
        http,
        https,
        admin,
        &certs,
        1_000_000,
        &static_site(&root_a, ""),
    );
    std::fs::write(&config_path, &source_a).expect("write config a");
    let server = start(&source_a).await;

    let before = request(server.http_port, "GET", "/", "localhost", &[], None).await;
    assert_eq!(before.text(), "version-a");

    let source_b = base_config(
        http,
        https,
        admin,
        &certs,
        1_000_000,
        &static_site(&root_b, ""),
    );
    std::fs::write(&config_path, &source_b).expect("write config b");
    let parsed = parse(&source_b).expect("parse b");
    reload_from_disk(&config_path, &server.state, &parsed).await;

    let after = request(server.http_port, "GET", "/", "localhost", &[], None).await;
    assert_eq!(after.text(), "version-b");
}

#[tokio::test]
async fn acme_challenge_is_served_over_http() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path().join("www");
    write_tree(&root);
    let certs = dir.path().join("certs");
    std::fs::create_dir_all(certs.join("acme-challenges")).expect("challenge dir");
    std::fs::write(
        certs.join("acme-challenges/token123"),
        "token123.key-authorization",
    )
    .expect("challenge");

    let http = free_port();
    let config = format!(
        "{{\n http_port {http}\n https_port {}\n admin_port {}\n auto_https on\n cert_dir {}\n}}\nlocalhost {{\n tls auto\n root {}\n file_server\n}}\n",
        free_port(),
        free_port(),
        certs.display(),
        root.display()
    );
    let server = start(&config).await;
    let reply = request(
        server.http_port,
        "GET",
        "/.well-known/acme-challenge/token123",
        "localhost",
        &[],
        None,
    )
    .await;
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(reply.text(), "token123.key-authorization");
}

/// Minimal HTTP upstream that echoes the value of a single request header.
async fn spawn_header_echo_upstream(name: &'static str) -> u16 {
    let listener = TcpListener::bind(("127.0.0.1", 0))
        .await
        .expect("upstream bind");
    let port = listener.local_addr().expect("addr").port();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let service = service_fn(move |req: Request<Incoming>| async move {
                    let value = req
                        .headers()
                        .get(name)
                        .and_then(|value| value.to_str().ok())
                        .unwrap_or("<none>")
                        .to_string();
                    Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(value))))
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    });
    port
}

fn proxy_config(http: u16, certs: &Path, upstream: u16, global_extra: &str) -> String {
    format!(
        "{{\n http_port {http}\n https_port {}\n admin_port {}\n auto_https off\n cert_dir {}\n{global_extra}}}\nlocalhost {{\n tls off\n handle /api/* {{\n  reverse_proxy 127.0.0.1:{upstream}\n }}\n}}\n",
        free_port(),
        free_port(),
        certs.display()
    )
}

#[tokio::test]
async fn ignores_forwarded_for_from_untrusted_peers() {
    let upstream = spawn_header_echo_upstream("x-forwarded-for").await;
    let dir = tempfile::tempdir().expect("tempdir");
    let http = free_port();
    let server = start(&proxy_config(http, &dir.path().join("certs"), upstream, "")).await;

    let reply = request(
        server.http_port,
        "GET",
        "/api/echo",
        "localhost",
        &[("x-forwarded-for", "1.2.3.4")],
        None,
    )
    .await;
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(
        reply.text(),
        "127.0.0.1",
        "a client must not be able to choose its own address"
    );
}

#[tokio::test]
async fn appends_forwarded_for_from_trusted_proxies() {
    let upstream = spawn_header_echo_upstream("x-forwarded-for").await;
    let dir = tempfile::tempdir().expect("tempdir");
    let http = free_port();
    let config = proxy_config(
        http,
        &dir.path().join("certs"),
        upstream,
        " trusted_proxies 127.0.0.0/8\n",
    );
    let server = start(&config).await;

    let reply = request(
        server.http_port,
        "GET",
        "/api/echo",
        "localhost",
        &[("x-forwarded-for", "1.2.3.4")],
        None,
    )
    .await;
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(reply.text(), "1.2.3.4, 127.0.0.1");
}

#[tokio::test]
async fn stamps_request_id_and_server_header() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path().join("www");
    std::fs::create_dir_all(&root).expect("www");
    std::fs::write(root.join("hello.txt"), "hello-static").expect("hello");
    let http = free_port();
    let config = base_config(
        http,
        free_port(),
        free_port(),
        &dir.path().join("certs"),
        1_000_000,
        &static_site(&root, ""),
    );
    let server = start(&config).await;

    let reply = request(
        server.http_port,
        "GET",
        "/hello.txt",
        "localhost",
        &[],
        None,
    )
    .await;
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(reply.header("server"), Some("gungnir"));
    let generated = reply.header("x-request-id").expect("request id");
    assert!(!generated.is_empty() && generated.len() <= 64);

    let reply = request(
        server.http_port,
        "GET",
        "/hello.txt",
        "localhost",
        &[("x-request-id", "trace-42")],
        None,
    )
    .await;
    assert_eq!(reply.header("x-request-id"), Some("trace-42"));
}

#[tokio::test]
async fn streams_large_files_with_content_length() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path().join("www");
    std::fs::create_dir_all(&root).expect("www");
    let payload = vec![b'a'; 9 * 1024 * 1024];
    std::fs::write(root.join("big.bin"), &payload).expect("big file");

    let http = free_port();
    let config = base_config(
        http,
        free_port(),
        free_port(),
        &dir.path().join("certs"),
        1_000_000,
        &static_site(&root, ""),
    );
    let server = start(&config).await;

    let reply = request(server.http_port, "GET", "/big.bin", "localhost", &[], None).await;
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(reply.header("content-length"), Some("9437184"));
    assert_eq!(reply.body.len(), payload.len());
    assert!(reply.body.iter().all(|byte| *byte == b'a'));

    // HEAD reports the size without streaming the file.
    let head = request(server.http_port, "HEAD", "/big.bin", "localhost", &[], None).await;
    assert_eq!(head.status, StatusCode::OK);
    assert_eq!(head.header("content-length"), Some("9437184"));
    assert!(head.body.is_empty());
}

#[tokio::test]
async fn serves_byte_ranges_with_if_range_and_416() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path().join("www");
    std::fs::create_dir_all(&root).expect("www");
    std::fs::write(root.join("hello.txt"), "0123456789").expect("hello");

    let http = free_port();
    let config = base_config(
        http,
        free_port(),
        free_port(),
        &dir.path().join("certs"),
        1_000_000,
        &static_site(&root, ""),
    );
    let server = start(&config).await;

    let full = request(
        server.http_port,
        "GET",
        "/hello.txt",
        "localhost",
        &[],
        None,
    )
    .await;
    assert_eq!(full.status, StatusCode::OK);
    assert_eq!(full.header("accept-ranges"), Some("bytes"));
    let etag = full.header("etag").expect("etag").to_string();

    // Prefix range.
    let prefix = request(
        server.http_port,
        "GET",
        "/hello.txt",
        "localhost",
        &[("range", "bytes=0-4")],
        None,
    )
    .await;
    assert_eq!(prefix.status, StatusCode::PARTIAL_CONTENT);
    assert_eq!(prefix.body.as_ref(), b"01234");
    assert_eq!(prefix.header("content-length"), Some("5"));
    assert_eq!(prefix.header("content-range"), Some("bytes 0-4/10"));

    // Open-ended range.
    let tail = request(
        server.http_port,
        "GET",
        "/hello.txt",
        "localhost",
        &[("range", "bytes=5-")],
        None,
    )
    .await;
    assert_eq!(tail.status, StatusCode::PARTIAL_CONTENT);
    assert_eq!(tail.body.as_ref(), b"56789");
    assert_eq!(tail.header("content-range"), Some("bytes 5-9/10"));

    // Suffix range, clamped to the end of the representation.
    let suffix = request(
        server.http_port,
        "GET",
        "/hello.txt",
        "localhost",
        &[("range", "bytes=-3")],
        None,
    )
    .await;
    assert_eq!(suffix.status, StatusCode::PARTIAL_CONTENT);
    assert_eq!(suffix.body.as_ref(), b"789");
    assert_eq!(suffix.header("content-range"), Some("bytes 7-9/10"));

    // HEAD still advertises the exact partial length.
    let head = request(
        server.http_port,
        "HEAD",
        "/hello.txt",
        "localhost",
        &[("range", "bytes=2-5")],
        None,
    )
    .await;
    assert_eq!(head.status, StatusCode::PARTIAL_CONTENT);
    assert_eq!(head.header("content-length"), Some("4"));
    assert_eq!(head.header("content-range"), Some("bytes 2-5/10"));
    assert!(head.body.is_empty());

    // Range past the end is a 416 with the unsatisfied-range form.
    let unsatisfiable = request(
        server.http_port,
        "GET",
        "/hello.txt",
        "localhost",
        &[("range", "bytes=20-")],
        None,
    )
    .await;
    assert_eq!(unsatisfiable.status, StatusCode::RANGE_NOT_SATISFIABLE);
    assert_eq!(unsatisfiable.header("content-range"), Some("bytes */10"));

    // Malformed or multi-range requests fall back to the full file.
    for raw in ["bytes=abc", "bytes=0-1,4-5", "items=0-1"] {
        let reply = request(
            server.http_port,
            "GET",
            "/hello.txt",
            "localhost",
            &[("range", raw)],
            None,
        )
        .await;
        assert_eq!(reply.status, StatusCode::OK, "range {raw}");
        assert_eq!(reply.text(), "0123456789", "range {raw}");
    }

    // A matching If-Range validator keeps the range...
    let matching = request(
        server.http_port,
        "GET",
        "/hello.txt",
        "localhost",
        &[("range", "bytes=0-2"), ("if-range", &etag)],
        None,
    )
    .await;
    assert_eq!(matching.status, StatusCode::PARTIAL_CONTENT);
    assert_eq!(matching.body.as_ref(), b"012");

    // ...while a stale one reverts to the complete representation.
    let stale = request(
        server.http_port,
        "GET",
        "/hello.txt",
        "localhost",
        &[("range", "bytes=0-2"), ("if-range", "W/\"1-1\"")],
        None,
    )
    .await;
    assert_eq!(stale.status, StatusCode::OK);
    assert_eq!(stale.text(), "0123456789");
}

#[tokio::test]
async fn serves_byte_ranges_on_streamed_files() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path().join("www");
    std::fs::create_dir_all(&root).expect("www");
    let payload: Vec<u8> = (0..9 * 1024 * 1024)
        .map(|index| (index % 251) as u8)
        .collect();
    std::fs::write(root.join("big.bin"), &payload).expect("big file");

    let http = free_port();
    let config = base_config(
        http,
        free_port(),
        free_port(),
        &dir.path().join("certs"),
        1_000_000,
        &static_site(&root, ""),
    );
    let server = start(&config).await;

    let start_at = 8 * 1024 * 1024 + 512;
    let end_at = start_at + 4096 - 1;
    let header = format!("bytes={start_at}-{end_at}");
    let reply = request(
        server.http_port,
        "GET",
        "/big.bin",
        "localhost",
        &[("range", &header)],
        None,
    )
    .await;
    assert_eq!(reply.status, StatusCode::PARTIAL_CONTENT);
    assert_eq!(
        reply.header("content-range"),
        Some(format!("bytes {start_at}-{end_at}/{}", payload.len()).as_str())
    );
    assert_eq!(reply.header("content-length"), Some("4096"));
    assert_eq!(reply.body.as_ref(), &payload[start_at..=end_at]);

    // A suffix range on the streamed path lands on the last bytes only.
    let suffix = request(
        server.http_port,
        "GET",
        "/big.bin",
        "localhost",
        &[("range", "bytes=-1024")],
        None,
    )
    .await;
    assert_eq!(suffix.status, StatusCode::PARTIAL_CONTENT);
    assert_eq!(suffix.body.as_ref(), &payload[payload.len() - 1024..]);

    let unsatisfiable = request(
        server.http_port,
        "GET",
        "/big.bin",
        "localhost",
        &[("range", "bytes=999999999-")],
        None,
    )
    .await;
    assert_eq!(unsatisfiable.status, StatusCode::RANGE_NOT_SATISFIABLE);
    assert_eq!(
        unsatisfiable.header("content-range"),
        Some(format!("bytes */{}", payload.len()).as_str())
    );
}

#[tokio::test]
async fn proxies_https_upstreams() {
    let upstream = spawn_https_upstream("secure").await;
    let dir = tempfile::tempdir().expect("tempdir");
    let http = free_port();
    let config = base_config(
        http,
        free_port(),
        free_port(),
        &dir.path().join("certs"),
        1_000_000,
        &format!(
            "localhost {{\n tls off\n handle /api/* {{\n  reverse_proxy https://127.0.0.1:{upstream} {{\n   tls_verify off\n  }}\n }}\n}}\n"
        ),
    );
    let server = start(&config).await;

    let reply = request(
        server.http_port,
        "GET",
        "/api/hello",
        "localhost",
        &[],
        None,
    )
    .await;
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(reply.header("x-upstream"), Some("secure"));
    assert_eq!(reply.text(), "secure:/api/hello");
}

async fn spawn_https_upstream(label: &'static str) -> u16 {
    use rcgen::generate_simple_self_signed;
    use rustls::pki_types::PrivatePkcs8KeyDer;
    use tokio_rustls::TlsAcceptor;

    let cert = generate_simple_self_signed(vec!["localhost".to_string()]).expect("cert");
    let cert_der = cert.cert.der().clone();
    let key_der = cert.key_pair.serialize_der();
    let server_config = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], PrivatePkcs8KeyDer::from(key_der).into())
        .expect("server config");
    let acceptor = TlsAcceptor::from(Arc::new(server_config));

    let listener = TcpListener::bind(("127.0.0.1", 0))
        .await
        .expect("upstream bind");
    let port = listener.local_addr().expect("addr").port();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(stream).await else {
                    return;
                };
                let service = service_fn(move |req: Request<Incoming>| async move {
                    let path = req.uri().path().to_string();
                    let body = format!("{label}:{path}");
                    let mut response = Response::new(Full::new(Bytes::from(body)));
                    response
                        .headers_mut()
                        .insert("x-upstream", HeaderValue::from_static(label));
                    Ok::<_, Infallible>(response)
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(tls), service)
                    .await;
            });
        }
    });
    port
}

#[tokio::test]
async fn proxies_unix_socket_upstreams() {
    let dir = tempfile::tempdir().expect("tempdir");
    let socket = dir.path().join("upstream.sock");
    let _upstream = spawn_unix_upstream(&socket, "unixy").await;

    let http = free_port();
    let config = base_config(
        http,
        free_port(),
        free_port(),
        &dir.path().join("certs"),
        1_000_000,
        &format!(
            "localhost {{\n tls off\n handle /api/* {{\n  reverse_proxy unix:{}\n }}\n}}\n",
            socket.display()
        ),
    );
    let server = start(&config).await;

    let reply = request(
        server.http_port,
        "GET",
        "/api/hello",
        "localhost",
        &[],
        None,
    )
    .await;
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(reply.header("x-upstream"), Some("unixy"));
    assert_eq!(reply.text(), "unixy:/api/hello");
}

async fn spawn_unix_upstream(socket: &std::path::Path, label: &'static str) -> () {
    use tokio::net::UnixListener;
    let _ = std::fs::remove_file(socket);
    let listener = UnixListener::bind(socket).expect("unix bind");
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let service = service_fn(move |req: Request<Incoming>| async move {
                    let path = req.uri().path().to_string();
                    let body = format!("{label}:{path}");
                    let mut response = Response::new(Full::new(Bytes::from(body)));
                    response
                        .headers_mut()
                        .insert("x-upstream", HeaderValue::from_static(label));
                    Ok::<_, Infallible>(response)
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    });
}

#[tokio::test]
async fn healthz_and_readyz_report_draining_state() {
    let dir = tempfile::tempdir().expect("tempdir");
    let http = free_port();
    let config = format!(
        "{{\n http_port {http}\n https_port {}\n admin_port {}\n auto_https off\n cert_dir {}\n}}\nlocalhost {{\n tls off\n root {}\n file_server\n}}\n",
        free_port(),
        free_port(),
        dir.path().join("certs").display(),
        dir.path().display()
    );
    let server = start(&config).await;

    let health = request(server.http_port, "GET", "/healthz", "localhost", &[], None).await;
    assert_eq!(health.status, StatusCode::OK);
    assert_eq!(health.body, Bytes::from("ok\n"));

    let ready = request(server.http_port, "GET", "/readyz", "localhost", &[], None).await;
    assert_eq!(ready.status, StatusCode::OK);
    assert_eq!(ready.body, Bytes::from("ready\n"));

    server.state.draining.store(true, Ordering::Relaxed);
    let draining = request(server.http_port, "GET", "/readyz", "localhost", &[], None).await;
    assert_eq!(draining.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(draining.body, Bytes::from("not ready\n"));
}
