//! HTTP/3 integration test: a real QUIC/h3 client against the server, plus a
//! check that the existing TLS (HTTP/1.1) listener still works and advertises
//! the HTTP/3 endpoint through `Alt-Svc`.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Buf;
use http::{Request, StatusCode};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::watch;

use gungnir::config::{parse, validate};
use gungnir::dataplane::app::AppState;
use gungnir::dataplane::server::{run_with_drain, Server};

fn free_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("ephemeral port");
    listener.local_addr().expect("addr").port()
}

async fn wait_for_port(port: u16) {
    for _ in 0..300 {
        if TcpStream::connect(("127.0.0.1", port)).await.is_ok() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("port {port} never opened");
}

struct TestServer {
    http_port: u16,
    https_port: u16,
    shutdown: watch::Sender<bool>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for TestServer {
    fn drop(&mut self) {
        let _ = self.shutdown.send(true);
        self.task.abort();
    }
}

async fn start(
    http_port: u16,
    https_port: u16,
    cert_dir: &std::path::Path,
    root: &std::path::Path,
    http3: bool,
) -> TestServer {
    let source = format!(
        "{{\n http_port {http_port}\n https_port {https_port}\n admin_port {}\n auto_https off\n http3 {}\n cert_dir {}\n}}\nlocalhost {{\n tls internal\n root {}\n try_files {{path}}\n file_server\n}}\n",
        free_port(),
        if http3 { "on" } else { "off" },
        cert_dir.display(),
        root.display()
    );
    let config = parse(&source).expect("config parses");
    validate(&config).expect("config validates");
    let state = AppState::build(&config).expect("state builds");
    let server = Server::new(Arc::clone(&state), &config);
    let (shutdown, receiver) = watch::channel(false);
    let task = tokio::spawn(async move {
        let _ = run_with_drain(server, receiver).await;
    });
    wait_for_port(http_port).await;
    wait_for_port(https_port).await;
    TestServer {
        http_port,
        https_port,
        shutdown,
        task,
    }
}

#[derive(Debug)]
struct NoVerify(Arc<rustls::crypto::CryptoProvider>);

impl ServerCertVerifier for NoVerify {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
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
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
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

fn quic_client_config() -> quinn::ClientConfig {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut tls = rustls::ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .expect("tls versions")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoVerify(provider)))
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls).expect("quic tls");
    quinn::ClientConfig::new(Arc::new(crypto))
}

async fn h3_get(port: u16, path: &str) -> (StatusCode, Vec<u8>) {
    let mut endpoint = quinn::Endpoint::client(SocketAddr::from(([127, 0, 0, 1], 0)))
        .expect("quic client endpoint");
    endpoint.set_default_client_config(quic_client_config());
    let connection = endpoint
        .connect(SocketAddr::from(([127, 0, 0, 1], port)), "localhost")
        .expect("connect start")
        .await
        .expect("quic handshake");

    let (mut driver, mut send_request) = h3::client::new(h3_quinn::Connection::new(connection))
        .await
        .expect("h3 client");
    let driver_task = tokio::spawn(async move {
        std::future::poll_fn(|cx| driver.poll_close(cx)).await;
    });

    let request = Request::builder()
        .method("GET")
        .uri(format!("https://localhost{path}"))
        .header("host", "localhost")
        .body(())
        .expect("request");
    let mut stream = send_request
        .send_request(request)
        .await
        .expect("send h3 request");
    stream.finish().await.expect("finish request");

    let response = stream.recv_response().await.expect("h3 response");
    let status = response.status();
    let mut body = Vec::new();
    while let Some(mut chunk) = stream.recv_data().await.expect("h3 data") {
        let remaining = chunk.remaining();
        body.extend_from_slice(&chunk.copy_to_bytes(remaining));
    }

    drop(send_request);
    let _ = tokio::time::timeout(Duration::from_secs(2), driver_task).await;
    endpoint.close(0u32.into(), b"done");
    (status, body)
}

/// Sends a raw HTTP/1.1 request over TLS and returns the full response text.
async fn https11_get(port: u16, path: &str) -> String {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut config = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .expect("tls versions")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoVerify(provider)))
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let tcp = TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("tls connect");
    let name = ServerName::try_from("localhost".to_string()).expect("server name");
    let mut stream = connector.connect(name, tcp).await.expect("tls handshake");
    let request = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    stream
        .write_all(request.as_bytes())
        .await
        .expect("write request");
    let mut response = Vec::new();
    stream
        .read_to_end(&mut response)
        .await
        .expect("read response");
    String::from_utf8_lossy(&response).to_string()
}

#[tokio::test]
async fn serves_http3_and_advertises_it_with_alt_svc() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path().join("www");
    std::fs::create_dir_all(&root).expect("root");
    std::fs::write(root.join("hello.txt"), "hello-http3").expect("file");
    let http = free_port();
    let https = loop {
        let candidate = free_port();
        if candidate != http {
            break candidate;
        }
    };
    let server = start(http, https, &dir.path().join("certs"), &root, true).await;

    let (status, body) = h3_get(server.https_port, "/hello.txt").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, b"hello-http3");

    // A missing file still goes through the same routing/caching pipeline.
    let (missing_status, _) = h3_get(server.https_port, "/nope.txt").await;
    assert_eq!(missing_status, StatusCode::NOT_FOUND);

    // HTTP/1.1 over TLS must keep working and point clients at h3.
    let response = https11_get(server.https_port, "/hello.txt").await;
    let (head, body) = response.split_once("\r\n\r\n").expect("http head");
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    assert_eq!(body, "hello-http3");
    let alt_svc = head
        .lines()
        .find_map(|line| {
            line.strip_prefix("alt-svc:")
                .or_else(|| line.strip_prefix("Alt-Svc:"))
        })
        .map(str::trim)
        .expect("Alt-Svc header");
    assert_eq!(alt_svc, format!("h3=\":{}\"; ma=86400", server.https_port));
    assert!(server.http_port != 0);
}

#[tokio::test]
async fn http3_off_keeps_https_working_without_alt_svc() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path().join("www");
    std::fs::create_dir_all(&root).expect("root");
    std::fs::write(root.join("hello.txt"), "hello-http1").expect("file");
    let http = free_port();
    let https = loop {
        let candidate = free_port();
        if candidate != http {
            break candidate;
        }
    };
    let server = start(http, https, &dir.path().join("certs"), &root, false).await;

    let response = https11_get(server.https_port, "/hello.txt").await;
    let (head, body) = response.split_once("\r\n\r\n").expect("http head");
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    assert_eq!(body, "hello-http1");
    assert!(
        !head.to_ascii_lowercase().contains("alt-svc"),
        "http3 off must not advertise h3: {head}"
    );
}
