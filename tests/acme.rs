//! End-to-end ACME tests against a local mock RFC 8555 server.
//!
//! The mock CA serves a directory, issues nonces, creates an order and an
//! HTTP-01 challenge, fetches the challenge from the real Gungnir HTTP
//! listener, signs the CSR produced by `instant-acme` with a throwaway CA and
//! returns the chain. That exercises the whole issuance path: account
//! creation, order, challenge staging, order polling, finalize, download and
//! the on-disk cache.

use std::convert::Infallible;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use bytes::Bytes;
use http::{header, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use rcgen::{
    BasicConstraints, CertificateParams, CertificateSigningRequestParams, DnType, IsCa, KeyPair,
};
use rustls_pki_types::CertificateSigningRequestDer;
use serde::Deserialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

use gungnir::config::{parse, validate};
use gungnir::dataplane::app::AppState;
use gungnir::dataplane::server::{run_with_drain, Server};

const HOST: &str = "acme.test";
const TOKEN: &str = "test-token-123";

struct MockCa {
    host: String,
    http_port: u16,
    validity_days: i64,
    orders: AtomicUsize,
    nonce: AtomicUsize,
    validated: AtomicBool,
    finalized: AtomicBool,
    key_authorization: Mutex<Option<String>>,
    chain: Mutex<String>,
    ca_cert: rcgen::Certificate,
    ca_key: KeyPair,
}

impl MockCa {
    fn next_nonce(&self) -> String {
        format!("nonce-{}", self.nonce.fetch_add(1, Ordering::SeqCst))
    }
}

fn json(
    ca: &MockCa,
    status: StatusCode,
    body: String,
    extra: &[(&str, String)],
) -> Response<Full<Bytes>> {
    let mut response = Response::new(Full::new(Bytes::from(body)));
    *response.status_mut() = status;
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        header::HeaderValue::from_static("application/json"),
    );
    response.headers_mut().insert(
        header::HeaderName::from_static("replay-nonce"),
        header::HeaderValue::from_str(&ca.next_nonce()).expect("nonce header"),
    );
    for (name, value) in extra {
        if let (Ok(name), Ok(value)) = (
            header::HeaderName::from_bytes(name.as_bytes()),
            header::HeaderValue::from_str(value),
        ) {
            response.headers_mut().insert(name, value);
        }
    }
    response
}

/// Fetches the challenge the way an ACME CA would: plain HTTP on port 80
/// equivalent, resolving the identifier through the `Host` header.
async fn fetch_challenge(port: u16, host: &str, token: &str) -> String {
    let Ok(mut stream) = TcpStream::connect(("127.0.0.1", port)).await else {
        return String::new();
    };
    let request = format!(
        "GET /.well-known/acme-challenge/{token} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"
    );
    if stream.write_all(request.as_bytes()).await.is_err() {
        return String::new();
    }
    let mut raw = Vec::new();
    if stream.read_to_end(&mut raw).await.is_err() {
        return String::new();
    }
    let text = String::from_utf8_lossy(&raw);
    text.split_once("\r\n\r\n")
        .map(|(_, body)| body.to_string())
        .unwrap_or_default()
}

fn jws_payload(body: &[u8]) -> Option<Vec<u8>> {
    #[derive(Deserialize)]
    struct Jose {
        payload: String,
    }
    let jose: Jose = serde_json::from_slice(body).ok()?;
    URL_SAFE_NO_PAD.decode(jose.payload).ok()
}

fn sign_csr(ca: &MockCa, der: &[u8]) -> Option<String> {
    let csr = CertificateSigningRequestParams::from_der(&CertificateSigningRequestDer::from(
        der.to_vec(),
    ))
    .ok()?;
    let mut params = csr.params;
    params.not_before = rcgen::date_time_ymd(2024, 1, 1);
    params.not_after = if ca.validity_days >= 3650 {
        rcgen::date_time_ymd(2036, 1, 1)
    } else {
        // Fixed short validity: inside the 30-day renewal window.
        rcgen::date_time_ymd(2026, 12, 20)
    };
    let csr = CertificateSigningRequestParams {
        params,
        public_key: csr.public_key,
    };
    let leaf = csr.signed_by(&ca.ca_cert, &ca.ca_key).ok()?;
    let mut chain = leaf.pem();
    chain.push_str(&ca.ca_cert.pem());
    Some(chain)
}

async fn spawn_mock_ca(host: &str, http_port: u16, validity_days: i64) -> (String, Arc<MockCa>) {
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).expect("ca params");
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "Gungnir Test CA");
    ca_params.key_usages = vec![
        rcgen::KeyUsagePurpose::KeyCertSign,
        rcgen::KeyUsagePurpose::DigitalSignature,
    ];
    ca_params.not_before = rcgen::date_time_ymd(2024, 1, 1);
    ca_params.not_after = rcgen::date_time_ymd(2036, 1, 1);
    let ca_key = KeyPair::generate().expect("ca key");
    let ca_cert = ca_params.self_signed(&ca_key).expect("ca cert");

    let listener = TcpListener::bind(("127.0.0.1", 0)).await.expect("ca bind");
    let port = listener.local_addr().expect("ca addr").port();
    let base = format!("http://127.0.0.1:{port}");
    let ca = Arc::new(MockCa {
        host: host.to_string(),
        http_port,
        validity_days,
        orders: AtomicUsize::new(0),
        nonce: AtomicUsize::new(0),
        validated: AtomicBool::new(false),
        finalized: AtomicBool::new(false),
        key_authorization: Mutex::new(None),
        chain: Mutex::new(String::new()),
        ca_cert,
        ca_key,
    });

    let service_ca = Arc::clone(&ca);
    let service_base = base.clone();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            let ca = Arc::clone(&service_ca);
            let base = service_base.clone();
            tokio::spawn(async move {
                let service = service_fn(move |req: Request<Incoming>| {
                    let ca = Arc::clone(&ca);
                    let base = base.clone();
                    async move { Ok::<_, Infallible>(handle(ca, base, req).await) }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    });

    (format!("{base}/directory"), ca)
}

async fn handle(ca: Arc<MockCa>, base: String, req: Request<Incoming>) -> Response<Full<Bytes>> {
    let path = req.uri().path().to_string();
    let method = req.method().clone();

    if path == "/directory" {
        let body = serde_json::json!({
            "newNonce": format!("{base}/new-nonce"),
            "newAccount": format!("{base}/new-account"),
            "newOrder": format!("{base}/new-order"),
            "revokeCert": format!("{base}/revoke"),
            "keyChange": format!("{base}/key-change"),
            "meta": { "externalAccountRequired": false }
        });
        return json(
            &ca,
            StatusCode::OK,
            body.to_string(),
            &[("cache-control", "no-store".to_string())],
        );
    }

    if path == "/new-nonce" {
        let mut response = Response::new(Full::new(Bytes::new()));
        response.headers_mut().insert(
            header::HeaderName::from_static("replay-nonce"),
            header::HeaderValue::from_str(&ca.next_nonce()).expect("nonce"),
        );
        return response;
    }

    let body = match req.into_body().collect().await {
        Ok(collected) => collected.to_bytes(),
        Err(_) => {
            return json(
                &ca,
                StatusCode::BAD_REQUEST,
                "{\"type\":\"urn:ietf:params:acme:error:malformed\"}".into(),
                &[],
            )
        }
    };

    match (method.as_str(), path.as_str()) {
        ("POST", "/new-account") => json(
            &ca,
            StatusCode::CREATED,
            serde_json::json!({
                "status": "valid",
                "contact": [],
                "orders": format!("{base}/account/1/orders")
            })
            .to_string(),
            &[("location", format!("{base}/account/1"))],
        ),
        ("POST", "/new-order") => {
            ca.orders.fetch_add(1, Ordering::SeqCst);
            ca.validated.store(false, Ordering::SeqCst);
            ca.finalized.store(false, Ordering::SeqCst);
            json(
                &ca,
                StatusCode::CREATED,
                serde_json::json!({
                    "status": "pending",
                    "expires": "2036-01-01T00:00:00Z",
                    "identifiers": [{ "type": "dns", "value": ca.host }],
                    "authorizations": [format!("{base}/authz/1")],
                    "finalize": format!("{base}/finalize/1")
                })
                .to_string(),
                &[("location", format!("{base}/order/1"))],
            )
        }
        ("POST", "/authz/1") => json(
            &ca,
            StatusCode::OK,
            serde_json::json!({
                "status": if ca.validated.load(Ordering::SeqCst) { "valid" } else { "pending" },
                "identifier": { "type": "dns", "value": ca.host },
                "challenges": [{
                    "type": "http-01",
                    "url": format!("{base}/challenge/1"),
                    "token": TOKEN,
                    "status": if ca.validated.load(Ordering::SeqCst) { "valid" } else { "pending" }
                }],
                "wildcard": false
            })
            .to_string(),
            &[],
        ),
        ("POST", "/challenge/1") => {
            let served = fetch_challenge(ca.http_port, &ca.host, TOKEN).await;
            let expected_prefix = format!("{TOKEN}.");
            let valid =
                served.starts_with(&expected_prefix) && served.len() > expected_prefix.len();
            *ca.key_authorization.lock().expect("lock") = Some(served);
            ca.validated.store(valid, Ordering::SeqCst);
            json(
                &ca,
                StatusCode::OK,
                serde_json::json!({
                    "type": "http-01",
                    "url": format!("{base}/challenge/1"),
                    "token": TOKEN,
                    "status": if valid { "valid" } else { "invalid" }
                })
                .to_string(),
                &[],
            )
        }
        ("POST", "/order/1") => {
            let (status, certificate) = if ca.finalized.load(Ordering::SeqCst) {
                ("valid", Some(format!("{base}/cert/1")))
            } else if ca.validated.load(Ordering::SeqCst) {
                ("ready", None)
            } else {
                ("pending", None)
            };
            let mut body = serde_json::json!({
                "status": status,
                "expires": "2036-01-01T00:00:00Z",
                "identifiers": [{ "type": "dns", "value": ca.host }],
                "authorizations": [format!("{base}/authz/1")],
                "finalize": format!("{base}/finalize/1")
            });
            if let Some(url) = certificate {
                body["certificate"] = serde_json::Value::String(url);
            }
            json(&ca, StatusCode::OK, body.to_string(), &[])
        }
        ("POST", "/finalize/1") => {
            #[derive(Deserialize)]
            struct FinalizeRequest {
                csr: String,
            }
            let Some(payload) = jws_payload(&body) else {
                return json(
                    &ca,
                    StatusCode::BAD_REQUEST,
                    "{\"type\":\"urn:ietf:params:acme:error:malformed\"}".into(),
                    &[],
                );
            };
            let Ok(request) = serde_json::from_slice::<FinalizeRequest>(&payload) else {
                return json(
                    &ca,
                    StatusCode::BAD_REQUEST,
                    "{\"type\":\"urn:ietf:params:acme:error:malformed\"}".into(),
                    &[],
                );
            };
            let Ok(csr_der) = URL_SAFE_NO_PAD.decode(&request.csr) else {
                return json(
                    &ca,
                    StatusCode::BAD_REQUEST,
                    "{\"type\":\"urn:ietf:params:acme:error:badCSR\"}".into(),
                    &[],
                );
            };
            let Some(chain) = sign_csr(&ca, &csr_der) else {
                return json(
                    &ca,
                    StatusCode::BAD_REQUEST,
                    "{\"type\":\"urn:ietf:params:acme:error:badCSR\"}".into(),
                    &[],
                );
            };
            *ca.chain.lock().expect("lock") = chain;
            ca.finalized.store(true, Ordering::SeqCst);
            json(
                &ca,
                StatusCode::OK,
                serde_json::json!({
                    "status": "valid",
                    "expires": "2036-01-01T00:00:00Z",
                    "identifiers": [{ "type": "dns", "value": ca.host }],
                    "authorizations": [format!("{base}/authz/1")],
                    "finalize": format!("{base}/finalize/1"),
                    "certificate": format!("{base}/cert/1")
                })
                .to_string(),
                &[],
            )
        }
        ("POST", "/cert/1") => {
            let chain = ca.chain.lock().expect("lock").clone();
            let mut response = Response::new(Full::new(Bytes::from(chain)));
            *response.status_mut() = StatusCode::OK;
            response.headers_mut().insert(
                header::CONTENT_TYPE,
                header::HeaderValue::from_static("application/pem-certificate-chain"),
            );
            response
        }
        _ => json(
            &ca,
            StatusCode::NOT_FOUND,
            "{\"type\":\"urn:ietf:params:acme:error:malformed\"}".into(),
            &[],
        ),
    }
}

fn free_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("ephemeral port");
    listener.local_addr().expect("addr").port()
}

async fn wait_for_port(port: u16) {
    for _ in 0..200 {
        if TcpStream::connect(("127.0.0.1", port)).await.is_ok() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("port {port} never opened");
}

struct Gungnir {
    state: Arc<AppState>,
    shutdown: watch::Sender<bool>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Gungnir {
    fn drop(&mut self) {
        let _ = self.shutdown.send(true);
        self.task.abort();
    }
}

async fn start_gungnir(config_source: &str) -> Gungnir {
    let config = parse(config_source).expect("config parses");
    validate(&config).expect("config validates");
    let http_port = config.global.http_port;
    let state = AppState::build(&config).expect("state builds");
    let server = Server::new(Arc::clone(&state), &config);
    let (shutdown, receiver) = watch::channel(false);
    let task = tokio::spawn(async move {
        let _ = run_with_drain(server, receiver).await;
    });
    wait_for_port(http_port).await;
    Gungnir {
        state,
        shutdown,
        task,
    }
}

fn config(http_port: u16, cert_dir: &std::path::Path, directory: &str) -> String {
    format!(
        "{{\n http_port {http_port}\n https_port {}\n admin_port {}\n auto_https off\n cert_dir {}\n acme_ca {directory}\n}}\n{HOST} {{\n tls acme\n root /tmp\n try_files {{path}}\n file_server\n}}\n",
        free_port(),
        free_port(),
        cert_dir.display()
    )
}

#[tokio::test]
async fn issues_http01_certificate_and_reuses_the_cache() {
    let dir = tempfile::tempdir().expect("tempdir");
    let certs = dir.path().join("certs");
    let http = free_port();
    let (directory, ca) = spawn_mock_ca(HOST, http, 3650).await;
    let server = start_gungnir(&config(http, &certs, &directory)).await;
    let acme = server.state.tls.acme().expect("acme enabled").clone();

    assert_eq!(
        acme.ensure(HOST).await.expect("issuance succeeds"),
        gungnir::controlplane::acme::Outcome::Issued
    );
    assert_eq!(ca.orders.load(Ordering::SeqCst), 1);

    let served = ca
        .key_authorization
        .lock()
        .expect("lock")
        .clone()
        .expect("challenge was fetched");
    assert!(
        served.starts_with(&format!("{TOKEN}.")),
        "unexpected key authorization: {served:?}"
    );
    let expected_chain = ca.chain.lock().expect("lock").clone();
    assert!(expected_chain.contains("BEGIN CERTIFICATE"));
    assert_eq!(
        std::fs::read_to_string(certs.join("acme").join(HOST).join("cert.pem"))
            .expect("cached certificate"),
        expected_chain
    );
    assert!(certs.join("acme").join(HOST).join("key.pem").is_file());
    assert!(certs.join("acme/account.json").is_file());
    assert!(
        !certs.join("acme-challenges").join(TOKEN).exists(),
        "challenge token must be removed after the order"
    );
    assert!(acme.is_fresh(HOST));

    server
        .state
        .tls
        .sync(&server.state.router.load())
        .expect("certificates install without error");

    assert_eq!(
        acme.ensure(HOST).await.expect("cache is reused"),
        gungnir::controlplane::acme::Outcome::Fresh
    );
    assert_eq!(ca.orders.load(Ordering::SeqCst), 1, "no second order");
}

#[tokio::test]
async fn renews_certificates_inside_the_thirty_day_window() {
    let dir = tempfile::tempdir().expect("tempdir");
    let certs = dir.path().join("certs");
    let http = free_port();
    // 90 days in the past relative to a 2036 "now"; the helper writes a
    // 2026-12-20 notAfter, which is inside the renewal window.
    let (directory, ca) = spawn_mock_ca(HOST, http, 20).await;
    let server = start_gungnir(&config(http, &certs, &directory)).await;
    let acme = server.state.tls.acme().expect("acme enabled").clone();

    assert_eq!(
        acme.ensure(HOST).await.expect("first issuance"),
        gungnir::controlplane::acme::Outcome::Issued
    );
    assert!(acme.expires_at(HOST).is_some());
    assert!(
        !acme.is_fresh(HOST),
        "a certificate expiring 2026-12-20 must be due for renewal"
    );
    assert_eq!(
        acme.ensure(HOST).await.expect("renewal issuance"),
        gungnir::controlplane::acme::Outcome::Issued
    );
    assert_eq!(ca.orders.load(Ordering::SeqCst), 2);
    assert!(!acme.is_fresh(HOST));
}
