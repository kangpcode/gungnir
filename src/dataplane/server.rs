//! Listeners: plain HTTP (ACME + redirects), HTTPS with SNI, and the local
//! admin metrics endpoint. All connections are drained gracefully.

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use http::header::{self, HeaderValue};
use http::{Request, Response};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto::Builder as ConnectionBuilder;
use hyper_util::server::graceful::GracefulShutdown;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio_rustls::TlsAcceptor;

use crate::config::Config;
use crate::dataplane::app::{AppState, Scheme};
use crate::dataplane::http3::Http3Server;
use crate::dataplane::{body_full, text_response, ResponseBody};

/// How long a graceful shutdown waits for in-flight requests.
const DRAIN_TIMEOUT: Duration = Duration::from_secs(15);

/// HTTP/2 tuning: enough concurrency for a busy edge without letting a single
/// connection consume unbounded memory.
const H2_MAX_CONCURRENT_STREAMS: u32 = 512;
const H2_STREAM_WINDOW: u32 = 1024 * 1024;
const H2_CONNECTION_WINDOW: u32 = 4 * 1024 * 1024;
const H2_MAX_HEADER_LIST: u32 = 64 * 1024;

/// A configured server instance.
#[derive(Clone)]
pub struct Server {
    state: Arc<AppState>,
    tls: TlsAcceptor,
    http_port: u16,
    https_port: u16,
    admin_port: Option<u16>,
    http3: bool,
    alt_svc: Option<HeaderValue>,
}

impl Server {
    pub fn new(state: Arc<AppState>, config: &Config) -> Arc<Self> {
        let alt_svc = config.global.http3.then(|| {
            HeaderValue::from_str(&format!("h3=\":{}\"; ma=86400", config.global.https_port)).ok()
        });
        Arc::new(Self {
            tls: TlsAcceptor::from(state.tls.server_config()),
            state,
            http_port: config.global.http_port,
            https_port: config.global.https_port,
            admin_port: config.global.admin_port,
            http3: config.global.http3,
            alt_svc: alt_svc.flatten(),
        })
    }
}

/// Binds every listener, serves until `shutdown` fires, then waits for all
/// in-flight connections to finish.
pub async fn run_with_drain(server: Arc<Server>, shutdown: watch::Receiver<bool>) -> Result<()> {
    let Server {
        state,
        tls,
        http_port,
        https_port,
        admin_port,
        http3,
        alt_svc,
    } = Arc::unwrap_or_clone(server);

    let http_listener = TcpListener::bind(SocketAddr::from(([0, 0, 0, 0], http_port)))
        .await
        .with_context(|| format!("binding HTTP port {http_port}"))?;
    tracing::info!(port = http_port, "HTTP listener ready");

    let https_listener = if https_port != 0 && https_port != http_port {
        Some(
            TcpListener::bind(SocketAddr::from(([0, 0, 0, 0], https_port)))
                .await
                .with_context(|| format!("binding HTTPS port {https_port}"))?,
        )
    } else {
        None
    };
    if https_listener.is_some() {
        tracing::info!(
            port = https_port,
            "HTTPS listener ready (TLS 1.2+, ALPN h2/http1.1)"
        );
    }

    let admin_listener = match admin_port {
        Some(port) => match TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], port))).await {
            Ok(listener) => {
                tracing::info!(port, "metrics listener ready at /metrics");
                Some(listener)
            }
            Err(err) => {
                tracing::warn!(port, error = %err, "admin port unavailable");
                None
            }
        },
        None => None,
    };

    let graceful = GracefulShutdown::new();
    let mut http_shutdown = shutdown.clone();
    let http_future = accept_http(
        http_listener,
        Arc::clone(&state),
        &graceful,
        &mut http_shutdown,
    );

    let mut https_shutdown = shutdown.clone();
    let https_future = async {
        if let Some(listener) = https_listener {
            accept_https(
                listener,
                Arc::clone(&state),
                tls,
                alt_svc.clone(),
                &graceful,
                &mut https_shutdown,
            )
            .await;
        }
    };

    let mut admin_shutdown = shutdown.clone();
    let admin_future = async {
        if let Some(listener) = admin_listener {
            accept_admin(listener, Arc::clone(&state), &graceful, &mut admin_shutdown).await;
        }
    };

    // HTTP/3 runs on the same numeric port as HTTPS, over UDP.
    let quic = if https_port != 0 && https_port != http_port && http3 {
        match Http3Server::bind(Arc::clone(&state), https_port).await {
            Ok(server) => {
                tracing::info!(
                    port = https_port,
                    "HTTP/3 listener ready (QUIC, ALPN h3, Alt-Svc advertised)"
                );
                Some(server)
            }
            Err(err) => {
                tracing::warn!(error = %err, "HTTP/3 listener unavailable; HTTPS keeps serving");
                None
            }
        }
    } else {
        None
    };

    let quic_shutdown = shutdown.clone();
    let quic_future = async {
        if let Some(server) = quic {
            server.run(quic_shutdown).await;
        }
    };

    tokio::join!(http_future, https_future, admin_future, quic_future);

    tracing::info!("listeners stopped, draining active connections");
    // Bounded drain: a WebSocket or a half-open request must not keep the
    // process alive indefinitely.
    let drained = tokio::time::timeout(DRAIN_TIMEOUT, graceful.shutdown()).await;
    if drained.is_err() {
        tracing::warn!(
            timeout_secs = DRAIN_TIMEOUT.as_secs(),
            "drain timed out, closing remaining connections"
        );
    }
    Ok(())
}

async fn accept_http(
    listener: TcpListener,
    state: Arc<AppState>,
    graceful: &GracefulShutdown,
    shutdown: &mut watch::Receiver<bool>,
) {
    loop {
        tokio::select! {
            _ = shutdown.changed() => return,
            accepted = listener.accept() => {
                let Ok((stream, remote)) = accepted else {
                    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                    continue;
                };
                let _ = stream.set_nodelay(true);
                let state = Arc::clone(&state);
                let watcher = graceful.watcher();
                state.metrics.connection_opened();
                tokio::spawn(async move {
                    serve_connection(
                        stream,
                        Arc::clone(&state),
                        Scheme::Http,
                        remote,
                        None,
                        watcher,
                    )
                    .await;
                    state.metrics.connection_closed();
                });
            }
        }
    }
}

async fn accept_https(
    listener: TcpListener,
    state: Arc<AppState>,
    tls: TlsAcceptor,
    alt_svc: Option<HeaderValue>,
    graceful: &GracefulShutdown,
    shutdown: &mut watch::Receiver<bool>,
) {
    loop {
        tokio::select! {
            _ = shutdown.changed() => return,
            accepted = listener.accept() => {
                let Ok((stream, remote)) = accepted else {
                    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                    continue;
                };
                let _ = stream.set_nodelay(true);
                                    let state = Arc::clone(&state);
                    let tls = tls.clone();
                    let alt_svc = alt_svc.clone();
                    let watcher = graceful.watcher();
                    tokio::spawn(async move {
                        state.metrics.connection_opened();
                        match tls.accept(stream).await {
                            Ok(tls_stream) => {
                                state.metrics.record_tls_handshake();
                                serve_connection(
                                    tls_stream,
                                    Arc::clone(&state),
                                    Scheme::Https,
                                    remote,
                                    alt_svc,
                                    watcher,
                                )
                                .await;
                            }
                        Err(err) => {
                            tracing::debug!(error = %err, "TLS handshake failed");
                        }
                    }
                    state.metrics.connection_closed();
                });
            }
        }
    }
}

async fn serve_connection<IO>(
    io: IO,
    state: Arc<AppState>,
    scheme: Scheme,
    remote: SocketAddr,
    alt_svc: Option<HeaderValue>,
    watcher: hyper_util::server::graceful::Watcher,
) where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let service = service_fn(move |req: Request<Incoming>| {
        let state = Arc::clone(&state);
        let alt_svc = alt_svc.clone();
        async move {
            let mut response = state.handle(req, scheme, remote).await;
            // Only HTTPS/1.1 and HTTPS/2 connections receive the h3 hint.
            if let Some(alt_svc) = &alt_svc {
                response
                    .headers_mut()
                    .insert(header::HeaderName::from_static("alt-svc"), alt_svc.clone());
            }
            Ok::<Response<ResponseBody>, Infallible>(response)
        }
    });
    let mut builder = ConnectionBuilder::new(TokioExecutor::new());
    // Slowloris defence: a client must finish sending request headers within
    // 15 seconds, and HTTP/2 keep-alive pings detect dead peers.
    builder
        .http1()
        .header_read_timeout(Duration::from_secs(15))
        .timer(TokioTimer::new());
    builder
        .http2()
        .timer(TokioTimer::new())
        .keep_alive_interval(Some(Duration::from_secs(30)))
        .keep_alive_timeout(Duration::from_secs(20))
        .max_concurrent_streams(H2_MAX_CONCURRENT_STREAMS)
        .initial_stream_window_size(H2_STREAM_WINDOW)
        .initial_connection_window_size(H2_CONNECTION_WINDOW)
        .adaptive_window(true)
        .max_header_list_size(H2_MAX_HEADER_LIST);
    let connection = builder.serve_connection_with_upgrades(TokioIo::new(io), service);
    if let Err(err) = watcher.watch(connection).await {
        tracing::debug!(error = %err, "connection closed with error");
    }
}

async fn accept_admin(
    listener: TcpListener,
    state: Arc<AppState>,
    graceful: &GracefulShutdown,
    shutdown: &mut watch::Receiver<bool>,
) {
    loop {
        tokio::select! {
            _ = shutdown.changed() => return,
            accepted = listener.accept() => {
                let Ok((stream, _remote)) = accepted else {
                    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                    continue;
                };
                let state = Arc::clone(&state);
                let watcher = graceful.watcher();
                tokio::spawn(async move {
                    let service = service_fn(move |req: Request<Incoming>| {
                        let state = Arc::clone(&state);
                        async move {
                            Ok::<Response<ResponseBody>, Infallible>(admin_response(&state, &req))
                        }
                    });
                    let mut builder = ConnectionBuilder::new(TokioExecutor::new());
                    builder
                        .http1()
                        .header_read_timeout(Duration::from_secs(15))
                        .timer(TokioTimer::new());
                    let connection = builder.serve_connection(TokioIo::new(stream), service);
                    let _ = watcher.watch(connection).await;
                });
            }
        }
    }
}

fn admin_response(state: &AppState, req: &Request<Incoming>) -> Response<ResponseBody> {
    match req.uri().path() {
        "/healthz" => return text_response(http::StatusCode::OK, "ok"),
        "/readyz" => {
            if state.draining.load(std::sync::atomic::Ordering::Relaxed) {
                return text_response(http::StatusCode::SERVICE_UNAVAILABLE, "not ready");
            }
            return text_response(http::StatusCode::OK, "ready");
        }
        "/metrics" | "/" => {}
        _ => return text_response(http::StatusCode::NOT_FOUND, "not found"),
    }
    let router = state.router.load();
    let body = state.metrics.render(&router);
    let mut response = Response::new(body_full(body));
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"),
    );
    response
}
