//! HTTP/3 listener: QUIC transport (`quinn`) and the `h3` protocol state
//! machine. Requests are adapted to the same [`AppState::handle`] pipeline as
//! HTTP/1.1 and HTTP/2, so routing, TLS modes, caching and proxying behave
//! identically.
//!
//! Request bodies are buffered up to `body_limit` before dispatch, matching the
//! proxy's buffering model. WebSocket upgrades (RFC 9220 extended CONNECT) are
//! not supported over HTTP/3.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use bytes::{Buf, Bytes};
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use tokio::sync::watch;

use crate::dataplane::app::{AppState, Scheme};
use crate::dataplane::{text_response, ResponseBody};

/// Deadline for an HTTP/3 request body; a stalled stream must not hold the
/// connection's memory forever.
const BODY_READ_TIMEOUT: Duration = Duration::from_secs(30);

/// QUIC transport limits: generous enough for a busy edge, bounded so one
/// connection cannot exhaust memory or block the event loop.
fn transport_config() -> Result<quinn::TransportConfig> {
    let mut transport = quinn::TransportConfig::default();
    transport.max_idle_timeout(Some(
        quinn::IdleTimeout::try_from(Duration::from_secs(30)).context("idle timeout")?,
    ));
    transport.keep_alive_interval(Some(Duration::from_secs(15)));
    transport.max_concurrent_bidi_streams(quinn::VarInt::from_u32(256));
    transport.max_concurrent_uni_streams(quinn::VarInt::from_u32(64));
    transport.stream_receive_window(quinn::VarInt::from_u32(1024 * 1024));
    transport.receive_window(quinn::VarInt::from_u32(8 * 1024 * 1024));
    Ok(transport)
}

/// One HTTP/3 request/response stream pair as produced by `h3-quinn`.
type Stream = h3::server::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>;

/// A bound QUIC endpoint serving HTTP/3.
pub struct Http3Server {
    endpoint: quinn::Endpoint,
    state: Arc<AppState>,
}

impl Http3Server {
    /// Binds `0.0.0.0:port` over UDP and prepares the QUIC TLS configuration.
    pub async fn bind(state: Arc<AppState>, port: u16) -> Result<Self> {
        let tls = state.tls.quic_server_config()?;
        let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls)
            .context("building the QUIC TLS configuration")?;
        let mut server_config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
        server_config.transport_config(Arc::new(transport_config()?));
        let endpoint =
            quinn::Endpoint::server(server_config, SocketAddr::from(([0, 0, 0, 0], port)))
                .with_context(|| format!("binding the QUIC port {port}"))?;
        Ok(Self { endpoint, state })
    }

    /// Accepts QUIC connections until `shutdown` changes, then closes the
    /// endpoint and waits briefly for connections to go idle.
    pub async fn run(self, mut shutdown: watch::Receiver<bool>) {
        loop {
            tokio::select! {
                _ = shutdown.changed() => break,
                incoming = self.endpoint.accept() => {
                    let Some(incoming) = incoming else { break };
                    let state = Arc::clone(&self.state);
                    tokio::spawn(async move {
                        serve_connection(incoming, state).await;
                    });
                }
            }
        }
        self.endpoint.close(quinn::VarInt::from_u32(0), b"shutdown");
        let _ = tokio::time::timeout(Duration::from_secs(5), self.endpoint.wait_idle()).await;
    }
}

async fn serve_connection(incoming: quinn::Incoming, state: Arc<AppState>) {
    let connection = match incoming.await {
        Ok(connection) => connection,
        Err(err) => {
            tracing::debug!(error = %err, "QUIC handshake failed");
            return;
        }
    };
    let remote = connection.remote_address();
    state.metrics.connection_opened();
    state.metrics.record_tls_handshake();

    let mut connection =
        match h3::server::Connection::new(h3_quinn::Connection::new(connection)).await {
            Ok(connection) => connection,
            Err(err) => {
                tracing::debug!(error = %err, "HTTP/3 handshake failed");
                state.metrics.connection_closed();
                return;
            }
        };

    loop {
        match connection.accept().await {
            Ok(Some(resolver)) => {
                let state = Arc::clone(&state);
                tokio::spawn(async move {
                    match resolver.resolve_request().await {
                        Ok((request, stream)) => {
                            handle_request(state, request, stream, remote).await;
                        }
                        Err(err) => {
                            tracing::debug!(error = %err, "malformed HTTP/3 request");
                        }
                    }
                });
            }
            Ok(None) => break,
            Err(err) => {
                tracing::debug!(error = %err, "HTTP/3 connection closed");
                break;
            }
        }
    }
    state.metrics.connection_closed();
}

async fn handle_request(
    state: Arc<AppState>,
    request: Request<()>,
    mut stream: Stream,
    remote: SocketAddr,
) {
    let (parts, _) = request.into_parts();
    let head_only = parts.method == Method::HEAD;

    let body =
        match tokio::time::timeout(BODY_READ_TIMEOUT, read_body(&mut stream, state.body_limit))
            .await
        {
            Ok(BodyRead::Body(body)) => body,
            Ok(BodyRead::TooLarge) => {
                let response =
                    text_response(StatusCode::PAYLOAD_TOO_LARGE, "request body too large");
                let _ = send_response(&mut stream, response, false).await;
                return;
            }
            Ok(BodyRead::Incomplete) => return,
            Err(_) => {
                let response = text_response(StatusCode::REQUEST_TIMEOUT, "request body timed out");
                let _ = send_response(&mut stream, response, false).await;
                return;
            }
        };

    let request = Request::from_parts(parts, Full::new(body));
    let response = state.handle(request, Scheme::Https, remote).await;
    if let Err(err) = send_response(&mut stream, response, head_only).await {
        tracing::debug!(error = %err, "HTTP/3 response failed");
    }
}

enum BodyRead {
    Body(Bytes),
    TooLarge,
    Incomplete,
}

async fn read_body(stream: &mut Stream, limit: u64) -> BodyRead {
    let mut body = Vec::new();
    loop {
        match stream.recv_data().await {
            Ok(Some(mut chunk)) => {
                let length = chunk.remaining();
                if body.len() + length > limit as usize {
                    return BodyRead::TooLarge;
                }
                body.extend_from_slice(&chunk.copy_to_bytes(length));
            }
            Ok(None) => return BodyRead::Body(Bytes::from(body)),
            Err(err) => {
                tracing::debug!(error = %err, "HTTP/3 request body failed");
                return BodyRead::Incomplete;
            }
        }
    }
}

async fn send_response(
    stream: &mut Stream,
    response: Response<ResponseBody>,
    head_only: bool,
) -> Result<(), h3::error::StreamError> {
    let (parts, mut body) = response.into_parts();
    stream
        .send_response(Response::from_parts(parts, ()))
        .await?;
    if !head_only {
        while let Some(frame) = body.frame().await {
            let Ok(frame) = frame else { break };
            if let Ok(data) = frame.into_data() {
                stream.send_data(data).await?;
            }
        }
    }
    stream.finish().await
}
