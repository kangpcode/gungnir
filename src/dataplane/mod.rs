//! Lock-free data plane: routing, static files, proxy, load balancing.

pub mod app;
pub mod balancer;
pub mod cache;
pub mod forwarded;
pub mod http3;
pub mod metrics;
pub mod proxy;
pub mod ratelimit;
pub mod router;
pub mod server;
pub mod static_files;

use bytes::Bytes;
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full};

/// Boxed error type used across the data plane.
pub type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// The single response body type of the data plane.
pub type ResponseBody = BoxBody<Bytes, BoxError>;

/// Wraps an in-memory payload as a response body.
pub fn body_full(bytes: impl Into<Bytes>) -> ResponseBody {
    Full::new(bytes.into())
        .map_err(|never| match never {})
        .boxed()
}

/// An empty response body.
pub fn body_empty() -> ResponseBody {
    body_full(Bytes::new())
}

/// Plain-text response helper (used for protocol-level errors).
pub fn text_response(status: http::StatusCode, message: &str) -> http::Response<ResponseBody> {
    let mut response = http::Response::new(body_full(Bytes::from(format!("{message}\n"))));
    *response.status_mut() = status;
    response.headers_mut().insert(
        http::header::CONTENT_TYPE,
        http::HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    response
}
