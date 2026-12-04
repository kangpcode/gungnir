//! Control plane: configuration lifecycle, TLS, PID file and signal handling.

pub mod acme;
pub mod controller;
pub mod tls;

pub use acme::AcmeManager;
pub use tls::TlsManager;

/// Makes a host name safe as a single path component under `cert_dir`.
pub(crate) fn sanitize_host(host: &str) -> String {
    host.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect()
}
