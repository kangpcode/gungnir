//! Gungnir — a standalone, native Rust web server.
//!
//! The crate is split into a strict control plane (configuration, TLS lifecycle,
//! signals, hot reload) and a lock-free data plane (listeners, routing, static
//! files, reverse proxy, load balancing, caching, rate limiting, metrics).

pub mod config;
pub mod controlplane;
pub mod dataplane;

pub use config::{Config, ConfigError};
