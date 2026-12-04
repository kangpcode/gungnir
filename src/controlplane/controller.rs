//! Process lifecycle: PID file, signals, hot reload and graceful shutdown.

use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, Context, Result};
use tokio::signal::unix::{signal, SignalKind};
use tokio::sync::watch;

use crate::config::{parse, validate, Config};
use crate::controlplane::acme::{self, acme_hosts};
use crate::dataplane::app::AppState;
use crate::dataplane::cache::Cache;
use crate::dataplane::router::Router;
use crate::dataplane::server::{run_with_drain, Server};

/// Runs the server until SIGINT/SIGTERM, reloading on SIGHUP.
pub fn run(config_path: &Path, pid_override: Option<&Path>) -> Result<()> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("building the Tokio runtime")?;
    runtime.block_on(run_async(config_path, pid_override.map(Path::to_path_buf)))
}

async fn run_async(config_path: &Path, pid_override: Option<PathBuf>) -> Result<()> {
    let config = load_config(config_path)?;
    let pid_path = pid_override.or_else(|| config.global.pid_file.clone());

    let state = AppState::build(&config)?;
    let server = Server::new(Arc::clone(&state), &config);

    if let Some(pid_path) = &pid_path {
        write_pid(pid_path)?;
    }
    tracing::info!(
        http_port = config.global.http_port,
        https_port = config.global.https_port,
        hosts = config.sites.len(),
        "gungnir started"
    );

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let mut server_task = tokio::spawn(run_with_drain(server, shutdown_rx));

    let renewal = if state.tls.acme().is_some() && !acme_hosts(&state.router.load()).is_empty() {
        Some(acme::spawn_renewal(
            Arc::clone(&state.tls),
            Arc::clone(&state.router),
            Duration::from_secs(12 * 60 * 60),
        ))
    } else {
        None
    };

    let mut sigterm = signal(SignalKind::terminate())?;
    let mut sigint = signal(SignalKind::interrupt())?;
    let mut sighup = signal(SignalKind::hangup())?;

    let mut server_done = false;
    loop {
        tokio::select! {
            _ = sigterm.recv() => {
                tracing::info!("SIGTERM received");
                break;
            }
            _ = sigint.recv() => {
                tracing::info!("SIGINT received");
                break;
            }
            _ = sighup.recv() => {
                reload_from_disk(config_path, &state, &config).await;
            }
            result = &mut server_task => {
                match result {
                    Ok(Ok(())) => tracing::info!("server stopped"),
                    Ok(Err(err)) => tracing::error!(error = %err, "server failed"),
                    Err(err) => tracing::error!(error = %err, "server task failed"),
                }
                server_done = true;
                break;
            }
        }
    }

    state.draining.store(true, Ordering::Relaxed);
    if let Some(renewal) = &renewal {
        renewal.abort();
    }
    if !server_done {
        let _ = shutdown_tx.send(true);
        match tokio::time::timeout(Duration::from_secs(30), server_task).await {
            Ok(Ok(Ok(()))) => {}
            Ok(Ok(Err(err))) => tracing::error!(error = %err, "server shutdown error"),
            Ok(Err(err)) => tracing::error!(error = %err, "server task join error"),
            Err(_) => tracing::warn!("timed out waiting for connections to drain"),
        }
    }
    remove_pid(pid_path.as_deref());
    Ok(())
}

/// Re-parses the configuration and atomically swaps in a new router. On any
/// error the previous configuration keeps serving.
pub async fn reload_from_disk(config_path: &Path, state: &Arc<AppState>, current: &Config) {
    match load_config(config_path) {
        Ok(config) => {
            if config.global.http_port != current.global.http_port
                || config.global.https_port != current.global.https_port
            {
                tracing::warn!("listener ports changed; restart required for that to take effect");
            }
            match Router::build(&config) {
                Ok(router) => {
                    if let Err(err) = state.tls.sync(&router) {
                        tracing::warn!(error = %err, "TLS reload failed; keeping existing configuration");
                        return;
                    }
                    state
                        .body_limit
                        .store(config.global.body_limit, Ordering::Relaxed);
                    state
                        .auto_https
                        .store(config.global.auto_https, Ordering::Relaxed);
                    state
                        .access_log
                        .store(config.global.access_log, Ordering::Relaxed);
                    state
                        .trusted_proxies
                        .store(Arc::new(config.global.trusted_proxies.clone()));
                    state
                        .cache
                        .store(Arc::new(Cache::new(config.global.cache_size)));
                    state.router.store(Arc::new(router));
                    tracing::info!("configuration reloaded (zero downtime)");
                    if state.tls.acme().is_some() && !acme_hosts(&state.router.load()).is_empty() {
                        let tls = Arc::clone(&state.tls);
                        let router = Arc::clone(&state.router);
                        tokio::spawn(async move {
                            acme::renew_once(&tls, &router).await;
                        });
                    }
                }
                Err(err) => {
                    tracing::warn!(error = %err, "reload failed; keeping existing configuration");
                }
            }
        }
        Err(err) => {
            tracing::warn!(error = %err, "reload failed; keeping existing configuration");
        }
    }
}

fn load_config(path: &Path) -> Result<Config> {
    let source =
        std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    let config = parse(&source).with_context(|| format!("parsing {}", path.display()))?;
    validate(&config).with_context(|| format!("validating {}", path.display()))?;
    Ok(config)
}

fn write_pid(path: &Path) -> Result<()> {
    let pid = std::process::id();
    std::fs::write(path, format!("{pid}\n"))
        .with_context(|| format!("writing PID file {}", path.display()))?;
    Ok(())
}

fn remove_pid(path: Option<&Path>) {
    if let Some(path) = path {
        let _ = std::fs::remove_file(path);
    }
}

/// Sends `SIGHUP` to the process whose PID is stored in `pid_file`.
pub fn reload(pid_file: &Path) -> Result<()> {
    let contents = std::fs::read_to_string(pid_file)
        .with_context(|| format!("reading PID file {}", pid_file.display()))?;
    let pid: i32 = contents
        .trim()
        .parse()
        .with_context(|| format!("invalid PID in {}", pid_file.display()))?;
    if pid <= 0 {
        return Err(anyhow!("invalid PID {pid} in {}", pid_file.display()));
    }
    let result = unsafe { libc::kill(pid, libc::SIGHUP) };
    if result != 0 {
        return Err(anyhow!(
            "failed to signal process {pid}: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(())
}
