//! `gungnir` command line interface.

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use gungnir::config::{format, parse, validate};
use gungnir::controlplane::controller;

#[derive(Parser, Debug)]
#[command(
    name = "gungnir",
    version,
    about = "Gungnir — standalone Rust web server with automatic HTTPS"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Run the server.
    Run {
        /// Path to the Gungnirfile.
        #[arg(short = 'c', long = "config", default_value = "Gungnirfile")]
        config: PathBuf,
        /// Override the PID file path.
        #[arg(long)]
        pid: Option<PathBuf>,
        /// Emit structured JSON logs.
        #[arg(long)]
        json: bool,
    },
    /// Trigger a zero-downtime reload (SIGHUP).
    Reload {
        /// PID file written by `gungnir run`.
        #[arg(long, default_value = "/run/gungnir.pid")]
        pid: PathBuf,
    },
    /// Validate the syntax and semantics of a Gungnirfile.
    Validate {
        #[arg(short = 'c', long = "config", default_value = "Gungnirfile")]
        config: PathBuf,
    },
    /// Pretty-print a Gungnirfile.
    Fmt {
        #[arg(short = 'c', long = "config", default_value = "Gungnirfile")]
        config: PathBuf,
        /// Rewrite the file in place.
        #[arg(long)]
        write: bool,
    },
    /// Print version, target and compiled features.
    Version,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.command {
        Command::Run { config, pid, json } => {
            init_tracing(json);
            match controller::run(&config, pid.as_deref()) {
                Ok(()) => ExitCode::SUCCESS,
                Err(err) => {
                    tracing::error!(error = %err, "gungnir failed");
                    ExitCode::FAILURE
                }
            }
        }
        Command::Reload { pid } => match controller::reload(&pid) {
            Ok(()) => {
                println!("sent SIGHUP to the process listening on {}", pid.display());
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("gungnir reload: {err}");
                ExitCode::FAILURE
            }
        },
        Command::Validate { config } => match load(&config) {
            Ok(_) => {
                println!("{}: configuration is valid", config.display());
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("{}: {err}", config.display());
                ExitCode::FAILURE
            }
        },
        Command::Fmt { config, write } => match load(&config) {
            Ok(parsed) => {
                let formatted = format(&parsed);
                if write {
                    match std::fs::write(&config, formatted) {
                        Ok(()) => {
                            println!("formatted {}", config.display());
                            ExitCode::SUCCESS
                        }
                        Err(err) => {
                            eprintln!("gungnir fmt: {err}");
                            ExitCode::FAILURE
                        }
                    }
                } else {
                    print!("{formatted}");
                    ExitCode::SUCCESS
                }
            }
            Err(err) => {
                eprintln!("{}: {err}", config.display());
                ExitCode::FAILURE
            }
        },
        Command::Version => {
            println!("gungnir {}", env!("CARGO_PKG_VERSION"));
            println!(
                "target: {}-{}",
                std::env::consts::ARCH,
                std::env::consts::OS
            );
            println!(
                "features: rustls, tls1.2, tls1.3, http2, http3, websocket, gzip, brotli, byteranges, access-log, prometheus, acme-http01"
            );
            ExitCode::SUCCESS
        }
    }
}

fn load(path: &PathBuf) -> Result<gungnir::Config, Box<dyn std::error::Error>> {
    let source = std::fs::read_to_string(path)?;
    let config = parse(&source)?;
    validate(&config)?;
    Ok(config)
}

fn init_tracing(json: bool) {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    if json {
        let _ = tracing_subscriber::fmt()
            .json()
            .with_env_filter(filter)
            .with_target(false)
            .try_init();
    } else {
        let _ = tracing_subscriber::fmt()
            .with_env_filter(filter)
            .with_target(false)
            .compact()
            .try_init();
    }
}
