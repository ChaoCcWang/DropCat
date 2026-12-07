use std::path::PathBuf;
use std::sync::Arc;

use clap::Parser;
use dropcat_relay::{serve, RelayConfig, RelayState};
use tokio::net::TcpListener;
use tracing::info;
use tracing_subscriber::EnvFilter;

#[derive(Debug, Parser)]
#[command(name = "dropcat-relay", version, about = "DropCat in-memory signaling & small-file relay server")]
struct Cli {
    /// Optional path to TOML configuration file.
    #[arg(short, long, env = "DROPCAT_RELAY_CONFIG")]
    config: Option<PathBuf>,

    /// Override listen address (e.g. 0.0.0.0:8443).
    #[arg(short, long, env = "DROPCAT_RELAY_LISTEN")]
    listen: Option<String>,

    /// Access tokens (comma-separated via env DROPCAT_RELAY_TOKENS or repeated --token).
    #[arg(long = "token", env = "DROPCAT_RELAY_TOKENS", value_delimiter = ',')]
    tokens: Vec<String>,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .with_target(false)
        .init();

    let cli = Cli::parse();
    let mut cfg = if let Some(path) = cli.config.as_deref() {
        RelayConfig::from_toml_file(path)?
    } else {
        RelayConfig::default()
    };

    if let Some(listen) = cli.listen {
        cfg.listen_addr = listen;
    }
    if !cli.tokens.is_empty() {
        cfg.tokens = cli
            .tokens
            .into_iter()
            .map(|t| t.trim().to_string())
            .filter(|t| !t.is_empty())
            .collect();
    }
    cfg.validate()?;

    let listen_addr = cfg.listen_addr.clone();
    info!(config = ?cfg, "starting dropcat-relay server");

    let state = Arc::new(RelayState::new(cfg)?);
    let listener = TcpListener::bind(&listen_addr).await?;
    info!(local_addr = %listener.local_addr()?, "dropcat-relay listening");

    serve(listener, state, shutdown_signal()).await?;
    info!("dropcat-relay stopped cleanly");
    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {}
        _ = terminate => {}
    }
}
