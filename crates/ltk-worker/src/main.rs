//! On-demand isolated worker binary for LinuxToolKit.

use clap::Parser;
use std::time::Duration;
use tracing::{info, warn};

#[derive(Debug, Parser)]
#[command(
    name = "ltk-worker",
    about = "Isolated worker process for LinuxToolKit"
)]
struct Cli {
    /// Logical worker name.
    #[arg(long, default_value = "generic")]
    name: String,

    /// Immediately exit with non-zero code to test supervisor crash recovery.
    #[arg(long)]
    fail_immediately: bool,

    /// Optional delay before simulated failure (milliseconds).
    #[arg(long, default_value_t = 0)]
    fail_after_ms: u64,
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    tracing_subscriber::fmt()
        .with_writer(ltk_core::RedactingMakeWriter)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    if cli.fail_immediately {
        if cli.fail_after_ms > 0 {
            tokio::time::sleep(Duration::from_millis(cli.fail_after_ms)).await;
        }
        warn!(worker = %cli.name, "simulated worker crash requested");
        std::process::exit(42);
    }

    info!(worker = %cli.name, pid = std::process::id(), "worker started");

    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut sigterm = signal(SignalKind::terminate()).ok();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                info!(worker = %cli.name, "worker received SIGINT, exiting cleanly");
            }
            _ = async {
                if let Some(ref mut s) = sigterm {
                    let _ = s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {
                info!(worker = %cli.name, "worker received SIGTERM, exiting cleanly");
            }
        }
    }
}
