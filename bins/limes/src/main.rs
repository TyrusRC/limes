use clap::{Parser, Subcommand};
use limes_config::Config;
use std::process::ExitCode;
use tracing_subscriber::EnvFilter;

const LOG_FILTER_ENV: &str = "LIMES_LOG";
const DEFAULT_LOG_FILTER: &str = "info";

#[derive(Parser)]
#[command(name = "limes", version, about = "Limes attack-surface platform")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Validate the configuration and exit (secrets are never printed).
    CheckConfig,
    /// Run the web server.
    Serve,
    /// Run a job worker.
    Worker,
    /// Apply database migrations.
    Migrate,
}

/// Structured JSON logs on stderr. The filter comes from `LIMES_LOG`; request and header values are never logged.
fn init_tracing() {
    let filter = EnvFilter::try_from_env(LOG_FILTER_ENV)
        .unwrap_or_else(|_| EnvFilter::new(DEFAULT_LOG_FILTER));
    tracing_subscriber::fmt()
        .json()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .init();
}

fn main() -> ExitCode {
    init_tracing();
    match Cli::parse().command {
        Command::CheckConfig => match Config::from_env() {
            Ok(config) => {
                tracing::info!(bind = %config.bind, hosts = config.allowed_hosts.len(), "configuration is valid");
                ExitCode::SUCCESS
            }
            Err(error) => {
                tracing::error!(%error, "invalid configuration");
                ExitCode::FAILURE
            }
        },
        // Filled in by later milestones (see docs/ARCHITECTURE-PLAN.md).
        Command::Worker => run_worker(),
        Command::Serve | Command::Migrate => {
            tracing::error!("this subcommand is not implemented yet");
            ExitCode::from(2)
        }
    }
}

fn run_worker() -> ExitCode {
    let outcome = limes_pipeline::WorkerConfig::from_env()
        .map_err(|error| error.to_string())
        .and_then(|config| {
            let runtime = tokio::runtime::Runtime::new().map_err(|error| error.to_string())?;
            runtime
                .block_on(limes_pipeline::run_worker(config))
                .map_err(|error| error.to_string())
        });
    match outcome {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            tracing::error!(%error, "worker stopped");
            ExitCode::FAILURE
        }
    }
}
