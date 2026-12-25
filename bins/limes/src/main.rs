mod admin;
mod doctor;
mod mcp;
mod migrate;
mod notify;
mod remote;
mod render;
mod serve;

use clap::{Parser, Subcommand};
use limes_config::Config;
use secrecy::ExposeSecret;
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;
use std::io::Write as _;
use std::process::ExitCode;
use tracing_subscriber::EnvFilter;

const LOG_FILTER_ENV: &str = "LIMES_LOG";
/// The Postgres notices that `ensure_migrations_table` raises on an existing database are not news to an operator.
const DEFAULT_LOG_FILTER: &str = "info,sqlx::postgres::notice=warn";

#[derive(Parser)]
#[command(name = "limes", version, about = "Limes attack-surface platform")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Validate the configuration and exit (secrets are never printed).
    CheckConfig {
        /// Also validate the settings only `limes worker` reads.
        #[arg(long)]
        worker: bool,
    },
    /// Check a native install: configuration, permissions, database, scan tools and work directory.
    Doctor,
    /// Run the web server.
    Serve,
    /// Serve MCP over stdin and stdout as the owner of the API token in `LIMES_MCP_TOKEN`.
    Mcp,
    /// Run a job worker.
    Worker,
    /// Scan an internal zone for a Limes server elsewhere (docs/user-guide.md, "Internal zones").
    RemoteWorker {
        #[command(subcommand)]
        command: RemoteWorkerCommand,
    },
    /// Run the screenshot renderer (its own container: no database, no secret).
    Renderer,
    /// Run the renderer's egress proxy, which only reaches public addresses.
    EgressProxy,
    /// Internal: the part of a native screenshot that runs inside the sandbox.
    #[command(hide = true)]
    RenderSandbox {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true, required = true)]
        command: Vec<std::ffi::OsString>,
    },
    /// Apply database migrations.
    Migrate,
    /// Account management (the password is read from a prompt or stdin, never from arguments).
    Admin {
        #[command(subcommand)]
        command: AdminCommand,
    },
}

#[derive(Subcommand)]
enum RemoteWorkerCommand {
    /// Trade a one-time token (read from a prompt or stdin, never from arguments) for this machine's credential.
    Enroll {
        /// The address of the server, such as https://limes.example.com.
        #[arg(long)]
        server: String,
    },
    /// Ask the server for work and run it.
    Run,
}

#[derive(Subcommand)]
enum AdminCommand {
    /// Create a local account.
    CreateUser {
        #[arg(long)]
        username: String,
        /// Make the account a global administrator.
        #[arg(long)]
        global_admin: bool,
    },
    /// Set a new password for an account, end its sessions and revoke its API tokens.
    ResetPassword {
        #[arg(long)]
        username: String,
    },
    /// Print audit events of every project as NDJSON, oldest first. The `id` of the last line is the next
    /// `--after`.
    ExportAudit {
        #[arg(long, default_value_t = 0)]
        after: i64,
        #[arg(long, default_value_t = 1000, value_parser = clap::value_parser!(i64).range(1..=10_000))]
        limit: i64,
    },
    /// Turn two-step sign-in off for an account whose owner lost the device and the recovery codes.
    ResetTotp {
        #[arg(long)]
        username: String,
    },
}

/// Connections the command-line tools open; they run one task at a time.
const CLI_POOL_CONNECTIONS: u32 = 2;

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
        Command::CheckConfig { worker } => check_config(worker),
        Command::Migrate => run_blocking(run_migrate()),
        Command::Doctor => run_blocking(doctor::run()),
        Command::Admin { command } => run_blocking(run_admin(command)),
        Command::Serve => run_blocking(serve::run()),
        Command::Mcp => run_blocking(mcp::run()),
        Command::Worker => run_worker(),
        Command::RemoteWorker { command } => match command {
            RemoteWorkerCommand::Enroll { server } => run_blocking(remote::enrol(&server)),
            RemoteWorkerCommand::Run => run_blocking(remote::run()),
        },
        Command::Renderer => run_blocking(render::renderer()),
        Command::EgressProxy => run_blocking(render::egress_proxy()),
        Command::RenderSandbox { command } => run_blocking(render::sandbox(command)),
    }
}

fn check_config(worker: bool) -> ExitCode {
    let checked = Config::from_env()
        .map_err(|error| error.to_string())
        .and_then(|config| {
            if worker {
                limes_pipeline::WorkerConfig::from_env().map_err(|error| error.to_string())?;
                limes_notify::SmtpConfig::from_env()?;
            }
            Ok(config)
        });
    match checked {
        Ok(config) => {
            tracing::info!(bind = %config.bind, hosts = config.allowed_hosts.len(), "configuration is valid");
            ExitCode::SUCCESS
        }
        Err(error) => {
            tracing::error!(%error, "invalid configuration");
            ExitCode::FAILURE
        }
    }
}

/// Runs one async command to completion and turns its error message into an exit code. Messages are written to
/// stderr as plain text and never contain secrets.
fn run_blocking(command: impl std::future::Future<Output = Result<(), String>>) -> ExitCode {
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!("error: cannot start the async runtime: {error}");
            return ExitCode::FAILURE;
        }
    };
    match runtime.block_on(command) {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("error: {message}");
            ExitCode::FAILURE
        }
    }
}

fn run_worker() -> ExitCode {
    let outcome = limes_pipeline::WorkerConfig::from_env()
        .map_err(|error| error.to_string())
        .and_then(|config| {
            // Read before the first scan, so that a broken file is reported at start.
            for problem in &limes_checks::geo::shared().1 {
                tracing::warn!(%problem, "a location database could not be read");
            }
            let runtime = tokio::runtime::Runtime::new().map_err(|error| error.to_string())?;
            runtime
                .block_on(notify::run_with_alerts(limes_pipeline::run_worker(
                    config,
                    notify::secret_box_from_env().map(std::sync::Arc::new),
                )))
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

async fn connect() -> Result<PgPool, String> {
    let config = Config::from_env().map_err(|error| error.to_string())?;
    connect_with(&config, CLI_POOL_CONNECTIONS).await
}

async fn connect_with(config: &Config, max_connections: u32) -> Result<PgPool, String> {
    PgPoolOptions::new()
        .max_connections(max_connections)
        .connect(config.database_url.expose_secret())
        .await
        .map_err(|_| "cannot connect to the database (check DATABASE_URL)".to_owned())
}

async fn run_migrate() -> Result<(), String> {
    let pool = connect().await?;
    let applied = migrate::apply(&pool)
        .await
        .map_err(|error| format!("migration failed: {error}"))?;
    if applied.is_empty() {
        println!("database is up to date");
    }
    for (version, description) in applied {
        println!("applied migration {version}: {description}");
    }
    Ok(())
}

async fn run_admin(command: AdminCommand) -> Result<(), String> {
    if let AdminCommand::ResetTotp { username } = command {
        let pool = connect().await?;
        admin::reset_totp(&pool, &username)
            .await
            .map_err(|error| error.to_string())?;
        println!("two-step sign-in is off for {username}; existing sessions were ended");
        return Ok(());
    }
    if let AdminCommand::ExportAudit { after, limit } = command {
        let pool = connect().await?;
        let events = limes_db::siem::audit_events_after(&pool, after, limit)
            .await
            .map_err(|error| error.to_string())?;
        let mut stdout = std::io::stdout().lock();
        for event in events {
            writeln!(stdout, "{event}").map_err(|error| error.to_string())?;
        }
        return Ok(());
    }
    // Read the password first so a typo fails before any connection is made.
    let password = admin::read_password().map_err(|error| error.to_string())?;
    let pool = connect().await?;
    match command {
        AdminCommand::CreateUser {
            username,
            global_admin,
        } => {
            admin::create_user(&pool, &username, &password, global_admin)
                .await
                .map_err(|error| error.to_string())?;
            println!("created user {username}");
        }
        AdminCommand::ResetPassword { username } => {
            admin::reset_password(&pool, &username, &password)
                .await
                .map_err(|error| error.to_string())?;
            println!(
                "password reset for {username}; existing sessions were ended and API tokens revoked"
            );
        }
        AdminCommand::ResetTotp { .. } | AdminCommand::ExportAudit { .. } => {}
    }
    Ok(())
}
