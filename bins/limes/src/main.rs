use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(name = "limes", version, about = "Limes attack-surface platform")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run the web server.
    Serve,
    /// Run a job worker.
    Worker,
    /// Apply database migrations.
    Migrate,
}

fn main() {
    let cli = Cli::parse();
    // Subcommands are filled in by later milestones (see docs/rust-migration/PLAN.md).
    let name = match cli.command {
        Command::Serve => "serve",
        Command::Worker => "worker",
        Command::Migrate => "migrate",
    };
    eprintln!("limes {name}: not implemented yet");
    std::process::exit(2);
}
