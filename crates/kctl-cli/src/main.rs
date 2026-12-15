//! kctl binary: TUI-first on interactive terminals, scriptable subcommands everywhere.
//!
//! Dispatch rules: docs/plan/04-tui-and-cli-ux.md (section 1).
//! Async policy: docs/plan/02 (section 5) — one current-thread event loop,
//! no worker thread pool; the tokio::fs blocking pool is hard-capped at 2.

mod commands;
mod render;

use std::io::IsTerminal;
use std::process::ExitCode;

use clap::{CommandFactory, Parser, Subcommand};

use commands::resources::{GcpCommand, ResourcesCommand};

#[derive(Parser)]
#[command(
    name = "kctl",
    version,
    about = "TUI-first multi-scope cloud & platform operations explorer and CLI (GCP first).",
    disable_help_subcommand = true
)]
struct Cli {
    /// Quota project for GCP API calls (x-goog-user-project).
    #[arg(long, global = true, value_name = "PROJECT")]
    quota_project: Option<String>,
    /// Disable colored output.
    #[arg(long, global = true)]
    no_color: bool,
    /// Verbose diagnostics (stderr).
    #[arg(long, global = true)]
    verbose: bool,
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// GCP operations (resources, run, sql, redis, alloydb, ...).
    Gcp {
        #[command(subcommand)]
        cmd: GcpCommand,
    },
    /// Manage kctl configuration and organization profiles.
    Config {
        #[command(subcommand)]
        cmd: commands::config_cmd::ConfigCommand,
    },
    /// Launch the k9s-style multi-scope explorer (requires a TTY).
    Tui {
        /// Initial view: cai | run | sql | redis | alloydb.
        #[arg(long, value_name = "VIEW")]
        view: Option<String>,
        #[command(flatten)]
        scope: kctl_core::scope::ScopeArgs,
    },
    /// Upgrade kctl in place (atomic single-binary swap).
    Update {
        /// Skip confirmation (required on non-TTY stdin).
        #[arg(long)]
        yes: bool,
    },
    /// Generate shell completions.
    Completions {
        /// Target shell.
        shell: clap_complete::Shell,
    },
}

fn init_tracing(verbose: bool) {
    let http_debug = std::env::var("KCTL_HTTP_DEBUG").as_deref() == Ok("1");
    let default = if verbose || http_debug {
        "debug"
    } else {
        "warn"
    };
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new(default));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .init();
}

fn is_tty() -> bool {
    std::io::stdin().is_terminal() && std::io::stdout().is_terminal()
}

fn tui_stub() -> anyhow::Result<ExitCode> {
    println!("The k9s-style TUI explorer lands in Milestone 1 (docs/plan/04-tui-and-cli-ux.md).");
    println!("Meanwhile, explore scopes natively:");
    println!("  kctl gcp resources tree --org <id> | --folder <id,...> | -p <project,...>");
    Ok(ExitCode::SUCCESS)
}

async fn run(cli: Cli) -> anyhow::Result<ExitCode> {
    match cli.command {
        None => {
            if is_tty() {
                tui_stub()
            } else {
                Cli::command().print_help()?;
                println!();
                Ok(ExitCode::SUCCESS)
            }
        }
        Some(Command::Tui { .. }) => {
            if !is_tty() {
                eprintln!("kctl tui requires an interactive TTY");
                return Ok(ExitCode::from(2));
            }
            tui_stub()
        }
        Some(Command::Gcp { cmd }) => match cmd {
            GcpCommand::Resources { cmd } => match cmd {
                ResourcesCommand::Tree(args) => {
                    commands::resources::run_tree(&args, cli.quota_project.as_deref()).await?;
                    Ok(ExitCode::SUCCESS)
                }
            },
        },
        Some(Command::Config { cmd }) => commands::config_cmd::dispatch(cmd).await,
        Some(Command::Update { .. }) => {
            anyhow::bail!("kctl update lands in Milestone 4 (single-binary self-update)")
        }
        Some(Command::Completions { shell }) => {
            clap_complete::generate(shell, &mut Cli::command(), "kctl", &mut std::io::stdout());
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn main() -> ExitCode {
    // Parse first: --version / --help / completions never build a runtime.
    let cli = Cli::parse();
    init_tracing(cli.verbose);
    if cli.no_color {
        // SAFETY: single-threaded startup path — no other threads read env yet.
        unsafe { std::env::set_var("NO_COLOR", "1") };
    }
    if let Some(Command::Completions { shell }) = &cli.command {
        clap_complete::generate(*shell, &mut Cli::command(), "kctl", &mut std::io::stdout());
        return ExitCode::SUCCESS;
    }

    // One event-loop thread; no worker pool. max_blocking_threads(2) hard-caps
    // the incidental pool tokio::fs uses for small file I/O — nothing else may
    // spawn blocking work (async DNS via hickory, async gcloud via tokio::process).
    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(2)
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("error: cannot start async runtime: {e}");
            return ExitCode::from(1);
        }
    };
    match rt.block_on(run(cli)) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("error: {e:#}");
            ExitCode::from(1)
        }
    }
}
