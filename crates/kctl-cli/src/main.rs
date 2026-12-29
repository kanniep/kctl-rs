//! kctl binary: TUI-first on interactive terminals, scriptable subcommands everywhere.
//!
//! Dispatch rules: docs/plan/04-tui-and-cli-ux.md (section 1).
//! Async policy: docs/plan/02 (section 5) — one current-thread event loop,
//! no worker thread pool; the tokio::fs blocking pool is hard-capped at 2.

use kctl_cli::commands;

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
    /// Read-only mode: disable all mutations (TUI actions and CLI --apply).
    #[arg(long, global = true)]
    readonly: bool,
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum GcpCliCommand {
    #[command(flatten)]
    Core(GcpCommand),
    /// Secret Manager secrets, versions, hygiene audit, and dry-run mutations.
    Secrets {
        #[command(subcommand)]
        cmd: commands::secrets::SecretsCommand,
    },
    /// Cloud Storage buckets, object browsing, streaming transfers, posture audit, and dry-run mutations.
    Storage {
        #[command(subcommand)]
        cmd: commands::storage::StorageCommand,
    },
}

#[derive(Subcommand)]
enum Command {
    /// GCP operations (resources, run, sql, redis, alloydb, iam, secrets, storage, ...).
    Gcp {
        #[command(subcommand)]
        cmd: GcpCliCommand,
    },
    /// AWS operations (resources, ec2, rds, s3).
    #[cfg(feature = "aws")]
    Aws {
        #[command(subcommand)]
        cmd: commands::aws::AwsCommand,
    },
    /// Explore and operate Azure resources across Management Groups and Subscriptions.
    #[cfg(feature = "azure")]
    Azure {
        #[command(subcommand)]
        cmd: commands::azure::AzureCommand,
    },
    /// Explore and operate Huawei Cloud resources across Domains and Enterprise Projects.
    #[cfg(feature = "hwc")]
    Hwc {
        #[command(subcommand)]
        cmd: commands::hwc::HwcCommand,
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
        /// Render one headless frame and exit (no TTY required; demos/CI).
        #[arg(long)]
        snapshot: bool,
        /// Disable mouse capture (keeps native terminal/browser text selection).
        #[arg(long)]
        no_mouse: bool,
        #[command(flatten)]
        scope: kctl_core::scope::ScopeArgs,
    },
    /// Upgrade kctl in place (atomic single-binary swap + SHA-256 verify).
    Update(commands::update::UpdateArgs),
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
        .with_writer(LogWriter)
        .init();
}

// While the TUI owns the terminal, tracing must never write to stdout/stderr
// (invariant: route logs to ~/.cache/kctl/kctl.log instead).
static TUI_ACTIVE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
static LOG_FILE: std::sync::OnceLock<Option<std::sync::Mutex<std::fs::File>>> =
    std::sync::OnceLock::new();

struct LogWriter;

enum LogTarget {
    Stderr(std::io::Stderr),
    File(&'static std::sync::Mutex<std::fs::File>),
}

impl std::io::Write for LogTarget {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            Self::Stderr(s) => s.write(buf),
            Self::File(m) => m.lock().expect("log file mutex").write(buf),
        }
    }
    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            Self::Stderr(s) => s.flush(),
            Self::File(m) => m.lock().expect("log file mutex").flush(),
        }
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for LogWriter {
    type Writer = LogTarget;
    fn make_writer(&'a self) -> Self::Writer {
        if TUI_ACTIVE.load(std::sync::atomic::Ordering::Relaxed) {
            let file = LOG_FILE.get_or_init(|| {
                let path = kctl_core::paths::cache_dir().join("kctl.log");
                if let Some(parent) = path.parent() {
                    let _ = std::fs::create_dir_all(parent);
                }
                std::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(path)
                    .ok()
                    .map(std::sync::Mutex::new)
            });
            if let Some(m) = file {
                return LogTarget::File(m);
            }
        }
        LogTarget::Stderr(std::io::stderr())
    }
}

fn is_tty() -> bool {
    std::io::stdin().is_terminal() && std::io::stdout().is_terminal()
}

/// Launch the k9s-style explorer; scope flags optional (profile org / gcloud project fallback).
async fn launch_tui(
    view: Option<String>,
    scope: &kctl_core::scope::ScopeArgs,
    readonly: bool,
    quota_project: Option<String>,
    snapshot: bool,
    no_mouse: bool,
) -> anyhow::Result<ExitCode> {
    let has_scope = scope.accessible
        || scope.org.is_some()
        || !scope.folder.is_empty()
        || !scope.project.is_empty()
        || scope.projects_file.is_some();
    let spec = if has_scope {
        Some(scope.to_spec().await?)
    } else {
        None
    };
    let view = match view {
        Some(v) => kctl_tui::ViewKind::parse(&v)?,
        None => kctl_tui::ViewKind::default(),
    };
    if snapshot {
        let frame = kctl_tui::snapshot(
            kctl_tui::TuiOptions {
                scope: spec,
                view,
                readonly,
                quota_project,
                no_mouse,
            },
            120,
            40,
        )
        .await?;
        println!("{frame}");
        return Ok(ExitCode::SUCCESS);
    }
    TUI_ACTIVE.store(true, std::sync::atomic::Ordering::Relaxed);
    let result = kctl_tui::run(kctl_tui::TuiOptions {
        scope: spec,
        view,
        readonly,
        quota_project,
        no_mouse,
    })
    .await;
    TUI_ACTIVE.store(false, std::sync::atomic::Ordering::Relaxed);
    result?;
    Ok(ExitCode::SUCCESS)
}

async fn run(cli: Cli) -> anyhow::Result<ExitCode> {
    // Non-blocking 24h version notice for scriptable subcommands (never TUI/update).
    if matches!(
        cli.command,
        Some(Command::Gcp { .. }) | Some(Command::Config { .. })
    ) {
        commands::update::maybe_refresh_and_notice().await;
    }
    match cli.command {
        None => {
            if is_tty() {
                launch_tui(
                    None,
                    &kctl_core::scope::ScopeArgs::default(),
                    cli.readonly,
                    cli.quota_project,
                    false,
                    false,
                )
                .await
            } else {
                Cli::command().print_help()?;
                println!();
                Ok(ExitCode::SUCCESS)
            }
        }
        Some(Command::Tui {
            view,
            scope,
            snapshot,
            no_mouse,
        }) => {
            if !snapshot && !is_tty() {
                eprintln!("kctl tui requires an interactive TTY (or use --snapshot)");
                return Ok(ExitCode::from(2));
            }
            launch_tui(
                view,
                &scope,
                cli.readonly,
                cli.quota_project,
                snapshot,
                no_mouse,
            )
            .await
        }
        Some(Command::Gcp { cmd }) => match cmd {
            GcpCliCommand::Secrets { cmd } => {
                commands::secrets::run(cmd, cli.quota_project.as_deref(), cli.readonly).await?;
                Ok(ExitCode::SUCCESS)
            }
            GcpCliCommand::Storage { cmd } => {
                commands::storage::run(cmd, cli.quota_project.as_deref(), cli.readonly).await?;
                Ok(ExitCode::SUCCESS)
            }
            GcpCliCommand::Core(cmd) => match cmd {
                GcpCommand::Resources { cmd } => match cmd {
                    ResourcesCommand::Tree(args) => {
                        commands::resources::run_tree(&args, cli.quota_project.as_deref()).await?;
                        Ok(ExitCode::SUCCESS)
                    }
                    ResourcesCommand::Search(args) => {
                        commands::resources::run_search(&args, cli.quota_project.as_deref())
                            .await?;
                        Ok(ExitCode::SUCCESS)
                    }
                },
                GcpCommand::Sql { cmd } => {
                    commands::ma::run(
                        kctl_resources::ServiceKind::Sql,
                        cmd,
                        cli.quota_project.as_deref(),
                        cli.readonly,
                    )
                    .await?;
                    Ok(ExitCode::SUCCESS)
                }
                GcpCommand::Redis { cmd } => {
                    commands::ma::run(
                        kctl_resources::ServiceKind::Redis,
                        cmd,
                        cli.quota_project.as_deref(),
                        cli.readonly,
                    )
                    .await?;
                    Ok(ExitCode::SUCCESS)
                }
                GcpCommand::AlloyDb { cmd } => {
                    commands::ma::run(
                        kctl_resources::ServiceKind::AlloyDb,
                        cmd,
                        cli.quota_project.as_deref(),
                        cli.readonly,
                    )
                    .await?;
                    Ok(ExitCode::SUCCESS)
                }
                GcpCommand::Iam { cmd } => {
                    commands::iam::run(cmd, cli.quota_project.as_deref(), cli.readonly).await?;
                    Ok(ExitCode::SUCCESS)
                }
                GcpCommand::Run { cmd } => {
                    commands::run::run(cmd, cli.quota_project.as_deref(), cli.readonly).await?;
                    Ok(ExitCode::SUCCESS)
                }
                GcpCommand::Metrics(args) => {
                    commands::obs::run_metrics(args, cli.quota_project.as_deref()).await?;
                    Ok(ExitCode::SUCCESS)
                }
                GcpCommand::Logs(args) => {
                    commands::obs::run_logs(args, cli.quota_project.as_deref()).await?;
                    Ok(ExitCode::SUCCESS)
                }
                GcpCommand::Investigate(args) => {
                    commands::investigate::run_investigate(args, cli.quota_project.as_deref())
                        .await?;
                    Ok(ExitCode::SUCCESS)
                }
                GcpCommand::Errors(args) => {
                    commands::investigate::run_errors(args, cli.quota_project.as_deref()).await?;
                    Ok(ExitCode::SUCCESS)
                }
                GcpCommand::Alerts(args) => {
                    commands::investigate::run_alerts(args, cli.quota_project.as_deref()).await?;
                    Ok(ExitCode::SUCCESS)
                }
                GcpCommand::Traces(args) => {
                    commands::investigate::run_traces(args, cli.quota_project.as_deref()).await?;
                    Ok(ExitCode::SUCCESS)
                }
                GcpCommand::Trace(args) => {
                    commands::investigate::run_trace(args, cli.quota_project.as_deref()).await?;
                    Ok(ExitCode::SUCCESS)
                }
                GcpCommand::Explain(args) => {
                    commands::explain::run_explain(args, cli.quota_project.as_deref()).await?;
                    Ok(ExitCode::SUCCESS)
                }
                GcpCommand::Agent(args) => {
                    commands::agent::run_agent_cmd(args, cli.quota_project.as_deref()).await?;
                    Ok(ExitCode::SUCCESS)
                }
            },
        },
        #[cfg(feature = "aws")]
        Some(Command::Aws { cmd }) => {
            commands::aws::run(cmd, cli.readonly).await?;
            Ok(ExitCode::SUCCESS)
        }
        #[cfg(feature = "azure")]
        Some(Command::Azure { cmd }) => {
            commands::azure::run(cmd, cli.readonly).await?;
            Ok(ExitCode::SUCCESS)
        }
        #[cfg(feature = "hwc")]
        Some(Command::Hwc { cmd }) => {
            commands::hwc::run(cmd, cli.readonly).await?;
            Ok(ExitCode::SUCCESS)
        }
        Some(Command::Config { cmd }) => commands::config_cmd::dispatch(cmd).await,
        Some(Command::Update(args)) => {
            commands::update::run(args).await?;
            Ok(ExitCode::SUCCESS)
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
