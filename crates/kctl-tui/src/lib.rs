//! k9s-style multi-scope resource explorer (ratatui 0.30 + crossterm 0.29).
//!
//! One current-thread event loop: crossterm EventStream + worker AppEvents +
//! a paced 20Hz tick multiplexed with tokio::select. Frames are buffered and
//! wrapped in DEC synchronized output (mode 2026), input bursts are coalesced,
//! and mouse tracking omits ?1003h all-motion events. All GCP I/O runs as async
//! tasks on the same loop — no thread pools (docs/plan/02 section 5).

pub mod app;
pub mod keys;
pub mod theme;
pub mod ui;
pub mod worker;

pub use app::{App, AppEvent, ViewKind};

use std::collections::BTreeMap;
use std::io::{BufWriter, Stdout, Write};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crossterm::event::{Event, KeyEventKind, MouseEventKind};
use crossterm::terminal::{
    BeginSynchronizedUpdate, EndSynchronizedUpdate, EnterAlternateScreen, LeaveAlternateScreen,
    disable_raw_mode, enable_raw_mode,
};
use futures::StreamExt;
use ratatui::backend::{Backend, CrosstermBackend};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use kctl_aws::{AwsAuthConfig, AwsClient};
use kctl_core::config::{active_profile, default_mode_map, load_config, resolve_quota_project};
use kctl_core::scope::ScopeSpec;
use kctl_gcp::{GcpClient, TokenProvider};

use app::{
    Action, AnyMutation, AnyTargets, IamPlanKind, Modal, SPINNER, StorageProviderFilter, StorageTab,
};
use kctl_resources::observability::Range;

/// Launch options (CLI parses flags; None scope = auto-discover accessible scopes).
#[derive(Debug, Clone, Default)]
pub struct TuiOptions {
    pub scope: Option<ScopeSpec>,
    pub view: ViewKind,
    /// Read-only mode: disable all mutation actions.
    pub readonly: bool,
    /// Optional CLI `--quota-project` override.
    pub quota_project: Option<String>,
    /// Disable mouse capture (also honored via `KCTL_NO_MOUSE=1` or `ui.mouse = false`).
    pub no_mouse: bool,
}

/// Enable mouse clicks, wheel, and button-drag (SGR) WITHOUT `?1003h` all-motion
/// tracking. `crossterm::event::EnableMouseCapture` turns on `?1003h`, which
/// floods remote/browser terminals (Cloud Shell / SSH) with escape sequences on
/// every pointer hover even though kctl never uses `MouseEventKind::Moved`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct EnableButtonMouseCapture;

impl crossterm::Command for EnableButtonMouseCapture {
    fn write_ansi(&self, f: &mut impl std::fmt::Write) -> std::fmt::Result {
        f.write_str("\x1b[?1000h\x1b[?1002h\x1b[?1006h")
    }

    #[cfg(windows)]
    fn execute_winapi(&self) -> std::io::Result<()> {
        crossterm::event::EnableMouseCapture.execute_winapi()
    }
}

/// Mirror of [EnableButtonMouseCapture]: disables `?1006l`, `?1002l`, `?1000l`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct DisableButtonMouseCapture;

impl crossterm::Command for DisableButtonMouseCapture {
    fn write_ansi(&self, f: &mut impl std::fmt::Write) -> std::fmt::Result {
        f.write_str("\x1b[?1006l\x1b[?1002l\x1b[?1000l")
    }

    #[cfg(windows)]
    fn execute_winapi(&self) -> std::io::Result<()> {
        crossterm::event::DisableMouseCapture.execute_winapi()
    }
}

/// Atomic frame synchronization (DEC mode 2026) for real terminal backends;
/// no-op for headless `TestBackend`.
trait FrameSync {
    fn begin_sync(&mut self) {}
    fn end_sync(&mut self) {}
}

impl<W: Write> FrameSync for CrosstermBackend<W> {
    fn begin_sync(&mut self) {
        let _ = crossterm::queue!(self, BeginSynchronizedUpdate);
    }

    fn end_sync(&mut self) {
        let _ = crossterm::execute!(self, EndSynchronizedUpdate);
    }
}

impl FrameSync for ratatui::backend::TestBackend {}

/// Cadence tuning for spinner animation and bursty redraw pacing.
#[derive(Debug, Clone, Copy)]
struct RenderPacing {
    spinner_interval: Duration,
    min_frame_interval: Duration,
}

impl RenderPacing {
    fn detect() -> Self {
        if is_remote_session() {
            Self {
                spinner_interval: Duration::from_millis(200),
                min_frame_interval: Duration::from_millis(50),
            }
        } else {
            Self {
                spinner_interval: Duration::from_millis(120),
                min_frame_interval: Duration::from_millis(16),
            }
        }
    }

    fn headless() -> Self {
        Self {
            spinner_interval: Duration::from_millis(120),
            min_frame_interval: Duration::ZERO,
        }
    }
}

/// True when running inside GCP Cloud Shell or an SSH session where terminal
/// bandwidth and round-trip latency benefit from gentler frame pacing.
fn is_remote_session() -> bool {
    let env_set = |k: &str| std::env::var(k).is_ok_and(|v| !v.trim().is_empty());
    std::env::var("CLOUD_SHELL").is_ok_and(|v| v.eq_ignore_ascii_case("true") || v == "1")
        || env_set("SSH_CONNECTION")
        || env_set("SSH_TTY")
}

/// Filter out terminal events that kctl ignores so they never trigger a redraw.
fn is_actionable_event(ev: &Event) -> bool {
    match ev {
        Event::Key(k) => k.kind != KeyEventKind::Release,
        Event::Mouse(m) => !matches!(m.kind, MouseEventKind::Moved),
        Event::Resize(_, _) | Event::Paste(_) => true,
        Event::FocusGained | Event::FocusLost => false,
    }
}

/// Discrete keyboard/paste/resize events flush immediately (0ms artificial lag),
/// whereas continuous mouse drag/wheel or background chunks obey frame pacing.
fn is_discrete_event(ev: &Event) -> bool {
    matches!(ev, Event::Key(_) | Event::Paste(_) | Event::Resize(_, _))
}

fn init_buffered_terminal(
    mouse_enabled: bool,
) -> std::io::Result<ratatui::Terminal<CrosstermBackend<BufWriter<Stdout>>>> {
    enable_raw_mode()?;
    let mut out = BufWriter::with_capacity(64 * 1024, std::io::stdout());
    if let Err(e) = crossterm::queue!(out, EnterAlternateScreen)
        .and_then(|_| {
            if mouse_enabled {
                crossterm::queue!(out, EnableButtonMouseCapture)
            } else {
                Ok(())
            }
        })
        .and_then(|_| out.flush())
    {
        let _ = disable_raw_mode();
        return Err(e);
    }
    let backend = CrosstermBackend::new(out);
    ratatui::Terminal::new(backend)
}

fn restore_terminal(mouse_enabled: bool) {
    let mut out = std::io::stdout();
    let _ = crossterm::queue!(out, EndSynchronizedUpdate);
    if mouse_enabled {
        let _ = crossterm::queue!(out, DisableButtonMouseCapture);
    }
    let _ = crossterm::execute!(out, LeaveAlternateScreen, crossterm::cursor::Show);
    let _ = disable_raw_mode();
}

/// Run the explorer. Refuses non-TTY environments (invariant: safe by default).
pub async fn run(opts: TuiOptions) -> anyhow::Result<()> {
    use std::io::IsTerminal;
    if !std::io::stdin().is_terminal() || !std::io::stdout().is_terminal() {
        anyhow::bail!("kctl tui requires an interactive TTY");
    }

    let cfg = load_config().await?;
    let profile = active_profile(&cfg).await?;
    let quota = resolve_quota_project(opts.quota_project.as_deref(), &cfg, profile.as_ref());
    let mut mode_map = profile
        .as_ref()
        .map(|p| p.mode_map())
        .unwrap_or_else(default_mode_map);
    let profile_name = profile
        .as_ref()
        .map(|p| p.name.clone())
        .unwrap_or_else(|| "none".into());

    let mut app = App::new(
        profile_name,
        quota.clone().unwrap_or_else(|| "-".into()),
        mode_map.clone(),
        opts.view,
    );
    app.readonly = opts.readonly || cfg.defaults.readonly;
    app.theme = match cfg.defaults.skin.as_deref() {
        Some(s) => theme::Palette::by_name(s),
        None => theme::Palette::from_env(),
    };
    app.load_layouts(&cfg.defaults.layouts);
    app.load_bookmarks(&cfg.defaults.bookmarks);
    app.ai = cfg.defaults.ai.clone();
    app.apply_ui_config(&cfg.defaults.ui);
    // Any launch without an explicit scope lands on the lazy welcome page
    // (zero API calls); the chosen view is kept as the pending load target.
    // An explicit scope loads immediately.
    app.welcome = opts.scope.is_none();
    let initial = if app.welcome {
        None
    } else {
        Some(opts.scope.unwrap_or_else(ScopeSpec::accessible))
    };

    let audit: kctl_gcp::client::AuditLog =
        std::sync::Arc::new(std::sync::Mutex::new(std::collections::VecDeque::new()));
    app.audit = audit.clone();
    let tokens = Arc::new(TokenProvider::new());
    let client = Arc::new(GcpClient::new(tokens, quota).await?.with_audit(audit));
    let (tx, mut rx) = mpsc::channel::<AppEvent>(256);
    let mut cancel = CancellationToken::new();
    if let Some(spec) = initial {
        app.set_scope(spec.clone());
        worker::spawn_load(
            client.clone(),
            worker::LoadRequest {
                spec,
                mode_map: mode_map.clone(),
                cached: None,
                view: app.view,
                generation: app.generation,
            },
            tx.clone(),
            cancel.child_token(),
        );
    } else {
        app.loading = false;
        app.status = if app.welcome {
            "welcome — Enter discover | P pick | 1-5 views | : commands".into()
        } else {
            "no scope — P pick | :scope auto | org/<id> | folder/<id> | proj/<id>".into()
        };
    }

    // Forward real terminal events into the loop's input channel (headless
    // callers feed the same channel directly — see run_headless).
    let (input_tx, mut input_rx) = mpsc::channel::<Event>(256);
    tokio::spawn(async move {
        let mut es = crossterm::event::EventStream::new();
        while let Some(res) = es.next().await {
            match res {
                Ok(ev) => {
                    if input_tx.send(ev).await.is_err() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    });
    let mouse_enabled = !opts.no_mouse
        && cfg.defaults.ui.mouse
        && std::env::var("KCTL_NO_MOUSE").as_deref() != Ok("1");
    let mut terminal = init_buffered_terminal(mouse_enabled)?;
    // Always restore the terminal, even on panic.
    let hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        restore_terminal(mouse_enabled);
        hook(info);
    }));
    let result = event_loop(
        &mut terminal,
        &mut app,
        &mut input_rx,
        &mut rx,
        &client,
        &mut mode_map,
        &tx,
        &mut cancel,
        RenderPacing::detect(),
    )
    .await;
    restore_terminal(mouse_enabled);
    result
}

/// Lazily initialized AWS client + region + warning for multi-cloud Storage operations.
/// Never initialized on startup so GCP-only sessions incur zero AWS overhead.
#[derive(Default)]
struct AwsSession {
    initialized: bool,
    client: Option<Arc<AwsClient>>,
    default_region: String,
    init_warning: Option<String>,
}

impl AwsSession {
    async fn get_or_init(&mut self) -> (Option<Arc<AwsClient>>, String, Option<String>) {
        if !self.initialized {
            self.initialized = true;
            let (auth_cfg, region) = match load_config().await {
                Ok(cfg) => match active_profile(&cfg).await {
                    Ok(Some(p)) => {
                        let region = p
                            .aws
                            .default_regions
                            .first()
                            .cloned()
                            .unwrap_or_else(|| "us-east-1".into());
                        (
                            AwsAuthConfig {
                                profile: p.aws.profile,
                                assume_role_name: p.aws.assume_role_name,
                                external_id: p.aws.external_id,
                                ..AwsAuthConfig::default()
                            },
                            region,
                        )
                    }
                    _ => (AwsAuthConfig::default(), "us-east-1".into()),
                },
                Err(_) => (AwsAuthConfig::default(), "us-east-1".into()),
            };
            self.default_region = region;
            match AwsClient::new(auth_cfg).await {
                Ok(c) => {
                    self.client = Some(Arc::new(c));
                    self.init_warning = None;
                }
                Err(e) => {
                    self.client = None;
                    self.init_warning = Some(format!("aws.s3: {e}"));
                }
            }
        }
        (
            self.client.clone(),
            self.default_region.clone(),
            self.init_warning.clone(),
        )
    }

    fn reset(&mut self) {
        self.initialized = false;
        self.client = None;
        self.default_region.clear();
        self.init_warning = None;
    }
}

/// Cancel stale work and start a fresh load for the current scope+view.
/// force bypasses the session scope cache (explicit reload / profile switch).
#[allow(clippy::too_many_arguments)]
async fn reload_current(
    app: &mut App,
    client: &Arc<GcpClient>,
    aws_session: &mut AwsSession,
    mode_map: &BTreeMap<String, String>,
    tx: &mpsc::Sender<AppEvent>,
    cancel: &mut CancellationToken,
    force: bool,
) {
    if app.view == ViewKind::Storage {
        app.clear_secret_payload();
        cancel.cancel();
        *cancel = CancellationToken::new();
        let spec = app.spec.clone();
        if let Some(s) = spec.clone() {
            app.set_scope(s);
        } else {
            app.generation = app.generation.wrapping_add(1);
            app.loading = true;
        }
        let cached = if force {
            None
        } else {
            spec.as_ref().and_then(|s| app.fresh_scope_cache(s))
        };
        let (aws_client, aws_region, aws_warn) =
            if app.storage.provider_filter != StorageProviderFilter::Gcp {
                aws_session.get_or_init().await
            } else {
                (None, "us-east-1".into(), None)
            };
        app.storage.loading = true;
        app.storage.error = None;
        worker::spawn_storage_discover(
            client.clone(),
            aws_client,
            aws_region,
            aws_warn,
            spec,
            mode_map.clone(),
            cached,
            app.storage.provider_filter,
            app.generation,
            tx.clone(),
            cancel.child_token(),
        );
        return;
    }
    let Some(spec) = app.spec.clone() else { return };
    app.clear_secret_payload();
    cancel.cancel();
    *cancel = CancellationToken::new();
    app.set_scope(spec.clone());
    let cached = if force {
        None
    } else {
        app.fresh_scope_cache(&spec)
    };
    if app.view == ViewKind::Iam {
        worker::spawn_iam_load(
            client.clone(),
            spec,
            mode_map.clone(),
            cached,
            app.generation,
            tx.clone(),
            cancel.child_token(),
        );
        return;
    }
    if app.view == ViewKind::Secrets {
        app.secrets.loading = true;
        app.secrets.error = None;
        worker::spawn_secrets_load(
            client.clone(),
            spec,
            mode_map.clone(),
            cached,
            app.generation,
            tx.clone(),
            cancel.child_token(),
        );
        return;
    }
    worker::spawn_load(
        client.clone(),
        worker::LoadRequest {
            spec,
            mode_map: mode_map.clone(),
            cached,
            view: app.view,
            generation: app.generation,
        },
        tx.clone(),
        cancel.child_token(),
    );
}

/// Drive the event loop headlessly with a scripted input sequence (TestBackend).
///
/// Returns the final rendered frame. The input channel is closed after the
/// script, so the loop exits once the script is consumed (or on `q`). Used by
/// tests and `kctl tui --snapshot` — no TTY required.
pub async fn run_headless(
    app: &mut App,
    client: Arc<GcpClient>,
    mut mode_map: BTreeMap<String, String>,
    script: Vec<Event>,
    inject: Vec<AppEvent>,
    width: u16,
    height: u16,
) -> anyhow::Result<String> {
    let mut terminal = ratatui::Terminal::new(ratatui::backend::TestBackend::new(width, height))?;
    let (input_tx, mut input_rx) = mpsc::channel::<Event>(256);
    for ev in script {
        input_tx.send(ev).await?;
    }
    drop(input_tx);
    let (tx, mut rx) = mpsc::channel::<AppEvent>(256);
    for ev in inject {
        tx.send(ev).await?;
    }
    let mut cancel = CancellationToken::new();
    event_loop(
        &mut terminal,
        app,
        &mut input_rx,
        &mut rx,
        &client,
        &mut mode_map,
        &tx,
        &mut cancel,
        RenderPacing::headless(),
    )
    .await?;
    Ok(terminal.backend().to_string())
}

/// Render one headless frame from config/profile (no TTY, no network discovery).
/// Powers `kctl tui --snapshot` for demos and CI smoke checks.
pub async fn snapshot(opts: TuiOptions, width: u16, height: u16) -> anyhow::Result<String> {
    let cfg = load_config().await?;
    let profile = active_profile(&cfg).await?;
    let quota = resolve_quota_project(opts.quota_project.as_deref(), &cfg, profile.as_ref());
    let mode_map = profile
        .as_ref()
        .map(|p| p.mode_map())
        .unwrap_or_else(default_mode_map);
    let profile_name = profile
        .as_ref()
        .map(|p| p.name.clone())
        .unwrap_or_else(|| "none".into());
    let mut app = App::new(
        profile_name,
        quota.clone().unwrap_or_else(|| "-".into()),
        mode_map.clone(),
        opts.view,
    );
    app.readonly = opts.readonly || cfg.defaults.readonly;
    app.theme = match cfg.defaults.skin.as_deref() {
        Some(s) => theme::Palette::by_name(s),
        None => theme::Palette::from_env(),
    };
    app.load_layouts(&cfg.defaults.layouts);
    app.load_bookmarks(&cfg.defaults.bookmarks);
    app.ai = cfg.defaults.ai.clone();
    app.apply_ui_config(&cfg.defaults.ui);
    app.welcome = opts.scope.is_none();
    if let Some(spec) = opts.scope {
        app.set_scope(spec);
    }
    app.loading = false;
    let tokens = Arc::new(TokenProvider::new());
    let client = Arc::new(GcpClient::new(tokens, quota).await?);
    run_headless(&mut app, client, mode_map, vec![], vec![], width, height).await
}

fn draw_synced<B: Backend + FrameSync>(
    terminal: &mut ratatui::Terminal<B>,
    app: &mut App,
) -> anyhow::Result<()>
where
    B::Error: Send + Sync + std::error::Error + 'static,
{
    terminal.backend_mut().begin_sync();
    let res = terminal.draw(|f| ui::render(f, app)).map(|_| ());
    terminal.backend_mut().end_sync();
    res?;
    Ok(())
}

#[allow(clippy::too_many_arguments)] // event-loop wiring: terminal+app+input+worker+client+scope+tx+cancel+pacing
async fn event_loop<B: Backend + FrameSync>(
    terminal: &mut ratatui::Terminal<B>,
    app: &mut App,
    input_rx: &mut mpsc::Receiver<Event>,
    rx: &mut mpsc::Receiver<AppEvent>,
    client: &Arc<GcpClient>,
    mode_map: &mut BTreeMap<String, String>,
    tx: &mpsc::Sender<AppEvent>,
    cancel: &mut CancellationToken,
    pacing: RenderPacing,
) -> anyhow::Result<()>
where
    B::Error: Send + Sync + std::error::Error + 'static,
{
    let mut tick = tokio::time::interval(Duration::from_millis(50));
    let mut dirty = true;
    let mut flush_immediate = true;
    let mut last_draw = Instant::now()
        .checked_sub(pacing.min_frame_interval)
        .unwrap_or_else(Instant::now);
    let mut last_spinner = Instant::now();
    let mut ai_cache: Option<(kctl_core::config::AiConfig, kctl_ai::Client)> = None;
    let mut aws_session = AwsSession::default();
    let mut agent_cancel = cancel.child_token();
    loop {
        if dirty && (flush_immediate || last_draw.elapsed() >= pacing.min_frame_interval) {
            draw_synced(terminal, app)?;
            dirty = false;
            flush_immediate = false;
            last_draw = Instant::now();
        }
        let action = tokio::select! {
            maybe = input_rx.recv() => match maybe {
                Some(ev) => {
                    let mut act = Action::Nothing;
                    if is_actionable_event(&ev) {
                        dirty = true;
                        flush_immediate |= is_discrete_event(&ev);
                        act = keys::handle(app, ev);
                    }
                    // Coalesce bursty input (key-repeat, wheel scroll, drag) before painting once.
                    let mut drained = 0usize;
                    while matches!(act, Action::Nothing) && !app.should_quit && drained < 64 {
                        match input_rx.try_recv() {
                            Ok(more) => {
                                drained += 1;
                                if is_actionable_event(&more) {
                                    dirty = true;
                                    flush_immediate |= is_discrete_event(&more);
                                    act = keys::handle(app, more);
                                }
                            }
                            Err(_) => break,
                        }
                    }
                    act
                }
                None => {
                    // Input closed (headless script end / terminal EOF): drain
                    // pending worker events so none are lost, flush once, then exit.
                    while let Ok(ev) = rx.try_recv() {
                        dirty = true;
                        let refresh = matches!(
                            ev,
                            AppEvent::ApplyDone { .. }
                                | AppEvent::IamApplyDone { .. }
                                | AppEvent::StorageApplyDone { .. }
                        );
                        app.apply(ev);
                        if refresh {
                            app.view_cache.clear();
                            reload_current(
                                app,
                                client,
                                &mut aws_session,
                                mode_map,
                                tx,
                                cancel,
                                false,
                            )
                            .await;
                        }
                    }
                    if dirty {
                        draw_synced(terminal, app)?;
                    }
                    break;
                }
            },
            Some(ev) = rx.recv() => {
                dirty = true;
                // Coalesce bursty worker events (e.g. discovery chunks) before painting once.
                let mut need_refresh = matches!(
                    ev,
                    AppEvent::ApplyDone { .. } | AppEvent::IamApplyDone { .. }
                );
                let mut need_storage_refresh = matches!(ev, AppEvent::StorageApplyDone { .. });
                app.apply(ev);
                while let Ok(more) = rx.try_recv() {
                    need_refresh |= matches!(
                        more,
                        AppEvent::ApplyDone { .. } | AppEvent::IamApplyDone { .. }
                    );
                    need_storage_refresh |= matches!(more, AppEvent::StorageApplyDone { .. });
                    app.apply(more);
                }
                if need_refresh {
                    // Re-discover after an apply so the table reflects new state.
                    app.view_cache.clear();
                    reload_current(
                        app,
                        client,
                        &mut aws_session,
                        mode_map,
                        tx,
                        cancel,
                        false,
                    )
                    .await;
                } else if need_storage_refresh {
                    if app.view == ViewKind::Storage
                        && app.storage.tab == StorageTab::Objects
                        && let Some(bucket) = app.storage.active_bucket().cloned()
                    {
                        let prefix = app.storage.prefix.clone();
                        let request_id = app.storage.next_request_id();
                        app.storage.objects_loading = true;
                        let (aws_client, _, _) =
                            if bucket.bucket.provider == kctl_cloud::CloudProvider::Aws {
                                aws_session.get_or_init().await
                            } else {
                                (None, String::new(), None)
                            };
                        worker::spawn_storage_objects_page(
                            client.clone(),
                            aws_client,
                            bucket,
                            prefix,
                            None,
                            false,
                            app.generation,
                            request_id,
                            tx.clone(),
                            cancel.child_token(),
                        );
                    } else {
                        reload_current(
                            app,
                            client,
                            &mut aws_session,
                            mode_map,
                            tx,
                            cancel,
                            false,
                        )
                        .await;
                    }
                }
                Action::Nothing
            }
            _ = tick.tick() => {
                let agent_running = matches!(&app.modal, Modal::Agent(s) if s.running);
                if (app.loading || agent_running) && last_spinner.elapsed() >= pacing.spinner_interval {
                    app.spinner = (app.spinner + 1) % SPINNER.len();
                    last_spinner = Instant::now();
                    dirty = true;
                }
                // Auto-refresh the monitoring pane on its polling deadline.
                if let Modal::Monitor(s) = &mut app.modal
                    && !s.loading && !s.paused && Instant::now() >= s.next_refresh {
                        s.loading = true;
                        dirty = true;
                        s.next_refresh = Instant::now() + Duration::from_secs(s.refresh_secs);
                        worker::spawn_monitor(
                            client.clone(), s.target.clone(), s.range, s.severity.clone(),
                            s.generation, tx.clone(), cancel.child_token(),
                        );
                    }
                // Poll Cloud Logging incrementally (~3s at 50ms tick) while stream logs are following.
                if let Some(s) = &mut app.logs
                    && s.follow
                    && !s.loading
                {
                    s.ticks = s.ticks.saturating_add(1);
                    if s.ticks >= 60 {
                        s.ticks = 0;
                        s.loading = true;
                        dirty = true;
                        worker::spawn_logs(
                            client.clone(),
                            s.target.clone(),
                            s.severity.clone(),
                            s.last_ts.clone(),
                            s.generation,
                            tx.clone(),
                            cancel.child_token(),
                        );
                    }
                }
                // Auto-refresh the investigation board (not while a drill is open).
                if let Modal::Investigate(s) = &mut app.modal
                    && !s.loading && !s.paused && s.drill.is_none() && Instant::now() >= s.next_refresh {
                        s.loading = true;
                        dirty = true;
                        s.next_refresh = Instant::now() + Duration::from_secs(s.refresh_secs);
                        worker::spawn_investigate(
                            client.clone(), s.target.clone(), s.range,
                            s.generation, tx.clone(), cancel.child_token(),
                        );
                    }
                Action::Nothing
            }
        };
        // Fullscreen is a per-modal session flag; reset once the modal closes.
        if matches!(app.modal, Modal::None) {
            app.modal_fullscreen = false;
        }
        match action {
            Action::Reload(spec) => {
                app.welcome = false;
                app.view_cache.clear();
                if let Some(prev) = app.spec.as_ref()
                    && prev != &spec
                {
                    app.scope_history.push(prev.clone());
                    if app.scope_history.len() > 32 {
                        app.scope_history.remove(0);
                    }
                }
                app.spec = Some(spec);
                reload_current(app, client, &mut aws_session, mode_map, tx, cancel, true).await;
            }
            Action::PrevScope(spec) => {
                app.welcome = false;
                app.view_cache.clear();
                app.spec = Some(spec);
                reload_current(app, client, &mut aws_session, mode_map, tx, cancel, false).await;
            }
            Action::SwitchView(view) => {
                app.clear_secret_payload();
                if app.view != view {
                    app.view_history.push(app.view);
                    if app.view_history.len() > 32 {
                        app.view_history.remove(0);
                    }
                }
                app.view = view;
                app.welcome = false;
                if app.spec.is_none() {
                    // First view chosen from the welcome page: default to auto.
                    app.spec = Some(ScopeSpec::accessible());
                }
                if !app.restore_cached_view(view) {
                    reload_current(app, client, &mut aws_session, mode_map, tx, cancel, false)
                        .await;
                }
            }
            Action::PrevView => {
                app.clear_secret_payload();
                if let Some(prev) = app.view_history.pop() {
                    app.view = prev;
                    if app.spec.is_some() && !app.restore_cached_view(prev) {
                        reload_current(app, client, &mut aws_session, mode_map, tx, cancel, false)
                            .await;
                    }
                }
            }
            Action::Apply { mutation, targets } => match (mutation, targets) {
                (AnyMutation::Ma(m), AnyTargets::Ma(t)) => {
                    if let Some(service) =
                        app.view.service().or_else(|| t.first().map(|r| r.service))
                    {
                        worker::spawn_apply(
                            client.clone(),
                            service,
                            t,
                            m,
                            app.generation,
                            tx.clone(),
                            cancel.child_token(),
                        );
                    }
                }
                (AnyMutation::Run(m), AnyTargets::Run(t)) => {
                    worker::spawn_apply_run(
                        client.clone(),
                        t,
                        m,
                        app.generation,
                        tx.clone(),
                        cancel.child_token(),
                    );
                }
                (AnyMutation::Secret(plan), AnyTargets::Secret(_)) => {
                    worker::spawn_secrets_apply(
                        client.clone(),
                        plan,
                        app.generation,
                        tx.clone(),
                        cancel.child_token(),
                    );
                }
                (AnyMutation::Storage { title, payload }, AnyTargets::Storage(_)) => {
                    let (aws_client, _, _) =
                        if matches!(payload, app::StorageApplyPayload::S3 { .. }) {
                            aws_session.get_or_init().await
                        } else {
                            (None, String::new(), None)
                        };
                    worker::spawn_storage_apply(
                        client.clone(),
                        aws_client,
                        title,
                        payload,
                        app.generation,
                        tx.clone(),
                        cancel.child_token(),
                    );
                }
                _ => {}
            },
            Action::OpenMonitor(target) => {
                let (range, severity) = match &app.modal {
                    Modal::Monitor(s) => (s.range, s.severity.clone()),
                    _ => (Range::H1, None),
                };
                worker::spawn_monitor(
                    client.clone(),
                    target,
                    range,
                    severity,
                    app.generation,
                    tx.clone(),
                    cancel.child_token(),
                );
            }
            Action::RefreshMonitor => {
                if let Modal::Monitor(s) = &app.modal {
                    worker::spawn_monitor(
                        client.clone(),
                        s.target.clone(),
                        s.range,
                        s.severity.clone(),
                        s.generation,
                        tx.clone(),
                        cancel.child_token(),
                    );
                }
            }
            Action::OpenExplain { facts, target } => {
                worker::spawn_explain(
                    client.clone(),
                    *facts,
                    target,
                    app.generation,
                    tx.clone(),
                    cancel.child_token(),
                );
            }
            Action::RefreshExplain => {
                if let Modal::Explain(s) = &app.modal
                    && let Some(t) = &s.target
                {
                    worker::spawn_explain(
                        client.clone(),
                        s.facts.clone(),
                        t.clone(),
                        s.generation,
                        tx.clone(),
                        cancel.child_token(),
                    );
                }
            }
            Action::AiExplain {
                facts,
                findings,
                generation,
            } => {
                let ai_res = match &ai_cache {
                    Some((cfg, cached)) if cfg == &app.ai => Ok(cached.clone()),
                    _ => match kctl_ai::Client::build(
                        &app.ai,
                        Some(client.tokens()),
                        client.quota_project(),
                    )
                    .await
                    {
                        Ok(built) => {
                            ai_cache = Some((app.ai.clone(), built.clone()));
                            Ok(built)
                        }
                        Err(e) => Err(e),
                    },
                };
                match ai_res {
                    Ok(ai_client) => worker::spawn_ai_explain(
                        ai_client,
                        *facts,
                        findings,
                        generation,
                        tx.clone(),
                        cancel.child_token(),
                    ),
                    Err(e) => {
                        let tx = tx.clone();
                        tokio::spawn(async move {
                            let _ = tx
                                .send(AppEvent::AiError {
                                    generation,
                                    message: e.to_string(),
                                })
                                .await;
                        });
                    }
                }
            }
            Action::RunAgent {
                messages,
                context,
                generation,
                ..
            } => {
                agent_cancel.cancel();
                agent_cancel = cancel.child_token();
                let ai_res = match &ai_cache {
                    Some((cfg, cached)) if cfg == &app.ai => Ok(cached.clone()),
                    _ => match kctl_ai::Client::build(
                        &app.ai,
                        Some(client.tokens()),
                        client.quota_project(),
                    )
                    .await
                    {
                        Ok(built) => {
                            ai_cache = Some((app.ai.clone(), built.clone()));
                            Ok(built)
                        }
                        Err(e) => Err(e),
                    },
                };
                match ai_res {
                    Ok(ai) => worker::spawn_agent(
                        ai,
                        client.clone(),
                        messages,
                        *context,
                        kctl_ai::AgentOptions {
                            max_turns: app.ai.max_turns.max(1),
                            context_window: app.ai.context_window,
                            mask_keep_turns: app.ai.mask_keep_turns,
                            compaction: app.ai.compaction,
                            ..Default::default()
                        },
                        generation,
                        tx.clone(),
                        agent_cancel.clone(),
                    ),
                    Err(e) => {
                        let tx = tx.clone();
                        tokio::spawn(async move {
                            let _ = tx
                                .send(AppEvent::AgentError {
                                    generation,
                                    message: e.to_string(),
                                })
                                .await;
                        });
                    }
                }
            }
            Action::CancelAgent => {
                agent_cancel.cancel();
                agent_cancel = cancel.child_token();
            }
            Action::OpenInvestigate(target) => {
                let range = match &app.modal {
                    Modal::Investigate(s) => s.range,
                    _ => Range::H1,
                };
                worker::spawn_investigate(
                    client.clone(),
                    target,
                    range,
                    app.generation,
                    tx.clone(),
                    cancel.child_token(),
                );
            }
            Action::RefreshInvestigate => {
                if let Modal::Investigate(s) = &app.modal {
                    worker::spawn_investigate(
                        client.clone(),
                        s.target.clone(),
                        s.range,
                        s.generation,
                        tx.clone(),
                        cancel.child_token(),
                    );
                }
            }
            Action::DrillTrace { project, trace_id } => {
                let generation = match &app.modal {
                    Modal::Investigate(s) => s.generation,
                    _ => app.generation,
                };
                worker::spawn_drill_trace(
                    client.clone(),
                    project,
                    trace_id,
                    generation,
                    tx.clone(),
                    cancel.child_token(),
                );
            }
            Action::DrillGroupLogs { name } => {
                if let Modal::Investigate(s) = &app.modal {
                    worker::spawn_drill_group_logs(
                        client.clone(),
                        s.target.clone(),
                        name,
                        s.generation,
                        tx.clone(),
                        cancel.child_token(),
                    );
                }
            }
            Action::LoadProfile(name) => match kctl_core::config::load_profile(&name).await {
                Ok(p) => {
                    *mode_map = p.mode_map();
                    app.mode_map = mode_map.clone();
                    app.profile_name = p.name.clone();
                    aws_session.reset();
                    app.status = format!("profile: {}", p.name);
                    reload_current(app, client, &mut aws_session, mode_map, tx, cancel, true).await;
                }
                Err(e) => app.status = format!("profile error: {e}"),
            },
            Action::SaveLayouts(layouts) => {
                // Best-effort persistence off the event loop (async, current-thread).
                tokio::spawn(async move {
                    if let Ok(mut cfg) = kctl_core::config::load_config().await {
                        cfg.defaults.layouts = layouts;
                        let _ = kctl_core::config::write_config(&cfg).await;
                    }
                });
            }
            Action::SaveBookmarks(bookmarks) => {
                tokio::spawn(async move {
                    if let Ok(mut cfg) = kctl_core::config::load_config().await {
                        cfg.defaults.bookmarks = bookmarks;
                        let _ = kctl_core::config::write_config(&cfg).await;
                    }
                });
            }
            Action::RefreshStorage => {
                reload_current(app, client, &mut aws_session, mode_map, tx, cancel, true).await;
            }
            Action::StorageListObjects {
                bucket,
                prefix,
                page_token,
                append,
                generation,
                request_id,
            } => {
                let (aws_client, _, _) = if bucket.bucket.provider == kctl_cloud::CloudProvider::Aws
                {
                    aws_session.get_or_init().await
                } else {
                    (None, String::new(), None)
                };
                worker::spawn_storage_objects_page(
                    client.clone(),
                    aws_client,
                    bucket,
                    prefix,
                    page_token,
                    append,
                    generation,
                    request_id,
                    tx.clone(),
                    cancel.child_token(),
                );
            }
            Action::StoragePreviewObject {
                bucket,
                key,
                generation,
                request_id,
            } => {
                let (aws_client, _, _) = if bucket.bucket.provider == kctl_cloud::CloudProvider::Aws
                {
                    aws_session.get_or_init().await
                } else {
                    (None, String::new(), None)
                };
                worker::spawn_storage_preview(
                    client.clone(),
                    aws_client,
                    bucket,
                    key,
                    generation,
                    request_id,
                    tx.clone(),
                    cancel.child_token(),
                );
            }
            Action::StorageDownloadObject {
                bucket,
                key,
                dest_path,
                generation,
            } => {
                let (aws_client, _, _) = if bucket.bucket.provider == kctl_cloud::CloudProvider::Aws
                {
                    aws_session.get_or_init().await
                } else {
                    (None, String::new(), None)
                };
                worker::spawn_storage_download(
                    client.clone(),
                    aws_client,
                    bucket,
                    key,
                    dest_path,
                    generation,
                    tx.clone(),
                    cancel.child_token(),
                );
            }
            Action::StoragePlanUpload {
                bucket,
                local_path,
                object_key,
                content_type,
                generation,
            } => {
                let (aws_client, _, _) = if bucket.bucket.provider == kctl_cloud::CloudProvider::Aws
                {
                    aws_session.get_or_init().await
                } else {
                    (None, String::new(), None)
                };
                worker::spawn_storage_plan_upload(
                    client.clone(),
                    aws_client,
                    bucket,
                    local_path,
                    object_key,
                    content_type,
                    generation,
                    tx.clone(),
                    cancel.child_token(),
                );
            }
            Action::StoragePlanDelete {
                bucket,
                keys,
                generation,
            } => {
                let (aws_client, _, _) = if bucket.bucket.provider == kctl_cloud::CloudProvider::Aws
                {
                    aws_session.get_or_init().await
                } else {
                    (None, String::new(), None)
                };
                worker::spawn_storage_plan_delete(
                    client.clone(),
                    aws_client,
                    bucket,
                    keys,
                    generation,
                    tx.clone(),
                    cancel.child_token(),
                );
            }
            Action::StoragePlanHarden {
                bucket,
                spec,
                kms_key_name,
                generation,
            } => {
                let (aws_client, _, _) = if bucket.bucket.provider == kctl_cloud::CloudProvider::Aws
                {
                    aws_session.get_or_init().await
                } else {
                    (None, String::new(), None)
                };
                worker::spawn_storage_plan_harden(
                    client.clone(),
                    aws_client,
                    bucket,
                    spec,
                    kms_key_name,
                    generation,
                    tx.clone(),
                    cancel.child_token(),
                );
            }
            Action::LoadLogs {
                target,
                severity,
                since,
                generation,
            } => {
                worker::spawn_logs(
                    client.clone(),
                    target,
                    severity,
                    since,
                    generation,
                    tx.clone(),
                    cancel.child_token(),
                );
            }
            Action::LoadAccessibleScopes => {
                let generation = match &app.modal {
                    Modal::ScopePicker(s) => s.generation,
                    _ => app.generation,
                };
                worker::spawn_accessible_scopes(
                    client.clone(),
                    mode_map.clone(),
                    generation,
                    tx.clone(),
                    cancel.child_token(),
                );
            }
            Action::IamDossier { member, generation } => {
                if let Some(spec) = app.spec.clone() {
                    worker::spawn_iam_dossier(
                        client.clone(),
                        member,
                        spec,
                        app.iam.bindings.clone(),
                        generation,
                        tx.clone(),
                        cancel.child_token(),
                    );
                } else if let Modal::IamDossier(s) = &mut app.modal {
                    s.loading = false;
                    s.error = Some("IAM dossier needs a scope".into());
                }
            }
            Action::IamPlanPolicy {
                targets,
                mutation,
                generation,
            } => {
                worker::spawn_iam_plan_policy(
                    client.clone(),
                    targets,
                    mutation,
                    generation,
                    tx.clone(),
                    cancel.child_token(),
                );
            }
            Action::IamPlanRole {
                mutation,
                generation,
            } => {
                worker::spawn_iam_plan_role(
                    client.clone(),
                    mutation,
                    generation,
                    tx.clone(),
                    cancel.child_token(),
                );
            }
            Action::IamApply {
                title,
                plan,
                generation,
            } => match plan {
                IamPlanKind::Policy(plan) => worker::spawn_iam_apply_policy(
                    client.clone(),
                    title,
                    plan,
                    generation,
                    tx.clone(),
                    cancel.child_token(),
                ),
                IamPlanKind::Role(plan) => worker::spawn_iam_apply_role(
                    client.clone(),
                    title,
                    plan,
                    generation,
                    tx.clone(),
                    cancel.child_token(),
                ),
            },
            Action::SecretLoadVersions {
                project,
                secret_id,
                generation,
            } => {
                worker::spawn_secret_versions_load(
                    client.clone(),
                    project,
                    secret_id,
                    generation,
                    tx.clone(),
                    cancel.child_token(),
                );
            }
            Action::SecretAccess {
                project,
                secret_id,
                version_id,
                generation,
            } => {
                worker::spawn_secret_access(
                    client.clone(),
                    project,
                    secret_id,
                    version_id,
                    generation,
                    tx.clone(),
                    cancel.child_token(),
                );
            }
            Action::SecretsPlan { ops, generation } => {
                worker::spawn_secrets_plan(
                    client.clone(),
                    ops,
                    generation,
                    tx.clone(),
                    cancel.child_token(),
                );
            }
            Action::SecretsPlanAddVersionFile {
                project,
                secret_id,
                path,
                generation,
            } => {
                worker::spawn_secrets_plan_add_version_file(
                    client.clone(),
                    project,
                    secret_id,
                    path,
                    generation,
                    tx.clone(),
                    cancel.child_token(),
                );
            }
            Action::Nothing => {}
        }
        if app.should_quit {
            break;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
    use kctl_resources::CaiAdapter;
    use serde_json::json;

    fn key(c: KeyCode) -> Event {
        Event::Key(KeyEvent::new(c, KeyModifiers::NONE))
    }

    async fn client() -> Arc<GcpClient> {
        Arc::new(
            GcpClient::new(Arc::new(TokenProvider::new()), None)
                .await
                .unwrap(),
        )
    }

    fn app_with_rows() -> App {
        let mut app = App::new("p".into(), "q".into(), default_mode_map(), ViewKind::Cai);
        app.rows = std::sync::Arc::new(
            (0..3)
                .map(|i| {
                    let v = json!({"name": format!("//run.googleapis.com/projects/p/locations/l/services/s{i}"), "assetType": "run.googleapis.com/Service", "state": "ACTIVE"});
                    app::Row::Cai(CaiAdapter::normalize(&v))
                })
                .collect(),
        );
        app.haystacks = std::sync::Arc::new(app.rows.iter().map(|r| r.haystack()).collect());
        app.filtered = (0..3).collect();
        app.table_state.select(Some(0));
        app
    }

    #[tokio::test]
    async fn headless_navigation_and_quit() {
        let mut app = app_with_rows();
        let script = vec![
            key(KeyCode::Char('j')),
            key(KeyCode::Char('j')),
            key(KeyCode::Char('k')),
            key(KeyCode::Char('q')),
        ];
        let frame = run_headless(
            &mut app,
            client().await,
            default_mode_map(),
            script,
            vec![],
            100,
            30,
        )
        .await
        .unwrap();
        assert!(app.should_quit);
        assert_eq!(app.table_state.selected(), Some(1));
        assert!(frame.contains("kctl"));
    }

    #[tokio::test]
    async fn headless_help_and_command_palette() {
        let mut app = app_with_rows();
        let script = vec![
            key(KeyCode::Char('?')),
            key(KeyCode::Esc),
            key(KeyCode::Char(':')),
            key(KeyCode::Char('q')),
            key(KeyCode::Enter),
        ];
        run_headless(
            &mut app,
            client().await,
            default_mode_map(),
            script,
            vec![],
            100,
            30,
        )
        .await
        .unwrap();
        assert!(app.should_quit);
    }

    #[tokio::test]
    async fn headless_processes_worker_events() {
        let mut app = App::new("p".into(), "q".into(), default_mode_map(), ViewKind::Cai);
        let generation = app.generation;
        let rows = vec![app::Row::Cai(CaiAdapter::normalize(&json!({
            "name": "//run.googleapis.com/projects/p/locations/l/services/s",
            "assetType": "run.googleapis.com/Service", "state": "ACTIVE"
        })))];
        let inject = vec![AppEvent::DiscoveryDone {
            generation,
            rows,
            warnings: vec![],
        }];
        let script = vec![key(KeyCode::Char('j')), key(KeyCode::Char('k'))];
        run_headless(
            &mut app,
            client().await,
            default_mode_map(),
            script,
            inject,
            100,
            30,
        )
        .await
        .unwrap();
        assert_eq!(app.rows.len(), 1);
    }

    #[tokio::test]
    async fn headless_view_switch_without_scope() {
        let mut app = app_with_rows();
        let script = vec![key(KeyCode::Char('1')), key(KeyCode::Char('q'))];
        run_headless(
            &mut app,
            client().await,
            default_mode_map(),
            script,
            vec![],
            100,
            30,
        )
        .await
        .unwrap();
        assert_eq!(app.view, ViewKind::Run);
        assert!(app.status.contains("scope"));
    }

    #[test]
    fn button_mouse_capture_omits_all_motion_1003h() {
        use crossterm::Command;
        let mut enable = String::new();
        EnableButtonMouseCapture.write_ansi(&mut enable).unwrap();
        assert!(enable.contains("?1000h"));
        assert!(enable.contains("?1002h"));
        assert!(enable.contains("?1006h"));
        assert!(
            !enable.contains("?1003h"),
            "must never enable all-motion hover tracking"
        );

        let mut disable = String::new();
        DisableButtonMouseCapture.write_ansi(&mut disable).unwrap();
        assert!(disable.contains("?1000l"));
        assert!(disable.contains("?1002l"));
        assert!(disable.contains("?1006l"));
    }

    #[test]
    fn actionable_event_filters_hover_and_key_release() {
        use crossterm::event::{MouseButton, MouseEvent};
        let moved = Event::Mouse(MouseEvent {
            kind: MouseEventKind::Moved,
            column: 10,
            row: 5,
            modifiers: KeyModifiers::NONE,
        });
        assert!(!is_actionable_event(&moved));

        let click = Event::Mouse(MouseEvent {
            kind: MouseEventKind::Down(MouseButton::Left),
            column: 10,
            row: 5,
            modifiers: KeyModifiers::NONE,
        });
        assert!(is_actionable_event(&click));
        assert!(!is_discrete_event(&click));

        let release = Event::Key(KeyEvent {
            code: KeyCode::Char('j'),
            modifiers: KeyModifiers::NONE,
            kind: KeyEventKind::Release,
            state: crossterm::event::KeyEventState::NONE,
        });
        assert!(!is_actionable_event(&release));
        assert!(!is_actionable_event(&Event::FocusGained));
        assert!(!is_actionable_event(&Event::FocusLost));
        assert!(is_actionable_event(&key(KeyCode::Char('j'))));
        assert!(is_discrete_event(&key(KeyCode::Char('j'))));
        assert!(is_actionable_event(&Event::Resize(120, 40)));
    }

    #[tokio::test]
    async fn headless_coalesces_burst_with_ignored_mouse_moves() {
        use crossterm::event::MouseEvent;
        let mut app = app_with_rows();
        let moved = Event::Mouse(MouseEvent {
            kind: MouseEventKind::Moved,
            column: 1,
            row: 1,
            modifiers: KeyModifiers::NONE,
        });
        let script = vec![
            moved.clone(),
            key(KeyCode::Char('j')),
            moved.clone(),
            key(KeyCode::Char('j')),
            moved,
        ];
        run_headless(
            &mut app,
            client().await,
            default_mode_map(),
            script,
            vec![],
            100,
            30,
        )
        .await
        .unwrap();
        assert_eq!(app.table_state.selected(), Some(2));
    }
}
