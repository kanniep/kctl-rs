//! k9s-style multi-scope resource explorer (ratatui 0.30 + crossterm 0.29).
//!
//! One current-thread event loop: crossterm EventStream + worker AppEvents +
//! a 30fps tick multiplexed with tokio::select. All GCP I/O runs as async
//! tasks on the same loop — no thread pools (docs/plan/02 section 5).

pub mod app;
pub mod keys;
pub mod theme;
pub mod ui;
pub mod worker;

pub use app::{App, AppEvent, ViewKind};

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use crossterm::event::Event;
use futures::StreamExt;
use ratatui::backend::Backend;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use kctl_core::config::{active_profile, default_mode_map, load_config, resolve_quota_project};
use kctl_core::scope::ScopeSpec;
use kctl_gcp::{GcpClient, TokenProvider};

use app::{Action, AnyMutation, AnyTargets, Modal, SPINNER};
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
    let mut terminal = ratatui::init();
    let _ = crossterm::execute!(std::io::stdout(), crossterm::event::EnableMouseCapture);
    // Always restore the terminal, even on panic.
    let hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let _ = crossterm::execute!(std::io::stdout(), crossterm::event::DisableMouseCapture);
        ratatui::restore();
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
    )
    .await;
    let _ = crossterm::execute!(std::io::stdout(), crossterm::event::DisableMouseCapture);
    ratatui::restore();
    result
}

/// Cancel stale work and start a fresh load for the current scope+view.
/// force bypasses the session scope cache (explicit reload / profile switch).
fn reload_current(
    app: &mut App,
    client: &Arc<GcpClient>,
    mode_map: &BTreeMap<String, String>,
    tx: &mpsc::Sender<AppEvent>,
    cancel: &mut CancellationToken,
    force: bool,
) {
    let Some(spec) = app.spec.clone() else { return };
    cancel.cancel();
    *cancel = CancellationToken::new();
    app.set_scope(spec.clone());
    let cached = if force {
        None
    } else {
        app.fresh_scope_cache(&spec)
    };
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

#[allow(clippy::too_many_arguments)] // event-loop wiring: terminal+app+input+worker+client+scope+tx+cancel
async fn event_loop<B: Backend>(
    terminal: &mut ratatui::Terminal<B>,
    app: &mut App,
    input_rx: &mut mpsc::Receiver<Event>,
    rx: &mut mpsc::Receiver<AppEvent>,
    client: &Arc<GcpClient>,
    mode_map: &mut BTreeMap<String, String>,
    tx: &mpsc::Sender<AppEvent>,
    cancel: &mut CancellationToken,
) -> anyhow::Result<()>
where
    B::Error: Send + Sync + std::error::Error + 'static,
{
    let mut tick = tokio::time::interval(Duration::from_millis(33));
    let mut dirty = true;
    let mut ai_cache: Option<(kctl_core::config::AiConfig, kctl_ai::Client)> = None;
    let mut agent_cancel = cancel.child_token();
    loop {
        if dirty {
            terminal.draw(|f| ui::render(f, app))?;
            dirty = false;
        }
        let action = tokio::select! {
            maybe = input_rx.recv() => match maybe {
                Some(ev) => {
                    dirty = true;
                    keys::handle(app, ev)
                }
                None => {
                    // Input closed (headless script end / terminal EOF): drain
                    // pending worker events so none are lost, then exit.
                    while let Ok(ev) = rx.try_recv() {
                        let refresh = matches!(ev, AppEvent::ApplyDone { .. });
                        app.apply(ev);
                        if refresh {
                            app.view_cache.clear();
                            reload_current(app, client, mode_map, tx, cancel, false);
                        }
                    }
                    break;
                }
            },
            Some(ev) = rx.recv() => {
                dirty = true;
                // Coalesce bursty worker events (e.g. discovery chunks) before painting once.
                let mut need_refresh = matches!(ev, AppEvent::ApplyDone { .. });
                app.apply(ev);
                while let Ok(more) = rx.try_recv() {
                    need_refresh |= matches!(more, AppEvent::ApplyDone { .. });
                    app.apply(more);
                }
                if need_refresh {
                    // Re-discover after an apply so the table reflects new state.
                    app.view_cache.clear();
                    reload_current(app, client, mode_map, tx, cancel, false);
                }
                Action::Nothing
            }
            _ = tick.tick() => {
                let agent_running = matches!(&app.modal, Modal::Agent(s) if s.running);
                if app.loading || agent_running {
                    app.spinner = (app.spinner + 1) % SPINNER.len();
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
                // Poll Cloud Logging incrementally (~3s) while stream logs are following.
                if let Some(s) = &mut app.logs
                    && s.follow
                    && !s.loading
                {
                    s.ticks = s.ticks.saturating_add(1);
                    if s.ticks >= 90 {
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
                reload_current(app, client, mode_map, tx, cancel, true);
            }
            Action::PrevScope(spec) => {
                app.welcome = false;
                app.view_cache.clear();
                app.spec = Some(spec);
                reload_current(app, client, mode_map, tx, cancel, false);
            }
            Action::SwitchView(view) => {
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
                    reload_current(app, client, mode_map, tx, cancel, false);
                }
            }
            Action::PrevView => {
                if let Some(prev) = app.view_history.pop() {
                    app.view = prev;
                    if app.spec.is_some() && !app.restore_cached_view(prev) {
                        reload_current(app, client, mode_map, tx, cancel, false);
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
                    app.status = format!("profile: {}", p.name);
                    reload_current(app, client, mode_map, tx, cancel, true);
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
            Action::LoadGcsBuckets => {
                let project = app.spec.as_ref().and_then(|s| s.projects.first()).cloned();
                match project {
                    Some(project) => {
                        let generation = match &app.modal {
                            Modal::Gcs(s) => s.generation,
                            _ => app.generation,
                        };
                        worker::spawn_gcs_buckets(
                            client.clone(),
                            project,
                            generation,
                            tx.clone(),
                            cancel.child_token(),
                        );
                    }
                    None => {
                        app.status = "gcs needs a project scope (:scope proj/<id>)".into();
                        if let Modal::Gcs(s) = &mut app.modal {
                            s.loading = false;
                        }
                    }
                }
            }
            Action::LoadGcsObjects { bucket, prefix } => {
                let generation = match &app.modal {
                    Modal::Gcs(s) => s.generation,
                    _ => app.generation,
                };
                worker::spawn_gcs_objects(
                    client.clone(),
                    bucket,
                    prefix,
                    generation,
                    tx.clone(),
                    cancel.child_token(),
                );
            }
            Action::DownloadGcs { bucket, object } => {
                let generation = match &app.modal {
                    Modal::Gcs(s) => s.generation,
                    _ => app.generation,
                };
                worker::spawn_gcs_download(
                    client.clone(),
                    bucket,
                    object,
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
        app.rows = (0..3)
            .map(|i| {
                let v = json!({"name": format!("//run.googleapis.com/projects/p/locations/l/services/s{i}"), "assetType": "run.googleapis.com/Service", "state": "ACTIVE"});
                app::Row::Cai(CaiAdapter::normalize(&v))
            })
            .collect();
        app.haystacks = app.rows.iter().map(|r| r.haystack()).collect();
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
}
