//! k9s-style multi-scope resource explorer (ratatui 0.30 + crossterm 0.29).
//!
//! One current-thread event loop: crossterm EventStream + worker AppEvents +
//! a 30fps tick multiplexed with tokio::select. All GCP I/O runs as async
//! tasks on the same loop — no thread pools (docs/plan/02 section 5).

pub mod app;
mod keys;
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

use kctl_core::config::{
    Profile, active_profile, default_mode_map, load_config, resolve_quota_project,
};
use kctl_core::scope::ScopeSpec;
use kctl_gcp::{GcpClient, TokenProvider};

use app::{Action, AnyMutation, AnyTargets, Modal, SPINNER};
use kctl_resources::observability::Range;

/// Launch options (CLI parses flags; None scope = profile org / gcloud project).
#[derive(Debug, Clone, Default)]
pub struct TuiOptions {
    pub scope: Option<ScopeSpec>,
    pub view: ViewKind,
    /// Read-only mode: disable all mutation actions.
    pub readonly: bool,
}

/// Run the explorer. Refuses non-TTY environments (invariant: safe by default).
pub async fn run(opts: TuiOptions) -> anyhow::Result<()> {
    use std::io::IsTerminal;
    if !std::io::stdin().is_terminal() || !std::io::stdout().is_terminal() {
        anyhow::bail!("kctl tui requires an interactive TTY");
    }

    let cfg = load_config().await?;
    let profile = active_profile(&cfg).await?;
    let quota = resolve_quota_project(None, &cfg, profile.as_ref());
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
    let initial = match opts.scope {
        Some(spec) => Some(spec),
        None => default_scope(profile.as_ref()).await,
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
            spec,
            mode_map.clone(),
            app.view,
            app.generation,
            tx.clone(),
            cancel.child_token(),
        );
    } else {
        app.loading = false;
        app.status = "no scope — :scope org/<id> | folder/<id> | proj/<id>".into();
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

/// Profile org_id > active gcloud project > none (operator sets :scope).
async fn default_scope(profile: Option<&Profile>) -> Option<ScopeSpec> {
    if let Some(org) = profile.and_then(|p| p.org_id.as_deref()) {
        let id = org.trim().trim_start_matches("organizations/").to_string();
        let spec = ScopeSpec {
            org: Some(id),
            recursive: true,
            ..Default::default()
        };
        if spec.validate().is_ok() {
            return Some(spec);
        }
    }
    if let Some(project) = kctl_gcp::auth::active_gcloud_project().await {
        return Some(ScopeSpec {
            projects: vec![project],
            recursive: true,
            ..Default::default()
        });
    }
    None
}

/// Cancel stale work and start a fresh load for the current scope+view.
fn reload_current(
    app: &mut App,
    client: &Arc<GcpClient>,
    mode_map: &BTreeMap<String, String>,
    tx: &mpsc::Sender<AppEvent>,
    cancel: &mut CancellationToken,
) {
    let Some(spec) = app.spec.clone() else { return };
    cancel.cancel();
    *cancel = CancellationToken::new();
    app.set_scope(spec.clone());
    worker::spawn_load(
        client.clone(),
        spec,
        mode_map.clone(),
        app.view,
        app.generation,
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
    let quota = resolve_quota_project(None, &cfg, profile.as_ref());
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
    loop {
        terminal.draw(|f| ui::render(f, app))?;
        let action = tokio::select! {
            maybe = input_rx.recv() => match maybe {
                Some(ev) => keys::handle(app, ev),
                None => {
                    // Input closed (headless script end / terminal EOF): drain
                    // pending worker events so none are lost, then exit.
                    while let Ok(ev) = rx.try_recv() {
                        let refresh = matches!(ev, AppEvent::ApplyDone { .. });
                        app.apply(ev);
                        if refresh {
                            reload_current(app, client, mode_map, tx, cancel);
                        }
                    }
                    break;
                }
            },
            Some(ev) = rx.recv() => {
                let refresh = matches!(ev, AppEvent::ApplyDone { .. });
                app.apply(ev);
                if refresh {
                    // Re-discover after an apply so the table reflects new state.
                    reload_current(app, client, mode_map, tx, cancel);
                }
                Action::Nothing
            }
            _ = tick.tick() => {
                if app.loading {
                    app.spinner = (app.spinner + 1) % SPINNER.len();
                }
                // Auto-refresh the monitoring pane on its polling deadline.
                if let Modal::Monitor(s) = &mut app.modal
                    && !s.loading && !s.paused && Instant::now() >= s.next_refresh {
                        s.loading = true;
                        s.next_refresh = Instant::now() + Duration::from_secs(s.refresh_secs);
                        worker::spawn_monitor(
                            client.clone(), s.target.clone(), s.range, s.severity.clone(),
                            s.generation, tx.clone(), cancel.child_token(),
                        );
                    }
                // Auto-refresh the investigation board (not while a drill is open).
                if let Modal::Investigate(s) = &mut app.modal
                    && !s.loading && !s.paused && s.drill.is_none() && Instant::now() >= s.next_refresh {
                        s.loading = true;
                        s.next_refresh = Instant::now() + Duration::from_secs(s.refresh_secs);
                        worker::spawn_investigate(
                            client.clone(), s.target.clone(), s.range,
                            s.generation, tx.clone(), cancel.child_token(),
                        );
                    }
                Action::Nothing
            }
        };
        match action {
            Action::Reload(_) => reload_current(app, client, mode_map, tx, cancel),
            Action::SwitchView(view) => {
                if app.view != view {
                    app.view_history.push(app.view);
                    if app.view_history.len() > 32 {
                        app.view_history.remove(0);
                    }
                }
                app.view = view;
                if app.spec.is_some() {
                    reload_current(app, client, mode_map, tx, cancel);
                } else {
                    app.status = "set a scope first: :scope org/<id>".into();
                }
            }
            Action::PrevView => {
                if let Some(prev) = app.view_history.pop() {
                    app.view = prev;
                    if app.spec.is_some() {
                        reload_current(app, client, mode_map, tx, cancel);
                    }
                }
            }
            Action::Apply { mutation, targets } => match (mutation, targets) {
                (AnyMutation::Ma(m), AnyTargets::Ma(t)) => {
                    if let Some(service) = app.view.service() {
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
            } => match kctl_ai::Client::new(&app.ai) {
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
            },
            Action::RunAgent {
                question,
                generation,
            } => match kctl_ai::Client::new(&app.ai) {
                Ok(ai) => worker::spawn_agent(
                    ai,
                    client.clone(),
                    question,
                    generation,
                    tx.clone(),
                    cancel.child_token(),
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
            },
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
                    reload_current(app, client, mode_map, tx, cancel);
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
        let script = vec![key(KeyCode::Char('2')), key(KeyCode::Char('q'))];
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
