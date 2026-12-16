//! k9s-style multi-scope resource explorer (ratatui 0.30 + crossterm 0.29).
//!
//! One current-thread event loop: crossterm EventStream + worker AppEvents +
//! a 30fps tick multiplexed with tokio::select. All GCP I/O runs as async
//! tasks on the same loop — no thread pools (docs/plan/02 section 5).

pub mod app;
mod keys;
pub mod ui;
pub mod worker;

pub use app::{App, AppEvent, ViewKind};

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use futures::StreamExt;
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
    let initial = match opts.scope {
        Some(spec) => Some(spec),
        None => default_scope(profile.as_ref()).await,
    };

    let tokens = Arc::new(TokenProvider::new());
    let client = Arc::new(GcpClient::new(tokens, quota).await?);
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

    let mut terminal = ratatui::init();
    // Always restore the terminal, even on panic.
    let hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        ratatui::restore();
        hook(info);
    }));
    let result = event_loop(
        &mut terminal,
        &mut app,
        &mut rx,
        &client,
        &mut mode_map,
        &tx,
        &mut cancel,
    )
    .await;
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

async fn event_loop(
    terminal: &mut ratatui::DefaultTerminal,
    app: &mut App,
    rx: &mut mpsc::Receiver<AppEvent>,
    client: &Arc<GcpClient>,
    mode_map: &mut BTreeMap<String, String>,
    tx: &mpsc::Sender<AppEvent>,
    cancel: &mut CancellationToken,
) -> anyhow::Result<()> {
    let mut events = crossterm::event::EventStream::new();
    let mut tick = tokio::time::interval(Duration::from_millis(33));
    loop {
        terminal.draw(|f| ui::render(f, app))?;
        let action = tokio::select! {
            maybe = events.next() => match maybe {
                Some(Ok(ev)) => keys::handle(app, ev),
                Some(Err(e)) => anyhow::bail!("terminal event stream: {e}"),
                None => Action::Nothing,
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
                if let Modal::Monitor(s) = &mut app.modal {
                    if !s.loading && Instant::now() >= s.next_refresh {
                        s.loading = true;
                        s.next_refresh = Instant::now() + Duration::from_secs(15);
                        worker::spawn_monitor(
                            client.clone(), s.target.clone(), s.range, s.severity.clone(),
                            s.generation, tx.clone(), cancel.child_token(),
                        );
                    }
                }
                // Auto-refresh the investigation board (not while a drill is open).
                if let Modal::Investigate(s) = &mut app.modal {
                    if !s.loading && s.drill.is_none() && Instant::now() >= s.next_refresh {
                        s.loading = true;
                        s.next_refresh = Instant::now() + Duration::from_secs(30);
                        worker::spawn_investigate(
                            client.clone(), s.target.clone(), s.range,
                            s.generation, tx.clone(), cancel.child_token(),
                        );
                    }
                }
                Action::Nothing
            }
        };
        match action {
            Action::Reload(_) => reload_current(app, client, mode_map, tx, cancel),
            Action::SwitchView(view) => {
                app.view = view;
                if app.spec.is_some() {
                    reload_current(app, client, mode_map, tx, cancel);
                } else {
                    app.status = "set a scope first: :scope org/<id>".into();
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
                if let Modal::Explain(s) = &app.modal {
                    if let Some(t) = &s.target {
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
                    reload_current(app, client, mode_map, tx, cancel);
                }
                Err(e) => app.status = format!("profile error: {e}"),
            },
            Action::Nothing => {}
        }
        if app.should_quit {
            break;
        }
    }
    Ok(())
}
