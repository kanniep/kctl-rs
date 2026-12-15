//! Headless rendering snapshots (TestBackend + insta) and non-TTY safety.

use kctl_core::config::default_mode_map;
use kctl_core::scope::{CaiScope, HierarchyNode, NodeKind, ProjectNode, ScopeSpec, ScopeTree};
use kctl_gcp::logging::LogEntry;
use kctl_resources::CaiAdapter;
use kctl_resources::cloudrun::{RunMutation, parse_run_job, parse_run_service};
use kctl_resources::maintenance::{MaMutation, parse_sql_instance};
use kctl_resources::observability::{MetricPoint, MetricSeries};
use kctl_tui::app::{App, AppEvent, Row, ViewKind};
use serde_json::json;

fn fixture_tree() -> ScopeTree {
    ScopeTree {
        roots: vec![HierarchyNode {
            kind: NodeKind::Org,
            id: "1".into(),
            display_name: "org/1".into(),
            children: vec![HierarchyNode {
                kind: NodeKind::Folder,
                id: "100".into(),
                display_name: "Production".into(),
                children: vec![HierarchyNode {
                    kind: NodeKind::Project,
                    id: "app-pro".into(),
                    display_name: "app-pro".into(),
                    children: vec![],
                }],
            }],
        }],
        projects: vec![ProjectNode {
            project_id: "app-pro".into(),
            project_number: "1234".into(),
            display_name: "app-pro".into(),
            parent: None,
            ancestry_path: vec![],
            ancestry_ids: vec![],
            labels: Default::default(),
            inferred_mode: Some("pro".into()),
        }],
        cai_roots: vec![CaiScope::Organization("1".into())],
        warnings: vec![],
    }
}

fn cai_rows() -> Vec<Row> {
    [
        json!({"name": "//run.googleapis.com/projects/app-pro/locations/asia-southeast1/services/api", "assetType": "run.googleapis.com/Service", "state": "ACTIVE"}),
        json!({"name": "//sqladmin.googleapis.com/projects/app-pro/instances/ledger", "assetType": "sqladmin.googleapis.com/Instance", "state": "RUNNABLE"}),
        json!({"name": "//redis.googleapis.com/projects/dev-alpha/locations/asia-southeast1/instances/cache", "assetType": "redis.googleapis.com/Instance", "state": "READY"}),
    ]
    .iter()
    .map(|v| Row::Cai(CaiAdapter::normalize(v)))
    .collect()
}

fn loaded_app() -> App {
    let mut app = App::new(
        "acme".into(),
        "ops-alpha".into(),
        default_mode_map(),
        ViewKind::Cai,
    );
    app.set_scope(ScopeSpec {
        org: Some("1".into()),
        recursive: true,
        ..Default::default()
    });
    let generation = app.generation;
    app.apply(AppEvent::ScopeResolved {
        generation,
        tree: fixture_tree(),
    });
    app.apply(AppEvent::DiscoveryDone {
        generation,
        rows: cai_rows(),
        warnings: vec![],
    });
    app.table_state.select(Some(0));
    app
}

fn ma_rows() -> Vec<Row> {
    ["app-pro", "app-pro"]
        .iter()
        .enumerate()
        .map(|(i, p)| {
            let raw = json!({
                "name": format!("db{i}"), "region": "asia-southeast1", "state": "RUNNABLE",
                "maintenanceVersion": "PG_16_1",
                "availableMaintenanceVersions": ["PG_16_1", "PG_16_2"],
                "scheduledMaintenance": {"startTime": "2026-12-20T02:00:00Z"},
                "settings": {"maintenanceWindow": {"day": 1, "hour": 1, "updateTrack": "canary"}}
            });
            Row::Ma(parse_sql_instance(p, &raw))
        })
        .collect()
}

fn sql_app() -> App {
    let mut app = App::new(
        "acme".into(),
        "ops-alpha".into(),
        default_mode_map(),
        ViewKind::Sql,
    );
    app.set_scope(ScopeSpec {
        org: Some("1".into()),
        recursive: true,
        ..Default::default()
    });
    let generation = app.generation;
    app.apply(AppEvent::ScopeResolved {
        generation,
        tree: fixture_tree(),
    });
    app.apply(AppEvent::DiscoveryDone {
        generation,
        rows: ma_rows(),
        warnings: vec![],
    });
    app.table_state.select(Some(0));
    app
}

fn run_rows() -> Vec<Row> {
    let svc = |name: &str, min: i64| {
        json!({
            "name": format!("projects/app-pro/locations/asia-southeast1/services/{name}"),
            "uri": "https://x.a.run.app", "ingress": "INGRESS_TRAFFIC_ALL", "etag": "e1",
            "labels": {"env": "pro"},
            "template": {"scaling": {"minInstanceCount": min, "maxInstanceCount": 10}}
        })
    };
    vec![
        Row::Run(parse_run_service("app-pro", &svc("api", 2))),
        Row::Run(parse_run_service("app-pro", &svc("web", 5))),
        Row::Run(parse_run_job(
            "app-pro",
            &json!({
                "name": "projects/app-pro/locations/asia-southeast1/jobs/nightly",
                "etag": "e2", "labels": {"env": "pro"}
            }),
        )),
    ]
}

fn run_app() -> App {
    let mut app = App::new(
        "acme".into(),
        "ops-alpha".into(),
        default_mode_map(),
        ViewKind::Run,
    );
    app.set_scope(ScopeSpec {
        org: Some("1".into()),
        recursive: true,
        ..Default::default()
    });
    let generation = app.generation;
    app.apply(AppEvent::ScopeResolved {
        generation,
        tree: fixture_tree(),
    });
    app.apply(AppEvent::DiscoveryDone {
        generation,
        rows: run_rows(),
        warnings: vec![],
    });
    app.table_state.select(Some(0));
    app
}

fn draw(app: &mut App) -> ratatui::backend::TestBackend {
    let mut terminal = ratatui::Terminal::new(ratatui::backend::TestBackend::new(120, 40)).unwrap();
    terminal.draw(|f| kctl_tui::ui::render(f, app)).unwrap();
    terminal.backend().clone()
}

#[test]
fn main_layout_snapshot() {
    let mut app = loaded_app();
    insta::assert_snapshot!(draw(&mut app));
}

#[test]
fn filter_and_inspector_snapshot() {
    let mut app = loaded_app();
    app.filter_text = "redis".into();
    app.recompute_filtered();
    app.table_state.select(Some(0));
    app.open_inspector();
    insta::assert_snapshot!(draw(&mut app));
}

#[test]
fn help_overlay_snapshot() {
    let mut app = loaded_app();
    app.help_open = true;
    insta::assert_snapshot!(draw(&mut app));
}

#[test]
fn sql_view_snapshot() {
    let mut app = sql_app();
    insta::assert_snapshot!(draw(&mut app));
}

#[test]
fn diff_modal_snapshot() {
    let mut app = sql_app();
    app.open_diff(MaMutation::ApplyLatest);
    insta::assert_snapshot!(draw(&mut app));
}

#[test]
fn run_view_snapshot() {
    let mut app = run_app();
    insta::assert_snapshot!(draw(&mut app));
}

#[test]
fn scale_diff_snapshot() {
    let mut app = run_app();
    app.open_diff_run(RunMutation::Scale {
        min: Some(0),
        max: Some(20),
    });
    insta::assert_snapshot!(draw(&mut app));
}

#[test]
fn nat_modal_snapshot() {
    let mut app = run_app();
    app.select_all_filtered();
    app.open_nat();
    insta::assert_snapshot!(draw(&mut app));
}

fn monitor_app(logs_tab: bool) -> App {
    let mut app = run_app();
    app.open_monitor();
    let generation = app.generation;
    let metrics = vec![
        MetricSeries {
            key: "requests".into(),
            title: "Requests".into(),
            unit: "req".into(),
            points: vec![
                MetricPoint {
                    time: 0.0,
                    value: 1.0,
                },
                MetricPoint {
                    time: 60.0,
                    value: 5.0,
                },
                MetricPoint {
                    time: 120.0,
                    value: 3.0,
                },
            ],
            current: Some(3.0),
        },
        MetricSeries {
            key: "cpu".into(),
            title: "CPU".into(),
            unit: "%".into(),
            points: vec![
                MetricPoint {
                    time: 0.0,
                    value: 0.2,
                },
                MetricPoint {
                    time: 60.0,
                    value: 0.5,
                },
            ],
            current: Some(0.5),
        },
    ];
    let logs = vec![
        LogEntry {
            timestamp: "2023-11-14T22:13:20Z".into(),
            severity: "ERROR".into(),
            message: "boom".into(),
            log_name: "l".into(),
            resource_type: "cloud_run_revision".into(),
            resource_labels: Default::default(),
        },
        LogEntry {
            timestamp: "2023-11-14T22:12:20Z".into(),
            severity: "INFO".into(),
            message: "ok".into(),
            log_name: "l".into(),
            resource_type: "cloud_run_revision".into(),
            resource_labels: Default::default(),
        },
    ];
    app.apply(AppEvent::MonitorData {
        generation,
        metrics,
        logs,
    });
    if logs_tab {
        app.monitor_toggle_tab();
    }
    app
}

#[test]
fn monitor_metrics_snapshot() {
    let mut app = monitor_app(false);
    insta::assert_snapshot!(draw(&mut app));
}

#[test]
fn monitor_logs_snapshot() {
    let mut app = monitor_app(true);
    insta::assert_snapshot!(draw(&mut app));
}

#[tokio::test]
async fn run_refuses_non_tty() {
    assert!(
        kctl_tui::run(kctl_tui::TuiOptions::default())
            .await
            .is_err()
    );
}
