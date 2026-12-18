//! Headless rendering snapshots (TestBackend + insta) and non-TTY safety.

use kctl_core::config::default_mode_map;
use kctl_core::scope::{CaiScope, HierarchyNode, NodeKind, ProjectNode, ScopeSpec, ScopeTree};
use kctl_gcp::logging::LogEntry;
use kctl_gcp::monitoring::Alert;
use kctl_gcp::trace::{TraceDetail, TraceSpan, TraceSummary};
use kctl_resources::CaiAdapter;
use kctl_resources::cloudrun::{RunMutation, parse_run_job, parse_run_service};
use kctl_resources::explain::{Finding, Severity};
use kctl_resources::investigate::{GroupSource, Investigation, TriageGroup};
use kctl_resources::maintenance::{MaMutation, parse_sql_instance};
use kctl_resources::observability::{MetricPoint, MetricSeries};
use kctl_tui::app::InvestigateDrill;
use kctl_tui::app::{App, AppEvent, FormKind, InputMode, Row, ViewKind};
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

fn draw_sized(app: &mut App, w: u16, h: u16) -> ratatui::backend::TestBackend {
    let mut terminal = ratatui::Terminal::new(ratatui::backend::TestBackend::new(w, h)).unwrap();
    terminal.draw(|f| kctl_tui::ui::render(f, app)).unwrap();
    terminal.backend().clone()
}

#[test]
fn welcome_short_terminal_snapshot() {
    let mut app = loaded_app();
    app.welcome = true;
    insta::assert_snapshot!(draw_sized(&mut app, 152, 9));
}

#[test]
fn welcome_wide_terminal_snapshot() {
    let mut app = loaded_app();
    app.welcome = true;
    app.recent.push_back("folder/9".into());
    app.bookmarks.insert("prod".into(), "folder/9".into());
    insta::assert_snapshot!(draw_sized(&mut app, 152, 21));
}

#[test]
fn welcome_snapshot() {
    let mut app = loaded_app();
    app.welcome = true;
    app.recent.push_back("folder/9".into());
    app.bookmarks.insert("prod".into(), "folder/9".into());
    insta::assert_snapshot!(draw(&mut app));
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

fn investigate_app(drill: bool) -> App {
    let mut app = run_app();
    app.open_investigate();
    let generation = app.generation;
    let data = Investigation {
        target_display: "app-pro/api".into(),
        project: "app-pro".into(),
        window_label: "1h".into(),
        alerts: vec![Alert {
            name: "alerts/1".into(),
            state: "OPEN".into(),
            policy_name: "policies/high-latency".into(),
            condition_name: "latency > 1s".into(),
            start_time: "2023-11-14T22:00:00Z".into(),
            end_time: "".into(),
            resource_type: "cloud_run_revision".into(),
            resource_labels: Default::default(),
            summary: "latency > 1s".into(),
        }],
        error_groups: vec![
            TriageGroup {
                name: "db connection failed".into(),
                count: 42,
                services: vec!["api".into()],
                first_seen: "a".into(),
                last_seen: "b".into(),
                source: GroupSource::ErrorReporting,
                trend: vec![2, 8, 32],
            },
            TriageGroup {
                name: "null pointer exception".into(),
                count: 7,
                services: vec!["api".into(), "worker".into()],
                first_seen: "a".into(),
                last_seen: "b".into(),
                source: GroupSource::Logs,
                trend: vec![],
            },
        ],
        traces: vec![TraceSummary {
            trace_id: "abc123".into(),
            root_name: "/api".into(),
            latency_ms: 2000.0,
            start: "2023-11-14T22:13:20Z".into(),
            span_count: 2,
        }],
        tracing_available: true,
        error_reporting_available: true,
    };
    app.apply(AppEvent::InvestigateData { generation, data });
    if drill {
        let detail = TraceDetail {
            trace_id: "abc123".into(),
            spans: vec![
                TraceSpan {
                    span_id: "1".into(),
                    parent_span_id: "".into(),
                    name: "/api".into(),
                    start: 0.0,
                    end: 2.0,
                    kind: "SERVER".into(),
                    status_code: None,
                    labels: Default::default(),
                },
                TraceSpan {
                    span_id: "2".into(),
                    parent_span_id: "1".into(),
                    name: "db.query".into(),
                    start: 0.5,
                    end: 1.8,
                    kind: "CLIENT".into(),
                    status_code: Some("500".into()),
                    labels: Default::default(),
                },
            ],
        };
        let logs = vec![LogEntry {
            timestamp: "2023-11-14T22:13:21Z".into(),
            severity: "ERROR".into(),
            message: "db connection failed".into(),
            log_name: "l".into(),
            resource_type: "cloud_run_revision".into(),
            resource_labels: Default::default(),
        }];
        app.apply(AppEvent::InvestigateDrillData {
            generation,
            drill: InvestigateDrill::Trace { detail, logs },
        });
    }
    app
}

#[test]
fn investigate_board_snapshot() {
    let mut app = investigate_app(false);
    insta::assert_snapshot!(draw(&mut app));
}

#[test]
fn investigate_drill_snapshot() {
    let mut app = investigate_app(true);
    insta::assert_snapshot!(draw(&mut app));
}

#[test]
fn compact_table_snapshot() {
    let mut app = run_app();
    app.compact = true;
    insta::assert_snapshot!(draw(&mut app));
}

#[test]
fn explain_modal_snapshot() {
    let mut app = run_app();
    app.open_explain();
    let generation = app.generation;
    let findings = vec![
        Finding {
            severity: Severity::Critical,
            code: "run.not_ready",
            title: "No ready revision".into(),
            detail: "latest_ready_revision is empty — service cannot serve traffic".into(),
            recommendation: "Inspect the latest revision status and ERROR logs".into(),
        },
        Finding {
            severity: Severity::Warning,
            code: "run.min_zero",
            title: "Min instances = 0".into(),
            detail: "scale-to-zero enabled; cold starts expected on idle".into(),
            recommendation: "Set min >= 1 for latency-sensitive services".into(),
        },
        Finding {
            severity: Severity::Info,
            code: "run.public_ingress",
            title: "Public ingress".into(),
            detail: "ingress = all (internet-facing)".into(),
            recommendation: "Restrict ingress if the service is internal-only".into(),
        },
    ];
    app.apply(AppEvent::ExplainData {
        generation,
        findings,
    });
    insta::assert_snapshot!(draw(&mut app));
}

#[test]
fn agent_modal_snapshot() {
    let mut app = run_app();
    app.open_agent();
    let generation = app.generation;
    app.apply(AppEvent::AgentProgress {
        generation,
        progress: kctl_ai::AgentProgress::Assistant("Checking alerts for app-pro.".into()),
    });
    app.apply(AppEvent::AgentProgress {
        generation,
        progress: kctl_ai::AgentProgress::ToolCall {
            name: "list_alerts".into(),
            arguments: json!({"project":"app-pro"}),
        },
    });
    app.apply(AppEvent::AgentProgress {
        generation,
        progress: kctl_ai::AgentProgress::ToolResult {
            name: "list_alerts".into(),
            output: "{\"alerts\":[]}".into(),
            blocked: false,
        },
    });
    app.apply(AppEvent::AgentProgress {
        generation,
        progress: kctl_ai::AgentProgress::ToolResult {
            name: "scale_service".into(),
            output: "{\"dry_run\":true}".into(),
            blocked: true,
        },
    });
    if let kctl_tui::app::Modal::Agent(s) = &mut app.modal {
        s.input = tui_input::Input::new("scale api to min 1".into());
        s.transcript.insert(
            0,
            kctl_tui::app::AgentEntry::User("any alerts in app-pro?".into()),
        );
    }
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

#[test]
fn command_input_snapshot() {
    let mut app = run_app();
    app.input_mode = InputMode::Command;
    insta::assert_snapshot!(draw(&mut app));
}

#[test]
fn command_suggestions_snapshot() {
    let mut app = run_app();
    app.input_mode = InputMode::Command;
    app.refresh_suggestions();
    app.suggestion_sel = 1;
    insta::assert_snapshot!(draw(&mut app));
}

#[test]
fn filter_input_snapshot() {
    let mut app = run_app();
    app.input_mode = InputMode::Filter;
    app.filter_text = "api".into();
    insta::assert_snapshot!(draw(&mut app));
}

#[test]
fn scale_form_snapshot() {
    let mut app = run_app();
    app.open_action(FormKind::Scale);
    insta::assert_snapshot!(draw(&mut app));
}
