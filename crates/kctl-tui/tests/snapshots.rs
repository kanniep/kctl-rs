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
// ---------------------------------------------------------------------------
// IAM view snapshots (zero-org-branding fixtures: demo / example.com / 111111)
// ---------------------------------------------------------------------------

fn iam_tree() -> ScopeTree {
    ScopeTree {
        roots: vec![HierarchyNode {
            kind: NodeKind::Org,
            id: "111111".into(),
            display_name: "organizations/111111".into(),
            children: vec![HierarchyNode {
                kind: NodeKind::Folder,
                id: "222222".into(),
                display_name: "demo-folder".into(),
                children: vec![
                    HierarchyNode {
                        kind: NodeKind::Project,
                        id: "demo-alpha".into(),
                        display_name: "demo-alpha".into(),
                        children: vec![],
                    },
                    HierarchyNode {
                        kind: NodeKind::Project,
                        id: "demo-beta".into(),
                        display_name: "demo-beta".into(),
                        children: vec![],
                    },
                ],
            }],
        }],
        projects: vec![ProjectNode {
            project_id: "demo-alpha".into(),
            project_number: "333333".into(),
            display_name: "demo-alpha".into(),
            parent: None,
            ancestry_path: vec![],
            ancestry_ids: vec![],
            labels: Default::default(),
            inferred_mode: Some("pro".into()),
        }],
        cai_roots: vec![],
        warnings: vec![],
    }
}

fn iam_bindings() -> Vec<kctl_resources::iam::IamBindingRecord> {
    use kctl_resources::iam::{BindingOrigin, IamBindingRecord, IamScopeTarget};
    let proj = IamScopeTarget::project("demo-alpha");
    let org = IamScopeTarget::organization("111111");
    vec![
        IamBindingRecord::new(
            proj.clone(),
            "projects/demo-alpha",
            Some("cloudresourcemanager.googleapis.com/Project".into()),
            Some("demo-alpha".into()),
            vec!["222222".into()],
            Some("111111".into()),
            "roles/viewer",
            "user:alice@example.com",
            None,
            BindingOrigin::Direct,
        ),
        IamBindingRecord::new(
            proj.clone(),
            "projects/demo-alpha",
            Some("cloudresourcemanager.googleapis.com/Project".into()),
            Some("demo-alpha".into()),
            vec!["222222".into()],
            Some("111111".into()),
            "roles/owner",
            "user:bob@example.com",
            None,
            BindingOrigin::Direct,
        ),
        IamBindingRecord::new(
            proj.clone(),
            "projects/demo-alpha",
            Some("cloudresourcemanager.googleapis.com/Project".into()),
            Some("demo-alpha".into()),
            vec!["222222".into()],
            Some("111111".into()),
            "roles/iam.securityReviewer",
            "group:auditors@example.com",
            None,
            BindingOrigin::Inherited { from: org.clone() },
        ),
        IamBindingRecord::new(
            proj,
            "projects/demo-alpha",
            Some("cloudresourcemanager.googleapis.com/Project".into()),
            Some("demo-alpha".into()),
            vec!["222222".into()],
            Some("111111".into()),
            "roles/viewer",
            "allUsers",
            Some(kctl_resources::iam::IamCondition {
                title: "temp-access".into(),
                description: None,
                expression: "request.time < timestamp('2026-01-01T00:00:00Z')".into(),
            }),
            BindingOrigin::Direct,
        ),
    ]
}

fn iam_roles() -> Vec<kctl_resources::iam::IamRoleRecord> {
    use kctl_resources::iam::{IamRoleRecord, RoleParent};
    vec![
        IamRoleRecord {
            name: "projects/demo-alpha/roles/customViewer".into(),
            short_id: "customViewer".into(),
            parent: RoleParent::project("demo-alpha"),
            title: "Custom Viewer".into(),
            description: "Read-only custom role".into(),
            stage: "GA".into(),
            included_permissions: vec!["storage.buckets.get".into(), "storage.buckets.list".into()],
            deleted: false,
            etag: Some("BwXyz".into()),
            bound_principal_count: 2,
            is_custom: true,
        },
        IamRoleRecord {
            name: "roles/iam.securityReviewer".into(),
            short_id: "iam.securityReviewer".into(),
            parent: RoleParent::Predefined,
            title: "Security Reviewer".into(),
            description: "View IAM policies".into(),
            stage: "GA".into(),
            included_permissions: vec![
                "iam.policies.get".into(),
                "resourcemanager.projects.getIamPolicy".into(),
            ],
            deleted: false,
            etag: None,
            bound_principal_count: 1,
            is_custom: false,
        },
    ]
}

fn iam_app() -> App {
    let mut app = App::new(
        "demo".into(),
        "quota-demo".into(),
        default_mode_map(),
        ViewKind::Iam,
    );
    app.set_scope(ScopeSpec {
        org: Some("111111".into()),
        recursive: true,
        ..Default::default()
    });
    let generation = app.generation;
    app.apply(AppEvent::ScopeResolved {
        generation,
        tree: iam_tree(),
    });
    app.apply(AppEvent::IamBindingsLoaded {
        generation,
        bindings: iam_bindings(),
        error: None,
    });
    app.apply(AppEvent::IamRolesLoaded {
        generation,
        roles: iam_roles(),
        error: None,
    });
    app
}

#[test]
fn iam_principals_tab_snapshot() {
    let mut app = iam_app();
    insta::assert_snapshot!(draw(&mut app));
}

#[test]
fn iam_bindings_tab_snapshot() {
    let mut app = iam_app();
    app.iam.tab = kctl_tui::app::IamTab::Bindings;
    app.iam.selected = 2;
    insta::assert_snapshot!(draw(&mut app));
}

#[test]
fn iam_roles_tab_snapshot() {
    let mut app = iam_app();
    app.iam.tab = kctl_tui::app::IamTab::Roles;
    insta::assert_snapshot!(draw(&mut app));
}

#[test]
fn iam_scope_tree_tristate_and_pill_bar_snapshot() {
    let mut app = iam_app();
    // Check one leaf project under the folder -> folder and org become partial [-].
    app.iam.toggle_node(2);
    app.iam.toggle_expansion();
    app.iam.tree_sel = 1;
    insta::assert_snapshot!(draw(&mut app));
}

fn iam_binding(role: &str, member: &str) -> kctl_resources::iam::IamBindingRecord {
    use kctl_resources::iam::{BindingOrigin, IamBindingRecord, IamScopeTarget};
    IamBindingRecord::new(
        IamScopeTarget::project("demo-alpha"),
        "projects/demo-alpha",
        Some("cloudresourcemanager.googleapis.com/Project".into()),
        Some("demo-alpha".into()),
        vec!["222222".into()],
        Some("111111".into()),
        role,
        member,
        None,
        BindingOrigin::Direct,
    )
}

#[test]
fn iam_dossier_overlay_snapshot() {
    use kctl_resources::iam::{
        AccessHierarchyNode, EffectivePermissionEntry, IamScopeTarget, PrincipalAccessDossier,
        PrincipalKind,
    };
    let mut app = iam_app();
    let direct = iam_binding("roles/owner", "user:alice@example.com");
    let inherited = kctl_resources::iam::IamBindingRecord::new(
        IamScopeTarget::project("demo-alpha"),
        "projects/demo-alpha",
        Some("cloudresourcemanager.googleapis.com/Project".into()),
        Some("demo-alpha".into()),
        vec!["222222".into()],
        Some("111111".into()),
        "roles/iam.securityReviewer",
        "user:alice@example.com",
        None,
        kctl_resources::iam::BindingOrigin::Inherited {
            from: IamScopeTarget::organization("111111"),
        },
    );
    let dossier = PrincipalAccessDossier {
        member: "user:alice@example.com".into(),
        kind: PrincipalKind::User,
        direct_bindings: vec![direct.clone()],
        inherited_bindings: vec![inherited.clone()],
        hierarchy_nodes: vec![
            AccessHierarchyNode {
                scope: IamScopeTarget::organization("111111"),
                display: "organizations/111111".into(),
                parent: None,
                direct_bindings: vec![],
                inherited_bindings: vec![inherited.clone()],
                roles: vec!["roles/iam.securityReviewer".into()],
                lines: vec!["Inherited from organization".into()],
                children: vec![],
            },
            AccessHierarchyNode {
                scope: IamScopeTarget::project("demo-alpha"),
                display: "demo-alpha".into(),
                parent: Some(IamScopeTarget::organization("111111")),
                direct_bindings: vec![direct],
                inherited_bindings: vec![inherited],
                roles: vec!["roles/owner".into(), "roles/iam.securityReviewer".into()],
                lines: vec!["Direct grant on project".into()],
                children: vec![],
            },
        ],
        effective_permissions: vec![EffectivePermissionEntry {
            permission: "storage.buckets.delete".into(),
            roles: vec!["roles/owner".into()],
            scopes: vec![IamScopeTarget::project("demo-alpha")],
        }],
        service_account_info: None,
        findings: vec![Finding {
            severity: Severity::High,
            code: "IAM_PRIMITIVE_ROLE",
            title: "Primitive role granted".into(),
            detail: "roles/owner grants broad access on demo-alpha".into(),
            recommendation: "Replace with least-privilege predefined roles".into(),
        }],
    };
    let mut state = kctl_tui::app::IamDossierState::new(
        app.generation,
        "user:alice@example.com".into(),
        Some(app.spec.clone().unwrap_or_default()),
    );
    state.loading = false;
    state.dossier = Some(dossier);
    app.modal = kctl_tui::app::Modal::IamDossier(Box::new(state));
    insta::assert_snapshot!(draw(&mut app));
}

fn iam_resource(project: &str, name: &str) -> kctl_resources::ResourceId {
    kctl_resources::ResourceId {
        provider: None,
        service: "iam".into(),
        project: project.into(),
        location: "".into(),
        name: name.into(),
        full_name: format!("projects/{project}"),
    }
}

#[test]
fn iam_dry_run_grant_diff_snapshot() {
    use kctl_resources::iam::{IamMutationPlan, IamPolicyMutation, IamScopeTarget};
    use kctl_resources::{ChangeDisposition, FieldDiff, PlannedChange};
    let mut app = iam_app();
    let plan = IamMutationPlan {
        mutation: IamPolicyMutation::Grant {
            members: vec!["user:alice@example.com".into()],
            roles: vec!["roles/viewer".into()],
            condition: None,
        },
        targets: vec![IamScopeTarget::project("demo-alpha")],
        changes: vec![
            PlannedChange {
                resource_id: iam_resource("demo-alpha", "policy"),
                action: "grant".into(),
                disposition: ChangeDisposition::WillChange,
                fields: vec![
                    FieldDiff {
                        field: "member".into(),
                        before: "-".into(),
                        after: "user:alice@example.com".into(),
                    },
                    FieldDiff {
                        field: "role".into(),
                        before: "-".into(),
                        after: "roles/viewer".into(),
                    },
                ],
            },
            PlannedChange {
                resource_id: iam_resource("demo-folder", "policy"),
                action: "grant".into(),
                disposition: ChangeDisposition::Unchanged,
                fields: vec![FieldDiff {
                    field: "member".into(),
                    before: "user:alice@example.com".into(),
                    after: "user:alice@example.com".into(),
                }],
            },
        ],
        warnings: vec!["demo-alpha has an existing conditional binding".into()],
    };
    app.modal = kctl_tui::app::Modal::IamDiff(kctl_tui::app::IamDiffState {
        plan: kctl_tui::app::IamPlanKind::Policy(plan),
        need_typed_confirm: false,
        confirm: tui_input::Input::default(),
    });
    insta::assert_snapshot!(draw(&mut app));
}

#[test]
fn iam_dry_run_bulk_role_update_diff_snapshot() {
    use kctl_resources::iam::{IamRoleMutation, IamRoleMutationPlan};
    use kctl_resources::{ChangeDisposition, FieldDiff, PlannedChange};
    let mut app = iam_app();
    let plan = IamRoleMutationPlan {
        mutation: IamRoleMutation::UpdateRolePermissions {
            role_names: vec![
                "projects/demo-alpha/roles/customViewer".into(),
                "projects/demo-alpha/roles/customEditor".into(),
            ],
            add_permissions: vec!["storage.buckets.get".into()],
            remove_permissions: vec![],
            set_permissions: None,
            title: None,
            description: None,
            stage: None,
            validate_testable_on: None,
        },
        changes: vec![
            PlannedChange {
                resource_id: iam_resource("demo-alpha", "customViewer"),
                action: "update_permissions".into(),
                disposition: ChangeDisposition::WillChange,
                fields: vec![FieldDiff {
                    field: "permissions".into(),
                    before: "storage.buckets.list".into(),
                    after: "storage.buckets.list, storage.buckets.get".into(),
                }],
            },
            PlannedChange {
                resource_id: iam_resource("demo-alpha", "customEditor"),
                action: "update_permissions".into(),
                disposition: ChangeDisposition::WillChange,
                fields: vec![FieldDiff {
                    field: "permissions".into(),
                    before: "storage.objects.list".into(),
                    after: "storage.objects.list, storage.buckets.get".into(),
                }],
            },
        ],
        warnings: vec!["validate_testable_on not set".into()],
    };
    app.modal = kctl_tui::app::Modal::IamDiff(kctl_tui::app::IamDiffState {
        plan: kctl_tui::app::IamPlanKind::Role(plan),
        need_typed_confirm: true,
        confirm: tui_input::Input::default(),
    });
    insta::assert_snapshot!(draw(&mut app));
}

#[test]
fn iam_confirm_modal_snapshot() {
    use kctl_resources::iam::{IamMutationPlan, IamPolicyMutation, IamScopeTarget};
    use kctl_resources::{ChangeDisposition, FieldDiff, PlannedChange};
    let mut app = iam_app();
    let plan = IamMutationPlan {
        mutation: IamPolicyMutation::Grant {
            members: vec!["user:alice@example.com".into()],
            roles: vec!["roles/viewer".into()],
            condition: None,
        },
        targets: vec![IamScopeTarget::organization("111111")],
        changes: vec![PlannedChange {
            resource_id: kctl_resources::ResourceId {
                provider: None,
                service: "iam".into(),
                project: "111111".into(),
                location: "".into(),
                name: "policy".into(),
                full_name: "organizations/111111".into(),
            },
            action: "grant".into(),
            disposition: ChangeDisposition::WillChange,
            fields: vec![FieldDiff {
                field: "member".into(),
                before: "-".into(),
                after: "user:alice@example.com".into(),
            }],
        }],
        warnings: vec![],
    };
    app.modal = kctl_tui::app::Modal::IamDiff(kctl_tui::app::IamDiffState {
        plan: kctl_tui::app::IamPlanKind::Policy(plan),
        need_typed_confirm: true,
        confirm: tui_input::Input::new("apply".into()),
    });
    insta::assert_snapshot!(draw(&mut app));
}

// ---------------------------------------------------------------------------
// Secrets Manager (:secrets) view snapshots (zero-org-branding demo-* fixtures)
// ---------------------------------------------------------------------------

fn secrets_app() -> App {
    use kctl_gcp::secrets::{SecretRecord, SecretVersionRecord, SecretVersionState};
    use kctl_resources::secrets::{
        SecretHygieneFinding, SecretHygieneKind, SecretHygieneSeverity, SecretInventoryItem,
    };

    use std::collections::BTreeMap;

    let mut app = App::new(
        "demo".into(),
        "quota-demo".into(),
        default_mode_map(),
        ViewKind::Secrets,
    );
    app.set_scope(ScopeSpec {
        projects: vec!["demo-app-prod".into(), "demo-ops-dev".into()],
        ..Default::default()
    });
    let items = vec![
        SecretInventoryItem {
            secret: SecretRecord {
                name: "projects/demo-app-prod/secrets/db-primary-password".into(),
                project: "demo-app-prod".into(),
                secret_id: "db-primary-password".into(),
                create_time: Some("2026-01-10T08:00:00Z".into()),
                labels: BTreeMap::from([
                    ("env".into(), "prod".into()),
                    ("tier".into(), "db".into()),
                ]),
                replication_summary: "user-managed(us-central1)".into(),
                cmek_keys: vec![
                    "projects/demo-kms/locations/us-central1/keyRings/prod/cryptoKeys/db".into(),
                ],
                expire_time: Some("2027-06-01T00:00:00Z".into()),
                rotation_period: Some("2592000s".into()),
                ..Default::default()
            },
            versions: vec![
                SecretVersionRecord {
                    name: "projects/demo-app-prod/secrets/db-primary-password/versions/3".into(),
                    version_id: "3".into(),
                    state: SecretVersionState::Enabled,
                    create_time: Some("2026-03-01T12:00:00Z".into()),
                    etag: Some("etag-v3".into()),
                    replication_status: Some("user-managed(us-central1)".into()),
                    ..Default::default()
                },
                SecretVersionRecord {
                    name: "projects/demo-app-prod/secrets/db-primary-password/versions/2".into(),
                    version_id: "2".into(),
                    state: SecretVersionState::Disabled,
                    create_time: Some("2026-02-01T12:00:00Z".into()),
                    etag: Some("etag-v2".into()),
                    replication_status: Some("user-managed(us-central1)".into()),
                    ..Default::default()
                },
                SecretVersionRecord {
                    name: "projects/demo-app-prod/secrets/db-primary-password/versions/1".into(),
                    version_id: "1".into(),
                    state: SecretVersionState::Destroyed,
                    create_time: Some("2026-01-10T08:00:00Z".into()),
                    destroy_time: Some("2026-02-15T09:30:00Z".into()),
                    etag: Some("etag-v1".into()),
                    replication_status: Some("user-managed(us-central1)".into()),
                    ..Default::default()
                },
            ],
            enabled_count: 1,
            disabled_count: 1,
            destroyed_count: 1,
            findings: vec![],
        },
        SecretInventoryItem {
            secret: SecretRecord {
                name: "projects/demo-ops-dev/secrets/legacy-webhook-token".into(),
                project: "demo-ops-dev".into(),
                secret_id: "legacy-webhook-token".into(),
                create_time: Some("2025-05-01T08:00:00Z".into()),
                labels: BTreeMap::from([("env".into(), "dev".into())]),
                replication_summary: "automatic".into(),
                expire_time: Some("2026-01-01T00:00:00Z".into()),
                ..Default::default()
            },
            versions: vec![SecretVersionRecord {
                name: "projects/demo-ops-dev/secrets/legacy-webhook-token/versions/1".into(),
                version_id: "1".into(),
                state: SecretVersionState::Enabled,
                create_time: Some("2025-05-01T08:00:00Z".into()),
                etag: Some("etag-w1".into()),
                replication_status: Some("automatic".into()),
                ..Default::default()
            }],
            enabled_count: 1,
            disabled_count: 0,
            destroyed_count: 0,
            findings: vec![
                SecretHygieneFinding {
                    kind: SecretHygieneKind::Expired,
                    severity: SecretHygieneSeverity::High,
                    title: "Secret expired".into(),
                    detail: "expireTime 2026-01-01T00:00:00Z is in the past".into(),
                    recommendation: "Rotate or remove this expired secret".into(),
                },
                SecretHygieneFinding {
                    kind: SecretHygieneKind::MissingRotation,
                    severity: SecretHygieneSeverity::Medium,
                    title: "No rotation schedule".into(),
                    detail: "Secret has no rotationPeriod configured".into(),
                    recommendation: "Configure a rotation schedule and Pub/Sub topic".into(),
                },
                SecretHygieneFinding {
                    kind: SecretHygieneKind::GoogleManagedEncryption,
                    severity: SecretHygieneSeverity::Info,
                    title: "Google-managed encryption".into(),
                    detail: "Secret uses Google-managed encryption keys rather than CMEK".into(),
                    recommendation: "Consider CMEK for sensitive workloads".into(),
                },
            ],
        },
    ];
    app.secrets.set_items(items, vec![]);
    app.status = "loaded 2 secrets across 2 projects (metadata only)".into();
    app
}

#[test]
fn secrets_tab_snapshot() {
    let mut app = secrets_app();
    insta::assert_snapshot!(draw(&mut app));
}

#[test]
fn secrets_versions_masked_reveal_snapshot() {
    use kctl_gcp::secrets::SecretPayload;
    use kctl_tui::app::{Modal, SecretRevealState, SecretsTab};

    let mut app = secrets_app();
    app.secrets.switch_tab(SecretsTab::Versions);
    let sentinel = "DEMO_PLAINTEXT_MUST_NOT_APPEAR_MASKED";
    let reveal = SecretRevealState::with_payload(
        "demo-app-prod".into(),
        "db-primary-password".into(),
        "3".into(),
        SecretPayload::new(sentinel.as_bytes().to_vec()),
    );
    app.modal = Modal::SecretReveal(Box::new(reveal));
    let rendered = draw(&mut app);
    let text = format!("{rendered}");
    assert!(
        !text.contains(sentinel),
        "plaintext secret leaked into default masked modal!"
    );
    insta::assert_snapshot!(rendered);
}

#[test]
fn secrets_hygiene_tab_snapshot() {
    use kctl_tui::app::SecretsTab;

    let mut app = secrets_app();
    app.secrets.switch_tab(SecretsTab::Hygiene);
    insta::assert_snapshot!(draw(&mut app));
}

#[test]
fn secrets_destroy_diff_modal_snapshot() {
    use kctl_resources::secrets::{SecretMutation, SecretMutationPlan};
    use kctl_resources::{ChangeDisposition, FieldDiff, PlannedChange, ResourceId};
    use kctl_tui::app::{AnyMutation, AnyTargets, Modal, SecretsTab};

    let mut app = secrets_app();
    app.secrets.switch_tab(SecretsTab::Versions);
    let changes = vec![PlannedChange {
        resource_id: ResourceId {
            provider: None,
            service: "secrets".into(),
            project: "demo-app-prod".into(),
            location: "global".into(),
            name: "db-primary-password@3".into(),
            full_name: "projects/demo-app-prod/secrets/db-primary-password/versions/3".into(),
        },
        action: "destroy_version".into(),
        disposition: ChangeDisposition::WillChange,
        fields: vec![FieldDiff {
            field: "state".into(),
            before: "ENABLED".into(),
            after: "DESTROYED (PERMANENT)".into(),
        }],
    }];
    let plan = SecretMutationPlan {
        changes: changes.clone(),
        operations: vec![SecretMutation::DestroyVersion {
            project: "demo-app-prod".into(),
            secret_id: "db-primary-password".into(),
            version_id: "3".into(),
            etag: Some("etag-v3".into()),
        }],
    };
    app.modal = Modal::Diff {
        plan: changes,
        mutation: AnyMutation::Secret(plan),
        targets: AnyTargets::Secret(vec!["demo-app-prod".into()]),
        need_typed_confirm: true,
        confirm: tui_input::Input::default(),
    };
    insta::assert_snapshot!(draw(&mut app));
}

fn storage_app() -> App {
    use kctl_cloud::CloudProvider;
    use kctl_cloud::storage::{
        BucketPosture, EncryptionKind, PublicAccessPrevention, StorageBucket, StorageFinding,
        StorageSeverity,
    };
    use kctl_tui::app::{UnifiedBucket, ViewKind};

    let mut app = App::new(
        "acme".into(),
        "ops-alpha".into(),
        default_mode_map(),
        ViewKind::Storage,
    );
    app.welcome = false;
    app.set_scope(ScopeSpec {
        projects: vec!["demo-app-prod".into()],
        ..Default::default()
    });
    app.storage.buckets = vec![
        UnifiedBucket {
            bucket: StorageBucket {
                provider: CloudProvider::Gcp,
                account: "demo-app-prod".into(),
                name: "demo-prod-assets".into(),
                location: "US".into(),
                storage_class: "STANDARD".into(),
                created_at: "2025-06-01T12:00:00Z".into(),
                labels: std::collections::BTreeMap::new(),
                posture: BucketPosture {
                    public_access_prevention: PublicAccessPrevention::Inherited,
                    uniform_access: Some(false),
                    versioning_enabled: Some(false),
                    encryption_kind: EncryptionKind::CloudManaged,
                    lifecycle_rules: 0,
                    retention_locked: None,
                    soft_delete_seconds: Some(604800),
                },
            },
            findings: vec![
                StorageFinding {
                    severity: StorageSeverity::High,
                    code: "PUBLIC_ACCESS_NOT_ENFORCED".into(),
                    title: "Public access prevention not enforced".into(),
                    detail: "Bucket inherits public access prevention setting".into(),
                    recommendation: "Enforce public access prevention".into(),
                },
                StorageFinding {
                    severity: StorageSeverity::Medium,
                    code: "VERSIONING_DISABLED".into(),
                    title: "Object versioning disabled".into(),
                    detail: "Object versioning is not enabled on this bucket".into(),
                    recommendation: "Enable versioning".into(),
                },
            ],
        },
        UnifiedBucket {
            bucket: StorageBucket {
                provider: CloudProvider::Aws,
                account: "123456789012".into(),
                name: "demo-s3-archive".into(),
                location: "us-east-1".into(),
                storage_class: "STANDARD".into(),
                created_at: "2025-08-15T08:30:00Z".into(),
                labels: std::collections::BTreeMap::new(),
                posture: BucketPosture {
                    public_access_prevention: PublicAccessPrevention::Enforced,
                    uniform_access: Some(true),
                    versioning_enabled: Some(true),
                    encryption_kind: EncryptionKind::CustomerManaged {
                        key_id: "arn:aws:kms:us-east-1:123456789012:key/demo-key".into(),
                    },
                    lifecycle_rules: 2,
                    retention_locked: Some(false),
                    soft_delete_seconds: None,
                },
            },
            findings: Vec::new(),
        },
    ];
    app.storage.bucket_table.select(Some(0));
    app
}

#[test]
fn storage_buckets_snapshot() {
    let mut app = storage_app();
    insta::assert_snapshot!(draw(&mut app));
}

#[test]
fn storage_objects_with_preview_snapshot() {
    use kctl_cloud::storage::{ObjectListingPage, ObjectPreview, StorageObject};

    let mut app = storage_app();
    let bucket = app.storage.buckets[0].clone();
    app.storage.enter_bucket(&bucket);
    app.storage.apply_objects_page(
        ObjectListingPage {
            prefixes: vec!["logs/".into(), "releases/".into()],
            objects: vec![
                StorageObject {
                    bucket: "demo-prod-assets".into(),
                    key: "config.json".into(),
                    size: 128,
                    updated: "2026-01-15T10:20:00Z".into(),
                    content_type: "application/json".into(),
                    etag: Some("etag-1".into()),
                    generation: Some("1001".into()),
                    storage_class: Some("STANDARD".into()),
                },
                StorageObject {
                    bucket: "demo-prod-assets".into(),
                    key: "logo.png".into(),
                    size: 4096,
                    updated: "2026-01-14T09:00:00Z".into(),
                    content_type: "image/png".into(),
                    etag: Some("etag-2".into()),
                    generation: Some("1002".into()),
                    storage_class: Some("STANDARD".into()),
                },
            ],
            next_page_token: Some("page-2".into()),
            truncated: true,
        },
        false,
    );
    app.storage.objects_table.select(Some(2)); // config.json
    app.storage.selected_objects.insert("config.json".into());
    app.storage
        .preview
        .begin_load(bucket.key(), "config.json".into());
    app.storage.preview.loading = false;
    app.storage.preview.preview = Some(ObjectPreview {
        bucket: "demo-prod-assets".into(),
        key: "config.json".into(),
        content_type: "application/json".into(),
        total_size: Some(128),
        bytes: br#"{"env": "prod", "region": "us-central1", "replicas": 3}"#.to_vec(),
        truncated: false,
        is_binary: false,
    });
    insta::assert_snapshot!(draw(&mut app));
}

#[test]
fn storage_posture_snapshot() {
    use kctl_tui::app::StorageTab;

    let mut app = storage_app();
    app.storage.tab = StorageTab::Posture;
    app.storage.posture_table.select(Some(0));
    insta::assert_snapshot!(draw(&mut app));
}

#[test]
fn storage_harden_modal_snapshot() {
    use kctl_tui::app::{Modal, StorageHardenForm};

    let mut app = storage_app();
    let bucket = app.storage.buckets[0].clone();
    app.modal = Modal::StorageHarden(Box::new(StorageHardenForm::new(bucket)));
    insta::assert_snapshot!(draw(&mut app));
}

#[test]
fn storage_upload_modal_snapshot() {
    use kctl_tui::app::{Modal, StorageUploadForm};

    let mut app = storage_app();
    let bucket = app.storage.buckets[0].clone();
    app.modal = Modal::StorageUpload(Box::new(StorageUploadForm::new(bucket, "releases/")));
    insta::assert_snapshot!(draw(&mut app));
}

#[test]
fn storage_download_modal_snapshot() {
    use kctl_tui::app::{Modal, StorageDownloadForm};

    let mut app = storage_app();
    let bucket = app.storage.buckets[0].clone();
    app.modal = Modal::StorageDownload(Box::new(StorageDownloadForm::new(
        bucket,
        "config.json".into(),
        128,
    )));
    insta::assert_snapshot!(draw(&mut app));
}

#[test]
fn storage_delete_diff_modal_snapshot() {
    use kctl_resources::storage::{StorageMutation, StorageMutationPlan};
    use kctl_resources::{ChangeDisposition, FieldDiff, PlannedChange, ResourceId};
    use kctl_tui::app::{AnyMutation, AnyTargets, Modal, StorageApplyPayload};

    let mut app = storage_app();
    let changes = vec![PlannedChange {
        resource_id: ResourceId {
            provider: None,
            service: "gcp.storage".into(),
            project: "demo-app-prod".into(),
            location: "US".into(),
            name: "demo-prod-assets/config.json".into(),
            full_name: "gs://demo-prod-assets/config.json".into(),
        },
        action: "delete_object".into(),
        disposition: ChangeDisposition::WillChange,
        fields: vec![FieldDiff {
            field: "object".into(),
            before: "config.json (128 B)".into(),
            after: "(deleted)".into(),
        }],
    }];
    let plan = StorageMutationPlan {
        changes: changes.clone(),
        mutations: vec![StorageMutation::DeleteObject {
            bucket: "demo-prod-assets".into(),
            object: "config.json".into(),
            if_generation_match: None,
        }],
        warnings: vec!["Bucket versioning is disabled; deletion is permanent".into()],
    };
    app.modal = Modal::Diff {
        plan: changes,
        mutation: AnyMutation::Storage {
            title: "Delete 1 object from demo-prod-assets".into(),
            payload: StorageApplyPayload::Gcs {
                plan,
                kms_patches: Vec::new(),
            },
        },
        targets: AnyTargets::Storage(vec!["demo-prod-assets/config.json".into()]),
        need_typed_confirm: true,
        confirm: tui_input::Input::default(),
    };
    insta::assert_snapshot!(draw(&mut app));
}
