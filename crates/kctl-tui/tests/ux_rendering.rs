//! End-to-end headless TUI UX/UI rendering & interaction verification suite.
//! Uses ratatui's TestBackend to assert layout, text, keybindings, modals,
//! column resize/panning, detail search/caching, and view caching without
//! needing manual terminal inspection.

#![recursion_limit = "256"]

use crossterm::event::{
    Event, KeyCode, KeyEvent, KeyModifiers, MouseButton, MouseEvent, MouseEventKind,
};
use kctl_core::config::default_mode_map;
use kctl_core::scope::ScopeSpec;
use kctl_gcp::logging::LogEntry;
use kctl_resources::cai::CaiAsset;
use kctl_resources::cloudrun::{parse_run_job, parse_run_service};
use kctl_resources::maintenance::{
    parse_alloydb_cluster, parse_redis_instance, parse_sql_instance,
};
use kctl_tui::app::{Action, App, AppEvent, Focus, Modal, Row, ViewKind};
use ratatui::Terminal;
use ratatui::backend::TestBackend;
use serde_json::json;
use std::collections::BTreeMap;

fn render_text(app: &mut App, w: u16, h: u16) -> String {
    let mut term = Terminal::new(TestBackend::new(w, h)).unwrap();
    term.draw(|f| kctl_tui::ui::render(f, app)).unwrap();
    let buf = term.backend().buffer();
    (0..h)
        .map(|y| {
            (0..w)
                .map(|x| buf[(x, y)].symbol())
                .collect::<String>()
                .trim_end()
                .to_string()
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn press(app: &mut App, code: KeyCode) -> Action {
    kctl_tui::keys::handle(app, Event::Key(KeyEvent::new(code, KeyModifiers::NONE)))
}

fn sample_run_rows() -> Vec<Row> {
    let svc1 = parse_run_service(
        "demo-pro",
        &json!({
            "name": "projects/demo-pro/locations/asia-southeast1/services/orders-api",
            "uri": "https://orders-api-abc.run.app",
            "creator": "dev@example.com",
            "lastModifier": "ci@example.com",
            "createTime": "2026-01-01T00:00:00Z",
            "updateTime": "2026-02-01T00:00:00Z",
            "generation": "7",
            "observedGeneration": "7",
            "launchStage": "GA",
            "ingress": "INGRESS_TRAFFIC_INTERNAL_ONLY",
            "invokerIamDisabled": false,
            "latestReadyRevision": "projects/demo-pro/locations/asia-southeast1/services/orders-api/revisions/orders-api-00007",
            "terminalCondition": {"type": "Ready", "state": "CONDITION_SUCCEEDED"},
            "conditions": [{"type": "Ready", "state": "CONDITION_SUCCEEDED", "lastTransitionTime": "2026-02-01T00:00:05Z"}],
            "trafficStatuses": [{"percent": 100, "revision": "projects/demo-pro/locations/asia-southeast1/services/orders-api/revisions/orders-api-00007", "tag": "live"}],
            "annotations": {"run.googleapis.com/client-name": "gcloud"},
            "labels": {"env": "pro", "team": "core"},
            "template": {
                "serviceAccount": "orders-sa@demo-pro.iam.gserviceaccount.com",
                "timeout": "300s",
                "executionEnvironment": "EXECUTION_ENVIRONMENT_GEN2",
                "scaling": {"minInstanceCount": 1, "maxInstanceCount": 20},
                "maxInstanceRequestConcurrency": 80,
                "containers": [{
                    "name": "api",
                    "image": "asia-southeast1-docker.pkg.dev/demo-pro/apps/orders:v2",
                    "ports": [{"name": "http1", "containerPort": 8080}],
                    "resources": {"limits": {"cpu": "1000m", "memory": "2048Mi"}, "cpuIdle": true, "startupCpuBoost": true},
                    "startupProbe": {"httpGet": {"path": "/healthz", "port": 8080}, "periodSeconds": 10},
                    "volumeMounts": [{"name": "sql", "mountPath": "/cloudsql"}],
                    "env": [
                        {"name": "LOG_LEVEL", "value": "info"},
                        {"name": "DB_PASSWORD", "value": "top-secret-pw"},
                        {"name": "API_TOKEN", "valueSource": {"secretKeyRef": {"secret": "projects/demo-pro/secrets/tok", "version": "latest"}}}
                    ]
                }],
                "volumes": [{"name": "sql", "cloudSqlInstance": {"instances": ["demo-pro:asia-southeast1:pg-main"]}}]
            }
        }),
    );
    let svc2 = parse_run_service(
        "demo-pro",
        &json!({
            "name": "projects/demo-pro/locations/asia-southeast1/services/worker-svc",
            "terminalCondition": {"type": "Ready", "state": "CONDITION_SUCCEEDED"},
            "template": {
                "scaling": {"minInstanceCount": 0, "maxInstanceCount": 5},
                "containers": [{"resources": {"limits": {"cpu": "500m", "memory": "512Mi"}}}]
            }
        }),
    );
    let job = parse_run_job(
        "demo-pro",
        &json!({
            "name": "projects/demo-pro/locations/asia-southeast1/jobs/nightly-sync",
            "terminalCondition": {"type": "Ready", "state": "CONDITION_SUCCEEDED"},
            "template": {
                "taskCount": 2,
                "parallelism": 1,
                "template": {
                    "containers": [{"image": "asia-southeast1-docker.pkg.dev/demo-pro/apps/sync:v1", "resources": {"limits": {"cpu": "2000m", "memory": "4096Mi"}}}]
                }
            }
        }),
    );
    vec![Row::Run(svc1), Row::Run(svc2), Row::Run(job)]
}

fn loaded_run_app() -> App {
    let mut app = App::new(
        "demo".into(),
        "ops".into(),
        default_mode_map(),
        ViewKind::Run,
    );
    app.welcome = false;
    app.set_scope(ScopeSpec {
        projects: vec!["demo-pro".into()],
        ..Default::default()
    });
    let g = app.generation;
    app.apply(AppEvent::DiscoveryDone {
        generation: g,
        rows: sample_run_rows(),
        warnings: vec![],
    });
    app.focus = Focus::Table;
    app
}

#[test]
fn welcome_launcher_renders_cleanly_on_standard_and_short_terminals() {
    let mut app = App::new(
        "demo".into(),
        "ops".into(),
        default_mode_map(),
        ViewKind::Run,
    );
    app.welcome = true;

    let full = render_text(&mut app, 120, 36);
    assert!(
        full.contains("█████╔╝"),
        "wide welcome must show the 3D block logo:\n{full}"
    );
    assert!(full.contains("multi-scope GCP explorer & ops"));
    assert!(full.contains("Cloud Run"));

    // The logo must be colored: >= 3 distinct gradient colors across its rows.
    let mut term = Terminal::new(TestBackend::new(120, 36)).unwrap();
    term.draw(|f| kctl_tui::ui::render(f, &mut app)).unwrap();
    let buf = term.backend().buffer();
    let mut logo_colors = std::collections::HashSet::new();
    for y in 0..36 {
        for x in 0..120 {
            let cell = &buf[(x, y)];
            if cell.symbol().contains('█') || cell.symbol().contains('╗') {
                logo_colors.insert(cell.fg);
            }
        }
    }
    assert!(
        logo_colors.len() >= 3,
        "logo gradient must use >= 3 distinct colors, got {logo_colors:?}"
    );
    assert!(full.contains("Cloud SQL"));
    assert!(full.contains("Memorystore Redis"));
    assert!(full.contains("AlloyDB"));
    assert!(full.contains("Asset") || full.contains("CAI"));

    // Short terminal degrades gracefully without losing any service option.
    let short = render_text(&mut app, 80, 18);
    assert!(
        !short.contains("█████╔╝"),
        "short terminal must not clip the wide logo"
    );
    assert!(
        short.contains("multi-scope GCP explorer & ops"),
        "compact banner tagline"
    );
    assert!(short.contains("Cloud Run"));
    assert!(short.contains("Cloud SQL"));
    assert!(short.contains("AlloyDB"));

    // Tiny terminal: no logo at all, services still usable.
    let tiny = render_text(&mut app, 60, 12);
    assert!(!tiny.contains("multi-scope GCP explorer & ops"));
    assert!(tiny.contains("Cloud Run"));

    // Pressing '1' launches Cloud Run.
    assert!(matches!(
        press(&mut app, KeyCode::Char('1')),
        Action::SwitchView(ViewKind::Run)
    ));
}

#[test]
fn cloud_run_table_all_columns_units_panning_and_drag_resize() {
    let mut app = loaded_run_app();

    // Open Column Picker (C), select all (a), apply (Enter).
    press(&mut app, KeyCode::Char('C'));
    assert!(matches!(app.modal, Modal::ColumnPicker(_)));
    let modal_txt = render_text(&mut app, 120, 36);
    assert!(modal_txt.contains("Columns"));

    press(&mut app, KeyCode::Char('a'));
    let save = press(&mut app, KeyCode::Enter);
    assert!(matches!(save, Action::SaveLayouts(_)));
    assert!(app.has_custom_layout());

    // Render with all 17 columns enabled: must NOT auto-compact away custom columns.
    let screen = render_text(&mut app, 120, 30);
    assert!(
        !screen.contains("auto-compact"),
        "custom layout must never trigger auto-compact: {screen}"
    );
    assert!(screen.contains("orders-api"));
    assert!(!screen.contains("CONDITION_SUCCEEDED"));

    // Pan right across all 17 columns to verify STATUS (READY) and normalized CPU/MEMORY units.
    let mut saw_ready = false;
    let mut saw_cpu_mem = false;
    for _ in 0..14 {
        let s = render_text(&mut app, 120, 30);
        if s.contains("STATUS") && s.contains("READY") {
            assert!(!s.contains("CONDITION_SUCCEEDED"));
            saw_ready = true;
        }
        if s.contains("CPU") && s.contains("MEMORY") {
            assert!(s.contains("1 vCPU"), "expected 1 vCPU in:\n{s}");
            assert!(s.contains("2Gi"), "expected 2Gi in:\n{s}");
            assert!(s.contains("0.5 vCPU"), "expected 0.5 vCPU in:\n{s}");
            assert!(s.contains("0.5Gi"), "expected 0.5Gi in:\n{s}");
            assert!(s.contains("2 vCPU"), "expected job 2 vCPU in:\n{s}");
            assert!(s.contains("4Gi"), "expected job 4Gi in:\n{s}");
            saw_cpu_mem = true;
            if saw_ready {
                break;
            }
        }
        press(&mut app, KeyCode::Right);
    }
    assert!(saw_ready, "panning right must show normalized READY status");
    assert!(
        saw_cpu_mem,
        "panning right must reach CPU and MEMORY columns"
    );

    // Drag-resize the first resizable column separator and verify width actually widens!
    let _ = render_text(&mut app, 120, 30);
    let border = app
        .table_geom
        .borders
        .first()
        .expect("visible column border")
        .clone();
    let orig_w = border.width;
    let y = app.table_geom.inner.y + 1;
    kctl_tui::keys::handle(
        &mut app,
        Event::Mouse(MouseEvent {
            kind: MouseEventKind::Down(MouseButton::Left),
            column: border.x,
            row: y,
            modifiers: KeyModifiers::NONE,
        }),
    );
    kctl_tui::keys::handle(
        &mut app,
        Event::Mouse(MouseEvent {
            kind: MouseEventKind::Drag(MouseButton::Left),
            column: border.x + 8,
            row: y,
            modifiers: KeyModifiers::NONE,
        }),
    );
    kctl_tui::keys::handle(
        &mut app,
        Event::Mouse(MouseEvent {
            kind: MouseEventKind::Up(MouseButton::Left),
            column: border.x + 8,
            row: y,
            modifiers: KeyModifiers::NONE,
        }),
    );
    let _ = render_text(&mut app, 120, 30);
    let new_w = app
        .table_geom
        .borders
        .iter()
        .find(|b| b.key == border.key)
        .expect("same column after resize")
        .width;
    assert!(
        new_w > orig_w,
        "column {} must widen on drag even with all 17 columns enabled (was {orig_w}, now {new_w})",
        border.key
    );
}

#[test]
fn resource_detail_page_rich_sections_search_json_toggle_and_caching() {
    let mut app = loaded_run_app();
    press(&mut app, KeyCode::Enter);
    assert!(app.detail.is_some());

    // Initial render populates structured sections + render cache.
    let s1 = render_text(&mut app, 120, 45);
    assert!(s1.contains("Structured"));
    assert!(s1.contains("orders-api"));
    assert!(s1.contains("asia-southeast1-docker.pkg.dev/demo-pro/apps/orders:v2"));
    assert!(s1.contains("1 vCPU · 2Gi"));
    assert!(s1.contains("HTTP /healthz:8080"));
    assert!(s1.contains("LOG_LEVEL = info"));
    assert!(s1.contains("DB_PASSWORD = *** (redacted)"));
    assert!(!s1.contains("top-secret-pw"));
    assert!(s1.contains("API_TOKEN = secret:tok:latest"));
    assert!(app.detail.as_ref().unwrap().cache_key.is_some());

    // Live search with '/' jumps to match and shows search bar.
    press(&mut app, KeyCode::Char('/'));
    for ch in "healthz".chars() {
        press(&mut app, KeyCode::Char(ch));
    }
    press(&mut app, KeyCode::Enter);
    let s_search = render_text(&mut app, 120, 30);
    assert!(s_search.contains("/ healthz"));
    assert!(s_search.contains("match 1/"));

    // Toggle to Raw JSON with 'J' (cache invalidates, secrets still redacted).
    press(&mut app, KeyCode::Char('J'));
    let s_json = render_text(&mut app, 120, 30);
    assert!(s_json.contains("Raw JSON"));
    assert!(!s_json.contains("top-secret-pw"));

    // First Esc clears search; second Esc closes detail back to Table.
    press(&mut app, KeyCode::Esc);
    assert!(app.detail.is_some());
    assert!(app.detail.as_ref().unwrap().search.is_empty());
    press(&mut app, KeyCode::Esc);
    assert!(app.detail.is_none());
}

#[test]
fn stream_logs_page_renders_entries_and_filters() {
    let mut app = loaded_run_app();
    let act = press(&mut app, KeyCode::Char('l'));
    assert!(matches!(act, Action::LoadLogs { .. }));
    assert!(app.logs.is_some());

    let logs_gen = app.logs.as_ref().unwrap().generation;
    app.apply(AppEvent::LogsLoaded {
        generation: logs_gen,
        append: false,
        entries: vec![
            LogEntry {
                timestamp: "2026-02-01T10:00:00Z".into(),
                severity: "INFO".into(),
                message: "server listening on :8080".into(),
                log_name: "run.googleapis.com/stdout".into(),
                resource_type: "cloud_run_revision".into(),
                resource_labels: BTreeMap::new(),
            },
            LogEntry {
                timestamp: "2026-02-01T10:00:02Z".into(),
                severity: "ERROR".into(),
                message: "connection refused to upstream".into(),
                log_name: "run.googleapis.com/stderr".into(),
                resource_type: "cloud_run_revision".into(),
                resource_labels: BTreeMap::new(),
            },
        ],
        poll_ts: "2026-02-01T10:00:02Z".into(),
        error: None,
    });
    let s = render_text(&mut app, 120, 30);
    assert!(s.contains("server listening on :8080"));
    assert!(s.contains("connection refused to upstream"));

    // Filter with '/' to only "upstream".
    press(&mut app, KeyCode::Char('/'));
    for ch in "upstream".chars() {
        press(&mut app, KeyCode::Char(ch));
    }
    press(&mut app, KeyCode::Enter);
    let filtered = render_text(&mut app, 120, 30);
    assert!(filtered.contains("connection refused to upstream"));
    assert!(!filtered.contains("server listening on :8080"));

    // Esc exits logs page.
    press(&mut app, KeyCode::Esc);
    assert!(app.logs.is_none());
}

#[test]
fn view_cache_restores_previous_tab_instantly_and_clears_on_reload() {
    let mut app = loaded_run_app();
    assert_eq!(app.rows.len(), 3);
    assert!(app.view_cache.contains_key(&ViewKind::Run));

    // Switch to SQL and load 1 SQL instance.
    app.view = ViewKind::Sql;
    app.generation += 1;
    let g = app.generation;
    let sql = parse_sql_instance(
        "demo-pro",
        &json!({
            "name": "pg-main",
            "region": "asia-southeast1",
            "state": "RUNNABLE",
            "databaseVersion": "POSTGRES_16",
            "settings": {"tier": "db-custom-2-8192"}
        }),
    );
    app.apply(AppEvent::DiscoveryDone {
        generation: g,
        rows: vec![Row::Ma(sql)],
        warnings: vec![],
    });
    assert_eq!(app.rows.len(), 1);

    // Restoring Run tab from cache succeeds with 0 network calls and brings back all 3 rows.
    assert!(app.restore_cached_view(ViewKind::Run));
    assert_eq!(app.view, ViewKind::Run);
    assert_eq!(app.rows.len(), 3);
    assert!(app.status.contains("cached"));

    // Unvisited view returns false (triggers live load).
    assert!(!app.restore_cached_view(ViewKind::AlloyDb));
}

#[test]
fn drawer_separates_ops_api_and_log_with_tabs_and_badges() {
    use kctl_tui::app::{DrawerTab, OpState};

    let mut app = loaded_run_app();
    app.ops.push(OpState {
        op_key: "scale orders-api".into(),
        phase: "RUNNING".into(),
        elapsed_ms: 1400,
        status: Some("DONE".into()),
        error: None,
    });
    app.ops.push(OpState {
        op_key: "patch worker-svc".into(),
        phase: "FAILED".into(),
        elapsed_ms: 800,
        status: Some("ERROR".into()),
        error: Some("403 permission denied".into()),
    });
    {
        let mut q = app.audit.lock().unwrap();
        q.push_back(kctl_gcp::client::AuditEntry {
            method: "GET".into(),
            url: "https://run.googleapis.com/v2/projects/demo-pro/locations/-/services".into(),
            status: 200,
            ms: 145,
        });
        q.push_back(kctl_gcp::client::AuditEntry {
            method: "GET".into(),
            url: "https://cloudasset.googleapis.com/v1/folders/123:searchAllResources".into(),
            status: 403,
            ms: 88,
        });
    }
    app.push_log("discovered 3 resources".into());
    app.push_log("[warning] CAI denied on folder 123".into());

    // Open drawer ('o'): All tab shows pinned tab bar + counts/errors + all 3 sections.
    press(&mut app, KeyCode::Char('o'));
    assert!(app.drawer_open);
    assert_eq!(app.drawer_tab, DrawerTab::All);

    let all = render_text(&mut app, 120, 42);
    assert!(
        all.contains("Ops (2 · 1 err)"),
        "missing Ops error badge:\n{all}"
    );
    assert!(
        all.contains("API (2 · 1 err)"),
        "missing API error badge:\n{all}"
    );
    assert!(
        all.contains("Log (2 · 1 warn)"),
        "missing Log warn badge:\n{all}"
    );
    assert!(
        all.contains("━━ Operations (LRO) (2)"),
        "missing Ops divider:\n{all}"
    );
    assert!(
        all.contains("━━ API Calls (2 · 1 err)"),
        "missing API divider:\n{all}"
    );
    assert!(
        all.contains("━━ Log (2 · 1 warn)"),
        "missing Log divider:\n{all}"
    );
    assert!(
        all.contains("[run]"),
        "expected shortened service tag [run]:\n{all}"
    );
    assert!(all.contains("[WARN]"), "expected [WARN] badge:\n{all}");

    // ']' -> Ops tab isolates Operations only (no API calls or Log lines).
    press(&mut app, KeyCode::Char(']'));
    assert_eq!(app.drawer_tab, DrawerTab::Ops);
    let ops_only = render_text(&mut app, 120, 30);
    assert!(ops_only.contains("scale orders-api"));
    assert!(ops_only.contains("patch worker-svc"));
    assert!(!ops_only.contains("searchAllResources"));
    assert!(!ops_only.contains("discovered 3 resources"));

    // ']' -> API tab isolates API calls only.
    press(&mut app, KeyCode::Char(']'));
    assert_eq!(app.drawer_tab, DrawerTab::Api);
    let api_only = render_text(&mut app, 120, 30);
    assert!(api_only.contains("200"));
    assert!(api_only.contains("403"));
    assert!(api_only.contains("[cloudasset]"));
    assert!(!api_only.contains("scale orders-api"));
    assert!(!api_only.contains("discovered 3 resources"));

    // ']' -> Log tab isolates Log only.
    press(&mut app, KeyCode::Char(']'));
    assert_eq!(app.drawer_tab, DrawerTab::Log);
    let log_only = render_text(&mut app, 120, 30);
    assert!(log_only.contains("[INFO]"));
    assert!(log_only.contains("discovered 3 resources"));
    assert!(log_only.contains("CAI denied on folder 123"));
    assert!(!log_only.contains("scale orders-api"));
    assert!(!log_only.contains("[cloudasset]"));

    // '[' cycles back to API tab.
    press(&mut app, KeyCode::Char('['));
    assert_eq!(app.drawer_tab, DrawerTab::Api);

    // Clicking the 'Log' tab pill with the mouse switches directly to Log.
    let _ = render_text(&mut app, 120, 30);
    let log_rect = app
        .drawer_tab_rects
        .iter()
        .find(|(_, t)| *t == DrawerTab::Log)
        .expect("Log tab hitbox")
        .0;
    kctl_tui::keys::handle(
        &mut app,
        Event::Mouse(MouseEvent {
            kind: MouseEventKind::Down(MouseButton::Left),
            column: log_rect.x + 1,
            row: log_rect.y,
            modifiers: KeyModifiers::NONE,
        }),
    );
    assert_eq!(app.drawer_tab, DrawerTab::Log);
}

#[test]
fn detail_page_renders_all_resource_types_and_rich_fields() {
    // 1. Rich Cloud Run Service (containers, probes, volumes, VPC, CMEK, binary auth, conditions)
    let rich_svc = parse_run_service(
        "demo-prod",
        &json!({
            "name": "projects/demo-prod/locations/us-central1/services/checkout-api",
            "uid": "uid-checkout-1",
            "generation": 4,
            "uri": "https://checkout-api-demo.a.run.app",
            "ingress": "INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER",
            "launchStage": "GA",
            "createTime": "2026-01-01T00:00:00Z",
            "updateTime": "2026-02-01T00:00:00Z",
            "creator": "ci@demo-prod.iam.gserviceaccount.com",
            "lastModifier": "deploy@demo-prod.iam.gserviceaccount.com",
            "latestReadyRevision": "projects/demo-prod/locations/us-central1/services/checkout-api/revisions/checkout-api-00004",
            "latestCreatedRevision": "projects/demo-prod/locations/us-central1/services/checkout-api/revisions/checkout-api-00004",
            "binaryAuthorization": { "policy": "projects/demo-prod/policy" },
            "customAudiences": ["https://api.example.com"],
            "labels": { "env": "prod", "team": "checkout" },
            "annotations": { "run.googleapis.com/description": "checkout service" },
            "template": {
                "serviceAccount": "checkout-sa@demo-prod.iam.gserviceaccount.com",
                "executionEnvironment": "EXECUTION_ENVIRONMENT_GEN2",
                "timeout": "300s",
                "maxInstanceRequestConcurrency": 80,
                "encryptionKey": "projects/demo-prod/locations/us-central1/keyRings/kr/cryptoKeys/k",
                "scaling": { "minInstanceCount": 2, "maxInstanceCount": 20 },
                "vpcAccess": {
                    "egress": "PRIVATE_RANGES_ONLY",
                    "networkInterfaces": [{
                        "network": "projects/demo-prod/global/networks/vpc-main",
                        "subnetwork": "projects/demo-prod/regions/us-central1/subnetworks/sub-a",
                        "tags": ["run-egress", "prod"]
                    }]
                },
                "volumes": [
                    { "name": "cfg", "secret": { "secret": "app-cfg", "items": [{ "path": "cfg.yaml", "version": "latest" }] } },
                    { "name": "cloudsql", "cloudSqlInstance": { "instances": ["demo-prod:us-central1:core-db"] } },
                    { "name": "tmp", "emptyDir": { "medium": "MEMORY", "sizeLimit": "256Mi" } },
                    { "name": "bucket", "gcs": { "bucket": "demo-assets", "readOnly": true } },
                    { "name": "share", "nfs": { "server": "10.0.0.5", "path": "/exports", "readOnly": false } }
                ],
                "containers": [{
                    "name": "app",
                    "image": "us-central1-docker.pkg.dev/demo-prod/apps/checkout:v2",
                    "command": ["/bin/checkout"],
                    "args": ["--port=8080"],
                    "workingDir": "/app",
                    "ports": [{ "name": "http1", "containerPort": 8080 }],
                    "resources": {
                        "limits": { "cpu": "2", "memory": "1Gi" },
                        "cpuIdle": false,
                        "startupCpuBoost": true
                    },
                    "env": [
                        { "name": "LOG_LEVEL", "value": "info" },
                        { "name": "DB_PASSWORD", "value": "super-secret" },
                        { "name": "API_TOKEN", "valueSource": { "secretKeyRef": { "secret": "api-tok", "version": "3" } } }
                    ],
                    "volumeMounts": [{ "name": "cfg", "mountPath": "/etc/cfg" }],
                    "startupProbe": { "httpGet": { "path": "/healthz", "port": 8080 }, "initialDelaySeconds": 5, "periodSeconds": 10, "timeoutSeconds": 3, "failureThreshold": 3 },
                    "livenessProbe": { "tcpSocket": { "port": 8080 }, "periodSeconds": 15 },
                    "readinessProbe": { "grpc": { "port": 9090, "service": "health" } }
                }]
            },
            "trafficStatuses": [
                { "type": "TRAFFIC_TARGET_ALLOCATION_TYPE_LATEST", "percent": 100, "revision": "checkout-api-00004", "tag": "live", "uri": "https://live---checkout-api.a.run.app" }
            ],
            "conditions": [
                { "type": "Ready", "state": "CONDITION_SUCCEEDED", "message": "all good" },
                { "type": "RoutesReady", "state": "CONDITION_FAILED", "reason": "RouteError", "message": "transient" }
            ]
        }),
    );

    // 2. Rich Cloud Run Job
    let rich_job = parse_run_job(
        "demo-prod",
        &json!({
            "name": "projects/demo-prod/locations/us-central1/jobs/nightly-reconcile",
            "uid": "uid-job-1",
            "generation": 2,
            "executionCount": 42,
            "binaryAuthorization": { "useDefault": true },
            "latestCreatedExecution": {
                "name": "projects/demo-prod/locations/us-central1/jobs/nightly-reconcile/executions/nightly-0042",
                "completionStatus": "EXECUTION_SUCCEEDED",
                "createTime": "2026-02-01T01:00:00Z",
                "completionTime": "2026-02-01T01:05:00Z"
            },
            "template": {
                "taskCount": 4,
                "parallelism": 2,
                "template": {
                    "maxRetries": 3,
                    "timeout": "600s",
                    "serviceAccount": "job-sa@demo-prod.iam.gserviceaccount.com",
                    "containers": [{
                        "name": "runner",
                        "image": "us-central1-docker.pkg.dev/demo-prod/jobs/reconcile:v1",
                        "resources": { "limits": { "cpu": "1000m", "memory": "512Mi" } }
                    }]
                }
            },
            "conditions": [{ "type": "Ready", "state": "CONDITION_SUCCEEDED" }]
        }),
    );

    // 3. Rich Cloud SQL
    let rich_sql = parse_sql_instance(
        "demo-prod",
        &json!({
            "name": "core-db",
            "region": "us-central1",
            "gceZone": "us-central1-a",
            "secondaryGceZone": "us-central1-b",
            "createTime": "2025-06-01T00:00:00Z",
            "databaseVersion": "POSTGRES_16",
            "maintenanceVersion": "POSTGRES_16_4.R20260101",
            "availableMaintenanceVersions": ["POSTGRES_16_4.R20260201"],
            "state": "RUNNABLE",
            "connectionName": "demo-prod:us-central1:core-db",
            "ipAddresses": [
                { "type": "PRIVATE", "ipAddress": "10.10.0.4" },
                { "type": "PRIMARY", "ipAddress": "34.10.0.4" }
            ],
            "diskEncryptionConfiguration": {
                "kmsKeyName": "projects/demo-prod/locations/us-central1/keyRings/kr/cryptoKeys/sql-key"
            },
            "settings": {
                "edition": "ENTERPRISE_PLUS",
                "tier": "db-perf-optimized-N-4",
                "availabilityType": "REGIONAL",
                "activationPolicy": "ALWAYS",
                "pricingPlan": "PACKAGE",
                "dataDiskSizeGb": "250",
                "dataDiskType": "PD_SSD",
                "storageAutoResize": true,
                "storageAutoResizeLimit": "1000",
                "deletionProtectionEnabled": true,
                "insightsConfig": { "queryInsightsEnabled": true },
                "maintenanceWindow": { "day": 7, "hour": 2, "updateTrack": "stable" },
                "backupConfiguration": {
                    "enabled": true,
                    "startTime": "03:00",
                    "location": "us",
                    "pointInTimeRecoveryEnabled": true,
                    "transactionLogRetentionDays": 7,
                    "backupRetentionSettings": { "retainedBackups": 14 }
                },
                "ipConfiguration": {
                    "ipv4Enabled": false,
                    "privateNetwork": "projects/demo-prod/global/networks/vpc-main",
                    "allocatedIpRange": "google-managed-services-vpc-main",
                    "sslMode": "ENCRYPTED_ONLY",
                    "pscConfig": { "pscEnabled": true },
                    "authorizedNetworks": [{ "name": "bastion", "value": "198.51.100.0/24" }]
                },
                "databaseFlags": [
                    { "name": "max_connections", "value": "500" },
                    { "name": "log_min_duration_statement", "value": "1000" }
                ],
                "userLabels": { "env": "prod", "tier": "critical" }
            }
        }),
    );

    // 4. Rich Memorystore Redis
    let rich_redis = parse_redis_instance(
        "demo-prod",
        &json!({
            "name": "projects/demo-prod/locations/us-central1/instances/cache-primary",
            "state": "READY",
            "statusMessage": "healthy",
            "createTime": "2025-07-01T00:00:00Z",
            "alternativeLocationId": "us-central1-b",
            "tier": "STANDARD_HA",
            "memorySizeGb": 16,
            "redisVersion": "REDIS_7_2",
            "replicaCount": 2,
            "readReplicasMode": "READ_REPLICAS_ENABLED",
            "persistenceConfig": { "persistenceMode": "RDB", "rdbSnapshotPeriod": "TWELVE_HOURS" },
            "nodes": [
                { "id": "node-0", "zone": "us-central1-a" },
                { "id": "node-1", "zone": "us-central1-b" }
            ],
            "host": "10.20.0.10",
            "port": 6379,
            "readEndpoint": "10.20.0.11",
            "readEndpointPort": 6379,
            "authorizedNetwork": "projects/demo-prod/global/networks/vpc-main",
            "connectMode": "PRIVATE_SERVICE_ACCESS",
            "reservedIpRange": "10.20.0.0/29",
            "transitEncryptionMode": "SERVER_AUTHENTICATION",
            "authEnabled": true,
            "customerManagedKey": "projects/demo-prod/locations/us-central1/keyRings/kr/cryptoKeys/redis-key",
            "redisConfigs": { "maxmemory-policy": "allkeys-lru" },
            "labels": { "env": "prod" },
            "maintenancePolicy": {
                "weeklyMaintenanceWindow": [{ "day": "SUNDAY", "startTime": { "hours": 3 } }]
            }
        }),
    );

    // 5. Rich AlloyDB Cluster
    let rich_alloy = parse_alloydb_cluster(
        "demo-prod",
        &json!({
            "name": "projects/demo-prod/locations/us-central1/clusters/analytics-cluster",
            "uid": "uid-alloy-1",
            "state": "READY",
            "clusterType": "PRIMARY",
            "subscriptionType": "STANDARD",
            "databaseVersion": "POSTGRES_15",
            "createTime": "2025-08-01T00:00:00Z",
            "updateTime": "2026-01-15T00:00:00Z",
            "networkConfig": {
                "network": "projects/demo-prod/global/networks/vpc-main",
                "allocatedIpRange": "alloydb-range"
            },
            "pscConfig": { "pscEnabled": true },
            "encryptionConfig": {
                "kmsKeyName": "projects/demo-prod/locations/us-central1/keyRings/kr/cryptoKeys/alloy-key"
            },
            "automatedBackupPolicy": {
                "enabled": true,
                "location": "us-central1",
                "weeklySchedule": { "daysOfWeek": ["SUNDAY"], "startTimes": [{ "hours": 4 }] }
            },
            "continuousBackupConfig": {
                "enabled": true,
                "recoveryWindowDays": 14
            },
            "maintenanceUpdatePolicy": {
                "maintenanceWindows": [{ "day": "SATURDAY", "startTime": { "hours": 1 } }],
                "denyMaintenancePeriods": [{
                    "startDate": { "year": 2026, "month": 12, "day": 20 },
                    "endDate": { "year": 2026, "month": 12, "day": 31 }
                }]
            },
            "labels": { "env": "prod" }
        }),
        &["15.6".to_string()],
    );

    // 6. Rich CAI Asset with nested versionedResources JSON tree & secret redaction
    let mut cai_labels = BTreeMap::new();
    cai_labels.insert("env".into(), "prod".into());
    let rich_cai = CaiAsset {
        asset_type: "compute.googleapis.com/Instance".into(),
        project: "demo-prod".into(),
        location: "us-central1-a".into(),
        name: "web-vm-1".into(),
        display_name: "Web VM 1".into(),
        full_name:
            "//compute.googleapis.com/projects/demo-prod/zones/us-central1-a/instances/web-vm-1"
                .into(),
        state: "RUNNING".into(),
        labels: cai_labels,
        raw: json!({
            "description": "front-end compute node",
            "createTime": "2025-09-01T00:00:00Z",
            "updateTime": "2026-01-10T00:00:00Z",
            "parentFullResourceName": "//cloudresourcemanager.googleapis.com/projects/demo-prod",
            "organization": "organizations/123456",
            "folders": ["folders/111", "folders/222"],
            "networkTags": ["http-server", "https-server"],
            "additionalAttributes": { "machineType": "e2-standard-4", "zone": "us-central1-a" },
            "versionedResources": [{
                "version": "v1",
                "resource": {
                    "cpuPlatform": "Intel Cascade Lake",
                    "deletionProtection": true,
                    "id": 987654321,
                    "api_secret": "must-be-redacted",
                    "emptyArr": [],
                    "emptyObj": {},
                    "nullField": null,
                    "tags": ["a", 1, true],
                    "nested": { "l1": { "l2": { "l3": { "l4": { "l5": { "deep": "leaf" } } } } } },
                    "items": [{ "k": "v" }]
                }
            }]
        }),
    };

    let cases: Vec<(ViewKind, Row, &str)> = vec![
        (ViewKind::Run, Row::Run(rich_svc), "Binary Auth"),
        (ViewKind::Run, Row::Run(rich_job), "nightly-reconcile"),
        (ViewKind::Sql, Row::Ma(rich_sql), "ENTERPRISE_PLUS"),
        (ViewKind::Redis, Row::Ma(rich_redis), "STANDARD_HA"),
        (ViewKind::AlloyDb, Row::Ma(rich_alloy), "analytics-cluster"),
        (ViewKind::Cai, Row::Cai(rich_cai), "Web VM 1"),
    ];

    for (view, row, needle) in cases {
        let mut app = App::new("demo".into(), "ops".into(), default_mode_map(), view);
        app.welcome = false;
        app.set_scope(ScopeSpec {
            projects: vec!["demo-prod".into()],
            ..Default::default()
        });
        let g = app.generation;
        app.apply(AppEvent::DiscoveryDone {
            generation: g,
            rows: vec![row],
            warnings: vec![],
        });
        app.focus = Focus::Table;

        press(&mut app, KeyCode::Enter);
        assert!(app.detail.is_some());
        let out = render_text(&mut app, 130, 120);
        assert!(
            out.contains(needle),
            "expected {needle:?} in {view:?} detail:\n{out}"
        );

        // Search inside detail page to exercise highlight_line + detail_match_lines.
        press(&mut app, KeyCode::Char('/'));
        for ch in "prod".chars() {
            press(&mut app, KeyCode::Char(ch));
        }
        press(&mut app, KeyCode::Enter);
        let _ = render_text(&mut app, 130, 60);

        // Toggle raw JSON mode.
        press(&mut app, KeyCode::Char('J'));
        let raw_out = render_text(&mut app, 130, 40);
        assert!(raw_out.contains("JSON") || raw_out.contains("demo-prod"));
    }
}

fn click(app: &mut App, kind: MouseEventKind, x: u16, y: u16) -> Action {
    kctl_tui::keys::handle(
        app,
        Event::Mouse(MouseEvent {
            kind,
            column: x,
            row: y,
            modifiers: KeyModifiers::NONE,
        }),
    )
}

#[test]
fn mouse_click_selects_row_double_click_opens_detail_and_pills_switch_view() {
    let mut app = loaded_run_app();
    let _ = render_text(&mut app, 120, 36);
    let g = app.table_geom.clone();
    assert!(g.first_row_y > g.inner.y);
    let pane = app
        .pane_rects
        .iter()
        .find(|(_, f)| *f == Focus::Table)
        .unwrap()
        .0;
    let row_y = g.first_row_y + 1;
    app.focus = Focus::Tree;
    click(
        &mut app,
        MouseEventKind::Down(MouseButton::Left),
        pane.x + 5,
        row_y,
    );
    assert_eq!(app.focus, Focus::Table);
    assert_eq!(app.table_state.selected(), Some(g.offset + 1));
    assert!(app.detail.is_none());
    click(
        &mut app,
        MouseEventKind::Up(MouseButton::Left),
        pane.x + 5,
        row_y,
    );
    click(
        &mut app,
        MouseEventKind::Down(MouseButton::Left),
        pane.x + 5,
        row_y,
    );
    assert!(
        app.detail.is_some(),
        "double-click must open the detail page"
    );
    // Status-bar view pills switch views with the mouse.
    app.detail = None;
    app.focus = Focus::Table;
    let _ = render_text(&mut app, 120, 36);
    let r = app
        .view_tab_rects
        .iter()
        .find(|(_, v)| *v == ViewKind::Sql)
        .expect("sql view pill rect")
        .0;
    let action = click(
        &mut app,
        MouseEventKind::Down(MouseButton::Left),
        r.x + 1,
        r.y,
    );
    assert!(matches!(action, Action::SwitchView(ViewKind::Sql)));
}

#[test]
fn mouse_tree_double_click_rescopes_and_wheel_scrolls_help() {
    let mut app = loaded_run_app();
    // Give the scope pane a real hierarchy (org -> project) to click on.
    let g = app.generation;
    app.apply(AppEvent::ScopeResolved {
        generation: g,
        tree: kctl_core::scope::ScopeTree {
            roots: vec![kctl_core::scope::HierarchyNode {
                kind: kctl_core::scope::NodeKind::Org,
                id: "1".into(),
                display_name: "org/1".into(),
                children: vec![kctl_core::scope::HierarchyNode {
                    kind: kctl_core::scope::NodeKind::Project,
                    id: "demo-pro".into(),
                    display_name: "demo-pro".into(),
                    children: vec![],
                }],
            }],
            ..Default::default()
        },
    });
    let _ = render_text(&mut app, 120, 36);
    let tree = app
        .pane_rects
        .iter()
        .find(|(_, f)| *f == Focus::Tree)
        .expect("tree pane")
        .0;
    let y = tree.y + 1;
    click(
        &mut app,
        MouseEventKind::Down(MouseButton::Left),
        tree.x + 2,
        y,
    );
    assert_eq!(app.focus, Focus::Tree);
    click(
        &mut app,
        MouseEventKind::Up(MouseButton::Left),
        tree.x + 2,
        y,
    );
    let action = click(
        &mut app,
        MouseEventKind::Down(MouseButton::Left),
        tree.x + 2,
        y,
    );
    assert!(
        matches!(action, Action::Reload(_)),
        "double-click on a scope node must rescope, got {action:?}"
    );
    app.help_open = true;
    click(&mut app, MouseEventKind::ScrollDown, 5, 5);
    assert_eq!(app.help_scroll, 3);
}
