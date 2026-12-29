//! Maintenance engine wiremock gates: two-stage discovery, exact REST payload
//! pins (method + URL + updateMask + body), LRO transitions, skip/error paths.

use std::sync::Arc;
use std::time::Duration;

use kctl_core::scope::{CaiScope, ProjectNode, ScopeTree};
use kctl_gcp::{GcpClient, TokenProvider};
use kctl_resources::maintenance::{
    self, MaEndpoints, MaFilter, MaMutation, MaintenanceAdapter, ServiceKind,
};
use kctl_resources::{ApplyOptions, ChangeDisposition, ResourceAdapter};
use serde_json::{Value, json};
use tokio::sync::mpsc;
use wiremock::matchers::{body_json, method, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

async fn client() -> GcpClient {
    GcpClient::new(Arc::new(TokenProvider::static_token("t")), None)
        .await
        .unwrap()
}

fn endpoints(server: &MockServer) -> MaEndpoints {
    MaEndpoints {
        sql: format!("{}/sql", server.uri()),
        redis: format!("{}/redis", server.uri()),
        alloydb: format!("{}/alloydb", server.uri()),
        cai: server.uri(),
    }
}

fn scope_org(projects: &[&str]) -> ScopeTree {
    ScopeTree {
        cai_roots: vec![CaiScope::Organization("1".into())],
        projects: projects
            .iter()
            .map(|p| ProjectNode {
                project_id: p.to_string(),
                project_number: String::new(),
                display_name: p.to_string(),
                parent: None,
                ancestry_path: vec![],
                ancestry_ids: vec![],
                labels: Default::default(),
                inferred_mode: None,
            })
            .collect(),
        ..Default::default()
    }
}

fn sql_raw() -> Value {
    json!({
        "name": "ledger", "region": "asia-southeast1", "state": "RUNNABLE",
        "maintenanceVersion": "PG_16_1",
        "availableMaintenanceVersions": ["PG_16_1", "PG_16_2"],
        "scheduledMaintenance": {"startTime": "2026-12-20T02:00:00Z"},
        "settings": {"maintenanceWindow": {"day": 1, "hour": 1, "updateTrack": "canary"}}
    })
}

fn fast_opts() -> ApplyOptions {
    ApplyOptions {
        concurrency: 2,
        wait: true,
        poll_interval: Duration::from_millis(1),
        timeout: Duration::from_secs(5),
        dry_run: false,
    }
}

#[tokio::test]
async fn sql_discovery_uses_cai_prefilter() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/organizations/1:searchAllResources"))
        .and(query_param("assetTypes", "sqladmin.googleapis.com/Instance"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"results": [
            {"name": "//sqladmin.googleapis.com/projects/app-pro/instances/ledger", "assetType": "sqladmin.googleapis.com/Instance"}
        ]})))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/sql/projects/app-pro/instances"))
        .and(query_param("maxResults", "500"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"items": [sql_raw()]})))
        .expect(1)
        .mount(&server)
        .await;
    // other-pro hosts no SQL per CAI -> must NOT be listed.
    Mock::given(method("GET"))
        .and(path("/sql/projects/other-pro/instances"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"items": []})))
        .expect(0)
        .mount(&server)
        .await;

    let adapter = MaintenanceAdapter {
        service: ServiceKind::Sql,
        endpoints: Some(endpoints(&server)),
    };
    let batch = adapter
        .discover(
            &client().await,
            &scope_org(&["app-pro", "other-pro"]),
            &MaFilter::default(),
            None,
        )
        .await
        .unwrap();
    assert_eq!(batch.items.len(), 1);
    assert_eq!(batch.items[0].name, "ledger");
    assert_eq!(batch.projects, vec!["app-pro"]);
}

#[tokio::test]
async fn sql_discovery_falls_back_when_cai_denied() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/organizations/1:searchAllResources"))
        .respond_with(ResponseTemplate::new(403).set_body_json(json!({
            "error": {"message": "Cloud Asset API has not been used in project x before or it is disabled.", "status": "PERMISSION_DENIED"}
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/sql/projects/app-pro/instances"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"items": [sql_raw()]})))
        .expect(1)
        .mount(&server)
        .await;
    let adapter = MaintenanceAdapter {
        service: ServiceKind::Sql,
        endpoints: Some(endpoints(&server)),
    };
    let batch = adapter
        .discover(
            &client().await,
            &scope_org(&["app-pro"]),
            &MaFilter::default(),
            None,
        )
        .await
        .unwrap();
    assert_eq!(batch.items.len(), 1);
    assert!(
        batch.warnings.iter().any(|w| w.contains("falling back")),
        "{:?}",
        batch.warnings
    );
}

#[tokio::test]
async fn sql_set_window_pins_payload_and_polls_lro() {
    let server = MockServer::start().await;
    Mock::given(method("PATCH"))
        .and(path("/sql/projects/app-pro/instances/ledger"))
        .and(body_json(json!({"settings": {"maintenanceWindow": {"day": 7, "hour": 2, "updateTrack": "stable"}}})))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"name": "operations/op1"})))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/sql/projects/app-pro/operations/op1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"status": "RUNNING"})))
        .up_to_n_times(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/sql/projects/app-pro/operations/op1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"status": "DONE"})))
        .expect(1)
        .mount(&server)
        .await;

    let target = maintenance::parse_sql_instance("app-pro", &sql_raw());
    let mutation =
        maintenance::set_window_mutation(ServiceKind::Sql, "SUN", 2, Some("stable")).unwrap();
    let (tx, mut rx) = mpsc::channel(32);
    let report = maintenance::apply(
        &client().await,
        &endpoints(&server),
        ServiceKind::Sql,
        &[target],
        &mutation,
        fast_opts(),
        tx.clone(),
    )
    .await
    .unwrap();
    assert_eq!(report.counts["updated"], 1);
    assert_eq!(report.results[0]["status"], "UPDATED");
    assert_eq!(report.results[0]["operation"], "operations/op1");
    assert_eq!(
        report.results[0]["previous_window"],
        "MON 01:00 UTC (canary)"
    );
    assert_eq!(report.results[0]["target_window"], "SUN 02:00 UTC (stable)");
    assert_eq!(report.timing.as_ref().unwrap().completed_count, 1);
    drop(tx);
    let mut saw_poll = false;
    while let Some(ev) = rx.recv().await {
        if matches!(ev, kctl_gcp::lro::OperationEvent::Polled { .. }) {
            saw_poll = true;
        }
    }
    assert!(saw_poll);
}

#[tokio::test]
async fn sql_set_window_unchanged_skips_network() {
    let server = MockServer::start().await;
    let target = maintenance::parse_sql_instance("app-pro", &sql_raw());
    let mutation =
        maintenance::set_window_mutation(ServiceKind::Sql, "MON", 1, Some("canary")).unwrap();
    let (tx, _rx) = mpsc::channel(8);
    let report = maintenance::apply(
        &client().await,
        &endpoints(&server),
        ServiceKind::Sql,
        &[target],
        &mutation,
        fast_opts(),
        tx,
    )
    .await
    .unwrap();
    assert_eq!(report.results[0]["status"], "UNCHANGED");
    assert!(server.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn sql_apply_latest_pins_payload() {
    let server = MockServer::start().await;
    Mock::given(method("PATCH"))
        .and(path("/sql/projects/app-pro/instances/ledger"))
        .and(body_json(json!({"maintenanceVersion": "PG_16_2"})))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"name": "operations/op2"})))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/sql/projects/app-pro/operations/op2"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"status": "DONE"})))
        .mount(&server)
        .await;
    let target = maintenance::parse_sql_instance("app-pro", &sql_raw());
    let (tx, _rx) = mpsc::channel(8);
    let report = maintenance::apply(
        &client().await,
        &endpoints(&server),
        ServiceKind::Sql,
        &[target],
        &MaMutation::ApplyLatest,
        fast_opts(),
        tx,
    )
    .await
    .unwrap();
    assert_eq!(report.results[0]["status"], "APPLIED");
    assert_eq!(report.results[0]["from_version"], "PG_16_1");
    assert_eq!(report.results[0]["to_version"], "PG_16_2");
}

#[tokio::test]
async fn sql_reschedule_pins_payload() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path(
            "/sql/projects/app-pro/instances/ledger/rescheduleMaintenance",
        ))
        .and(body_json(
            json!({"reschedule": {"rescheduleType": "NEXT_AVAILABLE_WINDOW"}}),
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"name": "operations/op3"})))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/sql/projects/app-pro/operations/op3"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"status": "DONE"})))
        .mount(&server)
        .await;
    let target = maintenance::parse_sql_instance("app-pro", &sql_raw());
    let mutation = maintenance::reschedule_mutation("next-window", None).unwrap();
    let (tx, _rx) = mpsc::channel(8);
    let report = maintenance::apply(
        &client().await,
        &endpoints(&server),
        ServiceKind::Sql,
        &[target],
        &mutation,
        fast_opts(),
        tx,
    )
    .await
    .unwrap();
    assert_eq!(report.results[0]["status"], "RESCHEDULED");
}

fn redis_raw() -> Value {
    json!({
        "name": "projects/app-pro/locations/asia-southeast1/instances/cache",
        "state": "READY",
        "maintenanceVersion": "R7_1", "availableMaintenanceVersions": ["R7_2"],
        "maintenancePolicy": {"weeklyMaintenanceWindow": [{"day": "SATURDAY", "startTime": {"hours": 20}}]}
    })
}

#[tokio::test]
async fn redis_set_window_and_apply_pin_payloads() {
    let server = MockServer::start().await;
    Mock::given(method("PATCH"))
        .and(path(
            "/redis/projects/app-pro/locations/asia-southeast1/instances/cache",
        ))
        .and(query_param("updateMask", "maintenancePolicy"))
        .and(body_json(
            json!({"maintenancePolicy": {"weeklyMaintenanceWindow": [
                {"day": "SUNDAY", "startTime": {"hours": 2, "minutes": 0, "seconds": 0, "nanos": 0}}
            ]}}),
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(
            json!({"name": "projects/app-pro/locations/asia-southeast1/operations/opw"}),
        ))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(
            "/redis/projects/app-pro/locations/asia-southeast1/operations/opw",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"done": true})))
        .mount(&server)
        .await;
    Mock::given(method("PATCH"))
        .and(path(
            "/redis/projects/app-pro/locations/asia-southeast1/instances/cache",
        ))
        .and(query_param("updateMask", "maintenanceVersion"))
        .and(body_json(json!({"maintenanceVersion": "R7_2"})))
        .respond_with(ResponseTemplate::new(200).set_body_json(
            json!({"name": "projects/app-pro/locations/asia-southeast1/operations/opa"}),
        ))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(
            "/redis/projects/app-pro/locations/asia-southeast1/operations/opa",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"done": true})))
        .mount(&server)
        .await;

    let target = maintenance::parse_redis_instance("app-pro", &redis_raw());
    let c = client().await;
    let ep = endpoints(&server);
    let (tx, _rx) = mpsc::channel(8);
    let m = maintenance::set_window_mutation(ServiceKind::Redis, "SUN", 2, None).unwrap();
    let report = maintenance::apply(
        &c,
        &ep,
        ServiceKind::Redis,
        std::slice::from_ref(&target),
        &m,
        fast_opts(),
        tx.clone(),
    )
    .await
    .unwrap();
    assert_eq!(report.results[0]["status"], "UPDATED");
    let report = maintenance::apply(
        &c,
        &ep,
        ServiceKind::Redis,
        &[target],
        &MaMutation::ApplyLatest,
        fast_opts(),
        tx,
    )
    .await
    .unwrap();
    assert_eq!(report.results[0]["status"], "APPLIED");
}

#[tokio::test]
async fn redis_reschedule_pins_custom_method() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/redis/projects/app-pro/locations/asia-southeast1/instances/cache:rescheduleMaintenance"))
        .and(body_json(json!({"rescheduleType": "IMMEDIATE"})))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"name": "operations/opr"})))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/redis/operations/opr"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"done": true})))
        .mount(&server)
        .await;
    let mut raw = redis_raw();
    raw["maintenanceSchedule"] = json!({"startTime": "2026-12-19T20:00:00Z"});
    let target = maintenance::parse_redis_instance("app-pro", &raw);
    let m = maintenance::reschedule_mutation("immediate", None).unwrap();
    let (tx, _rx) = mpsc::channel(8);
    let report = maintenance::apply(
        &client().await,
        &endpoints(&server),
        ServiceKind::Redis,
        &[target],
        &m,
        fast_opts(),
        tx,
    )
    .await
    .unwrap();
    assert_eq!(report.results[0]["status"], "RESCHEDULED");
}

fn alloy_raw() -> Value {
    json!({
        "name": "projects/app-pro/locations/asia-southeast1/clusters/analytics",
        "state": "READY",
        "maintenanceUpdatePolicy": {"maintenanceWindows": [{"day": "MONDAY", "startTime": {"hours": 3}}]}
    })
}

#[tokio::test]
async fn alloydb_window_deny_and_apply_pin_payloads() {
    let server = MockServer::start().await;
    let cluster_path = "/alloydb/projects/app-pro/locations/asia-southeast1/clusters/analytics";
    Mock::given(method("PATCH"))
        .and(path(cluster_path))
        .and(query_param("updateMask", "maintenanceUpdatePolicy"))
        .and(body_json(
            json!({"maintenanceUpdatePolicy": {"maintenanceWindows": [
                {"day": "SUNDAY", "startTime": {"hours": 2, "minutes": 0, "seconds": 0, "nanos": 0}}
            ]}}),
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"name": "operations/opw"})))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("PATCH"))
        .and(path(cluster_path))
        .and(query_param("updateMask", "maintenanceUpdatePolicy.denyMaintenancePeriods"))
        .and(body_json(json!({"maintenanceUpdatePolicy": {"denyMaintenancePeriods": [
            {"startDate": {"year": 2026, "month": 12, "day": 20}, "endDate": {"year": 2026, "month": 12, "day": 25}, "time": {"hours": 0, "minutes": 0}}
        ]}})))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"name": "operations/opd"})))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("PATCH"))
        .and(path(cluster_path))
        .and(query_param("updateMask", "maintenanceVersionSelectionPolicy"))
        .and(body_json(json!({"maintenanceVersionSelectionPolicy": "MAINTENANCE_VERSION_SELECTION_POLICY_LATEST"})))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"name": "operations/opa"})))
        .expect(1)
        .mount(&server)
        .await;
    for op in ["opw", "opd", "opa"] {
        Mock::given(method("GET"))
            .and(path(format!("/alloydb/operations/{op}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"done": true})))
            .mount(&server)
            .await;
    }
    Mock::given(method("GET"))
        .and(path(format!("{cluster_path}/instances")))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({"instances": [
                {"name": format!("{cluster_path}/instances/i1"), "maintenanceVersionName": "v2"}
            ]})),
        )
        .mount(&server)
        .await;

    let target = maintenance::parse_alloydb_cluster("app-pro", &alloy_raw(), &["v1".into()]);
    let c = client().await;
    let ep = endpoints(&server);
    let (tx, _rx) = mpsc::channel(16);
    let m = maintenance::set_window_mutation(ServiceKind::AlloyDb, "SUN", 2, None).unwrap();
    let r = maintenance::apply(
        &c,
        &ep,
        ServiceKind::AlloyDb,
        std::slice::from_ref(&target),
        &m,
        fast_opts(),
        tx.clone(),
    )
    .await
    .unwrap();
    assert_eq!(r.results[0]["status"], "UPDATED");
    let m =
        maintenance::deny_period_mutation(Some("2026-12-20"), Some("2026-12-25"), "00:00", false)
            .unwrap();
    let r = maintenance::apply(
        &c,
        &ep,
        ServiceKind::AlloyDb,
        std::slice::from_ref(&target),
        &m,
        fast_opts(),
        tx.clone(),
    )
    .await
    .unwrap();
    assert_eq!(r.results[0]["status"], "UPDATED");
    let r = maintenance::apply(
        &c,
        &ep,
        ServiceKind::AlloyDb,
        &[target],
        &MaMutation::ApplyLatest,
        fast_opts(),
        tx,
    )
    .await
    .unwrap();
    assert_eq!(r.results[0]["status"], "APPLIED");
    assert_eq!(r.results[0]["to_version"], "v2");
}

#[tokio::test]
async fn apply_error_path_reports_error_and_event() {
    let server = MockServer::start().await;
    Mock::given(method("PATCH"))
        .and(path("/sql/projects/app-pro/instances/ledger"))
        .respond_with(ResponseTemplate::new(403).set_body_json(json!({
            "error": {"message": "Permission denied", "status": "PERMISSION_DENIED"}
        })))
        .expect(1)
        .mount(&server)
        .await;
    let target = maintenance::parse_sql_instance("app-pro", &sql_raw());
    let m = maintenance::set_window_mutation(ServiceKind::Sql, "SUN", 2, None).unwrap();
    let (tx, mut rx) = mpsc::channel(8);
    let report = maintenance::apply(
        &client().await,
        &endpoints(&server),
        ServiceKind::Sql,
        &[target],
        &m,
        fast_opts(),
        tx.clone(),
    )
    .await
    .unwrap();
    assert_eq!(report.results[0]["status"], "ERROR");
    assert!(
        report.results[0]["error"]
            .as_str()
            .unwrap()
            .contains("does not have permission")
    );
    drop(tx);
    let mut saw_failed = false;
    while let Some(ev) = rx.recv().await {
        if matches!(ev, kctl_gcp::lro::OperationEvent::Failed { .. }) {
            saw_failed = true;
        }
    }
    assert!(saw_failed);
}

#[tokio::test]
async fn plan_then_apply_dry_run_never_writes() {
    let server = MockServer::start().await;
    let target = maintenance::parse_sql_instance("app-pro", &sql_raw());
    let adapter = MaintenanceAdapter {
        service: ServiceKind::Sql,
        endpoints: Some(endpoints(&server)),
    };
    let m = maintenance::set_window_mutation(ServiceKind::Sql, "SUN", 2, Some("stable")).unwrap();
    let plan = adapter.plan_mutation(&[target], &m).unwrap();
    assert!(matches!(plan[0].disposition, ChangeDisposition::WillChange));
    assert!(server.received_requests().await.unwrap().is_empty());
}
