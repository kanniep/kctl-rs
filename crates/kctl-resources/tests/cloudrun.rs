//! Cloud Run engine wiremock gates: two-stage discovery, etag-safe payload pins
//! (method + URL + updateMask + body), v2 LRO transitions, conflict retry,
//! skip paths, and NAT port math parity with Python kctl audit.py.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use kctl_core::scope::{CaiScope, ProjectNode, ScopeTree};
use kctl_gcp::{GcpClient, TokenProvider};
use kctl_resources::cloudrun::{
    self, RunEndpoints, RunFilter, RunMutation, RunResource, parse_run_job, parse_run_service,
};
use kctl_resources::{ApplyOptions, ResourceAdapter};
use serde_json::{Value, json};
use tokio::sync::mpsc;
use wiremock::matchers::{body_json, method, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

async fn client() -> GcpClient {
    GcpClient::new(Arc::new(TokenProvider::static_token("t")), None)
        .await
        .unwrap()
}

fn endpoints(server: &MockServer) -> RunEndpoints {
    RunEndpoints {
        run: format!("{}/run", server.uri()),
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

fn service_raw(etag: &str) -> Value {
    json!({
        "name": "projects/app-pro/locations/asia-southeast1/services/api",
        "uri": "https://api-xyz.a.run.app",
        "ingress": "INGRESS_TRAFFIC_ALL",
        "etag": etag,
        "labels": {"env": "pro", "team": "platform"},
        "template": {
            "scaling": {"minInstanceCount": 2, "maxInstanceCount": 10},
            "vpcAccess": {"egress": "PRIVATE_RANGES_ONLY"}
        }
    })
}

fn job_raw() -> Value {
    json!({
        "name": "projects/app-pro/locations/asia-southeast1/jobs/nightly",
        "etag": "job-etag",
        "labels": {"env": "pro"}
    })
}

fn target() -> RunResource {
    parse_run_service("app-pro", &service_raw("etag-1"))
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

fn op_response() -> ResponseTemplate {
    ResponseTemplate::new(200).set_body_json(json!({
        "name": "projects/app-pro/locations/asia-southeast1/operations/op1"
    }))
}

async fn mount_op_done(server: &MockServer) {
    Mock::given(method("GET"))
        .and(path(
            "/run/projects/app-pro/locations/asia-southeast1/operations/op1",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"done": true})))
        .expect(1)
        .mount(server)
        .await;
}

#[tokio::test]
async fn run_discovery_uses_cai_prefilter() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/organizations/1:searchAllResources"))
        .and(query_param("assetTypes", "run.googleapis.com/Service"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"results": [
            {"name": "//run.googleapis.com/projects/app-pro/locations/asia-southeast1/services/api", "assetType": "run.googleapis.com/Service"}
        ]})))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/run/projects/app-pro/locations/-/services"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({"services": [service_raw("etag-1")]})),
        )
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/run/projects/app-pro/locations/-/jobs"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"jobs": [job_raw()]})))
        .expect(1)
        .mount(&server)
        .await;
    // other-pro hosts no Cloud Run per CAI -> must NOT be listed.
    Mock::given(method("GET"))
        .and(path("/run/projects/other-pro/locations/-/services"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"services": []})))
        .expect(0)
        .mount(&server)
        .await;

    let adapter = cloudrun::CloudRunAdapter {
        endpoints: Some(endpoints(&server)),
    };
    let batch = adapter
        .discover(
            &client().await,
            &scope_org(&["app-pro", "other-pro"]),
            &RunFilter::default(),
            None,
        )
        .await
        .unwrap();
    assert_eq!(batch.items.len(), 2);
    assert_eq!(batch.projects, vec!["app-pro"]);
    assert!(
        batch
            .items
            .iter()
            .any(|r| r.name == "api" && r.min_instances == Some(2))
    );
    assert!(batch.items.iter().any(|r| r.name == "nightly"));
}

#[tokio::test]
async fn run_discovery_falls_back_when_cai_denied() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/organizations/1:searchAllResources"))
        .respond_with(ResponseTemplate::new(403).set_body_json(json!({
            "error": {"message": "Cloud Asset API has not been used in project x before or it is disabled.", "status": "PERMISSION_DENIED"}
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/run/projects/app-pro/locations/-/services"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({"services": [service_raw("etag-1")]})),
        )
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/run/projects/app-pro/locations/-/jobs"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"jobs": []})))
        .mount(&server)
        .await;
    // other-pro: Run API disabled -> silently empty, no warning noise.
    Mock::given(method("GET"))
        .and(path("/run/projects/other-pro/locations/-/services"))
        .respond_with(ResponseTemplate::new(403).set_body_json(json!({
            "error": {"message": "Cloud Run Admin API has not been used in project other-pro before or it is disabled.", "status": "PERMISSION_DENIED"}
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/run/projects/other-pro/locations/-/jobs"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"jobs": []})))
        .mount(&server)
        .await;

    let adapter = cloudrun::CloudRunAdapter {
        endpoints: Some(endpoints(&server)),
    };
    let batch = adapter
        .discover(
            &client().await,
            &scope_org(&["app-pro", "other-pro"]),
            &RunFilter::default(),
            None,
        )
        .await
        .unwrap();
    assert_eq!(batch.items.len(), 1);
    assert!(batch.warnings.iter().any(|w| w.contains("falling back")));
    assert!(!batch.warnings.iter().any(|w| w.contains("other-pro")));
}

#[tokio::test]
async fn scale_apply_payload_and_lro() {
    let server = MockServer::start().await;
    Mock::given(method("PATCH"))
        .and(path(
            "/run/projects/app-pro/locations/asia-southeast1/services/api",
        ))
        .and(query_param(
            "updateMask",
            "template.scaling.minInstanceCount,template.scaling.maxInstanceCount",
        ))
        .and(body_json(json!({
            "template": {"scaling": {"minInstanceCount": 0, "maxInstanceCount": 20}},
            "etag": "etag-1"
        })))
        .respond_with(op_response())
        .expect(1)
        .mount(&server)
        .await;
    mount_op_done(&server).await;

    let (tx, mut rx) = mpsc::channel(16);
    let report = cloudrun::apply(
        &client().await,
        &endpoints(&server),
        &[target()],
        &RunMutation::Scale {
            min: Some(0),
            max: Some(20),
        },
        fast_opts(),
        tx,
    )
    .await
    .unwrap();
    assert_eq!(report.counts.get("scaled"), Some(&1));
    assert_eq!(report.results[0]["status"], json!("SCALED"));
    assert_eq!(report.results[0]["previous_min"], json!(2));
    assert_eq!(report.results[0]["target_min"], json!(0));
    assert!(report.timing.is_some());
    let mut events = vec![];
    while let Ok(ev) = rx.try_recv() {
        events.push(ev);
    }
    assert!(events.len() >= 2); // Started + Completed
}

#[tokio::test]
async fn scale_etag_conflict_refetches_and_retries_once() {
    let server = MockServer::start().await;
    // First PATCH with stale etag -> 409 ABORTED.
    Mock::given(method("PATCH"))
        .and(path(
            "/run/projects/app-pro/locations/asia-southeast1/services/api",
        ))
        .and(body_json(json!({
            "template": {"scaling": {"minInstanceCount": 0}},
            "etag": "etag-1"
        })))
        .respond_with(ResponseTemplate::new(409).set_body_json(json!({
            "error": {"message": "etag mismatch: resource was modified", "status": "ABORTED"}
        })))
        .expect(1)
        .mount(&server)
        .await;
    // Re-fetch returns fresh etag.
    Mock::given(method("GET"))
        .and(path(
            "/run/projects/app-pro/locations/asia-southeast1/services/api",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(service_raw("etag-2")))
        .expect(1)
        .mount(&server)
        .await;
    // Retry with fresh etag succeeds.
    Mock::given(method("PATCH"))
        .and(path(
            "/run/projects/app-pro/locations/asia-southeast1/services/api",
        ))
        .and(body_json(json!({
            "template": {"scaling": {"minInstanceCount": 0}},
            "etag": "etag-2"
        })))
        .respond_with(op_response())
        .expect(1)
        .mount(&server)
        .await;
    mount_op_done(&server).await;

    let (tx, _rx) = mpsc::channel(16);
    let report = cloudrun::apply(
        &client().await,
        &endpoints(&server),
        &[target()],
        &RunMutation::Scale {
            min: Some(0),
            max: None,
        },
        fast_opts(),
        tx,
    )
    .await
    .unwrap();
    assert_eq!(report.results[0]["status"], json!("SCALED"));
    assert_eq!(report.results[0]["etag_retry"], json!(true));
}

#[tokio::test]
async fn set_ingress_egress_labels_payloads() {
    let server = MockServer::start().await;
    let svc_path = "/run/projects/app-pro/locations/asia-southeast1/services/api";
    Mock::given(method("PATCH"))
        .and(path(svc_path))
        .and(query_param("updateMask", "ingress"))
        .and(body_json(
            json!({"ingress": "INGRESS_TRAFFIC_INTERNAL_ONLY", "etag": "etag-1"}),
        ))
        .respond_with(op_response())
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("PATCH"))
        .and(path(svc_path))
        .and(query_param("updateMask", "template.vpcAccess.egress"))
        .and(body_json(
            json!({"template": {"vpcAccess": {"egress": "ALL_TRAFFIC"}}, "etag": "etag-1"}),
        ))
        .respond_with(op_response())
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("PATCH"))
        .and(path(svc_path))
        .and(query_param("updateMask", "labels"))
        .and(body_json(json!({
            "labels": {"env": null, "new": "x", "team": "sre"},
            "etag": "etag-1"
        })))
        .respond_with(op_response())
        .expect(1)
        .mount(&server)
        .await;
    // Three applies -> three LRO polls.
    Mock::given(method("GET"))
        .and(path(
            "/run/projects/app-pro/locations/asia-southeast1/operations/op1",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"done": true})))
        .expect(3)
        .mount(&server)
        .await;

    let c = client().await;
    let ep = endpoints(&server);
    let (tx, _rx) = mpsc::channel(16);
    let r1 = cloudrun::apply(
        &c,
        &ep,
        &[target()],
        &RunMutation::SetIngress {
            ingress: "internal".into(),
        },
        fast_opts(),
        tx.clone(),
    )
    .await
    .unwrap();
    assert_eq!(r1.results[0]["status"], json!("UPDATED"));
    assert_eq!(
        r1.results[0]["target_ingress"],
        json!("INGRESS_TRAFFIC_INTERNAL_ONLY")
    );
    let r2 = cloudrun::apply(
        &c,
        &ep,
        &[target()],
        &RunMutation::SetEgress {
            egress: "all".into(),
        },
        fast_opts(),
        tx.clone(),
    )
    .await
    .unwrap();
    assert_eq!(r2.results[0]["status"], json!("UPDATED"));
    assert_eq!(r2.results[0]["target_egress"], json!("ALL_TRAFFIC"));
    let mut set = BTreeMap::new();
    set.insert("team".to_string(), "sre".to_string());
    set.insert("new".to_string(), "x".to_string());
    let r3 = cloudrun::apply(
        &c,
        &ep,
        &[target()],
        &RunMutation::SetLabels {
            set,
            remove: vec!["env".into()],
        },
        fast_opts(),
        tx,
    )
    .await
    .unwrap();
    assert_eq!(r3.results[0]["status"], json!("LABELED"));
    assert_eq!(r3.counts.get("labeled"), Some(&1));
}

#[tokio::test]
async fn job_scale_and_unchanged_skip_without_network() {
    let server = MockServer::start().await;
    Mock::given(method("PATCH"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;
    let (tx, _rx) = mpsc::channel(16);
    let job = parse_run_job("app-pro", &job_raw());
    let report = cloudrun::apply(
        &client().await,
        &endpoints(&server),
        &[job],
        &RunMutation::Scale {
            min: Some(0),
            max: None,
        },
        fast_opts(),
        tx.clone(),
    )
    .await
    .unwrap();
    assert_eq!(report.results[0]["status"], json!("NOT_APPLICABLE"));
    // Already at target -> UNCHANGED, no PATCH.
    let report = cloudrun::apply(
        &client().await,
        &endpoints(&server),
        &[target()],
        &RunMutation::Scale {
            min: Some(2),
            max: Some(10),
        },
        fast_opts(),
        tx,
    )
    .await
    .unwrap();
    assert_eq!(report.results[0]["status"], json!("UNCHANGED"));
}

#[tokio::test]
async fn nat_audit_cai_math_parity() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/folders/100:searchAllResources"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"results": [
            {"name": "//run.googleapis.com/projects/app-pro/locations/l/services/api", "assetType": "run.googleapis.com/Service", "displayName": "api",
             "versionedResources": [{"resource": {"spec": {"template": {"metadata": {"annotations": {"autoscaling.knative.dev/minScale": "3"}}}}}}]},
            {"name": "//run.googleapis.com/projects/app-pro/locations/l/jobs/nightly", "assetType": "run.googleapis.com/Job"},
            {"name": "//run.googleapis.com/projects/dev-alpha/locations/l/services/web", "assetType": "run.googleapis.com/Service",
             "versionedResources": [{"resource": {"template": {"scaling": {"minInstanceCount": 9}}}}]}
        ]})))
        .expect(2)
        .mount(&server)
        .await;
    let scope = ScopeTree {
        cai_roots: vec![CaiScope::Folder("100".into())],
        ..Default::default()
    };
    let mut mode_map = BTreeMap::new();
    mode_map.insert("pro".to_string(), "pro".to_string());
    mode_map.insert("alpha".to_string(), "alpha".to_string());
    let ep = endpoints(&server);
    let s = cloudrun::nat_audit(&client().await, &ep, &scope, &mode_map, true)
        .await
        .unwrap();
    assert_eq!(s.scope, "folder/100");
    assert_eq!(s.services_and_jobs, 2);
    assert_eq!(s.total_instances, 4); // 3 + job baseline 1; dev-alpha filtered
    assert_eq!(s.as_is.total_ports, 256);
    assert_eq!(s.as_is.nat_ip_capacity_pct, 0.4);
    assert_eq!(s.as_is.remaining_instances_per_nat_ip, 1004);
    assert_eq!(s.to_be.total_ports, 1024);
    assert_eq!(s.to_be.nat_ip_capacity_pct, 1.59);
    assert_eq!(s.to_be.remaining_instances_per_nat_ip, 248);
    let all = cloudrun::nat_audit(&client().await, &ep, &scope, &mode_map, false)
        .await
        .unwrap();
    assert_eq!(all.total_instances, 13);
}

struct RegionalRecordingResponder {
    arrivals: Arc<std::sync::Mutex<Vec<std::time::Instant>>>,
    response: ResponseTemplate,
}

impl wiremock::Respond for RegionalRecordingResponder {
    fn respond(&self, _request: &wiremock::Request) -> ResponseTemplate {
        self.arrivals
            .lock()
            .unwrap()
            .push(std::time::Instant::now());
        self.response.clone()
    }
}

#[tokio::test]
async fn regional_jobs_fallback_fans_out_concurrently_with_deterministic_order_and_warnings() {
    let server = MockServer::start().await;
    let regions = ["asia-southeast1", "europe-west1", "us-central1", "us-east1"];
    let services: Vec<Value> = regions
        .iter()
        .map(|loc| {
            json!({
                "name": format!("projects/app-pro/locations/{loc}/services/svc-{loc}"),
                "uri": format!("https://svc-{loc}.a.run.app"),
                "ingress": "INGRESS_TRAFFIC_ALL",
                "etag": "etag-1",
                "template": {"scaling": {"minInstanceCount": 0, "maxInstanceCount": 1}}
            })
        })
        .collect();

    // CAI fails -> falls back to direct listing for app-pro.
    Mock::given(method("GET"))
        .and(path("/v1/organizations/1:searchAllResources"))
        .respond_with(ResponseTemplate::new(403).set_body_json(json!({
            "error": {"message": "denied", "status": "PERMISSION_DENIED"}
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/run/projects/app-pro/locations/-/services"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"services": services})))
        .mount(&server)
        .await;

    // Wildcard jobs endpoint returns 400 -> triggers regional fallback across all 4 regions.
    Mock::given(method("GET"))
        .and(path("/run/projects/app-pro/locations/-/jobs"))
        .respond_with(ResponseTemplate::new(400).set_body_json(json!({
            "error": {"message": "wildcard unsupported"}
        })))
        .mount(&server)
        .await;

    let arrivals: Arc<std::sync::Mutex<Vec<std::time::Instant>>> =
        Arc::new(std::sync::Mutex::new(Vec::new()));

    // Region 0 is slowest (160ms), regions 1..3 take 80ms; region 1 returns 403
    // (non-fatal warning, not retried), region 2 returns 404 (silently ignored).
    Mock::given(method("GET"))
        .and(path("/run/projects/app-pro/locations/asia-southeast1/jobs"))
        .respond_with(RegionalRecordingResponder {
            arrivals: arrivals.clone(),
            response: ResponseTemplate::new(200)
                .set_delay(Duration::from_millis(160))
                .set_body_json(json!({
                    "jobs": [{"name": "projects/app-pro/locations/asia-southeast1/jobs/job-asia", "etag": "e1"}]
                })),
        })
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/run/projects/app-pro/locations/europe-west1/jobs"))
        .respond_with(RegionalRecordingResponder {
            arrivals: arrivals.clone(),
            response: ResponseTemplate::new(403)
                .set_delay(Duration::from_millis(80))
                .set_body_json(json!({"error": {"message": "Permission denied", "status": "PERMISSION_DENIED"}})),
        })
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/run/projects/app-pro/locations/us-central1/jobs"))
        .respond_with(RegionalRecordingResponder {
            arrivals: arrivals.clone(),
            response: ResponseTemplate::new(404)
                .set_delay(Duration::from_millis(80))
                .set_body_json(json!({"error": {"message": "not found"}})),
        })
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/run/projects/app-pro/locations/us-east1/jobs"))
        .respond_with(RegionalRecordingResponder {
            arrivals: arrivals.clone(),
            response: ResponseTemplate::new(200)
                .set_delay(Duration::from_millis(80))
                .set_body_json(json!({
                    "jobs": [{"name": "projects/app-pro/locations/us-east1/jobs/job-east", "etag": "e2"}]
                })),
        })
        .mount(&server)
        .await;

    let adapter = cloudrun::CloudRunAdapter {
        endpoints: Some(endpoints(&server)),
    };
    let batch = adapter
        .discover(
            &client().await,
            &scope_org(&["app-pro"]),
            &RunFilter::default(),
            None,
        )
        .await
        .unwrap();

    // Concurrency assertion: sequential would require >= 160 + 80 + 80 = 320ms
    // between first and last arrival.
    let times = arrivals.lock().unwrap().clone();
    assert_eq!(times.len(), 4);
    let span = times
        .iter()
        .max()
        .unwrap()
        .saturating_duration_since(*times.iter().min().unwrap());
    assert!(
        span < Duration::from_millis(240),
        "expected concurrent regional jobs fan-out, arrival span was {span:?}"
    );

    // Jobs appear in deterministic BTreeSet location order even though us-east1 finished first.
    let job_names: Vec<&str> = batch
        .items
        .iter()
        .filter(|r| r.kind == cloudrun::RunKind::Job)
        .map(|r| r.name.as_str())
        .collect();
    assert_eq!(job_names, vec!["job-asia", "job-east"]);

    // 403 in europe-west1 surfaces as non-fatal warning; 404 in us-central1 is ignored.
    assert!(
        batch
            .warnings
            .iter()
            .any(|w| w.contains("run jobs/europe-west1")),
        "expected europe-west1 warning, got {:?}",
        batch.warnings
    );
    assert!(
        !batch
            .warnings
            .iter()
            .any(|w| w.contains("run jobs/us-central1")),
        "404 region should be silently ignored, got {:?}",
        batch.warnings
    );
}
