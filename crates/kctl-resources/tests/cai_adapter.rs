//! CaiAdapter integration tests: multi-root streaming, dedup, filters,
//! limit laziness, denied-root resilience, discovery events, read-only guards.

use std::sync::Arc;

use kctl_core::scope::{CaiScope, ProjectNode, ScopeTree};
use kctl_gcp::{GcpClient, TokenProvider};
use kctl_resources::{CaiAdapter, CaiFilter, DiscoveryEvent, ResourceAdapter};
use serde_json::{Value, json};
use tokio::sync::mpsc;
use wiremock::matchers::{method, path, query_param, query_param_is_missing};
use wiremock::{Mock, MockServer, ResponseTemplate};

async fn client() -> GcpClient {
    GcpClient::new(Arc::new(TokenProvider::static_token("t")), None)
        .await
        .unwrap()
}

fn scope() -> ScopeTree {
    ScopeTree {
        cai_roots: vec![
            CaiScope::Folder("100".into()),
            CaiScope::Project("app-pro".into()),
        ],
        ..Default::default()
    }
}

fn asset(name: &str, ty: &str) -> Value {
    json!({"name": name, "assetType": ty, "state": "ACTIVE"})
}

async fn mount_fixture(server: &MockServer) {
    Mock::given(method("GET"))
        .and(path("/v1/folders/100:searchAllResources"))
        .and(query_param_is_missing("pageToken"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "results": [
                asset("//run.googleapis.com/projects/app-pro/locations/l/services/api", "run.googleapis.com/Service"),
                asset("//storage.googleapis.com/other-bucket", "storage.googleapis.com/Bucket")
            ],
            "nextPageToken": "t1"
        })))
        .mount(server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/folders/100:searchAllResources"))
        .and(query_param("pageToken", "t1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "results": [
                asset("//run.googleapis.com/projects/app-pro/locations/l/services/api", "run.googleapis.com/Service"),
                asset("//sqladmin.googleapis.com/projects/app-pro/instances/ledger", "sqladmin.googleapis.com/Instance")
            ]
        })))
        .mount(server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/projects/app-pro:searchAllResources"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "results": [
                asset("//run.googleapis.com/projects/app-pro/locations/l/services/api", "run.googleapis.com/Service"),
                asset("//redis.googleapis.com/projects/app-pro/locations/l/instances/cache", "redis.googleapis.com/Instance")
            ]
        })))
        .mount(server)
        .await;
}

#[tokio::test]
async fn discover_streams_all_roots_and_dedups() {
    let server = MockServer::start().await;
    mount_fixture(&server).await;
    let adapter = CaiAdapter {
        cai_base: Some(server.uri()),
    };
    let batch = adapter
        .discover(&client().await, &scope(), &CaiFilter::default(), None)
        .await
        .unwrap();
    let names: Vec<&str> = batch.items.iter().map(|a| a.name.as_str()).collect();
    assert_eq!(names, vec!["api", "other-bucket", "ledger", "cache"]);
    assert_eq!(batch.projects, vec!["app-pro", "unknown"]); // bucket has no project segment
    assert!(batch.warnings.is_empty());
}

#[tokio::test]
async fn text_filter_and_server_side_types() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/folders/100:searchAllResources"))
        .and(query_param("assetTypes", "redis.googleapis.com/Instance"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "results": [asset("//redis.googleapis.com/projects/app-pro/locations/l/instances/cache", "redis.googleapis.com/Instance")]
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/projects/app-pro:searchAllResources"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"results": []})))
        .mount(&server)
        .await;
    let adapter = CaiAdapter {
        cai_base: Some(server.uri()),
    };
    let filter = CaiFilter {
        asset_types: vec!["redis.googleapis.com/Instance".into()],
        text: Some("CACHE".into()),
        ..Default::default()
    };
    let batch = adapter
        .discover(&client().await, &scope(), &filter, None)
        .await
        .unwrap();
    assert_eq!(batch.items.len(), 1);
    assert_eq!(batch.items[0].name, "cache");
}

#[tokio::test]
async fn limit_stops_streaming_after_first_page() {
    let server = MockServer::start().await;
    mount_fixture(&server).await;
    let adapter = CaiAdapter {
        cai_base: Some(server.uri()),
    };
    let filter = CaiFilter {
        limit: Some(1),
        ..Default::default()
    };
    let batch = adapter
        .discover(&client().await, &scope(), &filter, None)
        .await
        .unwrap();
    assert_eq!(batch.items.len(), 1);
    // Lazy streaming: only the first page of the first root was fetched.
    assert_eq!(server.received_requests().await.unwrap().len(), 1);
}

#[tokio::test]
async fn denied_root_warns_but_others_continue() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/folders/100:searchAllResources"))
        .respond_with(ResponseTemplate::new(403).set_body_json(json!({
            "error": {"message": "Permission denied", "status": "PERMISSION_DENIED"}
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/projects/app-pro:searchAllResources"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "results": [asset("//redis.googleapis.com/projects/app-pro/locations/l/instances/cache", "redis.googleapis.com/Instance")]
        })))
        .mount(&server)
        .await;
    let adapter = CaiAdapter {
        cai_base: Some(server.uri()),
    };
    let (tx, mut rx) = mpsc::channel(32);
    let batch = adapter
        .discover(&client().await, &scope(), &CaiFilter::default(), Some(&tx))
        .await
        .unwrap();
    assert_eq!(batch.items.len(), 1);
    assert_eq!(batch.warnings.len(), 1);
    drop(tx);
    let mut saw_warning = false;
    let mut saw_done = false;
    while let Some(ev) = rx.recv().await {
        match ev {
            DiscoveryEvent::Warning { .. } => saw_warning = true,
            DiscoveryEvent::Done { total } => {
                saw_done = true;
                assert_eq!(total, 1);
            }
            _ => {}
        }
    }
    assert!(saw_warning && saw_done);
}

#[tokio::test]
async fn read_only_guards() {
    let adapter = CaiAdapter::default();
    let a = kctl_resources::CaiAdapter::normalize(&asset("//x/projects/p/y", "x/Y"));
    let plan = adapter
        .plan_mutation(std::slice::from_ref(&a), &())
        .unwrap();
    assert!(matches!(
        plan[0].disposition,
        kctl_resources::ChangeDisposition::NotApplicable { .. }
    ));
    let (tx, _rx) = mpsc::channel(4);
    let err = adapter
        .apply_mutation(&client().await, &[a], &(), Default::default(), tx)
        .await
        .unwrap_err();
    assert!(err.message.contains("read-only"));
}

struct RecordingResponder {
    arrivals: Arc<std::sync::Mutex<Vec<std::time::Instant>>>,
    response: ResponseTemplate,
}

impl wiremock::Respond for RecordingResponder {
    fn respond(&self, _request: &wiremock::Request) -> ResponseTemplate {
        self.arrivals
            .lock()
            .unwrap()
            .push(std::time::Instant::now());
        self.response.clone()
    }
}

#[tokio::test]
async fn discover_fans_out_roots_concurrently_preserving_order_and_warnings() {
    use std::time::{Duration, Instant};

    let server = MockServer::start().await;
    let arrivals: Arc<std::sync::Mutex<Vec<Instant>>> = Arc::new(std::sync::Mutex::new(Vec::new()));

    // 4 roots with delays: root 0 is slowest (160ms) so roots 1..3 complete
    // first, proving both concurrent dispatch AND deterministic root-order merge.
    let shared_name = "//storage.googleapis.com/shared-bucket";
    Mock::given(method("GET"))
        .and(path("/v1/folders/100:searchAllResources"))
        .respond_with(RecordingResponder {
            arrivals: arrivals.clone(),
            response: ResponseTemplate::new(200)
                .set_delay(Duration::from_millis(160))
                .set_body_json(json!({
                    "results": [
                        {
                            "name": shared_name,
                            "assetType": "storage.googleapis.com/Bucket",
                            "project": "projects/101654295629",
                            "displayName": "shared-from-root-0"
                        },
                        {
                            "name": "//run.googleapis.com/projects/101654295629/locations/us/services/r0",
                            "assetType": "run.googleapis.com/Service",
                            "project": "projects/101654295629"
                        }
                    ]
                })),
        })
        .mount(&server)
        .await;

    // Root 1 fails with 403 -> non-fatal warning, must not abort sibling roots.
    Mock::given(method("GET"))
        .and(path("/v1/folders/200:searchAllResources"))
        .respond_with(RecordingResponder {
            arrivals: arrivals.clone(),
            response: ResponseTemplate::new(403)
                .set_delay(Duration::from_millis(80))
                .set_body_json(json!({
                    "error": {"message": "Permission denied", "status": "PERMISSION_DENIED"}
                })),
        })
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/v1/folders/300:searchAllResources"))
        .respond_with(RecordingResponder {
            arrivals: arrivals.clone(),
            response: ResponseTemplate::new(200)
                .set_delay(Duration::from_millis(80))
                .set_body_json(json!({
                    "results": [
                        {
                            "name": "//compute.googleapis.com/projects/202020/zones/us-a/instances/vm3",
                            "assetType": "compute.googleapis.com/Instance",
                            "project": "projects/202020"
                        }
                    ]
                })),
        })
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/v1/folders/400:searchAllResources"))
        .respond_with(RecordingResponder {
            arrivals: arrivals.clone(),
            response: ResponseTemplate::new(200)
                .set_delay(Duration::from_millis(80))
                .set_body_json(json!({
                    "results": [
                        {
                            "name": shared_name,
                            "assetType": "storage.googleapis.com/Bucket",
                            "project": "projects/202020",
                            "displayName": "shared-from-root-3"
                        },
                        {
                            "name": "//redis.googleapis.com/projects/202020/locations/us/instances/cache4",
                            "assetType": "redis.googleapis.com/Instance",
                            "project": "projects/202020"
                        }
                    ]
                })),
        })
        .mount(&server)
        .await;

    let multi_scope = ScopeTree {
        cai_roots: vec![
            CaiScope::Folder("100".into()),
            CaiScope::Folder("200".into()),
            CaiScope::Folder("300".into()),
            CaiScope::Folder("400".into()),
        ],
        projects: vec![
            ProjectNode {
                project_id: "app-pro".into(),
                project_number: "101654295629".into(),
                display_name: "App".into(),
                parent: None,
                ancestry_path: vec![],
                ancestry_ids: vec![],
                labels: Default::default(),
                inferred_mode: None,
            },
            ProjectNode {
                project_id: "data-pro".into(),
                project_number: "202020".into(),
                display_name: "Data".into(),
                parent: None,
                ancestry_path: vec![],
                ancestry_ids: vec![],
                labels: Default::default(),
                inferred_mode: None,
            },
        ],
        ..Default::default()
    };

    let adapter = CaiAdapter {
        cai_base: Some(server.uri()),
    };
    let (tx, mut rx) = mpsc::channel(32);
    let batch = adapter
        .discover(
            &client().await,
            &multi_scope,
            &CaiFilter::default(),
            Some(&tx),
        )
        .await
        .unwrap();
    drop(tx);

    // Concurrency assertion: sequential execution would require at least
    // 160 + 80 + 80 = 320ms between first and last request arrival.
    let times = arrivals.lock().unwrap().clone();
    assert_eq!(times.len(), 4);
    let span = times
        .iter()
        .max()
        .unwrap()
        .saturating_duration_since(*times.iter().min().unwrap());
    assert!(
        span < Duration::from_millis(240),
        "expected concurrent root fan-out, arrival span was {span:?}"
    );

    // Deterministic root-order merge and dedup winner (root 0's project app-pro beats root 3's data-pro).
    let names: Vec<&str> = batch.items.iter().map(|a| a.name.as_str()).collect();
    assert_eq!(names, vec!["shared-bucket", "r0", "vm3", "cache4"]);
    assert_eq!(batch.items[0].project, "app-pro");
    assert_eq!(batch.items[1].project, "app-pro");
    assert_eq!(batch.items[2].project, "data-pro");
    assert_eq!(batch.items[3].project, "data-pro");
    assert_eq!(batch.projects, vec!["app-pro", "data-pro"]);
    assert_eq!(batch.warnings.len(), 1);
    assert!(batch.warnings[0].contains("folders/200"));

    let mut done_total = None;
    let mut warn_events = 0usize;
    while let Some(ev) = rx.recv().await {
        match ev {
            DiscoveryEvent::Warning { .. } => warn_events += 1,
            DiscoveryEvent::Done { total } => done_total = Some(total),
            _ => {}
        }
    }
    assert_eq!(warn_events, 1);
    assert_eq!(done_total, Some(4));
}
