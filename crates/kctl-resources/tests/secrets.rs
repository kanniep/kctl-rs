use std::collections::BTreeMap;
use std::sync::Arc;

use kctl_core::scope::{CaiScope, HierarchyParent, NodeKind, ProjectNode, ScopeTree};
use kctl_gcp::secrets::{SecretPayload, base64_encode};
use kctl_gcp::{GcpClient, TokenProvider};
use kctl_resources::explain::Severity;
use kctl_resources::plan::{ApplyOptions, ChangeDisposition};
use kctl_resources::secrets::{
    SecretAdapter, SecretFilter, SecretHygieneKind, SecretMutation, explain_secret,
    payload_fingerprint,
};
use kctl_resources::{DiscoveryEvent, ResourceSummary};
use serde_json::json;
use tokio::sync::mpsc;
use wiremock::matchers::{body_json, method, path, path_regex, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

async fn test_client() -> Arc<GcpClient> {
    Arc::new(
        GcpClient::new(Arc::new(TokenProvider::static_token("demo-token")), None)
            .await
            .expect("build GcpClient")
            .with_retry_delays(vec![]),
    )
}

fn scope_for_projects(ids: &[&str]) -> ScopeTree {
    ScopeTree {
        roots: Vec::new(),
        projects: ids
            .iter()
            .enumerate()
            .map(|(i, id)| ProjectNode {
                project_id: (*id).to_string(),
                project_number: format!("{}", 100000 + i),
                display_name: (*id).to_string(),
                parent: Some(HierarchyParent {
                    kind: NodeKind::Folder,
                    id: "12345".into(),
                }),
                ancestry_path: vec!["demo-folder".into()],
                ancestry_ids: vec!["12345".into()],
                labels: BTreeMap::new(),
                inferred_mode: None,
            })
            .collect(),
        cai_roots: vec![CaiScope::Folder("12345".into())],
        warnings: Vec::new(),
    }
}

#[tokio::test]
async fn multi_scope_discover_handles_non_fatal_403_404_and_never_calls_access() {
    let server = MockServer::start().await;
    let client = test_client().await;
    let adapter = SecretAdapter::with_base(client, server.uri()).with_concurrency(4);

    // CRITICAL SECURITY INVARIANT: :access must NEVER be invoked during discover.
    Mock::given(path_regex(r":access$"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;

    // Project A: 2 secrets (one with CMEK + rotation, one expired + sprawl + google-managed)
    Mock::given(method("GET"))
        .and(path("/v1/projects/demo-proj-a/secrets"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "secrets": [
                {
                    "name": "projects/100000/secrets/demo-healthy",
                    "createTime": "2026-01-01T00:00:00Z",
                    "labels": { "env": "prod" },
                    "replication": {
                        "automatic": {
                            "customerManagedEncryption": {
                                "kmsKeyName": "projects/demo-kms/locations/global/keyRings/kr/cryptoKeys/k1"
                            }
                        }
                    },
                    "expireTime": "2027-01-01T00:00:00Z",
                    "rotation": { "rotationPeriod": "2592000s" }
                },
                {
                    "name": "projects/100000/secrets/demo-expired",
                    "createTime": "2025-01-01T00:00:00Z",
                    "labels": { "env": "staging" },
                    "replication": { "automatic": {} },
                    "expireTime": "2026-01-01T00:00:00Z"
                }
            ]
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path(
            "/v1/projects/demo-proj-a/secrets/demo-healthy/versions",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "versions": [
                { "name": "projects/100000/secrets/demo-healthy/versions/1", "state": "ENABLED" }
            ]
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path(
            "/v1/projects/demo-proj-a/secrets/demo-expired/versions",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "versions": [
                { "name": "projects/100000/secrets/demo-expired/versions/1", "state": "ENABLED" },
                { "name": "projects/100000/secrets/demo-expired/versions/2", "state": "ENABLED" },
                { "name": "projects/100000/secrets/demo-expired/versions/3", "state": "ENABLED" },
                { "name": "projects/100000/secrets/demo-expired/versions/4", "state": "ENABLED" },
                { "name": "projects/100000/secrets/demo-expired/versions/5", "state": "DISABLED" }
            ]
        })))
        .mount(&server)
        .await;

    // Project B: 403 Secret Manager API disabled (non-fatal!)
    Mock::given(method("GET"))
        .and(path("/v1/projects/demo-proj-b/secrets"))
        .respond_with(ResponseTemplate::new(403).set_body_json(json!({
            "error": {
                "code": 403,
                "message": "Secret Manager API has not been used in project demo-proj-b before or it is disabled.",
                "status": "PERMISSION_DENIED"
            }
        })))
        .mount(&server)
        .await;

    // Project C: 404 Not Found (non-fatal!)
    Mock::given(method("GET"))
        .and(path("/v1/projects/demo-proj-c/secrets"))
        .respond_with(ResponseTemplate::new(404).set_body_json(json!({
            "error": {
                "code": 404,
                "message": "Project demo-proj-c not found.",
                "status": "NOT_FOUND"
            }
        })))
        .mount(&server)
        .await;

    let scope = scope_for_projects(&["demo-proj-a", "demo-proj-b", "demo-proj-c"]);
    let (tx, mut rx) = mpsc::channel(32);

    let batch = adapter
        .discover_at(
            &scope,
            &SecretFilter::default(),
            true,
            "2026-06-01T00:00:00Z",
            Some(tx),
        )
        .await
        .expect("discover succeeds despite 403/404 siblings");

    assert_eq!(batch.projects.len(), 3);
    assert_eq!(batch.items.len(), 2);
    assert_eq!(batch.warnings.len(), 2);
    assert!(batch.warnings.iter().any(|w| w.contains("demo-proj-b")));
    assert!(batch.warnings.iter().any(|w| w.contains("demo-proj-c")));

    let expired_item = batch
        .items
        .iter()
        .find(|i| i.secret.secret_id == "demo-expired")
        .unwrap();
    assert_eq!(expired_item.enabled_count, 4);
    assert_eq!(expired_item.disabled_count, 1);
    assert_eq!(expired_item.destroyed_count, 0);
    assert_eq!(
        expired_item.resource_id().full_name,
        "projects/demo-proj-a/secrets/demo-expired"
    );
    assert!(
        expired_item
            .findings
            .iter()
            .any(|f| f.kind == SecretHygieneKind::Expired)
    );
    assert!(
        expired_item
            .findings
            .iter()
            .any(|f| f.kind == SecretHygieneKind::VersionSprawl)
    );
    assert!(
        expired_item
            .findings
            .iter()
            .any(|f| f.kind == SecretHygieneKind::GoogleManagedEncryption)
    );

    let explained = explain_secret(expired_item);
    assert_eq!(explained[0].severity, Severity::High);
    assert_eq!(explained[0].code, "SECRET_EXPIRED");

    let healthy_item = batch
        .items
        .iter()
        .find(|i| i.secret.secret_id == "demo-healthy")
        .unwrap();
    assert!(healthy_item.findings.is_empty());

    // Verify DiscoveryEvent stream emitted ScopeResolved, Warnings, Chunk, Done
    let mut saw_resolved = false;
    let mut warning_events = 0usize;
    let mut saw_done = false;
    while let Ok(ev) = rx.try_recv() {
        match ev {
            DiscoveryEvent::ScopeResolved { projects: 3, .. } => saw_resolved = true,
            DiscoveryEvent::Warning { .. } => warning_events += 1,
            DiscoveryEvent::Done { total: 2 } => saw_done = true,
            _ => {}
        }
    }
    assert!(saw_resolved);
    assert_eq!(warning_events, 2);
    assert!(saw_done);

    // Filter test: only_with_findings + metadata-only (include_versions = false)
    let filtered = adapter
        .discover_at(
            &scope,
            &SecretFilter {
                project: Some("demo-proj-a".into()),
                only_with_findings: true,
                cmek: Some(false),
                ..Default::default()
            },
            false,
            "2026-06-01T00:00:00Z",
            None,
        )
        .await
        .unwrap();
    assert_eq!(filtered.items.len(), 1);
    assert_eq!(filtered.items[0].secret.secret_id, "demo-expired");
    assert!(filtered.items[0].versions.is_empty());
}

#[tokio::test]
async fn plan_dry_run_sends_zero_writes_and_redacts_add_version_payload() {
    let server = MockServer::start().await;
    let client = test_client().await;
    let adapter = SecretAdapter::with_base(client, server.uri());

    // Any POST/PATCH/DELETE or :access MUST NEVER fire during plan + dry_run apply!
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;
    Mock::given(method("PATCH"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;
    Mock::given(path_regex(r":access$"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;

    // Version 1: ENABLED
    Mock::given(method("GET"))
        .and(path("/v1/projects/demo-proj/secrets/demo-app/versions/1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "projects/demo-proj/secrets/demo-app/versions/1",
            "state": "ENABLED"
        })))
        .mount(&server)
        .await;

    // Version 2: DISABLED (disabling it must be Unchanged)
    Mock::given(method("GET"))
        .and(path("/v1/projects/demo-proj/secrets/demo-app/versions/2"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "projects/demo-proj/secrets/demo-app/versions/2",
            "state": "DISABLED"
        })))
        .mount(&server)
        .await;

    // Version 3: DESTROYED (enabling it must be NotApplicable)
    Mock::given(method("GET"))
        .and(path("/v1/projects/demo-proj/secrets/demo-app/versions/3"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "projects/demo-proj/secrets/demo-app/versions/3",
            "state": "DESTROYED"
        })))
        .mount(&server)
        .await;

    // Secret metadata for AddVersion + UpdatePolicy
    Mock::given(method("GET"))
        .and(path("/v1/projects/demo-proj/secrets/demo-app"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "projects/demo-proj/secrets/demo-app",
            "replication": { "automatic": {} },
            "labels": { "env": "dev", "old": "remove-me" },
            "expireTime": "2026-08-01T00:00:00Z"
        })))
        .mount(&server)
        .await;

    let plaintext = b"ultra-confidential-demo-api-secret-xyz";
    let payload = SecretPayload::new(plaintext.to_vec());
    let expected_fp = payload_fingerprint(&payload);

    let ops = vec![
        SecretMutation::DisableVersion {
            project: "demo-proj".into(),
            secret_id: "demo-app".into(),
            version_id: "1".into(),
            etag: None,
        },
        SecretMutation::DisableVersion {
            project: "demo-proj".into(),
            secret_id: "demo-app".into(),
            version_id: "2".into(),
            etag: None,
        },
        SecretMutation::EnableVersion {
            project: "demo-proj".into(),
            secret_id: "demo-app".into(),
            version_id: "3".into(),
            etag: None,
        },
        SecretMutation::AddVersion {
            project: "demo-proj".into(),
            secret_id: "demo-app".into(),
            payload,
        },
        SecretMutation::UpdatePolicy {
            project: "demo-proj".into(),
            secret_id: "demo-app".into(),
            expire_time: Some(Some("2026-08-01T00:00:00Z".into())), // unchanged!
            rotation_period: None,
            labels_patch: BTreeMap::new(),
        },
    ];

    let plan = adapter.plan_secret_mutations(ops).await.unwrap();
    assert_eq!(plan.changes.len(), 5);
    assert_eq!(plan.changes[0].disposition, ChangeDisposition::WillChange);
    assert_eq!(plan.changes[1].disposition, ChangeDisposition::Unchanged);
    assert!(matches!(
        plan.changes[2].disposition,
        ChangeDisposition::NotApplicable { .. }
    ));
    assert_eq!(plan.changes[3].disposition, ChangeDisposition::WillChange);
    assert_eq!(plan.changes[4].disposition, ChangeDisposition::Unchanged);

    // AddVersion FieldDiff contains ONLY SHA-256 fingerprint + length, NEVER plaintext.
    let add_diff = &plan.changes[3].fields[0];
    assert_eq!(add_diff.field, "payload");
    assert_eq!(add_diff.after, expected_fp);
    assert!(add_diff.after.starts_with("sha256:"));
    assert!(
        add_diff
            .after
            .contains(&format!("({} bytes)", plaintext.len()))
    );

    let plan_json = serde_json::to_string(&plan.changes).unwrap();
    assert!(!plan_json.contains("ultra-confidential"));

    // Dry-run apply dispatches ZERO writes.
    let dry_report = adapter
        .apply_secret_mutations(
            &plan,
            &ApplyOptions {
                dry_run: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert!(dry_report.dry_run);
    assert_eq!(dry_report.service, "secrets");
    assert_eq!(dry_report.counts.get("total"), Some(&5));
    assert_eq!(dry_report.counts.get("will_change"), Some(&2));
    assert_eq!(dry_report.counts.get("unchanged"), Some(&2));
    assert_eq!(dry_report.counts.get("not_applicable"), Some(&1));
    assert_eq!(dry_report.counts.get("applied"), Some(&0));

    let report_json = serde_json::to_string(&dry_report).unwrap();
    assert!(!report_json.contains("ultra-confidential"));
}

#[tokio::test]
async fn apply_executes_only_will_change_and_merges_labels_safely() {
    let server = MockServer::start().await;
    let client = test_client().await;
    let adapter = SecretAdapter::with_base(client, server.uri());

    // Plan reads
    Mock::given(method("GET"))
        .and(path("/v1/projects/demo-proj/secrets/demo-app/versions/1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "projects/demo-proj/secrets/demo-app/versions/1",
            "state": "ENABLED"
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/v1/projects/demo-proj/secrets/demo-app/versions/2"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "projects/demo-proj/secrets/demo-app/versions/2",
            "state": "DISABLED"
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/v1/projects/demo-proj/secrets/demo-app/versions/3"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "projects/demo-proj/secrets/demo-app/versions/3",
            "state": "DESTROYED"
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/v1/projects/demo-proj/secrets/demo-app"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "projects/demo-proj/secrets/demo-app",
            "replication": { "automatic": {} },
            "labels": { "keep": "yes", "env": "dev", "drop": "bye" }
        })))
        .mount(&server)
        .await;

    // Write mocks: version 1 disable (1x), version 2 enable (1x), version 3 destroy (0x - unchanged!)
    Mock::given(method("POST"))
        .and(path(
            "/v1/projects/demo-proj/secrets/demo-app/versions/1:disable",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "projects/demo-proj/secrets/demo-app/versions/1",
            "state": "DISABLED"
        })))
        .expect(1)
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path(
            "/v1/projects/demo-proj/secrets/demo-app/versions/2:enable",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "projects/demo-proj/secrets/demo-app/versions/2",
            "state": "ENABLED"
        })))
        .expect(1)
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path(
            "/v1/projects/demo-proj/secrets/demo-app/versions/3:destroy",
        ))
        .respond_with(ResponseTemplate::new(200))
        .expect(0)
        .mount(&server)
        .await;

    let secret_bytes = b"demo-rotated-secret-value";
    Mock::given(method("POST"))
        .and(path("/v1/projects/demo-proj/secrets/demo-app:addVersion"))
        .and(body_json(json!({
            "payload": { "data": base64_encode(secret_bytes) }
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "projects/demo-proj/secrets/demo-app/versions/4",
            "state": "ENABLED"
        })))
        .expect(1)
        .mount(&server)
        .await;

    // UpdatePolicy merges labels (keeps "keep", updates "env", removes "drop") + sets rotation
    Mock::given(method("PATCH"))
        .and(path("/v1/projects/demo-proj/secrets/demo-app"))
        .and(query_param("updateMask", "rotation.rotation_period,labels"))
        .and(body_json(json!({
            "rotation": { "rotationPeriod": "2592000s" },
            "labels": { "keep": "yes", "env": "prod" }
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "projects/demo-proj/secrets/demo-app",
            "replication": { "automatic": {} },
            "rotation": { "rotationPeriod": "2592000s" },
            "labels": { "keep": "yes", "env": "prod" }
        })))
        .expect(1)
        .mount(&server)
        .await;

    let ops = vec![
        SecretMutation::DisableVersion {
            project: "demo-proj".into(),
            secret_id: "demo-app".into(),
            version_id: "1".into(),
            etag: None,
        },
        SecretMutation::EnableVersion {
            project: "demo-proj".into(),
            secret_id: "demo-app".into(),
            version_id: "2".into(),
            etag: None,
        },
        SecretMutation::DestroyVersion {
            project: "demo-proj".into(),
            secret_id: "demo-app".into(),
            version_id: "3".into(),
            etag: None,
        },
        SecretMutation::AddVersion {
            project: "demo-proj".into(),
            secret_id: "demo-app".into(),
            payload: SecretPayload::new(secret_bytes.to_vec()),
        },
        SecretMutation::UpdatePolicy {
            project: "demo-proj".into(),
            secret_id: "demo-app".into(),
            expire_time: None,
            rotation_period: Some(Some("2592000s".into())),
            labels_patch: BTreeMap::from([
                ("env".into(), Some("prod".into())),
                ("drop".into(), None),
            ]),
        },
    ];

    let plan = adapter.plan_secret_mutations(ops).await.unwrap();
    let report = adapter
        .apply_secret_mutations(
            &plan,
            &ApplyOptions {
                dry_run: false,
                concurrency: 2,
                ..Default::default()
            },
        )
        .await
        .unwrap();

    assert!(!report.dry_run);
    assert_eq!(report.counts.get("total"), Some(&5));
    assert_eq!(report.counts.get("will_change"), Some(&4));
    assert_eq!(report.counts.get("unchanged"), Some(&1));
    assert_eq!(report.counts.get("applied"), Some(&4));
    assert_eq!(report.counts.get("failed"), Some(&0));
    assert!(report.warnings.is_empty());

    // Report JSON must never contain secret plaintext!
    let report_json = serde_json::to_string(&report).unwrap();
    assert!(!report_json.contains("demo-rotated-secret-value"));
    assert!(report_json.contains("sha256:"));
}

#[tokio::test]
async fn apply_destroy_will_change_and_records_partial_failure() {
    let server = MockServer::start().await;
    let client = test_client().await;
    let adapter = SecretAdapter::with_base(client, server.uri());

    Mock::given(method("GET"))
        .and(path("/v1/projects/demo-proj/secrets/demo-app/versions/1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "projects/demo-proj/secrets/demo-app/versions/1",
            "state": "DISABLED"
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/v1/projects/demo-proj/secrets/demo-app/versions/2"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "projects/demo-proj/secrets/demo-app/versions/2",
            "state": "ENABLED"
        })))
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path(
            "/v1/projects/demo-proj/secrets/demo-app/versions/1:destroy",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "projects/demo-proj/secrets/demo-app/versions/1",
            "state": "DESTROYED"
        })))
        .expect(1)
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path(
            "/v1/projects/demo-proj/secrets/demo-app/versions/2:disable",
        ))
        .respond_with(ResponseTemplate::new(403).set_body_json(json!({
            "error": {
                "code": 403,
                "message": "Permission denied destroying/disabling version",
                "status": "PERMISSION_DENIED"
            }
        })))
        .expect(1)
        .mount(&server)
        .await;

    let plan = adapter
        .plan_secret_mutations(vec![
            SecretMutation::DestroyVersion {
                project: "demo-proj".into(),
                secret_id: "demo-app".into(),
                version_id: "1".into(),
                etag: Some("\"e1\"".into()),
            },
            SecretMutation::DisableVersion {
                project: "demo-proj".into(),
                secret_id: "demo-app".into(),
                version_id: "2".into(),
                etag: None,
            },
        ])
        .await
        .unwrap();

    let report = adapter
        .apply_secret_mutations(
            &plan,
            &ApplyOptions {
                dry_run: false,
                ..Default::default()
            },
        )
        .await
        .unwrap();

    assert_eq!(report.counts.get("applied"), Some(&1));
    assert_eq!(report.counts.get("failed"), Some(&1));
    assert_eq!(report.warnings.len(), 1);
}
