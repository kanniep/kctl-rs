//! IAM adapter tests: pure policy engine, target resolution, discovery
//! fallback, dossier inheritance, role diff, explain rules, and wiremock
//! plan/apply integration.

use std::sync::Arc;
use std::time::Duration;

use kctl_cloud::ApplyOptions;
use kctl_core::scope::ScopeSpec;
use kctl_gcp::iam::{IamBinding, IamCondition, IamPolicy, IamRole, IamScopeTarget, RoleParent};
use kctl_gcp::{GcpClient, TokenProvider};
use kctl_resources::explain::{Severity, explain_iam_bindings, explain_principal_dossier};
use kctl_resources::iam::BindingOrigin;
use kctl_resources::{
    ChangeDisposition, IamAdapter, IamBindingRecord, IamEndpoints, IamFilter, IamPolicyMutation,
    IamRoleMutation, PrincipalAccessDossier, PrincipalKind, RoleDiff, TargetExpansionMode,
    build_principal_summaries, compute_role_diff, mutate_policy, mutate_policy_changed,
    resolve_iam_targets,
};
use serde_json::json;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

async fn client() -> GcpClient {
    GcpClient::new(Arc::new(TokenProvider::static_token("t")), None)
        .await
        .unwrap()
}

fn endpoints(server: &MockServer) -> IamEndpoints {
    IamEndpoints {
        cai: server.uri(),
        crm_v3: server.uri(),
        iam: server.uri(),
    }
}

fn cond(title: &str) -> IamCondition {
    IamCondition {
        title: title.into(),
        description: None,
        expression: "request.time < timestamp(\"2030-01-01T00:00:00Z\")".into(),
    }
}

fn binding(role: &str, members: &[&str], condition: Option<IamCondition>) -> IamBinding {
    IamBinding {
        role: role.into(),
        members: members.iter().map(|m| (*m).to_string()).collect(),
        condition,
    }
}

#[test]
fn grant_adds_bindings_and_is_idempotent() {
    let policy = IamPolicy::default();
    let mutation = IamPolicyMutation::Grant {
        members: vec!["user:a@example.com".into()],
        roles: vec!["roles/viewer".into(), "roles/editor".into()],
        condition: None,
    };
    let (next, fields) = mutate_policy(&policy, &mutation);
    assert_eq!(next.bindings.len(), 2);
    assert_eq!(fields.len(), 2);
    assert!(next.bindings.iter().all(|b| b.members.len() == 1));

    let mut same = next.clone();
    assert!(!mutate_policy_changed(&mut same, &mutation));
    assert_eq!(same, next);
}

#[test]
fn grant_with_condition_preserves_other_condition_blocks() {
    let policy = IamPolicy {
        bindings: vec![
            binding("roles/viewer", &["user:a@example.com"], Some(cond("temp"))),
            binding("roles/viewer", &["user:b@example.com"], None),
        ],
        ..Default::default()
    };
    let mutation = IamPolicyMutation::Grant {
        members: vec!["user:c@example.com".into()],
        roles: vec!["roles/viewer".into()],
        condition: Some(cond("new-cond")),
    };
    let (next, fields) = mutate_policy(&policy, &mutation);
    assert_eq!(fields.len(), 1);
    assert_eq!(next.bindings.len(), 3);
    assert!(next.bindings.iter().any(|b| {
        b.condition.as_ref().is_some_and(|c| c.title == "new-cond")
            && b.members == vec!["user:c@example.com".to_string()]
    }));
    // Unconditional block untouched.
    assert!(
        next.bindings.iter().any(|b| {
            b.condition.is_none() && b.members == vec!["user:b@example.com".to_string()]
        })
    );
}

#[test]
fn revoke_targets_condition_title_and_all_conditions() {
    let policy = IamPolicy {
        bindings: vec![
            binding("roles/viewer", &["user:a@example.com"], Some(cond("c1"))),
            binding("roles/viewer", &["user:a@example.com"], Some(cond("c2"))),
            binding("roles/viewer", &["user:a@example.com"], None),
        ],
        ..Default::default()
    };
    let targeted = IamPolicyMutation::Revoke {
        members: vec!["user:a@example.com".into()],
        roles: vec!["roles/viewer".into()],
        condition_title: Some("c1".into()),
        all_conditions: false,
    };
    let (after_one, fields) = mutate_policy(&policy, &targeted);
    assert_eq!(fields.len(), 1);
    assert_eq!(after_one.bindings.len(), 2);
    assert!(
        !after_one
            .bindings
            .iter()
            .any(|b| { b.condition.as_ref().is_some_and(|c| c.title == "c1") })
    );

    let all = IamPolicyMutation::Revoke {
        members: vec!["user:a@example.com".into()],
        roles: vec!["roles/viewer".into()],
        condition_title: None,
        all_conditions: true,
    };
    let (empty, fields) = mutate_policy(&policy, &all);
    assert_eq!(fields.len(), 1);
    assert!(empty.bindings.is_empty());
}

#[test]
fn sync_roles_converges_to_desired_set() {
    let policy = IamPolicy {
        bindings: vec![
            binding(
                "roles/viewer",
                &["user:a@example.com", "user:b@example.com"],
                None,
            ),
            binding("roles/editor", &["user:a@example.com"], None),
        ],
        ..Default::default()
    };
    let mutation = IamPolicyMutation::SyncRoles {
        member: "user:a@example.com".into(),
        desired_roles: vec!["roles/editor".into(), "roles/owner".into()],
        condition: None,
    };
    let (next, _) = mutate_policy(&policy, &mutation);
    let roles_for_a: Vec<&str> = next
        .bindings
        .iter()
        .filter(|b| b.members.contains(&"user:a@example.com".to_string()))
        .map(|b| b.role.as_str())
        .collect();
    assert!(roles_for_a.contains(&"roles/editor"));
    assert!(roles_for_a.contains(&"roles/owner"));
    assert!(!roles_for_a.contains(&"roles/viewer"));
    // Other members retained.
    assert!(
        next.bindings.iter().any(
            |b| b.role == "roles/viewer" && b.members == vec!["user:b@example.com".to_string()]
        )
    );
}

#[test]
fn role_diff_reports_added_removed_and_common() {
    let role = |name: &str, perms: &[&str]| IamRole {
        name: name.into(),
        title: String::new(),
        description: String::new(),
        included_permissions: perms.iter().map(|p| (*p).to_string()).collect(),
        stage: None,
        etag: None,
        deleted: false,
    };
    let left = role("roles/a", &["p.one", "p.two", "p.shared"]);
    let right = role("roles/b", &["p.two", "p.three", "p.shared"]);
    let diff: RoleDiff = compute_role_diff(&left, &right);
    assert_eq!(diff.left, "roles/a");
    assert_eq!(diff.right, "roles/b");
    assert_eq!(diff.added_permissions, vec!["p.three".to_string()]);
    assert_eq!(diff.removed_permissions, vec!["p.one".to_string()]);
    assert_eq!(diff.common_count, 2);
}

#[tokio::test]
async fn resolve_direct_targets_without_network() {
    let c = client().await;
    let resolver = kctl_gcp::ScopeResolver::new(&c);
    let spec = ScopeSpec {
        org: Some("123".into()),
        folders: vec!["45".into()],
        projects: vec!["p1".into()],
        env_mode: None,
        recursive: false,
        accessible: false,
    };
    let targets = resolve_iam_targets(&resolver, &spec, TargetExpansionMode::Direct, None)
        .await
        .unwrap();
    assert_eq!(
        targets,
        vec![
            IamScopeTarget::Organization("123".into()),
            IamScopeTarget::Folder("45".into()),
            IamScopeTarget::Project("p1".into()),
        ]
    );
}

#[tokio::test]
async fn discover_bindings_falls_back_to_crm_for_explicit_project() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v3/projects/p1:getIamPolicy"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "version": 3,
            "etag": "BwX",
            "bindings": [
                {"role": "roles/viewer", "members": ["user:a@example.com"]},
                {"role": "roles/owner", "members": ["allUsers"]}
            ]
        })))
        .mount(&server)
        .await;
    let adapter = IamAdapter::new(Arc::new(client().await), endpoints(&server));
    let spec = ScopeSpec {
        projects: vec!["p1".into()],
        ..Default::default()
    };
    let result = adapter
        .discover_bindings(&spec, &IamFilter::default(), None)
        .await
        .unwrap();
    assert_eq!(result.len(), 2);
    assert!(
        result
            .iter()
            .all(|b| b.scope == IamScopeTarget::Project("p1".into()))
    );
    let summaries = build_principal_summaries(&result);
    assert_eq!(summaries.len(), 2);
}

#[tokio::test]
async fn principal_dossier_marks_inherited_and_direct_bindings() {
    let server = MockServer::start().await;
    // Scope tree resolution is best-effort; fail fast and rely on metadata fallback.
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(404).set_body_json(json!({"error": {"code": 404}})))
        .mount(&server)
        .await;
    let adapter = IamAdapter::new(Arc::new(client().await), endpoints(&server));
    let member = "user:a@example.com";
    let org_binding = IamBindingRecord::new(
        IamScopeTarget::Organization("123".into()),
        "//cloudresourcemanager.googleapis.com/organizations/123",
        Some("cloudresourcemanager.googleapis.com/Organization".into()),
        None,
        vec![],
        Some("organizations/123".into()),
        "roles/owner",
        member,
        None,
        BindingOrigin::Direct,
    );
    let project_binding = IamBindingRecord::new(
        IamScopeTarget::Project("p1".into()),
        "//cloudresourcemanager.googleapis.com/projects/p1",
        Some("cloudresourcemanager.googleapis.com/Project".into()),
        Some("p1".into()),
        vec![],
        Some("organizations/123".into()),
        "roles/viewer",
        member,
        None,
        BindingOrigin::Direct,
    );
    let spec = ScopeSpec {
        projects: vec!["p1".into()],
        ..Default::default()
    };
    let dossier: PrincipalAccessDossier = adapter
        .build_principal_dossier(member, &spec, &[org_binding, project_binding], false, false)
        .await
        .unwrap();
    assert_eq!(dossier.kind, PrincipalKind::User);
    assert_eq!(dossier.direct_bindings.len(), 2);
    assert!(
        dossier
            .inherited_bindings
            .iter()
            .any(|b| b.role == "roles/owner")
    );
    let findings = explain_principal_dossier(&dossier);
    assert!(
        findings
            .iter()
            .any(|f| f.code == "IAM_ORG_WIDE_ADMIN" && f.severity == Severity::High)
    );
}

#[test]
fn explain_iam_flags_public_primitive_conditional_and_deleted() {
    let public = IamBindingRecord::new(
        IamScopeTarget::Project("p1".into()),
        "//cloudresourcemanager.googleapis.com/projects/p1",
        None,
        Some("p1".into()),
        vec![],
        None,
        "roles/viewer",
        "allUsers",
        None,
        BindingOrigin::Direct,
    );
    let owner = IamBindingRecord::new(
        IamScopeTarget::Project("p1".into()),
        "//cloudresourcemanager.googleapis.com/projects/p1",
        None,
        Some("p1".into()),
        vec![],
        None,
        "roles/owner",
        "user:a@example.com",
        None,
        BindingOrigin::Direct,
    );
    let temp = IamBindingRecord::new(
        IamScopeTarget::Project("p1".into()),
        "//cloudresourcemanager.googleapis.com/projects/p1",
        None,
        Some("p1".into()),
        vec![],
        None,
        "roles/editor",
        "user:b@example.com",
        Some(IamCondition::temporary_until(
            "temp",
            "2030-01-01T00:00:00Z",
        )),
        BindingOrigin::Direct,
    );
    let deleted = IamBindingRecord::new(
        IamScopeTarget::Project("p1".into()),
        "//cloudresourcemanager.googleapis.com/projects/p1",
        None,
        Some("p1".into()),
        vec![],
        None,
        "roles/viewer",
        "deleted:serviceAccount:x@example.com?uid=1",
        None,
        BindingOrigin::Direct,
    );
    let findings = explain_iam_bindings(&[public, owner, temp, deleted]);
    assert!(findings.iter().any(|f| f.code == "IAM_PUBLIC_ACCESS"));
    assert!(findings.iter().any(|f| f.code == "IAM_DELETED_PRINCIPAL"));
    // Severity ordering puts Critical first.
    assert_eq!(findings[0].severity, Severity::Critical);
}

#[tokio::test]
async fn plan_and_dry_run_apply_policy_mutations() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v3/projects/p1:getIamPolicy"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "version": 3,
            "etag": "e1",
            "bindings": [
                {"role": "roles/viewer", "members": ["user:a@example.com"]}
            ]
        })))
        .mount(&server)
        .await;
    let adapter = IamAdapter::new(Arc::new(client().await), endpoints(&server));
    let mutation = IamPolicyMutation::Grant {
        members: vec!["user:b@example.com".into()],
        roles: vec!["roles/editor".into()],
        condition: None,
    };
    let plan = adapter
        .plan_policy_mutations(&[IamScopeTarget::Project("p1".into())], &mutation)
        .await
        .unwrap();
    assert_eq!(plan.changes.len(), 1);
    assert_eq!(plan.changes[0].disposition, ChangeDisposition::WillChange);
    assert_eq!(plan.changes[0].fields.len(), 1);

    let opts = ApplyOptions {
        dry_run: true,
        concurrency: 1,
        wait: false,
        poll_interval: Duration::from_millis(1),
        timeout: Duration::from_secs(1),
    };
    let report = adapter
        .apply_policy_mutations(&plan, &opts, None)
        .await
        .unwrap();
    assert!(report.dry_run);
    assert_eq!(report.service, "iam");
    assert_eq!(report.counts.get("will_change"), Some(&1));
    // No POST should have been issued in dry-run mode.
    let requests = server.received_requests().await.unwrap();
    assert!(
        requests
            .iter()
            .all(|r| !r.url.path().ends_with(":setIamPolicy"))
    );
}

#[tokio::test]
async fn apply_policy_mutations_writes_and_reports_applied() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v3/projects/p1:getIamPolicy"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "version": 3,
            "etag": "e1",
            "bindings": []
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/v3/projects/p1:setIamPolicy"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "version": 3,
            "etag": "e2",
            "bindings": [
                {"role": "roles/viewer", "members": ["user:a@example.com"]}
            ]
        })))
        .mount(&server)
        .await;
    let adapter = IamAdapter::new(Arc::new(client().await), endpoints(&server));
    let mutation = IamPolicyMutation::Grant {
        members: vec!["user:a@example.com".into()],
        roles: vec!["roles/viewer".into()],
        condition: None,
    };
    let plan = adapter
        .plan_policy_mutations(&[IamScopeTarget::Project("p1".into())], &mutation)
        .await
        .unwrap();
    let opts = ApplyOptions {
        dry_run: false,
        concurrency: 1,
        ..Default::default()
    };
    let report = adapter
        .apply_policy_mutations(&plan, &opts, None)
        .await
        .unwrap();
    assert!(!report.dry_run);
    assert_eq!(report.counts.get("applied"), Some(&1));
    assert_eq!(report.counts.get("failed"), Some(&0));
    let requests = server.received_requests().await.unwrap();
    assert!(requests.iter().any(|r| r.method.as_str() == "POST"));
}

#[tokio::test]
async fn plan_role_mutations_validates_stage_and_builds_diff() {
    let server = MockServer::start().await;
    let adapter = IamAdapter::new(Arc::new(client().await), endpoints(&server));
    let mutation = IamRoleMutation::CreateRole {
        parent: RoleParent::Project("p1".into()),
        role_id: "customRole".into(),
        title: "Custom Role".into(),
        description: Some("desc".into()),
        stage: Some("BOGUS".into()),
        permissions: vec!["p.b".into(), "p.a".into(), "p.a".into()],
    };
    let plan = adapter.plan_role_mutations(&mutation).await.unwrap();
    assert_eq!(plan.changes.len(), 1);
    assert_eq!(plan.changes[0].disposition, ChangeDisposition::WillChange);
    assert!(
        plan.warnings
            .iter()
            .any(|w| w.contains("invalid role stage"))
    );
    let perm_fields: Vec<_> = plan.changes[0]
        .fields
        .iter()
        .filter(|f| f.field.starts_with('+'))
        .map(|f| f.field.as_str())
        .collect();
    assert_eq!(perm_fields, vec!["+ p.a", "+ p.b"]);
}
