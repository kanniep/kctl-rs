//! IAM / CRM v3 wiremock transport tests.

use std::sync::Arc;

use futures::TryStreamExt;
use kctl_core::scope::CaiScope;
use kctl_gcp::cai::{
    CaiIamAnalyzeOpts, CaiIamSearchOpts, analyze_iam_policy_at, search_iam_policies_stream_at,
};
use kctl_gcp::iam::{
    IamBinding, IamPolicy, IamRole, IamScopeTarget, MAX_WRITE_ATTEMPTS, RoleParent, RoleView,
    create_custom_role_at, delete_custom_role_at, get_iam_policy_at, get_role_at, list_roles_at,
    list_service_account_keys_at, list_service_accounts_at, patch_custom_role_at,
    query_testable_permissions_at, set_iam_policy_at, undelete_custom_role_at,
    update_custom_role_with_retry_at, update_iam_policy_with_retry_at,
};
use kctl_gcp::{GcpClient, TokenProvider};
use serde_json::{Value, json};
use wiremock::matchers::{header, method, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

async fn client(quota: Option<&str>) -> GcpClient {
    GcpClient::new(
        Arc::new(TokenProvider::static_token("t")),
        quota.map(str::to_string),
    )
    .await
    .unwrap()
}

fn policy_json() -> Value {
    json!({
        "version": 3,
        "etag": "BwX=",
        "bindings": [{
            "role": "roles/viewer",
            "members": ["user:alice@example.com"],
            "condition": {
                "title": "temp",
                "description": "temporary access",
                "expression": "request.time < timestamp(\"2030-01-01T00:00:00Z\")"
            }
        }],
        "auditConfigs": [{"service": "allServices", "auditLogConfigs": [{"logType": "DATA_READ"}]}],
        "extraField": {"keep": true}
    })
}

#[tokio::test]
async fn cai_search_iam_policies_paginates_and_parses_fields() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/organizations/1:searchAllIamPolicies"))
        .and(query_param("query", "policy:roles/viewer"))
        .and(query_param(
            "assetTypes",
            "cloudresourcemanager.googleapis.com/Project",
        ))
        .and(header("x-goog-user-project", "qp"))
        .and(wiremock::matchers::query_param_is_missing("pageToken"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "results": [{
                "resource": "//cloudresourcemanager.googleapis.com/projects/p1",
                "assetType": "cloudresourcemanager.googleapis.com/Project",
                "project": "projects/123",
                "folders": "folders/9",
                "organization": "organizations/1",
                "policy": policy_json(),
                "explanation": {"matchedPermissions": {}}
            }],
            "nextPageToken": "t1"
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/organizations/1:searchAllIamPolicies"))
        .and(query_param("pageToken", "t1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "results": [{
                "resource": "//cloudresourcemanager.googleapis.com/projects/p2",
                "project": "projects/124",
                "folders": ["folders/8", "folders/9"],
                "policy": {"version": 3, "bindings": []}
            }]
        })))
        .expect(1)
        .mount(&server)
        .await;

    let opts = CaiIamSearchOpts {
        query: Some("policy:roles/viewer".into()),
        asset_types: vec!["cloudresourcemanager.googleapis.com/Project".into()],
        order_by: None,
        page_size: None,
    };
    let pages: Vec<_> = search_iam_policies_stream_at(
        &client(Some("qp")).await,
        &server.uri(),
        &CaiScope::Organization("1".into()),
        &opts,
    )
    .try_collect()
    .await
    .unwrap();
    assert_eq!(pages.len(), 2);
    let first = &pages[0][0];
    assert_eq!(
        first.resource,
        "//cloudresourcemanager.googleapis.com/projects/p1"
    );
    assert_eq!(first.project.as_deref(), Some("projects/123"));
    assert_eq!(first.folders, vec!["folders/9"]);
    assert_eq!(first.organization.as_deref(), Some("organizations/1"));
    assert_eq!(first.bindings().len(), 1);
    assert_eq!(
        first.bindings()[0].condition.as_ref().unwrap().title,
        "temp"
    );
    assert_eq!(first.scope_path().as_deref(), Some("organizations/1"));
    assert_eq!(pages[1][0].folders, vec!["folders/8", "folders/9"]);
}

#[tokio::test]
async fn analyze_iam_policy_sends_query_params_and_collects_errors() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/projects/p:analyzeIamPolicy"))
        .and(query_param(
            "analysisQuery.identitySelector.identity",
            "user:alice@example.com",
        ))
        .and(query_param(
            "analysisQuery.accessSelector.roles",
            "roles/viewer",
        ))
        .and(query_param(
            "analysisQuery.accessSelector.permissions",
            "resourcemanager.projects.get",
        ))
        .and(query_param(
            "analysisQuery.resourceSelector.fullResourceName",
            "//cloudresourcemanager.googleapis.com/projects/p",
        ))
        .and(query_param("analysisQuery.options.expandGroups", "true"))
        .and(query_param("analysisQuery.options.expandRoles", "true"))
        .and(header("x-goog-user-project", "qp"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "mainAnalysis": {
                "nonCriticalErrors": [{"code": 7, "message": "partial"}],
                "analysisResults": [{
                    "attachedResourceFullName": "//cloudresourcemanager.googleapis.com/projects/p",
                    "iamBinding": {"role": "roles/viewer", "members": ["user:alice@example.com"]},
                    "fullyExplored": false
                }],
                "fullyExplored": false
            },
            "fullyExplored": false
        })))
        .expect(1)
        .mount(&server)
        .await;
    let opts = CaiIamAnalyzeOpts {
        identity: Some("user:alice@example.com".into()),
        full_resource_name: Some("//cloudresourcemanager.googleapis.com/projects/p".into()),
        roles: vec!["roles/viewer".into()],
        permissions: vec!["resourcemanager.projects.get".into()],
        expand_groups: true,
        expand_roles: true,
        expand_resources: false,
        output_resource_edges: false,
        output_group_edges: false,
    };
    let resp = analyze_iam_policy_at(
        &client(Some("qp")).await,
        &server.uri(),
        &CaiScope::Project("p".into()),
        &opts,
    )
    .await
    .unwrap();
    assert_eq!(resp.non_critical_errors.len(), 1);
    let main = resp.main_analysis.unwrap();
    assert_eq!(main.analysis_results.len(), 1);
    assert_eq!(
        main.analysis_results[0].iam_binding.as_ref().unwrap().role,
        "roles/viewer"
    );
}

#[tokio::test]
async fn get_iam_policy_requests_version_3_and_preserves_fields() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v3/projects/p:getIamPolicy"))
        .respond_with(ResponseTemplate::new(200).set_body_json(policy_json()))
        .expect(1)
        .mount(&server)
        .await;
    let policy = get_iam_policy_at(
        &client(None).await,
        &server.uri(),
        &IamScopeTarget::project("p"),
    )
    .await
    .unwrap();
    assert_eq!(policy.version, 3);
    assert_eq!(policy.etag.as_deref(), Some("BwX="));
    assert_eq!(policy.bindings.len(), 1);
    assert!(policy.bindings[0].condition.is_some());
    assert_eq!(policy.audit_configs.len(), 1);
    assert_eq!(policy.extra.get("extraField"), Some(&json!({"keep": true})));

    let reqs = server.received_requests().await.unwrap();
    let body: Value = serde_json::from_slice(&reqs[0].body).unwrap();
    assert_eq!(body["options"]["requestedPolicyVersion"], 3);
}

#[tokio::test]
async fn set_iam_policy_forces_version_3_and_preserves_condition_audit_configs() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v3/folders/9:setIamPolicy"))
        .respond_with(ResponseTemplate::new(200).set_body_json(policy_json()))
        .expect(1)
        .mount(&server)
        .await;
    let mut input: IamPolicy = serde_json::from_value(policy_json()).unwrap();
    input.version = 1;
    input.bindings[0]
        .members
        .push("group:devs@example.com".into());
    let out = set_iam_policy_at(
        &client(None).await,
        &server.uri(),
        &IamScopeTarget::folder("9"),
        &input,
        Some("bindings"),
    )
    .await
    .unwrap();
    assert_eq!(out.version, 3);

    let reqs = server.received_requests().await.unwrap();
    let body: Value = serde_json::from_slice(&reqs[0].body).unwrap();
    assert_eq!(body["policy"]["version"], 3);
    assert_eq!(body["updateMask"], "bindings");
    assert_eq!(body["policy"]["bindings"][0]["condition"]["title"], "temp");
    assert_eq!(body["policy"]["auditConfigs"].as_array().unwrap().len(), 1);
    assert_eq!(
        body["policy"]["bindings"][0]["members"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
}

#[tokio::test]
async fn update_policy_retries_409_then_succeeds() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v3/projects/p:getIamPolicy"))
        .respond_with(ResponseTemplate::new(200).set_body_json(policy_json()))
        .expect(2)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/v3/projects/p:setIamPolicy"))
        .respond_with(ResponseTemplate::new(409).set_body_json(json!({
            "error": {"code": 409, "message": "etag conflict", "status": "ABORTED"}
        })))
        .up_to_n_times(1)
        .mount(&server)
        .await;
    let updated = json!({
        "version": 3,
        "etag": "BwY=",
        "bindings": [
            {"role": "roles/viewer", "members": ["user:alice@example.com"]},
            {"role": "roles/browser", "members": ["user:bob@example.com"]}
        ]
    });
    Mock::given(method("POST"))
        .and(path("/v3/projects/p:setIamPolicy"))
        .respond_with(ResponseTemplate::new(200).set_body_json(updated))
        .expect(1)
        .mount(&server)
        .await;

    let mut calls = 0;
    let (policy, changed) = update_iam_policy_with_retry_at(
        &client(None).await,
        &server.uri(),
        &IamScopeTarget::project("p"),
        |p| {
            calls += 1;
            p.bindings.push(IamBinding::new(
                "roles/browser",
                vec!["user:bob@example.com".into()],
            ));
            true
        },
    )
    .await
    .unwrap();
    assert!(changed);
    assert_eq!(calls, 2);
    assert_eq!(policy.bindings.len(), 2);
    assert_eq!(server.received_requests().await.unwrap().len(), 4);
}

#[tokio::test]
async fn update_policy_fails_cleanly_after_max_retries() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v3/projects/p:getIamPolicy"))
        .respond_with(ResponseTemplate::new(200).set_body_json(policy_json()))
        .expect(MAX_WRITE_ATTEMPTS as u64)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/v3/projects/p:setIamPolicy"))
        .respond_with(ResponseTemplate::new(409).set_body_json(json!({
            "error": {"code": 409, "message": "etag conflict", "status": "ABORTED"}
        })))
        .expect(MAX_WRITE_ATTEMPTS as u64)
        .mount(&server)
        .await;
    let err = update_iam_policy_with_retry_at(
        &client(None).await,
        &server.uri(),
        &IamScopeTarget::project("p"),
        |p| {
            p.bindings.clear();
            true
        },
    )
    .await
    .unwrap_err();
    assert!(err.is_etag_conflict(), "{err}");
}

#[tokio::test]
async fn update_policy_noop_does_not_write() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v3/projects/p:getIamPolicy"))
        .respond_with(ResponseTemplate::new(200).set_body_json(policy_json()))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/v3/projects/p:setIamPolicy"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;
    let (policy, changed) = update_iam_policy_with_retry_at(
        &client(None).await,
        &server.uri(),
        &IamScopeTarget::project("p"),
        |_p| false,
    )
    .await
    .unwrap();
    assert!(!changed);
    assert_eq!(policy.bindings.len(), 1);
}

#[tokio::test]
async fn custom_role_crud_and_etag_retry() {
    let server = MockServer::start().await;
    let role_json = json!({
        "name": "projects/p/roles/custom",
        "title": "Custom",
        "description": "desc",
        "includedPermissions": ["storage.buckets.get"],
        "stage": "GA",
        "etag": "BwX="
    });
    Mock::given(method("POST"))
        .and(path("/v1/projects/p/roles"))
        .respond_with(ResponseTemplate::new(200).set_body_json(role_json.clone()))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/projects/p/roles/custom"))
        .respond_with(ResponseTemplate::new(200).set_body_json(role_json.clone()))
        .mount(&server)
        .await;
    Mock::given(method("PATCH"))
        .and(path("/v1/projects/p/roles/custom"))
        .and(query_param(
            "updateMask",
            "title,description,includedPermissions,stage",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(role_json.clone()))
        .mount(&server)
        .await;
    Mock::given(method("DELETE"))
        .and(path("/v1/projects/p/roles/custom"))
        .and(query_param("etag", "BwX="))
        .respond_with(ResponseTemplate::new(200).set_body_json(role_json.clone()))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/v1/projects/p/roles/custom:undelete"))
        .respond_with(ResponseTemplate::new(200).set_body_json(role_json.clone()))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/projects/p/roles"))
        .and(query_param("view", "FULL"))
        .and(query_param("showDeleted", "true"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"roles": [role_json]})))
        .expect(1)
        .mount(&server)
        .await;

    let c = client(None).await;
    let parent = RoleParent::project("p");
    let mut role = IamRole {
        title: "Custom".into(),
        description: "desc".into(),
        included_permissions: vec!["storage.buckets.get".into()],
        stage: Some("GA".into()),
        ..Default::default()
    };
    let created = create_custom_role_at(&c, &server.uri(), &parent, "custom", &role)
        .await
        .unwrap();
    assert_eq!(created.role_id(), "custom");
    let listed = list_roles_at(&c, &server.uri(), &parent, RoleView::Full, true)
        .await
        .unwrap();
    assert_eq!(listed.len(), 1);
    role.name = created.name.clone();
    let patched = patch_custom_role_at(
        &c,
        &server.uri(),
        &created.name,
        &role,
        "title,description,includedPermissions,stage",
    )
    .await
    .unwrap();
    assert_eq!(patched.title, "Custom");
    delete_custom_role_at(&c, &server.uri(), &created.name, Some("BwX="))
        .await
        .unwrap();
    undelete_custom_role_at(&c, &server.uri(), &created.name, Some("BwX="))
        .await
        .unwrap();
    let got = get_role_at(&c, &server.uri(), &created.name).await.unwrap();
    assert_eq!(got.role_id(), "custom");

    let reqs = server.received_requests().await.unwrap();
    let create_req = reqs
        .iter()
        .find(|r| r.method == "POST" && r.url.path() == "/v1/projects/p/roles")
        .unwrap();
    let create_body: Value = serde_json::from_slice(&create_req.body).unwrap();
    assert_eq!(create_body["roleId"], "custom");
    assert!(create_body["role"].get("name").is_none());
    let undelete_req = reqs
        .iter()
        .find(|r| r.url.path().ends_with(":undelete"))
        .unwrap();
    let undelete_body: Value = serde_json::from_slice(&undelete_req.body).unwrap();
    assert_eq!(undelete_body["etag"], "BwX=");
}

#[tokio::test]
async fn update_custom_role_retries_409_and_sends_mask() {
    let server = MockServer::start().await;
    let role_json = json!({
        "name": "organizations/1/roles/custom",
        "title": "Custom",
        "description": "desc",
        "includedPermissions": ["storage.buckets.get"],
        "stage": "GA",
        "etag": "BwX="
    });
    Mock::given(method("GET"))
        .and(path("/v1/organizations/1/roles/custom"))
        .respond_with(ResponseTemplate::new(200).set_body_json(role_json.clone()))
        .expect(2)
        .mount(&server)
        .await;
    Mock::given(method("PATCH"))
        .and(path("/v1/organizations/1/roles/custom"))
        .and(query_param(
            "updateMask",
            "title,description,includedPermissions,stage",
        ))
        .respond_with(ResponseTemplate::new(409).set_body_json(json!({
            "error": {"code": 409, "message": "concurrent modification", "status": "ABORTED"}
        })))
        .up_to_n_times(1)
        .mount(&server)
        .await;
    let updated = json!({
        "name": "organizations/1/roles/custom",
        "title": "Custom",
        "description": "desc",
        "includedPermissions": ["storage.buckets.get", "storage.buckets.list"],
        "stage": "GA",
        "etag": "BwY="
    });
    Mock::given(method("PATCH"))
        .and(path("/v1/organizations/1/roles/custom"))
        .respond_with(ResponseTemplate::new(200).set_body_json(updated))
        .expect(1)
        .mount(&server)
        .await;
    let mut calls = 0;
    let (role, changed) = update_custom_role_with_retry_at(
        &client(None).await,
        &server.uri(),
        "organizations/1/roles/custom",
        |r| {
            calls += 1;
            r.included_permissions.push("storage.buckets.list".into());
            true
        },
    )
    .await
    .unwrap();
    assert!(changed);
    assert_eq!(calls, 2);
    assert_eq!(role.included_permissions.len(), 2);
}

#[tokio::test]
async fn query_testable_permissions_paginates() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/permissions:queryTestablePermissions"))
        .and(wiremock::matchers::body_partial_json(json!({
            "fullResourceName": "//cloudresourcemanager.googleapis.com/projects/p",
            "pageSize": 1000
        })))
        .and(wiremock::matchers::body_partial_json(json!({})))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "permissions": [{
                "name": "storage.buckets.get",
                "stage": "GA",
                "customRolesSupportLevel": "SUPPORTED",
                "apiDisabled": false
            }],
            "nextPageToken": "p2"
        })))
        .up_to_n_times(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/v1/permissions:queryTestablePermissions"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "permissions": [{
                "name": "storage.buckets.list",
                "stage": "BETA",
                "customRolesSupportLevel": "NOT_SUPPORTED",
                "apiDisabled": true
            }]
        })))
        .expect(1)
        .mount(&server)
        .await;
    let perms = query_testable_permissions_at(
        &client(None).await,
        &server.uri(),
        "//cloudresourcemanager.googleapis.com/projects/p",
    )
    .await
    .unwrap();
    assert_eq!(perms.len(), 2);
    assert_eq!(perms[0].name, "storage.buckets.get");
    assert_eq!(perms[0].custom_roles_support_level, "SUPPORTED");
    assert_eq!(perms[1].stage, "BETA");
    assert!(perms[1].api_disabled);
    let reqs = server.received_requests().await.unwrap();
    assert_eq!(reqs.len(), 2);
    let second: Value = serde_json::from_slice(&reqs[1].body).unwrap();
    assert_eq!(second["pageToken"], "p2");
}

#[tokio::test]
async fn service_accounts_and_keys_listing() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/projects/p/serviceAccounts"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "accounts": [{
                "name": "projects/p/serviceAccounts/sa@example.iam.gserviceaccount.com",
                "projectId": "p",
                "uniqueId": "123",
                "email": "sa@example.iam.gserviceaccount.com",
                "displayName": "SA",
                "description": "desc",
                "disabled": false
            }]
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(
            "/v1/projects/p/serviceAccounts/sa@example.iam.gserviceaccount.com/keys",
        ))
        .and(query_param("keyTypes", "USER_MANAGED"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "keys": [{
                "name": "projects/p/serviceAccounts/sa@example.iam.gserviceaccount.com/keys/k1",
                "keyType": "USER_MANAGED",
                "keyAlgorithm": "KEY_ALG_RSA_2048",
                "validAfterTime": "2024-01-01T00:00:00Z",
                "validBeforeTime": "2034-01-01T00:00:00Z",
                "keyOrigin": "USER_PROVIDED",
                "disabled": false
            }]
        })))
        .expect(1)
        .mount(&server)
        .await;
    let c = client(None).await;
    let accounts = list_service_accounts_at(&c, &server.uri(), "projects/p")
        .await
        .unwrap();
    assert_eq!(accounts.len(), 1);
    assert_eq!(accounts[0].email, "sa@example.iam.gserviceaccount.com");
    assert_eq!(accounts[0].display_name, "SA");
    let keys =
        list_service_account_keys_at(&c, &server.uri(), &accounts[0].name, &["USER_MANAGED"])
            .await
            .unwrap();
    assert_eq!(keys.len(), 1);
    assert_eq!(keys[0].key_type, "USER_MANAGED");
    assert_eq!(
        keys[0].valid_after_time.as_deref(),
        Some("2024-01-01T00:00:00Z")
    );
    assert_eq!(
        keys[0].valid_before_time.as_deref(),
        Some("2034-01-01T00:00:00Z")
    );
}
