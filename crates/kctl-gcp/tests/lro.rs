//! LRO poller tests: Cloud SQL Admin v1 + AIP-151 conventions, errors, timeouts, events.

use std::sync::Arc;
use std::time::Duration;

use kctl_gcp::lro::{OperationEvent, PollOptions, poll_aip_operation, poll_sql_operation_at};
use kctl_gcp::{GcpClient, TokenProvider};
use serde_json::json;
use tokio::sync::mpsc;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

async fn client() -> GcpClient {
    GcpClient::new(Arc::new(TokenProvider::static_token("t")), None)
        .await
        .unwrap()
}

fn fast_opts() -> PollOptions {
    PollOptions {
        interval: Duration::from_millis(2),
        timeout: Duration::from_secs(5),
    }
}

#[tokio::test]
async fn sql_operation_polls_until_done_and_emits_events() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/projects/p/operations/op1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"status": "RUNNING"})))
        .up_to_n_times(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/projects/p/operations/op1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"status": "DONE"})))
        .expect(1)
        .mount(&server)
        .await;

    let (tx, mut rx) = mpsc::channel(16);
    let op = poll_sql_operation_at(
        &client().await,
        &format!("{}/v1", server.uri()),
        "p",
        "operations/op1",
        "p/inst",
        fast_opts(),
        Some(&tx),
    )
    .await
    .unwrap();
    assert_eq!(op["status"], "DONE");
    drop(tx);
    let mut events = Vec::new();
    while let Some(ev) = rx.recv().await {
        events.push(ev);
    }
    assert!(matches!(events[0], OperationEvent::Started { .. }));
    assert!(matches!(events[1], OperationEvent::Polled { ref phase, .. } if phase == "RUNNING"));
    assert!(matches!(
        events.last().unwrap(),
        OperationEvent::Completed { .. }
    ));
}

#[tokio::test]
async fn sql_operation_error_surfaces_message() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/projects/p/operations/op2"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "status": "DONE",
            "error": {"errors": [{"code": "ERROR", "message": "boom"}]}
        })))
        .mount(&server)
        .await;
    let err = poll_sql_operation_at(
        &client().await,
        &format!("{}/v1", server.uri()),
        "p",
        "op2",
        "p/inst",
        fast_opts(),
        None,
    )
    .await
    .unwrap_err();
    assert!(err.to_string().contains("boom"), "{err}");
}

#[tokio::test]
async fn sql_operation_times_out() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/projects/p/operations/op3"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"status": "RUNNING"})))
        .mount(&server)
        .await;
    let opts = PollOptions {
        interval: Duration::from_millis(2),
        timeout: Duration::from_millis(30),
    };
    let err = poll_sql_operation_at(
        &client().await,
        &format!("{}/v1", server.uri()),
        "p",
        "op3",
        "p/inst",
        opts,
        None,
    )
    .await
    .unwrap_err();
    assert!(matches!(err, kctl_gcp::OperationError::Timeout(_)), "{err}");
}

#[tokio::test]
async fn aip_operation_done_and_error() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/projects/p/locations/l/operations/ok"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({"done": true, "response": {"name": "inst"}})),
        )
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/projects/p/locations/l/operations/bad"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "done": true, "error": {"code": 9, "message": "failed precondition"}
        })))
        .mount(&server)
        .await;

    let c = client().await;
    let base = format!("{}/v1", server.uri());
    let ok = poll_aip_operation(
        &c,
        &base,
        "projects/p/locations/l/operations/ok",
        "p/inst",
        fast_opts(),
        None,
    )
    .await
    .unwrap();
    assert_eq!(ok["done"], true);
    let err = poll_aip_operation(
        &c,
        &base,
        "projects/p/locations/l/operations/bad",
        "p/inst",
        fast_opts(),
        None,
    )
    .await
    .unwrap_err();
    assert!(err.to_string().contains("failed precondition"), "{err}");
}

#[tokio::test]
async fn aip_operation_reports_phase_from_metadata() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/op"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "done": false, "metadata": {"statusDetail": "updating instance"}
        })))
        .up_to_n_times(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/op"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"done": true})))
        .mount(&server)
        .await;
    let (tx, mut rx) = mpsc::channel(16);
    poll_aip_operation(
        &client().await,
        &format!("{}/v1", server.uri()),
        "op",
        "p/inst",
        fast_opts(),
        Some(&tx),
    )
    .await
    .unwrap();
    drop(tx);
    let mut phases = Vec::new();
    while let Some(ev) = rx.recv().await {
        if let OperationEvent::Polled { phase, .. } = ev {
            phases.push(phase);
        }
    }
    assert_eq!(phases, vec!["updating instance"]);
}
