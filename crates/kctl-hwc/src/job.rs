//! Huawei Cloud async Job poller (`GET /v1/{project_id}/jobs/{job_id}`) -> CloudOperationEvent.

use std::time::Instant;

use kctl_cloud::{CloudError, CloudOperationEvent, CloudPollOptions, CloudProvider, ErrorKind};
use serde::Deserialize;
use tokio::sync::mpsc;

use crate::client::HwcClient;

#[derive(Deserialize)]
struct HwcJobResponse {
    #[serde(default)]
    status: String,
    #[serde(default)]
    fail_reason: Option<String>,
}

/// Poll a Huawei Cloud service job until SUCCESS or FAIL.
#[allow(clippy::too_many_arguments)]
pub async fn poll_hwc_job(
    client: &HwcClient,
    service: &str,
    region: &str,
    project_id: &str,
    job_id: &str,
    op_key: impl Into<String>,
    opts: CloudPollOptions,
    tx: Option<&mpsc::Sender<CloudOperationEvent>>,
) -> Result<String, CloudError> {
    let op_key = op_key.into();
    let started = Instant::now();
    let deadline = started + opts.timeout;
    let path = format!("/v1/{project_id}/jobs/{job_id}");

    if let Some(tx) = tx {
        let _ = tx
            .send(CloudOperationEvent::Started {
                op_key: op_key.clone(),
                op_name: job_id.to_string(),
            })
            .await;
    }

    loop {
        let resp: HwcJobResponse = client.get_json(service, Some(region), &path, &[]).await?;
        let elapsed_ms = started.elapsed().as_millis() as u64;

        match resp.status.to_ascii_uppercase().as_str() {
            "SUCCESS" => {
                if let Some(tx) = tx {
                    let _ = tx
                        .send(CloudOperationEvent::Completed {
                            op_key,
                            outcome: "SUCCESS".into(),
                            elapsed_ms,
                        })
                        .await;
                }
                return Ok("SUCCESS".into());
            }
            "FAIL" | "FAILED" => {
                let err_msg = resp
                    .fail_reason
                    .unwrap_or_else(|| format!("HWC job {job_id} failed"));
                if let Some(tx) = tx {
                    let _ = tx
                        .send(CloudOperationEvent::Failed {
                            op_key,
                            error: err_msg.clone(),
                            elapsed_ms,
                        })
                        .await;
                }
                return Err(CloudError {
                    provider: CloudProvider::Hwc,
                    kind: ErrorKind::Server,
                    status: 500,
                    reason: Some("HwcJobFailed".into()),
                    message: err_msg,
                    details: vec![],
                    minute_quota: false,
                });
            }
            phase => {
                if let Some(tx) = tx {
                    let _ = tx
                        .send(CloudOperationEvent::Polled {
                            op_key: op_key.clone(),
                            phase: phase.to_string(),
                            elapsed_ms,
                        })
                        .await;
                }
            }
        }

        if Instant::now() >= deadline {
            return Err(CloudError::transport(
                CloudProvider::Hwc,
                format!("HWC job {job_id} timed out"),
            ));
        }
        tokio::time::sleep(opts.interval).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::{HwcAuthMode, HwcAuthProvider};
    use kctl_cloud::http_pool::{HttpPoolOptions, build_http_client};
    use std::time::Duration;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[tokio::test]
    async fn polls_hwc_job_until_success() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v1/proj-1/jobs/job-99"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(serde_json::json!({"status": "RUNNING"})),
            )
            .up_to_n_times(1)
            .mount(&server)
            .await;

        Mock::given(method("GET"))
            .and(path("/v1/proj-1/jobs/job-99"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(serde_json::json!({"status": "SUCCESS"})),
            )
            .mount(&server)
            .await;

        let http = build_http_client(CloudProvider::Hwc, &HttpPoolOptions::default())
            .await
            .unwrap();
        let auth = HwcAuthProvider::new(
            http.clone(),
            HwcAuthMode::Token {
                token: "tok".into(),
            },
        );
        let client = HwcClient::with_endpoint(http, auth, server.uri(), None);

        let (tx, mut rx) = mpsc::channel(8);
        let res = poll_hwc_job(
            &client,
            "ecs",
            "ap-southeast-3",
            "proj-1",
            "job-99",
            "0/ap-southeast-3/web-01",
            CloudPollOptions {
                interval: Duration::from_millis(5),
                timeout: Duration::from_secs(2),
            },
            Some(&tx),
        )
        .await
        .unwrap();

        assert_eq!(res, "SUCCESS");
        assert!(matches!(
            rx.recv().await.unwrap(),
            CloudOperationEvent::Started { .. }
        ));
        assert!(matches!(
            rx.recv().await.unwrap(),
            CloudOperationEvent::Polled { .. }
        ));
        assert!(matches!(
            rx.recv().await.unwrap(),
            CloudOperationEvent::Completed { .. }
        ));
    }
}
