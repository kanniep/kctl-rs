//! Azure 202 Accepted LRO poller (Azure-AsyncOperation / Location) -> CloudOperationEvent.

use std::time::Instant;

use kctl_cloud::retry::parse_retry_after;
use kctl_cloud::{CloudError, CloudOperationEvent, CloudPollOptions, CloudProvider, ErrorKind};
use tokio::sync::mpsc;

use crate::client::{ArmRawResponse, AzureClient};

/// Extract the polling URL from an Azure 202 Accepted response.
pub fn extract_lro_url(resp: &ArmRawResponse) -> Option<String> {
    resp.headers
        .get("azure-asyncoperation")
        .or_else(|| resp.headers.get("location"))
        .and_then(|v| v.to_str().ok())
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string())
}

/// Poll an Azure AsyncOperation / Location endpoint until terminal state.
pub async fn poll_azure_lro(
    client: &AzureClient,
    op_key: impl Into<String>,
    op_name: impl Into<String>,
    poll_url: &str,
    opts: CloudPollOptions,
    tx: Option<&mpsc::Sender<CloudOperationEvent>>,
) -> Result<String, CloudError> {
    let op_key = op_key.into();
    let op_name = op_name.into();
    let started = Instant::now();
    let deadline = started + opts.timeout;

    if let Some(tx) = tx {
        let _ = tx
            .send(CloudOperationEvent::Started {
                op_key: op_key.clone(),
                op_name: op_name.clone(),
            })
            .await;
    }

    loop {
        let raw = client
            .request_raw(reqwest::Method::GET, poll_url, None, None)
            .await?;
        let elapsed_ms = started.elapsed().as_millis() as u64;

        let status_str = serde_json::from_str::<serde_json::Value>(&raw.body)
            .ok()
            .and_then(|v| {
                v.get("status")
                    .or_else(|| v.pointer("/properties/provisioningState"))
                    .and_then(|s| s.as_str())
                    .map(String::from)
            });

        let lower = status_str.as_deref().map(|s| s.to_ascii_lowercase());
        match lower.as_deref() {
            Some("succeeded") => {
                if let Some(tx) = tx {
                    let _ = tx
                        .send(CloudOperationEvent::Completed {
                            op_key,
                            outcome: "Succeeded".into(),
                            elapsed_ms,
                        })
                        .await;
                }
                return Ok("Succeeded".into());
            }
            Some("failed" | "canceled" | "cancelled") => {
                let err_msg = serde_json::from_str::<serde_json::Value>(&raw.body)
                    .ok()
                    .and_then(|v| {
                        v.pointer("/error/message")
                            .and_then(|m| m.as_str())
                            .map(String::from)
                    })
                    .unwrap_or_else(|| status_str.unwrap_or_else(|| "Azure LRO failed".into()));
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
                    provider: CloudProvider::Azure,
                    kind: ErrorKind::Server,
                    status: 500,
                    reason: Some("AzureLroFailed".into()),
                    message: err_msg,
                    details: vec![],
                    minute_quota: false,
                });
            }
            None if raw.status == 200 => {
                if let Some(tx) = tx {
                    let _ = tx
                        .send(CloudOperationEvent::Completed {
                            op_key,
                            outcome: "Succeeded".into(),
                            elapsed_ms,
                        })
                        .await;
                }
                return Ok("Succeeded".into());
            }
            _ => {
                if let Some(tx) = tx {
                    let _ = tx
                        .send(CloudOperationEvent::Polled {
                            op_key: op_key.clone(),
                            phase: status_str.unwrap_or_else(|| "Running".into()),
                            elapsed_ms,
                        })
                        .await;
                }
            }
        }

        if Instant::now() >= deadline {
            return Err(CloudError::transport(
                CloudProvider::Azure,
                format!("Azure LRO {op_name} timed out"),
            ));
        }

        let wait = raw
            .headers
            .get("retry-after")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| parse_retry_after(Some(s)))
            .unwrap_or(opts.interval);
        tokio::time::sleep(wait).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::AzureTokenProvider;
    use kctl_cloud::http_pool::{HttpPoolOptions, build_http_client};
    use std::time::Duration;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[tokio::test]
    async fn polls_until_succeeded_and_emits_events() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/ops/1"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({"status": "InProgress"})),
            )
            .up_to_n_times(1)
            .mount(&server)
            .await;

        Mock::given(method("GET"))
            .and(path("/ops/1"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({"status": "Succeeded"})),
            )
            .mount(&server)
            .await;

        let http = build_http_client(CloudProvider::Azure, &HttpPoolOptions::default())
            .await
            .unwrap();
        let client = AzureClient::with_endpoint(
            http.clone(),
            AzureTokenProvider::static_token(http, "tok"),
            server.uri(),
            None,
        );

        let (tx, mut rx) = mpsc::channel(8);
        let outcome = poll_azure_lro(
            &client,
            "sub-1/app-1",
            "op-1",
            &format!("{}/ops/1", server.uri()),
            CloudPollOptions {
                interval: Duration::from_millis(5),
                timeout: Duration::from_secs(2),
            },
            Some(&tx),
        )
        .await
        .unwrap();

        assert_eq!(outcome, "Succeeded");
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
