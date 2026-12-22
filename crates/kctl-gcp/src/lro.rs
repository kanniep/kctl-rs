//! Unified Long-Running Operation pollers (docs/plan/02, section 4).
//!
//! Three GCP LRO conventions: Cloud SQL Admin v1 (status == DONE),
//! Google AIP-151 v1 (done == true; Redis, AlloyDB) and Cloud Run Admin v2
//! (done == true). All emit OperationEvent over an mpsc channel so the TUI
//! can track many concurrent multi-project operations without blocking.

use std::time::Duration;

use serde::Serialize;
use serde_json::Value;
use tokio::sync::mpsc;

use crate::client::{GcpClient, RequestOpts};
use crate::error::OperationError;

/// Live operation lifecycle events (consumed by TUI drawer / CLI progress).
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum OperationEvent {
    Started {
        op_key: String,
        lro_name: String,
    },
    Polled {
        op_key: String,
        phase: String,
        elapsed_ms: u64,
    },
    Completed {
        op_key: String,
        outcome: String,
        elapsed_ms: u64,
    },
    Failed {
        op_key: String,
        error: String,
        elapsed_ms: u64,
    },
}

impl From<OperationEvent> for kctl_cloud::CloudOperationEvent {
    fn from(ev: OperationEvent) -> Self {
        match ev {
            OperationEvent::Started { op_key, lro_name } => Self::Started {
                op_key,
                op_name: lro_name,
            },
            OperationEvent::Polled {
                op_key,
                phase,
                elapsed_ms,
            } => Self::Polled {
                op_key,
                phase,
                elapsed_ms,
            },
            OperationEvent::Completed {
                op_key,
                outcome,
                elapsed_ms,
            } => Self::Completed {
                op_key,
                outcome,
                elapsed_ms,
            },
            OperationEvent::Failed {
                op_key,
                error,
                elapsed_ms,
            } => Self::Failed {
                op_key,
                error,
                elapsed_ms,
            },
        }
    }
}

/// Poll cadence and deadline.
#[derive(Debug, Clone, Copy)]
pub struct PollOptions {
    pub interval: Duration,
    pub timeout: Duration,
}

impl Default for PollOptions {
    fn default() -> Self {
        Self {
            interval: Duration::from_secs(5),
            timeout: Duration::from_secs(1800),
        }
    }
}

/// Optional event sink (None for plain CLI runs without progress rendering).
pub type EventSink<'a> = Option<&'a mpsc::Sender<OperationEvent>>;

async fn emit(tx: EventSink<'_>, ev: OperationEvent) {
    if let Some(tx) = tx {
        let _ = tx.send(ev).await;
    }
}

/// Cloud SQL Admin API base (KCTL_SQL_ENDPOINT override for tests).
pub fn sql_api_base() -> String {
    std::env::var("KCTL_SQL_ENDPOINT")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "https://sqladmin.googleapis.com/v1".into())
}

/// Memorystore Redis API base (KCTL_REDIS_ENDPOINT override).
pub fn redis_api_base() -> String {
    std::env::var("KCTL_REDIS_ENDPOINT")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "https://redis.googleapis.com/v1".into())
}

/// AlloyDB API base (KCTL_ALLOYDB_ENDPOINT override).
pub fn alloydb_api_base() -> String {
    std::env::var("KCTL_ALLOYDB_ENDPOINT")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "https://alloydb.googleapis.com/v1".into())
}

/// Cloud Run Admin v2 API base (KCTL_RUN_ENDPOINT override).
pub fn run_api_base() -> String {
    std::env::var("KCTL_RUN_ENDPOINT")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "https://run.googleapis.com/v2".into())
}

/// Poll a Cloud SQL Admin v1 operation until status == DONE (standard endpoint).
pub async fn poll_sql_operation(
    client: &GcpClient,
    project: &str,
    op_name: &str,
    op_key: &str,
    opts: PollOptions,
    tx: EventSink<'_>,
) -> Result<Value, OperationError> {
    poll_sql_operation_at(client, &sql_api_base(), project, op_name, op_key, opts, tx).await
}

/// Poll a Cloud SQL Admin v1 operation against an explicit API base (tests/emulators).
pub async fn poll_sql_operation_at(
    client: &GcpClient,
    base_url: &str,
    project: &str,
    op_name: &str,
    op_key: &str,
    opts: PollOptions,
    tx: EventSink<'_>,
) -> Result<Value, OperationError> {
    let op_id = op_name.rsplit('/').next().unwrap_or(op_name);
    let url = format!(
        "{}/projects/{project}/operations/{op_id}",
        base_url.trim_end_matches('/')
    );
    emit(
        tx,
        OperationEvent::Started {
            op_key: op_key.into(),
            lro_name: op_name.into(),
        },
    )
    .await;
    let start = tokio::time::Instant::now();
    let deadline = start + opts.timeout;
    loop {
        let op = client
            .request(reqwest::Method::GET, &url, RequestOpts::default())
            .await
            .map_err(|e| OperationError::Failed(format!("Cloud SQL operation {op_id}: {e}")))?;
        let status = op
            .get("status")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_uppercase();
        let elapsed_ms = start.elapsed().as_millis() as u64;
        if status == "DONE" {
            if let Some(err) = sql_op_error(&op) {
                let msg = format!("Cloud SQL operation {op_id} failed: {err}");
                emit(
                    tx,
                    OperationEvent::Failed {
                        op_key: op_key.into(),
                        error: msg.clone(),
                        elapsed_ms,
                    },
                )
                .await;
                return Err(OperationError::Failed(msg));
            }
            emit(
                tx,
                OperationEvent::Completed {
                    op_key: op_key.into(),
                    outcome: "DONE".into(),
                    elapsed_ms,
                },
            )
            .await;
            return Ok(op);
        }
        if tokio::time::Instant::now() >= deadline {
            let msg = format!(
                "Timed out after {}s waiting for Cloud SQL operation {op_id} (status={status})",
                opts.timeout.as_secs()
            );
            emit(
                tx,
                OperationEvent::Failed {
                    op_key: op_key.into(),
                    error: msg.clone(),
                    elapsed_ms,
                },
            )
            .await;
            return Err(OperationError::Timeout(msg));
        }
        let phase = if status.is_empty() {
            "RUNNING".to_string()
        } else {
            status
        };
        emit(
            tx,
            OperationEvent::Polled {
                op_key: op_key.into(),
                phase,
                elapsed_ms,
            },
        )
        .await;
        tokio::time::sleep(opts.interval).await;
    }
}

/// Poll a standard Google AIP-151 LRO (Redis v1, AlloyDB v1, Cloud Run v2) until done == true.
pub async fn poll_aip_operation(
    client: &GcpClient,
    base_url: &str,
    op_name: &str,
    op_key: &str,
    opts: PollOptions,
    tx: EventSink<'_>,
) -> Result<Value, OperationError> {
    let clean = op_name.trim_start_matches('/');
    let url = format!("{}/{clean}", base_url.trim_end_matches('/'));
    emit(
        tx,
        OperationEvent::Started {
            op_key: op_key.into(),
            lro_name: op_name.into(),
        },
    )
    .await;
    let start = tokio::time::Instant::now();
    let deadline = start + opts.timeout;
    loop {
        let op = client
            .request(reqwest::Method::GET, &url, RequestOpts::default())
            .await
            .map_err(|e| OperationError::Failed(format!("Operation {clean}: {e}")))?;
        let elapsed_ms = start.elapsed().as_millis() as u64;
        if op.get("done").and_then(Value::as_bool) == Some(true) {
            if let Some(err) = aip_op_error(&op) {
                let msg = format!("Operation {clean} failed: {err}");
                emit(
                    tx,
                    OperationEvent::Failed {
                        op_key: op_key.into(),
                        error: msg.clone(),
                        elapsed_ms,
                    },
                )
                .await;
                return Err(OperationError::Failed(msg));
            }
            emit(
                tx,
                OperationEvent::Completed {
                    op_key: op_key.into(),
                    outcome: "DONE".into(),
                    elapsed_ms,
                },
            )
            .await;
            return Ok(op);
        }
        if tokio::time::Instant::now() >= deadline {
            let msg = format!(
                "Timed out after {}s waiting for operation {clean}",
                opts.timeout.as_secs()
            );
            emit(
                tx,
                OperationEvent::Failed {
                    op_key: op_key.into(),
                    error: msg.clone(),
                    elapsed_ms,
                },
            )
            .await;
            return Err(OperationError::Timeout(msg));
        }
        let meta = op.get("metadata").cloned().unwrap_or(Value::Null);
        let phase = meta
            .get("statusDetail")
            .and_then(Value::as_str)
            .or_else(|| meta.get("verb").and_then(Value::as_str))
            .unwrap_or("RUNNING")
            .to_string();
        emit(
            tx,
            OperationEvent::Polled {
                op_key: op_key.into(),
                phase,
                elapsed_ms,
            },
        )
        .await;
        tokio::time::sleep(opts.interval).await;
    }
}

fn sql_op_error(op: &Value) -> Option<String> {
    let err = op.get("error")?;
    if let Some(errors) = err.get("errors").and_then(Value::as_array) {
        let parts: Vec<String> = errors
            .iter()
            .filter_map(|e| {
                e.get("message")
                    .and_then(Value::as_str)
                    .or_else(|| e.get("code").and_then(Value::as_str))
                    .map(str::to_string)
            })
            .collect();
        if !parts.is_empty() {
            return Some(parts.join("; "));
        }
    }
    err.get("message")
        .and_then(Value::as_str)
        .map(str::to_string)
        .or_else(|| {
            if err.is_null() {
                None
            } else {
                Some(err.to_string())
            }
        })
}

fn aip_op_error(op: &Value) -> Option<String> {
    let err = op.get("error")?;
    if err.is_null() {
        return None;
    }
    err.get("message")
        .and_then(Value::as_str)
        .or_else(|| err.get("code").and_then(Value::as_str))
        .map(str::to_string)
        .or_else(|| Some(err.to_string()))
}
