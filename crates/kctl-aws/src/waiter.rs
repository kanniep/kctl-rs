//! Generic AWS client-side waiter emitting [CloudOperationEvent]s over mpsc.

use std::future::Future;
use std::time::Instant;

use kctl_cloud::{CloudError, CloudOperationEvent, CloudPollOptions, CloudProvider};
use tokio::sync::mpsc;

/// Outcome of one waiter poll probe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WaiterState {
    Pending(String),
    Succeeded(String),
    Failed(String),
}

/// Poll `probe` until it reaches a terminal state or `opts.timeout` expires,
/// streaming [CloudOperationEvent]s to `tx` when provided.
pub async fn poll_waiter<F, Fut>(
    op_key: &str,
    op_name: &str,
    opts: &CloudPollOptions,
    tx: Option<&mpsc::Sender<CloudOperationEvent>>,
    mut probe: F,
) -> Result<(), CloudError>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<WaiterState, CloudError>>,
{
    let start = Instant::now();
    send(
        tx,
        CloudOperationEvent::Started {
            op_key: op_key.to_string(),
            op_name: op_name.to_string(),
        },
    )
    .await;

    loop {
        let elapsed_ms = start.elapsed().as_millis() as u64;
        match probe().await? {
            WaiterState::Succeeded(outcome) => {
                send(
                    tx,
                    CloudOperationEvent::Completed {
                        op_key: op_key.to_string(),
                        outcome,
                        elapsed_ms,
                    },
                )
                .await;
                return Ok(());
            }
            WaiterState::Failed(error) => {
                send(
                    tx,
                    CloudOperationEvent::Failed {
                        op_key: op_key.to_string(),
                        error: error.clone(),
                        elapsed_ms,
                    },
                )
                .await;
                return Err(CloudError::transport(CloudProvider::Aws, error));
            }
            WaiterState::Pending(phase) => {
                if start.elapsed() >= opts.timeout {
                    let msg = format!("waiter {op_name} timed out after {:?}", opts.timeout);
                    send(
                        tx,
                        CloudOperationEvent::Failed {
                            op_key: op_key.to_string(),
                            error: msg.clone(),
                            elapsed_ms,
                        },
                    )
                    .await;
                    return Err(CloudError::transport(CloudProvider::Aws, msg));
                }
                send(
                    tx,
                    CloudOperationEvent::Polled {
                        op_key: op_key.to_string(),
                        phase,
                        elapsed_ms,
                    },
                )
                .await;
                tokio::time::sleep(opts.interval).await;
            }
        }
    }
}

async fn send(tx: Option<&mpsc::Sender<CloudOperationEvent>>, ev: CloudOperationEvent) {
    if let Some(tx) = tx {
        let _ = tx.send(ev).await;
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use super::*;

    #[tokio::test]
    async fn waiter_emits_started_polled_completed() {
        let n = Arc::new(AtomicUsize::new(0));
        let n_c = Arc::clone(&n);
        let (tx, mut rx) = mpsc::channel(8);
        let opts = CloudPollOptions {
            interval: Duration::from_millis(1),
            timeout: Duration::from_secs(2),
        };

        poll_waiter(
            "111111111111/us-east-1/i-1",
            "StartInstances",
            &opts,
            Some(&tx),
            move || {
                let step = n_c.fetch_add(1, Ordering::SeqCst);
                async move {
                    if step == 0 {
                        Ok(WaiterState::Pending("pending".into()))
                    } else {
                        Ok(WaiterState::Succeeded("running".into()))
                    }
                }
            },
        )
        .await
        .unwrap();
        drop(tx);

        let mut events = Vec::new();
        while let Some(ev) = rx.recv().await {
            events.push(ev);
        }
        assert_eq!(events.len(), 3);
        assert!(matches!(events[0], CloudOperationEvent::Started { .. }));
        assert!(matches!(events[1], CloudOperationEvent::Polled { .. }));
        assert!(matches!(events[2], CloudOperationEvent::Completed { .. }));
    }
}
