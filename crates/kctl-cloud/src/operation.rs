//! Neutral async-operation lifecycle events (docs/plan/02 section 4, generalized).
//!
//! GCP LROs, Azure `202 + Azure-AsyncOperation`, AWS client-side waiters, and
//! HWC service jobs all emit [`CloudOperationEvent`] over `tokio::sync::mpsc`.

use std::time::Duration;

use serde::{Deserialize, Serialize};

/// Live operation lifecycle events (TUI operations drawer / CLI progress).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum CloudOperationEvent {
    Started {
        op_key: String,
        op_name: String,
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

/// Poll cadence and deadline (mirrors `kctl-gcp` `PollOptions` defaults).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CloudPollOptions {
    pub interval: Duration,
    pub timeout: Duration,
}

impl Default for CloudPollOptions {
    fn default() -> Self {
        Self {
            interval: Duration::from_secs(5),
            timeout: Duration::from_secs(1800),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn event_serialization_and_poll_defaults() {
        let ev = CloudOperationEvent::Started {
            op_key: "acct/us-east-1/db-1".into(),
            op_name: "job-42".into(),
        };
        let json = serde_json::to_value(&ev).unwrap();
        assert_eq!(json["event"], "started");
        assert_eq!(json["op_name"], "job-42");
        let back: CloudOperationEvent = serde_json::from_value(json).unwrap();
        assert_eq!(back, ev);

        let opts = CloudPollOptions::default();
        assert_eq!(opts.interval, Duration::from_secs(5));
        assert_eq!(opts.timeout, Duration::from_secs(1800));
    }
}
