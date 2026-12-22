//! Bounded API audit ring shared across all cloud transports and the TUI drawer.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

/// Maximum entries retained in the in-memory API audit ring.
pub const AUDIT_CAP: usize = 500;

/// One recorded API call for the TUI audit trail (method, URL, status, latency).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditEntry {
    pub method: String,
    pub url: String,
    pub status: u16,
    pub ms: u64,
}

/// Shared, bounded ring of recent API calls; the TUI renders it in the drawer.
pub type AuditLog = Arc<Mutex<VecDeque<AuditEntry>>>;

/// Allocate an empty audit ring pre-sized to [`AUDIT_CAP`].
pub fn new_audit_log() -> AuditLog {
    Arc::new(Mutex::new(VecDeque::with_capacity(AUDIT_CAP)))
}

/// Record one API call into an optional audit ring, evicting the oldest entry
/// when [`AUDIT_CAP`] is reached.
pub fn push_audit(
    audit: Option<&AuditLog>,
    method: impl Into<String>,
    url: impl Into<String>,
    status: u16,
    ms: u64,
) {
    if let Some(log) = audit
        && let Ok(mut q) = log.lock()
    {
        while q.len() >= AUDIT_CAP {
            q.pop_front();
        }
        q.push_back(AuditEntry {
            method: method.into(),
            url: url.into(),
            status,
            ms,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn none_audit_is_noop() {
        push_audit(None, "GET", "https://example.invalid", 200, 5);
    }

    #[test]
    fn records_and_evicts_oldest_at_capacity() {
        let log = new_audit_log();
        for i in 0..(AUDIT_CAP + 3) {
            push_audit(
                Some(&log),
                "POST",
                format!("https://api.example.invalid/{i}"),
                200,
                i as u64,
            );
        }
        let q = log.lock().unwrap();
        assert_eq!(q.len(), AUDIT_CAP);
        assert_eq!(q.front().unwrap().ms, 3);
        assert_eq!(q.back().unwrap().ms, (AUDIT_CAP + 2) as u64);
    }
}
