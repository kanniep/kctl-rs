//! GCP API error classification (evaluator-compatible substrings) and LRO errors.

use serde_json::Value;

/// Structured GCP REST error. status == 0 denotes a transport/auth failure.
#[derive(Debug, Clone)]
pub struct GcpApiError {
    pub status: u16,
    pub reason: Option<String>,
    pub message: String,
    pub details: Vec<Value>,
    pub quota_project: Option<String>,
}

impl std::fmt::Display for GcpApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "GCP API error {}: {}", self.status, self.message)
    }
}

impl std::error::Error for GcpApiError {}

impl GcpApiError {
    /// Transport-level failure (DNS, connect, TLS, timeout, auth bootstrap).
    pub fn transport(message: impl Into<String>) -> Self {
        Self {
            status: 0,
            reason: None,
            message: message.into(),
            details: vec![],
            quota_project: None,
        }
    }

    /// Parse a Google API error body: {"error": {"message", "status", "details"}}.
    pub fn from_body(status: u16, body: &str, quota_project: Option<String>) -> Self {
        let parsed: Value = serde_json::from_str(body).unwrap_or(Value::Null);
        let err = parsed.get("error").unwrap_or(&Value::Null);
        let raw_msg = err.get("message").and_then(Value::as_str).unwrap_or("");
        let reason = err
            .get("status")
            .and_then(Value::as_str)
            .map(str::to_string);
        let details = err
            .get("details")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let message = if raw_msg.is_empty() && !body.trim().is_empty() {
            body.trim().chars().take(300).collect::<String>()
        } else {
            raw_msg.to_string()
        };
        let message = normalize_error_message(status, reason.as_deref(), &message);
        Self {
            status,
            reason,
            message,
            details,
            quota_project,
        }
    }

    /// True when the project simply does not have the service API enabled.
    pub fn is_api_disabled(&self) -> bool {
        if self.status != 403 && self.status != 404 {
            return false;
        }
        let low = self.message.to_lowercase();
        low.contains("disabled")
            || low.contains("has not been used")
            || low.contains("is not enabled")
            || low.contains("service_disabled")
    }

    pub fn is_permission_denied(&self) -> bool {
        self.status == 403 && !self.is_api_disabled()
    }

    pub fn is_not_found(&self) -> bool {
        self.status == 404
    }

    /// True when a write lost an optimistic-concurrency race (HTTP 409, ABORTED,
    /// or an explicit ETag mismatch). Callers retry by re-reading and re-applying.
    pub fn is_etag_conflict(&self) -> bool {
        if self.status == 409 {
            return true;
        }
        if self
            .reason
            .as_deref()
            .is_some_and(|r| r.eq_ignore_ascii_case("ABORTED"))
        {
            return true;
        }
        let low = self.message.to_lowercase();
        low.contains("etag") || low.contains("concurrent")
    }

    /// Per-minute quota exhaustion (longer backoff schedule than generic 429).
    pub fn is_minute_quota(&self) -> bool {
        if self.reason.as_deref() == Some("RATE_LIMIT_EXCEEDED") {
            return true;
        }
        let low = self.message.to_lowercase();
        low.contains("quota") && low.contains("per minute")
    }
}

/// Ensure canonical evaluator substrings survive REST error phrasing differences.
pub fn normalize_error_message(status: u16, reason: Option<&str>, message: &str) -> String {
    let mut msg = message.to_string();
    let mut low = msg.to_lowercase();
    if let Some(reason) = reason
        && !low.contains(&reason.to_lowercase())
    {
        msg = if msg.is_empty() {
            reason.to_lowercase()
        } else {
            format!("{msg} ({})", reason.to_lowercase())
        };
        low = msg.to_lowercase();
    }
    if status == 403 && !low.contains("does not have permission") {
        msg = if msg.is_empty() {
            "caller does not have permission".into()
        } else {
            format!("{msg} [caller does not have permission]")
        };
    } else if status == 404 && !low.contains("not found") {
        msg = if msg.is_empty() {
            "resource not found".into()
        } else {
            format!("{msg} [resource not found]")
        };
    }
    msg
}

/// Bridge into the provider-neutral taxonomy (docs/plan/09, section 3.4).
/// Canonical evaluator substrings are already baked into `message` by
/// `normalize_error_message`, so classification carries over losslessly.
impl From<GcpApiError> for kctl_cloud::CloudError {
    fn from(e: GcpApiError) -> Self {
        use kctl_cloud::{CloudError, CloudProvider, ErrorKind};
        let kind = if e.status == 0 {
            ErrorKind::Transport
        } else if e.status == 401 {
            ErrorKind::AuthExpired
        } else if e.status == 403 && e.is_api_disabled() {
            ErrorKind::ApiDisabled
        } else if e.status == 403 {
            ErrorKind::PermissionDenied
        } else if e.status == 404 {
            ErrorKind::NotFound
        } else if e.status == 409 {
            ErrorKind::Conflict
        } else if e.status == 429 {
            ErrorKind::RateLimited
        } else if e.status == 400 {
            ErrorKind::InvalidInput
        } else if e.status >= 500 {
            ErrorKind::Server
        } else {
            ErrorKind::Other
        };
        let minute_quota = e.is_minute_quota();
        CloudError {
            provider: CloudProvider::Gcp,
            kind,
            status: e.status,
            reason: e.reason,
            message: e.message,
            details: e.details,
            minute_quota,
        }
    }
}

/// Long-Running Operation failure or timeout.
#[derive(Debug, thiserror::Error)]
pub enum OperationError {
    #[error("{0}")]
    Failed(String),
    #[error("{0}")]
    Timeout(String),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_403_and_404_substrings() {
        let e = GcpApiError::from_body(
            403,
            r#"{"error":{"message":"Permission denied on resource","status":"PERMISSION_DENIED"}}"#,
            None,
        );
        assert!(e.message.contains("does not have permission"));
        assert!(e.is_permission_denied());
        let e = GcpApiError::from_body(
            404,
            r#"{"error":{"message":"Requested entity was not found.","status":"NOT_FOUND"}}"#,
            None,
        );
        assert!(e.message.contains("not found"));
        assert!(e.is_not_found());
    }

    #[test]
    fn detects_disabled_api() {
        let e = GcpApiError::from_body(
            403,
            r#"{"error":{"message":"Cloud SQL Admin API has not been used in project x before or it is disabled.","status":"PERMISSION_DENIED"}}"#,
            None,
        );
        assert!(e.is_api_disabled());
        assert!(!e.is_permission_denied());
    }

    #[test]
    fn bridges_to_neutral_taxonomy() {
        let e = GcpApiError::from_body(
            403,
            r#"{"error":{"message":"Cloud SQL Admin API has not been used in project x before or it is disabled.","status":"PERMISSION_DENIED"}}"#,
            None,
        );
        let c = kctl_cloud::CloudError::from(e);
        assert_eq!(c.provider, kctl_cloud::CloudProvider::Gcp);
        assert_eq!(c.kind, kctl_cloud::ErrorKind::ApiDisabled);
        assert!(c.is_api_disabled());
        assert!(!c.is_permission_denied());

        let e = GcpApiError::from_body(
            429,
            r#"{"error":{"message":"Quota exceeded for quota metric 'Read requests' and limit 'Read requests per minute'","status":"RESOURCE_EXHAUSTED"}}"#,
            None,
        );
        let c = kctl_cloud::CloudError::from(e);
        assert_eq!(c.kind, kctl_cloud::ErrorKind::RateLimited);
        assert!(c.is_minute_quota());
        assert!(c.is_retryable());

        let c = kctl_cloud::CloudError::from(GcpApiError::transport("dns boom"));
        assert_eq!(c.kind, kctl_cloud::ErrorKind::Transport);
        assert_eq!(c.status, 0);
    }

    #[test]
    fn minute_quota_detection() {
        let e = GcpApiError::from_body(
            429,
            r#"{"error":{"message":"Quota exceeded for quota metric 'Read requests' and limit 'Read requests per minute'","status":"RESOURCE_EXHAUSTED"}}"#,
            None,
        );
        assert!(e.is_minute_quota());
        let e = GcpApiError::from_body(
            429,
            r#"{"error":{"message":"Rate limited","status":"RATE_LIMIT_EXCEEDED"}}"#,
            None,
        );
        assert!(e.is_minute_quota());
    }
}
