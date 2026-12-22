//! Unified multi-cloud error taxonomy (docs/plan/09, section 3.4).
//!
//! One classification for four wire formats:
//! - Google JSON (`{"error":{"status":...,"message":...}}`)
//! - AWS XML (`<Error><Code>...</Code></Error>`) and AWS JSON (`{"__type":...}`)
//! - Azure ARM JSON (`{"error":{"code":...,"message":...}}`)
//! - Huawei Cloud JSON (`{"error_code":...,"error_msg":...}`)
//!
//! Envelope parsing lives in each provider crate; classification helpers here
//! mirror `GcpApiError` so discovery, retry, and UI code switch on one type.

use serde_json::Value;

use crate::provider::CloudProvider;

/// Transport-level failure status sentinel (DNS, connect, TLS, timeout, auth bootstrap).
pub const STATUS_TRANSPORT: u16 = 0;

/// Cloud-agnostic error classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorKind {
    /// DNS/connect/TLS/timeout or auth bootstrap failure (status 0).
    Transport,
    /// Expired or invalid credentials (401, ExpiredToken, AADSTS, token expiry).
    AuthExpired,
    /// Caller lacks permission (403, AccessDenied, AuthorizationFailed).
    PermissionDenied,
    /// Service not enabled/registered/subscribed for the tenant unit
    /// (GCP SERVICE_DISABLED, Azure RP not registered, AWS OptInRequired).
    ApiDisabled,
    /// Resource or scope not found (404).
    NotFound,
    /// Throttling (429, ThrottlingException). `CloudError::minute_quota`
    /// selects the longer per-minute backoff schedule.
    RateLimited,
    /// Concurrent mutation / etag / precondition failure (409).
    Conflict,
    /// Malformed request or parameter validation error (400).
    InvalidInput,
    /// Terminal server-side failure (5xx after retries).
    Server,
    /// Unclassified status or provider error.
    Other,
}

/// Structured cloud API error. `status == 0` denotes a transport failure.
#[derive(Debug, Clone)]
pub struct CloudError {
    pub provider: CloudProvider,
    pub kind: ErrorKind,
    pub status: u16,
    /// Provider reason code (PERMISSION_DENIED, AccessDenied, AuthorizationFailed, ...).
    pub reason: Option<String>,
    pub message: String,
    pub details: Vec<Value>,
    /// True when rate limiting is per-minute quota (longer backoff schedule).
    pub minute_quota: bool,
}

impl CloudError {
    /// Construct a transport-level failure (`status == 0`).
    pub fn transport(provider: CloudProvider, message: impl Into<String>) -> Self {
        Self {
            provider,
            kind: ErrorKind::Transport,
            status: STATUS_TRANSPORT,
            reason: None,
            message: message.into(),
            details: vec![],
            minute_quota: false,
        }
    }

    /// True when the tenant unit simply does not have the service enabled.
    pub fn is_api_disabled(&self) -> bool {
        self.kind == ErrorKind::ApiDisabled
    }

    /// True when the caller lacks permission (distinct from a disabled API).
    pub fn is_permission_denied(&self) -> bool {
        self.kind == ErrorKind::PermissionDenied
    }

    pub fn is_not_found(&self) -> bool {
        self.kind == ErrorKind::NotFound
    }

    pub fn is_rate_limited(&self) -> bool {
        self.kind == ErrorKind::RateLimited
    }

    /// Per-minute quota exhaustion (longer backoff than generic 429).
    pub fn is_minute_quota(&self) -> bool {
        self.kind == ErrorKind::RateLimited && self.minute_quota
    }

    /// True when re-issuing the request after backoff may succeed.
    pub fn is_retryable(&self) -> bool {
        matches!(
            self.kind,
            ErrorKind::Transport | ErrorKind::RateLimited | ErrorKind::Server
        )
    }

    /// True when replaying after a forced credential refresh may succeed.
    pub fn is_auth_expired(&self) -> bool {
        self.kind == ErrorKind::AuthExpired
    }

    /// Default status-to-kind mapping before provider-specific code refinement.
    pub fn kind_for_status(status: u16) -> ErrorKind {
        match status {
            STATUS_TRANSPORT => ErrorKind::Transport,
            400 => ErrorKind::InvalidInput,
            401 => ErrorKind::AuthExpired,
            403 => ErrorKind::PermissionDenied,
            404 => ErrorKind::NotFound,
            409 => ErrorKind::Conflict,
            429 => ErrorKind::RateLimited,
            s if s >= 500 => ErrorKind::Server,
            _ => ErrorKind::Other,
        }
    }
}

impl std::fmt::Display for CloudError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} API error {}: {}",
            self.provider.display_name(),
            self.status,
            self.message
        )
    }
}

impl std::error::Error for CloudError {}

#[cfg(test)]
mod tests {
    use super::*;

    fn err(kind: ErrorKind, status: u16) -> CloudError {
        CloudError {
            provider: CloudProvider::Aws,
            kind,
            status,
            reason: None,
            message: "msg".into(),
            details: vec![],
            minute_quota: false,
        }
    }

    #[test]
    fn classifies_all_status_buckets() {
        assert_eq!(CloudError::kind_for_status(0), ErrorKind::Transport);
        assert_eq!(CloudError::kind_for_status(400), ErrorKind::InvalidInput);
        assert_eq!(CloudError::kind_for_status(401), ErrorKind::AuthExpired);
        assert_eq!(
            CloudError::kind_for_status(403),
            ErrorKind::PermissionDenied
        );
        assert_eq!(CloudError::kind_for_status(404), ErrorKind::NotFound);
        assert_eq!(CloudError::kind_for_status(409), ErrorKind::Conflict);
        assert_eq!(CloudError::kind_for_status(429), ErrorKind::RateLimited);
        assert_eq!(CloudError::kind_for_status(499), ErrorKind::Other);
        assert_eq!(CloudError::kind_for_status(500), ErrorKind::Server);
        assert_eq!(CloudError::kind_for_status(503), ErrorKind::Server);
        assert_eq!(CloudError::kind_for_status(302), ErrorKind::Other);
    }

    #[test]
    fn predicates_and_transport_constructor() {
        let t = CloudError::transport(CloudProvider::Hwc, "dns timeout");
        assert_eq!(t.status, 0);
        assert_eq!(t.kind, ErrorKind::Transport);
        assert!(t.is_retryable());
        assert!(!t.is_rate_limited());
        assert_eq!(t.to_string(), "Huawei Cloud API error 0: dns timeout");

        assert!(err(ErrorKind::ApiDisabled, 403).is_api_disabled());
        assert!(!err(ErrorKind::ApiDisabled, 403).is_permission_denied());
        assert!(err(ErrorKind::PermissionDenied, 403).is_permission_denied());
        assert!(err(ErrorKind::NotFound, 404).is_not_found());
        assert!(!err(ErrorKind::NotFound, 404).is_retryable());

        let mut rl = err(ErrorKind::RateLimited, 429);
        assert!(rl.is_rate_limited());
        assert!(rl.is_retryable());
        assert!(!rl.is_minute_quota());
        rl.minute_quota = true;
        assert!(rl.is_minute_quota());

        let mut non_rl = err(ErrorKind::Server, 503);
        non_rl.minute_quota = true;
        assert!(!non_rl.is_minute_quota());
        assert!(non_rl.is_retryable());

        assert!(err(ErrorKind::AuthExpired, 401).is_auth_expired());
        assert!(!err(ErrorKind::Conflict, 409).is_auth_expired());
    }
}
