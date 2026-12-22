//! Azure Resource Manager (ARM) error response parser -> CloudError.

use std::time::Duration;

use kctl_cloud::retry::{AttemptError, parse_retry_after};
use kctl_cloud::{CloudError, CloudProvider, ErrorKind};
use reqwest::header::HeaderMap;

/// Parse an Azure ARM JSON error body and HTTP status into an AttemptError (CloudError + Retry-After).
pub fn parse_azure_error(status: u16, headers: &HeaderMap, body: &str) -> AttemptError {
    let retry_after: Option<Duration> = headers
        .get("retry-after")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| parse_retry_after(Some(s)));

    let (code, message) = extract_arm_error(body);
    let msg = if code.is_empty() {
        message
    } else if message.is_empty() {
        code.clone()
    } else {
        format!("{code}: {message}")
    };

    let kind = if is_provider_unregistered(&code) {
        ErrorKind::ApiDisabled
    } else {
        CloudError::kind_for_status(status)
    };

    let minute_quota = status == 429
        && headers
            .get("x-ms-ratelimit-remaining-tenant-reads")
            .is_some();

    AttemptError {
        error: CloudError {
            provider: CloudProvider::Azure,
            kind,
            status,
            reason: if code.is_empty() { None } else { Some(code) },
            message: msg,
            details: vec![],
            minute_quota,
        },
        retry_after,
    }
}

fn is_provider_unregistered(code: &str) -> bool {
    matches!(
        code,
        "MissingSubscriptionRegistration"
            | "InvalidResourceNamespace"
            | "ResourceProviderNotRegistered"
    )
}

fn extract_arm_error(body: &str) -> (String, String) {
    let trimmed = body.trim();
    if let Ok(v) = serde_json::from_str::<serde_json::Value>(trimmed) {
        let err = v.get("error").unwrap_or(&v);
        let code = err
            .get("code")
            .and_then(|c| c.as_str())
            .unwrap_or("")
            .to_string();
        let message = err
            .get("message")
            .or_else(|| err.get("error_description"))
            .and_then(|m| m.as_str())
            .unwrap_or("")
            .to_string();
        if !code.is_empty() || !message.is_empty() {
            return (code, message);
        }
    }
    let snippet: String = trimmed.chars().take(240).collect();
    (String::new(), snippet)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_arm_403_and_429() {
        let mut h = HeaderMap::new();
        h.insert("retry-after", "12".parse().unwrap());
        let att = parse_azure_error(
            429,
            &h,
            r#"{"error":{"code":"TooManyRequests","message":"slow down"}}"#,
        );
        assert!(att.error.is_retryable());
        assert_eq!(att.retry_after.unwrap().as_secs(), 12);
        assert!(att.error.message.contains("TooManyRequests"));

        let denied = parse_azure_error(
            403,
            &HeaderMap::new(),
            r#"{"error":{"code":"AuthorizationFailed","message":"no access"}}"#,
        );
        assert!(denied.error.is_permission_denied());
    }

    #[test]
    fn detects_unregistered_provider() {
        let att = parse_azure_error(
            409,
            &HeaderMap::new(),
            r#"{"error":{"code":"MissingSubscriptionRegistration","message":"Microsoft.App"}}"#,
        );
        assert!(att.error.is_api_disabled());
    }

    #[test]
    fn parses_401_404_503() {
        assert!(
            parse_azure_error(
                401,
                &HeaderMap::new(),
                r#"{"error":{"code":"ExpiredAuthenticationToken","message":"expired"}}"#
            )
            .error
            .is_auth_expired()
        );
        assert!(
            parse_azure_error(
                404,
                &HeaderMap::new(),
                r#"{"error":{"code":"ResourceNotFound","message":"gone"}}"#
            )
            .error
            .is_not_found()
        );
        assert!(
            parse_azure_error(503, &HeaderMap::new(), "Service Unavailable")
                .error
                .is_retryable()
        );
    }
}
