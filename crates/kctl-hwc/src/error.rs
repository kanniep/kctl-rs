//! Huawei Cloud JSON error parser -> AttemptError / CloudError.

use std::time::Duration;

use kctl_cloud::retry::{AttemptError, parse_retry_after};
use kctl_cloud::{CloudError, CloudProvider, ErrorKind};
use reqwest::header::HeaderMap;

/// Parse a Huawei Cloud JSON error envelope (error_code / error_msg or error.code / error.message).
pub fn parse_hwc_error(status: u16, headers: &HeaderMap, body: &str) -> AttemptError {
    let retry_after: Option<Duration> = headers
        .get("retry-after")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| parse_retry_after(Some(s)));

    let (code, message) = extract_hwc_error(body);
    let msg = if code.is_empty() {
        message
    } else if message.is_empty() {
        code.clone()
    } else {
        format!("{code}: {message}")
    };

    let kind = if code.contains("APIGW.0308") || status == 429 {
        ErrorKind::RateLimited
    } else if code.contains("IAM.0001") || status == 401 {
        ErrorKind::AuthExpired
    } else {
        CloudError::kind_for_status(status)
    };

    AttemptError {
        error: CloudError {
            provider: CloudProvider::Hwc,
            kind,
            status,
            reason: if code.is_empty() { None } else { Some(code) },
            message: msg,
            details: vec![],
            minute_quota: false,
        },
        retry_after,
    }
}

fn extract_hwc_error(body: &str) -> (String, String) {
    let trimmed = body.trim();
    if let Ok(v) = serde_json::from_str::<serde_json::Value>(trimmed) {
        let code = v
            .get("error_code")
            .or_else(|| v.pointer("/error/code"))
            .or_else(|| v.get("code"))
            .and_then(|c| c.as_str())
            .unwrap_or("")
            .to_string();
        let msg = v
            .get("error_msg")
            .or_else(|| v.pointer("/error/message"))
            .or_else(|| v.get("message"))
            .and_then(|m| m.as_str())
            .unwrap_or("")
            .to_string();
        if !code.is_empty() || !msg.is_empty() {
            return (code, msg);
        }
    }
    let snippet: String = trimmed.chars().take(240).collect();
    (String::new(), snippet)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_hwc_error_envelope_and_throttling() {
        let mut h = HeaderMap::new();
        h.insert("retry-after", "5".parse().unwrap());
        let att = parse_hwc_error(
            429,
            &h,
            r#"{"error_code":"APIGW.0308","error_msg":"The throttling threshold has been reached"}"#,
        );
        assert!(att.error.is_retryable());
        assert_eq!(att.retry_after.unwrap().as_secs(), 5);
        assert_eq!(att.error.reason.as_deref(), Some("APIGW.0308"));

        let denied = parse_hwc_error(
            403,
            &HeaderMap::new(),
            r#"{"error":{"code":"403","message":"Policy doesn't allow ecs:cloudServers:list"}}"#,
        );
        assert!(denied.error.is_permission_denied());
    }
}
