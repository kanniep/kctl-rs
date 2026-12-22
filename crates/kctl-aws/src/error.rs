//! AWS JSON (`__type`) and XML (`<Error><Code>`) error parser into [CloudError].

use kctl_cloud::{CloudError, CloudProvider, ErrorKind};
use serde_json::Value;

/// Parse an AWS HTTP error response (JSON or XML) into a unified [CloudError].
pub fn parse_aws_error(status: u16, body: &str, err_type_header: Option<&str>) -> CloudError {
    let trimmed = body.trim();
    let (reason, message) = if trimmed.starts_with('{') {
        parse_json_error(trimmed, err_type_header)
    } else if trimmed.starts_with('<') {
        parse_xml_error(trimmed)
    } else {
        (
            err_type_header.map(normalize_aws_code),
            if trimmed.is_empty() {
                format!("HTTP {status}")
            } else {
                trimmed.chars().take(400).collect()
            },
        )
    };

    let (kind, minute_quota) = classify_aws_error(status, reason.as_deref());
    CloudError {
        provider: CloudProvider::Aws,
        kind,
        status,
        reason,
        message,
        details: Vec::new(),
        minute_quota,
    }
}

fn normalize_aws_code(raw: &str) -> String {
    // awsJson1_1 __type often looks like "com.amazonaws.organizations#AccessDeniedException"
    // or "AccessDeniedException:http://..."
    let after_hash = raw.rsplit('#').next().unwrap_or(raw);
    after_hash
        .split(':')
        .next()
        .unwrap_or(after_hash)
        .trim()
        .to_string()
}

fn parse_json_error(body: &str, err_type_header: Option<&str>) -> (Option<String>, String) {
    let Ok(val) = serde_json::from_str::<Value>(body) else {
        return (err_type_header.map(normalize_aws_code), body.to_string());
    };
    let raw_code = val
        .get("__type")
        .or_else(|| val.get("code"))
        .or_else(|| val.get("Code"))
        .and_then(Value::as_str)
        .or(err_type_header);
    let reason = raw_code.map(normalize_aws_code);
    let msg = val
        .get("message")
        .or_else(|| val.get("Message"))
        .and_then(Value::as_str)
        .unwrap_or(body)
        .to_string();
    (reason, msg)
}

fn parse_xml_error(body: &str) -> (Option<String>, String) {
    let Ok(doc) = roxmltree::Document::parse(body) else {
        return (None, body.chars().take(400).collect());
    };
    let code = doc
        .descendants()
        .find(|n| n.has_tag_name("Code"))
        .and_then(|n| n.text())
        .map(normalize_aws_code);
    let message = doc
        .descendants()
        .find(|n| n.has_tag_name("Message"))
        .and_then(|n| n.text())
        .map(str::to_string)
        .unwrap_or_else(|| body.chars().take(400).collect());
    (code, message)
}

fn classify_aws_error(status: u16, code: Option<&str>) -> (ErrorKind, bool) {
    if let Some(c) = code {
        match c {
            "ExpiredToken"
            | "ExpiredTokenException"
            | "InvalidClientTokenId"
            | "UnrecognizedClientException"
            | "SignatureDoesNotMatch"
            | "AuthFailure" => return (ErrorKind::AuthExpired, false),
            "AccessDenied"
            | "AccessDeniedException"
            | "UnauthorizedOperation"
            | "AWSOrganizationsNotInUseException" => return (ErrorKind::PermissionDenied, false),
            "OptInRequired" | "SubscriptionRequiredException" => {
                return (ErrorKind::ApiDisabled, false);
            }
            "Throttling"
            | "ThrottlingException"
            | "TooManyRequestsException"
            | "RequestLimitExceeded"
            | "SlowDown" => return (ErrorKind::RateLimited, false),
            "ValidationException" | "InvalidParameterValue" | "InvalidParameterCombination" => {
                return (ErrorKind::InvalidInput, false);
            }
            other if other.contains("NotFound") => return (ErrorKind::NotFound, false),
            _ => {}
        }
    }
    (CloudError::kind_for_status(status), false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_aws_json_error() {
        let body = r#"{"__type":"com.amazonaws.organizations#AccessDeniedException","message":"no org perms"}"#;
        let err = parse_aws_error(400, body, None);
        assert_eq!(err.kind, ErrorKind::PermissionDenied);
        assert_eq!(err.reason.as_deref(), Some("AccessDeniedException"));
        assert_eq!(err.message, "no org perms");
    }

    #[test]
    fn parses_aws_xml_throttling_and_expired_token() {
        let xml = r#"<Response><Errors><Error><Code>RequestLimitExceeded</Code><Message>slow down</Message></Error></Errors></Response>"#;
        let err = parse_aws_error(503, xml, None);
        assert_eq!(err.kind, ErrorKind::RateLimited);
        assert!(err.is_retryable());

        let exp = r#"<ErrorResponse><Error><Code>ExpiredToken</Code><Message>token expired</Message></Error></ErrorResponse>"#;
        let err2 = parse_aws_error(400, exp, None);
        assert!(err2.is_auth_expired());
    }

    #[test]
    fn parses_not_found_and_opt_in_required() {
        let nf = parse_aws_error(
            404,
            r#"{"message":"no index"}"#,
            Some("ResourceNotFoundException"),
        );
        assert!(nf.is_not_found());

        let opt = parse_aws_error(
            403,
            r#"<Error><Code>OptInRequired</Code><Message>region disabled</Message></Error>"#,
            None,
        );
        assert!(opt.is_api_disabled());
    }
}
