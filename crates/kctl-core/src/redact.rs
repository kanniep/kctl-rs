//! Credential redaction shared by the inspector, log tail, AI agent, and diagnostic bundles.
//!
//! Pure (no I/O, no terminal): one source of truth for what counts as sensitive
//! across GCP, AWS, Azure, and Huawei Cloud. Key-based masking for structured
//! JSON; pattern masking for free-form log text, connection strings, and URLs.

use serde_json::Value;

/// Placeholder substituted for any masked value.
pub const REDACTED: &str = "[REDACTED]";

/// Alphanumeric key fragments (lowercase, no separators) that mark a secret.
const KEY_FRAGMENTS: &[&str] = &[
    "password",
    "passwd",
    "passphrase",
    "secret",
    "privatekey",
    "credential",
    "authorization",
    "apikey",
    "accesstoken",
    "refreshtoken",
    "idtoken",
    "clientsecret",
    "signingkey",
    "encryptionkey",
    "sessionkey",
    "accountkey",
    "primarykey",
    "secondarykey",
    "sharedkey",
    "sharedaccesskey",
    "accesskey",
    "connectionstring",
    "token",
];

/// Pagination cursor keys across GCP (`pageToken`), AWS (`NextToken`,
/// `ContinuationToken`), and Azure (`$skipToken`, `continuationToken`).
fn is_pagination_token_norm(norm: &str) -> bool {
    norm.contains("page")
        || matches!(
            norm,
            "nexttoken" | "skiptoken" | "continuationtoken" | "nextcontinuationtoken"
        )
}

/// Normalize a key to lowercase alphanumerics so api-key / apiKey / API_KEY match.
fn normalize(key: &str) -> String {
    key.chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

/// True when a JSON object key names a credential. Pagination cursors are excluded.
pub fn is_sensitive_key(key: &str) -> bool {
    let norm = normalize(key);
    if is_pagination_token_norm(&norm) {
        return false;
    }
    KEY_FRAGMENTS.iter().any(|f| norm.contains(f))
}

/// Recursively mask sensitive values in a JSON document (in place).
///
/// Sensitive object keys have their whole value replaced; other strings are
/// scanned for embedded secrets (connection strings, tokens) via [`redact_text`].
pub fn redact_value(value: &mut Value) {
    match value {
        Value::Object(map) => {
            for (k, v) in map.iter_mut() {
                if is_sensitive_key(k) {
                    if !v.is_null() {
                        *v = Value::String(REDACTED.into());
                    }
                } else {
                    redact_value(v);
                }
            }
        }
        Value::Array(arr) => {
            for v in arr.iter_mut() {
                redact_value(v);
            }
        }
        Value::String(s) => {
            *s = redact_text(s);
        }
        _ => {}
    }
}

/// Free-form text secret assignment keys.
const TEXT_KEYS: &[&str] = &[
    "password",
    "passwd",
    "passphrase",
    "secret",
    "api_key",
    "apikey",
    "access_token",
    "accesstoken",
    "refresh_token",
    "client_secret",
    "authorization",
    "private_key",
    "privatekey",
    "credential",
    "accountkey",
    "account_key",
    "sharedaccesskey",
    "sharedaccesssignature",
    "x-amz-signature",
    "x-amz-security-token",
    "x-auth-token",
    "x-subject-token",
    "token",
];

fn is_value_byte(c: u8) -> bool {
    !c.is_ascii_whitespace() && !matches!(c, b'"' | b'\'' | b',' | b';' | b'&')
}

fn is_pagination_prefix(lower_before_token: &str) -> bool {
    lower_before_token.ends_with("page")
        || lower_before_token.ends_with("next")
        || lower_before_token.ends_with("skip")
        || lower_before_token.ends_with("continuation")
}

fn is_aws_key_char(b: u8) -> bool {
    b.is_ascii_uppercase() || b.is_ascii_digit()
}

/// Mask embedded secrets in free-form text (logs, connection strings, URLs). Pure.
pub fn redact_text(text: &str) -> String {
    let lower = text.to_ascii_lowercase();
    let bytes = text.as_bytes();
    let mut spans: Vec<(usize, usize)> = Vec::new();

    // key=value / key: value assignments.
    for key in TEXT_KEYS {
        let mut from = 0;
        while let Some(pos) = lower[from..].find(key) {
            let ks = from + pos;
            let ke = ks + key.len();
            if *key == "token" && is_pagination_prefix(&lower[..ks]) {
                from = ke;
                continue;
            }
            if let Some(sp) = lower[ke..].find(['=', ':']) {
                // Only bind `=`/`:` immediately following the key (ignoring spaces).
                if !lower[ke..ke + sp].bytes().all(|b| b == b' ') {
                    from = ke;
                    continue;
                }
                let mut vs = ke + sp + 1;
                while vs < bytes.len() && matches!(bytes[vs], b' ' | b'"' | b'\'') {
                    vs += 1;
                }
                let mut ve = vs;
                while ve < bytes.len() && is_value_byte(bytes[ve]) {
                    ve += 1;
                }
                if ve > vs {
                    spans.push((vs, ve));
                }
                from = ve.max(ke);
            } else {
                from = ke;
            }
        }
    }

    // Azure SAS query parameter (`?sig=<val>` or `&sig=<val>`).
    for pat in ["?sig=", "&sig="] {
        let mut from = 0;
        while let Some(pos) = lower[from..].find(pat) {
            let vs = from + pos + pat.len();
            let mut ve = vs;
            while ve < bytes.len() && is_value_byte(bytes[ve]) {
                ve += 1;
            }
            if ve > vs {
                spans.push((vs, ve));
            }
            from = ve.max(vs);
        }
    }

    // Bearer <token>.
    let mut from = 0;
    while let Some(pos) = lower[from..].find("bearer ") {
        let s = from + pos + 7;
        let mut e = s;
        while e < bytes.len() && !bytes[e].is_ascii_whitespace() {
            e += 1;
        }
        if e > s {
            spans.push((s, e));
        }
        from = e.max(s);
    }

    // GCP access tokens (ya29.) and API keys (AIza).
    for prefix in ["ya29.", "aiza"] {
        let mut from = 0;
        while let Some(pos) = lower[from..].find(prefix) {
            let s = from + pos;
            let mut e = s;
            while e < bytes.len()
                && (bytes[e].is_ascii_alphanumeric() || matches!(bytes[e], b'_' | b'-' | b'.'))
            {
                e += 1;
            }
            spans.push((s, e));
            from = e.max(s + 1);
        }
    }

    // AWS IAM / STS access key IDs: exact uppercase AKIA/ASIA + 16 [A-Z0-9] chars
    // with non-alphanumeric boundaries (never false-positives `asia-east1` or `Asia`).
    for prefix in [b"AKIA", b"ASIA"] {
        let mut i = 0;
        while i + 20 <= bytes.len() {
            if &bytes[i..i + 4] == prefix
                && (i == 0 || !bytes[i - 1].is_ascii_alphanumeric())
                && bytes[i + 4..i + 20].iter().copied().all(is_aws_key_char)
                && (i + 20 == bytes.len() || !bytes[i + 20].is_ascii_alphanumeric())
            {
                spans.push((i, i + 20));
                i += 20;
            } else {
                i += 1;
            }
        }
    }

    // PEM private key blocks.
    let mut from = 0;
    while let Some(pos) = lower[from..].find("-----begin") {
        let s = from + pos;
        if lower[s..].contains("private key-----")
            && let Some(ep) = lower[s..].find("-----end")
        {
            let end = lower[s + ep..]
                .find('\n')
                .map(|p| s + ep + p)
                .unwrap_or(text.len());
            spans.push((s, end));
            from = end.max(s + 1);
            continue;
        }
        from = s + 10;
    }

    // Merge overlapping spans and rebuild.
    spans.sort_unstable();
    let mut merged: Vec<(usize, usize)> = Vec::new();
    for (s, e) in spans {
        if let Some(last) = merged.last_mut()
            && s <= last.1
        {
            last.1 = last.1.max(e);
            continue;
        }
        merged.push((s, e));
    }
    let mut out = String::with_capacity(text.len());
    let mut cur = 0;
    for (s, e) in merged {
        out.push_str(&text[cur..s]);
        out.push_str(REDACTED);
        cur = e;
    }
    out.push_str(&text[cur..]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn masks_sensitive_keys_recursively_across_clouds() {
        let mut v = json!({
            "name": "db",
            "password": "hunter2",
            "settings": {"apiKey": "abc", "ipConfiguration": {"ipv4": "1.2.3.4"}},
            "nextPageToken": "keep-gcp",
            "NextToken": "keep-aws",
            "$skipToken": "keep-azure",
            "continuationToken": "keep-cont",
            "SessionToken": "sts-secret",
            "SecretAccessKey": "aws-secret",
            "accountKey": "azure-storage-key",
            "connectionString": "DefaultEndpointsProtocol=https;AccountKey=xyz",
            "nested": [{"client_secret": "s"}, {"ok": 1}]
        });
        redact_value(&mut v);
        assert_eq!(v["password"], json!(REDACTED));
        assert_eq!(v["settings"]["apiKey"], json!(REDACTED));
        assert_eq!(v["settings"]["ipConfiguration"]["ipv4"], json!("1.2.3.4"));
        assert_eq!(v["nextPageToken"], json!("keep-gcp"));
        assert_eq!(v["NextToken"], json!("keep-aws"));
        assert_eq!(v["$skipToken"], json!("keep-azure"));
        assert_eq!(v["continuationToken"], json!("keep-cont"));
        assert_eq!(v["SessionToken"], json!(REDACTED));
        assert_eq!(v["SecretAccessKey"], json!(REDACTED));
        assert_eq!(v["accountKey"], json!(REDACTED));
        assert_eq!(v["connectionString"], json!(REDACTED));
        assert_eq!(v["nested"][0]["client_secret"], json!(REDACTED));
        assert_eq!(v["nested"][1]["ok"], json!(1));
        assert_eq!(v["name"], json!("db"));
    }

    #[test]
    fn null_secret_left_null() {
        let mut v = json!({"password": null});
        redact_value(&mut v);
        assert!(v["password"].is_null());
    }

    #[test]
    fn key_normalization_and_pagination_exclusions() {
        assert!(is_sensitive_key("API-KEY"));
        assert!(is_sensitive_key("clientSecret"));
        assert!(is_sensitive_key("access_token"));
        assert!(is_sensitive_key("SessionToken"));
        assert!(is_sensitive_key("X-Subject-Token"));
        assert!(is_sensitive_key("primaryKey"));
        assert!(!is_sensitive_key("nextPageToken"));
        assert!(!is_sensitive_key("pageToken"));
        assert!(!is_sensitive_key("NextToken"));
        assert!(!is_sensitive_key("$skipToken"));
        assert!(!is_sensitive_key("ContinuationToken"));
        assert!(!is_sensitive_key("keyName"));
        assert!(!is_sensitive_key("kmsKeyId"));
        assert!(!is_sensitive_key("name"));
    }

    #[test]
    fn masks_assignments_in_text() {
        assert_eq!(
            redact_text("connect password=hunter2 host=1.2.3.4"),
            "connect password=[REDACTED] host=1.2.3.4"
        );
        assert_eq!(
            redact_text("api_key: abc123, user=bob"),
            "api_key: [REDACTED], user=bob"
        );
    }

    #[test]
    fn masks_gcp_aws_azure_and_hwc_tokens_without_false_positives() {
        assert_eq!(
            redact_text("auth header Bearer ya29.abc-DEF_123 tail"),
            "auth header Bearer [REDACTED] tail"
        );
        assert_eq!(
            redact_text("key AIzaSyA1234567890abcdefghijklmnopqrstuv end"),
            "key [REDACTED] end"
        );
        assert_eq!(
            redact_text("aws key AKIAIOSFODNN7EXAMPLE and sts ASIAIOSFODNN7EXAMPLE in asia-east1"),
            "aws key [REDACTED] and sts [REDACTED] in asia-east1"
        );
        assert_eq!(
            redact_text(
                "https://s3.amazonaws.com/b/k?X-Amz-Security-Token=tok123&X-Amz-Signature=deadbeef"
            ),
            "https://s3.amazonaws.com/b/k?X-Amz-Security-Token=[REDACTED]&X-Amz-Signature=[REDACTED]"
        );
        assert_eq!(
            redact_text("AccountName=dev;AccountKey=abcd1234==;EndpointSuffix=core.windows.net"),
            "AccountName=dev;AccountKey=[REDACTED];EndpointSuffix=core.windows.net"
        );
        assert_eq!(
            redact_text(
                "https://acct.blob.core.windows.net/c/b?sv=2022-11-02&sig=ab%2Bcd==&se=2026"
            ),
            "https://acct.blob.core.windows.net/c/b?sv=2022-11-02&sig=[REDACTED]&se=2026"
        );
        assert_eq!(
            redact_text("X-Subject-Token: hwc_jwt_value_123"),
            "X-Subject-Token: [REDACTED]"
        );
    }

    #[test]
    fn masks_pem_private_key() {
        let s =
            "before -----BEGIN RSA PRIVATE KEY-----\nMIIE\n-----END RSA PRIVATE KEY-----\nafter";
        let r = redact_text(s);
        assert!(r.starts_with("before "));
        assert!(r.ends_with("after"));
        assert!(r.contains(REDACTED));
        assert!(!r.contains("MIIE"));
    }

    #[test]
    fn pagination_tokens_not_masked_in_text() {
        assert_eq!(redact_text("nextPageToken=abc"), "nextPageToken=abc");
        assert_eq!(redact_text("NextToken=abc"), "NextToken=abc");
        assert_eq!(redact_text("$skipToken=abc"), "$skipToken=abc");
        assert_eq!(
            redact_text("continuationToken=abc"),
            "continuationToken=abc"
        );
    }

    #[test]
    fn clean_text_unchanged() {
        assert_eq!(
            redact_text("hello Asia asia-southeast1 123"),
            "hello Asia asia-southeast1 123"
        );
        assert_eq!(redact_text(""), "");
    }

    #[test]
    fn never_panics_on_arbitrary_text() {
        for s in [
            "密码password=x",
            "🔑 secret: ünicode",
            "-----BEGIN",
            "bearer ",
            "ya29.",
            "AKIAshort",
            "token=",
            "token unrelated=val",
            "a=b&password=c&d=e",
        ] {
            let _ = redact_text(s);
        }
    }
}
