//! AWS Signature Version 4 (SigV4) request signer.
//!
//! Pure-Rust implementation on top of `sha2::Sha256` (RFC 2104 HMAC-SHA256)
//! with zero external crypto-tree dependencies. Verified against the official
//! AWS SigV4 test suite vectors.

use sha2::{Digest, Sha256};

/// Compute lowercase hex SHA-256 digest of `data`.
pub fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    hex_encode(&digest)
}

/// Pure-Rust RFC 2104 HMAC-SHA256.
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    const BLOCK_SIZE: usize = 64;
    let mut k_block = [0u8; BLOCK_SIZE];
    if key.len() > BLOCK_SIZE {
        let hashed = Sha256::digest(key);
        k_block[..32].copy_from_slice(&hashed);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; BLOCK_SIZE];
    let mut opad = [0x5cu8; BLOCK_SIZE];
    for i in 0..BLOCK_SIZE {
        ipad[i] ^= k_block[i];
        opad[i] ^= k_block[i];
    }

    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(data);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    let outer_hash = outer.finalize();

    let mut out = [0u8; 32];
    out.copy_from_slice(&outer_hash);
    out
}

pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// AWS URI encoding per SigV4 spec (RFC 3986 unreserved: A-Z, a-z, 0-9, -, _, ., ~).
/// When `encode_slash` is false, `/` is preserved (for canonical URI paths).
pub fn uri_encode(input: &str, encode_slash: bool) -> String {
    let mut out = String::with_capacity(input.len());
    for &b in input.as_bytes() {
        let unreserved = b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~');
        if unreserved || (!encode_slash && b == b'/') {
            out.push(b as char);
        } else {
            out.push('%');
            const HEX: &[u8; 16] = b"0123456789ABCDEF";
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
    }
    out
}

/// Input parameters for signing one AWS HTTP request with SigV4.
#[derive(Debug, Clone)]
pub struct SigV4Input<'a> {
    pub method: &'a str,
    pub path: &'a str,
    pub query: &'a [(String, String)],
    /// Headers as (name, value). Must include `host`.
    pub headers: &'a [(String, String)],
    pub payload: &'a [u8],
    pub access_key_id: &'a str,
    pub secret_access_key: &'a str,
    pub session_token: Option<&'a str>,
    pub region: &'a str,
    pub service: &'a str,
    /// ISO 8601 basic UTC timestamp: `YYYYMMDDTHHMMSSZ`.
    pub amz_date: &'a str,
}

/// Signed headers to attach to the outbound HTTP request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SigV4Output {
    pub authorization: String,
    pub amz_date: String,
    pub content_sha256: String,
    pub session_token: Option<String>,
    pub signed_headers: String,
    pub signature: String,
}

/// Format current UTC time as AWS `X-Amz-Date` (`YYYYMMDDTHHMMSSZ`).
pub fn amz_date_now() -> String {
    let now = jiff::Timestamp::now();
    now.strftime("%Y%m%dT%H%M%SZ").to_string()
}

/// Sign an HTTP request with AWS Signature Version 4.
pub fn sign_v4(input: &SigV4Input<'_>) -> SigV4Output {
    let date_stamp = &input.amz_date[..8.min(input.amz_date.len())];
    let payload_hash = sha256_hex(input.payload);

    // Canonical URI: default "/" if empty; encode each segment except '/'.
    let canonical_uri = if input.path.is_empty() {
        "/".to_string()
    } else {
        uri_encode(input.path, false)
    };

    // Canonical query string: URI-encode keys and values, sort by (encoded_key, encoded_val).
    let mut encoded_query: Vec<(String, String)> = input
        .query
        .iter()
        .map(|(k, v)| (uri_encode(k, true), uri_encode(v, true)))
        .collect();
    encoded_query.sort();
    let canonical_query: String = encoded_query
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&");

    // Canonical headers: lowercase names, trimmed/collapsed values, sorted by name.
    let mut hdrs: Vec<(String, String)> = input
        .headers
        .iter()
        .map(|(k, v)| (k.trim().to_ascii_lowercase(), collapse_ws(v)))
        .collect();

    if !hdrs.iter().any(|(k, _)| k == "x-amz-date") {
        hdrs.push(("x-amz-date".to_string(), input.amz_date.to_string()));
    }
    if let Some(tok) = input.session_token
        && !tok.is_empty()
        && !hdrs.iter().any(|(k, _)| k == "x-amz-security-token")
    {
        hdrs.push(("x-amz-security-token".to_string(), tok.trim().to_string()));
    }
    hdrs.sort_by(|a, b| a.0.cmp(&b.0));

    // Merge duplicate header names with commas per SigV4 spec.
    let mut merged: Vec<(String, String)> = Vec::with_capacity(hdrs.len());
    for (k, v) in hdrs {
        if let Some(last) = merged.last_mut()
            && last.0 == k
        {
            last.1.push(',');
            last.1.push_str(&v);
        } else {
            merged.push((k, v));
        }
    }

    let mut canonical_headers = String::new();
    let mut signed_header_names = Vec::with_capacity(merged.len());
    for (k, v) in &merged {
        canonical_headers.push_str(k);
        canonical_headers.push(':');
        canonical_headers.push_str(v);
        canonical_headers.push('\n');
        signed_header_names.push(k.as_str());
    }
    let signed_headers = signed_header_names.join(";");

    let canonical_request = format!(
        "{}\n{}\n{}\n{}\n{}\n{}",
        input.method.to_ascii_uppercase(),
        canonical_uri,
        canonical_query,
        canonical_headers,
        signed_headers,
        payload_hash,
    );

    let credential_scope = format!(
        "{date_stamp}/{}/{}/aws4_request",
        input.region, input.service
    );
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{}\n{}\n{}",
        input.amz_date,
        credential_scope,
        sha256_hex(canonical_request.as_bytes()),
    );

    let k_secret = format!("AWS4{}", input.secret_access_key);
    let k_date = hmac_sha256(k_secret.as_bytes(), date_stamp.as_bytes());
    let k_region = hmac_sha256(&k_date, input.region.as_bytes());
    let k_service = hmac_sha256(&k_region, input.service.as_bytes());
    let k_signing = hmac_sha256(&k_service, b"aws4_request");
    let signature = hex_encode(&hmac_sha256(&k_signing, string_to_sign.as_bytes()));

    let authorization = format!(
        "AWS4-HMAC-SHA256 Credential={}/{credential_scope}, SignedHeaders={signed_headers}, Signature={signature}",
        input.access_key_id,
    );

    SigV4Output {
        authorization,
        amz_date: input.amz_date.to_string(),
        content_sha256: payload_hash,
        session_token: input.session_token.map(ToString::to_string),
        signed_headers,
        signature,
    }
}

fn collapse_ws(v: &str) -> String {
    let mut out = String::with_capacity(v.len());
    let mut prev_space = false;
    for ch in v.trim().chars() {
        if ch == ' ' || ch == '\t' {
            if !prev_space {
                out.push(' ');
                prev_space = true;
            }
        } else {
            out.push(ch);
            prev_space = false;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc4231_hmac_sha256_test_vector() {
        // RFC 4231 Test Case 2: Key = "Jefe", Data = "what do ya want for nothing?"
        let mac = hmac_sha256(b"Jefe", b"what do ya want for nothing?");
        assert_eq!(
            hex_encode(&mac),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    #[test]
    fn aws_sigv4_official_get_vanilla_vector() {
        // Official AWS SigV4 test suite: get-vanilla
        let out = sign_v4(&SigV4Input {
            method: "GET",
            path: "/",
            query: &[],
            headers: &[("Host".into(), "example.amazonaws.com".into())],
            payload: b"",
            access_key_id: "AKIDEXAMPLE",
            secret_access_key: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
            session_token: None,
            region: "us-east-1",
            service: "service",
            amz_date: "20150830T123600Z",
        });
        assert_eq!(
            out.signature,
            "5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31"
        );
        assert_eq!(
            out.authorization,
            "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, SignedHeaders=host;x-amz-date, Signature=5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31"
        );
    }

    #[test]
    fn aws_sigv4_official_iam_list_users_vector() {
        // Official AWS SigV4 documentation example (IAM ListUsers GET)
        let out = sign_v4(&SigV4Input {
            method: "GET",
            path: "/",
            query: &[
                ("Version".into(), "2010-05-08".into()),
                ("Action".into(), "ListUsers".into()),
            ],
            headers: &[
                ("Host".into(), "iam.amazonaws.com".into()),
                (
                    "Content-Type".into(),
                    "application/x-www-form-urlencoded; charset=utf-8".into(),
                ),
            ],
            payload: b"",
            access_key_id: "AKIDEXAMPLE",
            secret_access_key: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
            session_token: None,
            region: "us-east-1",
            service: "iam",
            amz_date: "20150830T123600Z",
        });
        assert_eq!(
            out.signature,
            "5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7"
        );
    }

    #[test]
    fn aws_sigv4_includes_session_token_in_signed_headers() {
        let out = sign_v4(&SigV4Input {
            method: "POST",
            path: "/Search",
            query: &[],
            headers: &[
                (
                    "Host".into(),
                    "resource-explorer-2.us-east-1.amazonaws.com".into(),
                ),
                ("Content-Type".into(), "application/json".into()),
            ],
            payload: br#"{"QueryString":"service:ec2"}"#,
            access_key_id: "AKIDEXAMPLE",
            secret_access_key: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
            session_token: Some("tok-session-123"),
            region: "us-east-1",
            service: "resource-explorer-2",
            amz_date: "20260101T000000Z",
        });
        assert!(out.signed_headers.contains("x-amz-security-token"));
        assert_eq!(out.session_token.as_deref(), Some("tok-session-123"));
        assert_eq!(out.signature.len(), 64);
    }
}
