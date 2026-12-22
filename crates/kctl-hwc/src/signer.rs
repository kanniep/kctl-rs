//! Huawei Cloud SDK-HMAC-SHA256 request signer (pure-Rust RFC 2104 HMAC-SHA256).

use std::collections::BTreeMap;

use sha2::{Digest, Sha256};

/// Algorithm identifier in Huawei Cloud Authorization header.
pub const ALGORITHM: &str = "SDK-HMAC-SHA256";

/// Signed headers returned by sign_request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedHwcHeaders {
    pub x_sdk_date: String,
    pub authorization: String,
    pub canonical_request: String,
}

/// Pure-Rust RFC 2104 HMAC-SHA256 (zero extra crate deps, #![forbid(unsafe_code)]).
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    const BLOCK_SIZE: usize = 64;
    let mut k_block = [0u8; BLOCK_SIZE];
    if key.len() > BLOCK_SIZE {
        let digest = Sha256::digest(key);
        k_block[..32].copy_from_slice(&digest);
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
    outer.finalize().into()
}

/// Lowercase hex encoding helper.
pub fn hex_lower(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

/// RFC 3986 percent-encoding for HWC canonical URI/query.
fn pct_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            use std::fmt::Write;
            let _ = write!(&mut out, "%{b:02X}");
        }
    }
    out
}

/// Canonicalize a URI path for HWC SDK-HMAC-SHA256 (ensuring trailing slash per HWC spec).
pub fn canonical_uri(path: &str) -> String {
    let trimmed = if path.is_empty() { "/" } else { path };
    let encoded: Vec<String> = trimmed.split('/').map(pct_encode).collect();
    let mut joined = encoded.join("/");
    if !joined.starts_with('/') {
        joined.insert(0, '/');
    }
    if !joined.ends_with('/') {
        joined.push('/');
    }
    joined
}

/// Canonicalize sorted query parameters k=v&...
pub fn canonical_query(params: &[(String, String)]) -> String {
    let mut pairs: Vec<(String, String)> = params
        .iter()
        .map(|(k, v)| (pct_encode(k), pct_encode(v)))
        .collect();
    pairs.sort();
    pairs
        .into_iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&")
}

/// Sign an HTTP request with Huawei Cloud SDK-HMAC-SHA256.
///
/// sdk_date must be formatted as YYYYMMDDTHHMMSSZ (UTC).
#[allow(clippy::too_many_arguments)]
pub fn sign_request(
    ak: &str,
    sk: &str,
    method: &str,
    path: &str,
    query: &[(String, String)],
    headers: &[(String, String)],
    payload: &[u8],
    sdk_date: &str,
) -> SignedHwcHeaders {
    let mut hdr_map: BTreeMap<String, String> = BTreeMap::new();
    for (k, v) in headers {
        hdr_map.insert(k.to_ascii_lowercase(), v.trim().to_string());
    }
    hdr_map.insert("x-sdk-date".into(), sdk_date.to_string());

    let mut canonical_headers = String::new();
    let mut signed_headers_vec = Vec::with_capacity(hdr_map.len());
    for (k, v) in &hdr_map {
        canonical_headers.push_str(k);
        canonical_headers.push(':');
        canonical_headers.push_str(v);
        canonical_headers.push('\n');
        signed_headers_vec.push(k.as_str());
    }
    let signed_headers = signed_headers_vec.join(";");

    let payload_hash = hex_lower(&Sha256::digest(payload));
    let canonical_request = format!(
        "{}\n{}\n{}\n{}\n{}\n{}",
        method.to_ascii_uppercase(),
        canonical_uri(path),
        canonical_query(query),
        canonical_headers,
        signed_headers,
        payload_hash
    );

    let canonical_hash = hex_lower(&Sha256::digest(canonical_request.as_bytes()));
    let string_to_sign = format!("{ALGORITHM}\n{sdk_date}\n{canonical_hash}");
    let signature = hex_lower(&hmac_sha256(sk.as_bytes(), string_to_sign.as_bytes()));

    let authorization =
        format!("{ALGORITHM} Access={ak}, SignedHeaders={signed_headers}, Signature={signature}");

    SignedHwcHeaders {
        x_sdk_date: sdk_date.to_string(),
        authorization,
        canonical_request,
    }
}

/// Format current UTC time as HWC X-Sdk-Date (YYYYMMDDTHHMMSSZ).
pub fn now_sdk_date() -> String {
    let ts = jiff::Timestamp::now();
    ts.strftime("%Y%m%dT%H%M%SZ").to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hmac_sha256_matches_rfc4231_case1() {
        let key = [0x0bu8; 20];
        let mac = hmac_sha256(&key, b"Hi There");
        assert_eq!(
            hex_lower(&mac),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
    }

    #[test]
    fn signs_hwc_request_deterministically() {
        let signed = sign_request(
            "TESTAK123",
            "TESTSK456",
            "GET",
            "/v1/proj-1/cloudservers/detail",
            &[("limit".into(), "50".into()), ("offset".into(), "1".into())],
            &[("host".into(), "ecs.ap-southeast-3.myhuaweicloud.com".into())],
            b"",
            "20260115T080000Z",
        );
        assert!(signed.authorization.starts_with(
            "SDK-HMAC-SHA256 Access=TESTAK123, SignedHeaders=host;x-sdk-date, Signature="
        ));
        assert!(
            signed
                .canonical_request
                .contains("/v1/proj-1/cloudservers/detail/")
        );
        assert!(signed.canonical_request.contains("limit=50&offset=1"));
        assert_eq!(signed.x_sdk_date, "20260115T080000Z");
    }
}
