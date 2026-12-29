//! Hand-rolled AWS multi-protocol HTTP client (`awsJson1_1`, `restJson1`,
//! `awsQuery`/`ec2Query`) with SigV4 signing, retry/backoff, and shared [AuditLog].

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Instant;

use kctl_cloud::audit::{AuditLog, push_audit};
use kctl_cloud::http_pool::{HttpPoolOptions, build_http_client};
use kctl_cloud::retry::{AttemptError, RetrySchedule, parse_retry_after, retry_async};
use kctl_cloud::{CloudError, CloudProvider};
use reqwest::Method;
use serde_json::Value;

use crate::auth::{AwsAuthConfig, AwsCredentialProvider, SharedAwsAuth, extract_host};
use crate::error::parse_aws_error;
use crate::sigv4::{
    SigV4Input, SigV4Output, amz_date_now, hex_encode, hmac_sha256, sha256_hex, sign_v4, uri_encode,
};

/// Multi-protocol AWS REST/RPC client.
pub struct AwsClient {
    http: reqwest::Client,
    auth: SharedAwsAuth,
    retry: RetrySchedule,
    audit: Option<AuditLog>,
    /// Optional per-service endpoint overrides (for wiremock tests or custom endpoints).
    endpoint_overrides: HashMap<String, String>,
}

impl AwsClient {
    /// Build a pooled AWS client using the shared `kctl-cloud` TLS/HTTP2 pool.
    pub async fn new(auth_cfg: AwsAuthConfig) -> Result<Self, CloudError> {
        let http = build_http_client(CloudProvider::Aws, &HttpPoolOptions::default()).await?;
        let auth = Arc::new(AwsCredentialProvider::new(http.clone(), auth_cfg));
        Ok(Self {
            http,
            auth,
            retry: RetrySchedule::default(),
            audit: None,
            endpoint_overrides: HashMap::new(),
        })
    }

    /// Construct from pre-built HTTP client + auth provider (ideal for tests).
    pub fn from_parts(http: reqwest::Client, auth: SharedAwsAuth) -> Self {
        Self {
            http,
            auth,
            retry: RetrySchedule::default(),
            audit: None,
            endpoint_overrides: HashMap::new(),
        }
    }

    pub fn with_audit(mut self, audit: AuditLog) -> Self {
        self.audit = Some(audit);
        self
    }

    pub fn with_retry_schedule(mut self, retry: RetrySchedule) -> Self {
        self.retry = retry;
        self
    }

    /// Override the endpoint URL for a service (e.g. `"organizations"`, `"ec2"`, `"rds"`,
    /// `"resource-explorer-2"`, `"tagging"`).
    pub fn with_endpoint_override(
        mut self,
        service: impl Into<String>,
        base_url: impl Into<String>,
    ) -> Self {
        self.endpoint_overrides
            .insert(service.into(), base_url.into());
        self
    }

    pub fn auth(&self) -> &SharedAwsAuth {
        &self.auth
    }

    fn endpoint_for(&self, service: &str, region: &str) -> String {
        if let Some(ov) = self.endpoint_overrides.get(service) {
            return ov.trim_end_matches('/').to_string();
        }
        match service {
            "organizations" => "https://organizations.us-east-1.amazonaws.com".to_string(),
            "sts" => "https://sts.amazonaws.com".to_string(),
            _ => format!("https://{service}.{region}.amazonaws.com"),
        }
    }

    /// Send an `awsJson1_1` RPC request (`POST /` + `X-Amz-Target`).
    pub async fn aws_json(
        &self,
        service: &str,
        region: &str,
        target: &str,
        body: &Value,
        account_id: Option<&str>,
    ) -> Result<Value, CloudError> {
        let payload = serde_json::to_vec(body).map_err(|e| {
            CloudError::transport(CloudProvider::Aws, format!("serialize JSON body: {e}"))
        })?;
        let extra_headers = vec![
            (
                "content-type".to_string(),
                "application/x-amz-json-1.1".to_string(),
            ),
            ("x-amz-target".to_string(), target.to_string()),
        ];
        let text = self
            .send_signed(
                service,
                region,
                Method::POST,
                "/",
                &[],
                &extra_headers,
                &payload,
                account_id,
            )
            .await?;
        if text.trim().is_empty() {
            return Ok(Value::Object(Default::default()));
        }
        serde_json::from_str(&text).map_err(|e| {
            CloudError::transport(
                CloudProvider::Aws,
                format!("invalid JSON from {service} ({target}): {e}"),
            )
        })
    }

    /// Send a `restJson1` request (e.g. Resource Explorer 2 `POST /Search`).
    #[allow(clippy::too_many_arguments)]
    pub async fn rest_json(
        &self,
        service: &str,
        region: &str,
        method: Method,
        path: &str,
        query: &[(String, String)],
        body: Option<&Value>,
        account_id: Option<&str>,
    ) -> Result<Value, CloudError> {
        let payload = match body {
            Some(v) => serde_json::to_vec(v).map_err(|e| {
                CloudError::transport(CloudProvider::Aws, format!("serialize JSON body: {e}"))
            })?,
            None => Vec::new(),
        };
        let extra_headers = if body.is_some() {
            vec![("content-type".to_string(), "application/json".to_string())]
        } else {
            vec![]
        };
        let text = self
            .send_signed(
                service,
                region,
                method,
                path,
                query,
                &extra_headers,
                &payload,
                account_id,
            )
            .await?;
        if text.trim().is_empty() {
            return Ok(Value::Object(Default::default()));
        }
        serde_json::from_str(&text).map_err(|e| {
            CloudError::transport(
                CloudProvider::Aws,
                format!("invalid JSON from {service} {path}: {e}"),
            )
        })
    }

    /// Send an `awsQuery` / `ec2Query` form-POST request returning raw XML.
    pub async fn query_xml(
        &self,
        service: &str,
        region: &str,
        params: &[(String, String)],
        account_id: Option<&str>,
    ) -> Result<String, CloudError> {
        let body: String = params
            .iter()
            .map(|(k, v)| format!("{}={}", uri_encode(k, true), uri_encode(v, true)))
            .collect::<Vec<_>>()
            .join("&");
        let extra_headers = vec![(
            "content-type".to_string(),
            "application/x-www-form-urlencoded; charset=utf-8".to_string(),
        )];
        self.send_signed(
            service,
            region,
            Method::POST,
            "/",
            &[],
            &extra_headers,
            body.as_bytes(),
            account_id,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn send_signed(
        &self,
        service: &str,
        region: &str,
        method: Method,
        path: &str,
        query: &[(String, String)],
        extra_headers: &[(String, String)],
        payload: &[u8],
        account_id: Option<&str>,
    ) -> Result<String, CloudError> {
        let base_url = self.endpoint_for(service, region);
        let host = extract_host(&base_url);
        let url = format!("{base_url}{path}");
        let signing_region = if service == "organizations" || service == "sts" {
            "us-east-1"
        } else {
            region
        };

        retry_async(
            &self.retry,
            |_| async {
                let creds = self
                    .auth
                    .credentials_for_account(account_id, false)
                    .await
                    .map_err(AttemptError::from)?;
                let amz_date = amz_date_now();
                let mut sign_headers = vec![("host".to_string(), host.clone())];
                sign_headers.extend(extra_headers.iter().cloned());

                let signed = sign_v4(&SigV4Input {
                    method: method.as_str(),
                    path,
                    query,
                    headers: &sign_headers,
                    payload,
                    access_key_id: &creds.access_key_id,
                    secret_access_key: &creds.secret_access_key,
                    session_token: creds.session_token.as_deref(),
                    region: signing_region,
                    service,
                    amz_date: &amz_date,
                });

                let mut req = self.http.request(method.clone(), &url);
                if !query.is_empty() {
                    req = req.query(query);
                }
                for (k, v) in extra_headers {
                    req = req.header(k.as_str(), v.as_str());
                }
                req = req
                    .header("x-amz-date", &signed.amz_date)
                    .header("authorization", &signed.authorization);
                if let Some(tok) = &signed.session_token {
                    req = req.header("x-amz-security-token", tok);
                }
                if !payload.is_empty() {
                    req = req.body(payload.to_vec());
                }

                let start = Instant::now();
                let resp = req.send().await.map_err(|e| {
                    AttemptError::from(CloudError::transport(
                        CloudProvider::Aws,
                        format!("AWS {service} request failed: {e}"),
                    ))
                })?;
                let status = resp.status().as_u16();
                let retry_after = parse_retry_after(
                    resp.headers()
                        .get("retry-after")
                        .and_then(|v| v.to_str().ok()),
                );
                let err_type = resp
                    .headers()
                    .get("x-amzn-errortype")
                    .and_then(|v| v.to_str().ok())
                    .map(ToString::to_string);
                let text = resp.text().await.map_err(|e| {
                    AttemptError::from(CloudError::transport(
                        CloudProvider::Aws,
                        format!("AWS {service} response read failed: {e}"),
                    ))
                })?;

                push_audit(
                    self.audit.as_ref(),
                    method.as_str(),
                    &url,
                    status,
                    start.elapsed().as_millis() as u64,
                );

                if status >= 400 {
                    let err = parse_aws_error(status, &text, err_type.as_deref());
                    return Err(AttemptError::new(err, retry_after));
                }
                Ok(text)
            },
            || async {
                self.auth.invalidate(account_id).await;
                Ok(())
            },
        )
        .await
    }

    /// Resolve S3 `(base_url, raw_path)` for a request.
    ///
    /// Always uses path-style URLs (`/{bucket}` / `/{bucket}/{key}`) when an
    /// `"s3"` endpoint override is configured (wiremock tests, MinIO, S3-compatible).
    fn s3_target(&self, region: &str, bucket: Option<&str>, key: Option<&str>) -> (String, String) {
        let key_clean = key
            .map(|k| k.trim_start_matches('/'))
            .filter(|k| !k.is_empty());
        if let Some(ov) = self.endpoint_overrides.get("s3") {
            let base = ov.trim_end_matches('/').to_string();
            let raw_path = match (bucket, key_clean) {
                (None, _) => "/".to_string(),
                (Some(b), None) => format!("/{b}"),
                (Some(b), Some(k)) => format!("/{b}/{k}"),
            };
            return (base, raw_path);
        }
        match bucket {
            None => (
                format!("https://s3.{region}.amazonaws.com"),
                "/".to_string(),
            ),
            Some(b) if !b.contains('.') => {
                let base = format!("https://{b}.s3.{region}.amazonaws.com");
                let raw_path = match key_clean {
                    Some(k) => format!("/{k}"),
                    None => "/".to_string(),
                };
                (base, raw_path)
            }
            Some(b) => {
                let base = format!("https://s3.{region}.amazonaws.com");
                let raw_path = match key_clean {
                    Some(k) => format!("/{b}/{k}"),
                    None => format!("/{b}"),
                };
                (base, raw_path)
            }
        }
    }

    /// Send a buffered S3 REST/XML request signed with `x-amz-content-sha256`.
    #[allow(clippy::too_many_arguments)]
    pub async fn s3_request_xml(
        &self,
        region: &str,
        method: Method,
        bucket: Option<&str>,
        key: Option<&str>,
        query: &[(String, String)],
        body: &[u8],
        content_type: Option<&str>,
        account_id: Option<&str>,
    ) -> Result<String, CloudError> {
        let (base_url, raw_path) = self.s3_target(region, bucket, key);
        let host = extract_host(&base_url);
        let canonical_uri = if raw_path.is_empty() {
            "/".to_string()
        } else {
            uri_encode(&raw_path, false)
        };
        let canonical_query = build_canonical_query(query);
        let url = if canonical_query.is_empty() {
            format!("{base_url}{canonical_uri}")
        } else {
            format!("{base_url}{canonical_uri}?{canonical_query}")
        };
        let payload_hash = sha256_hex(body);

        retry_async(
            &self.retry,
            |_| async {
                let creds = self
                    .auth
                    .credentials_for_account(account_id, false)
                    .await
                    .map_err(AttemptError::from)?;
                let amz_date = amz_date_now();
                let mut sign_headers = vec![("host".to_string(), host.clone())];
                if let Some(ct) = content_type {
                    sign_headers.push(("content-type".to_string(), ct.to_string()));
                }
                let signed = sign_s3_v4(
                    method.as_str(),
                    &canonical_uri,
                    &canonical_query,
                    &sign_headers,
                    &payload_hash,
                    &creds.access_key_id,
                    &creds.secret_access_key,
                    creds.session_token.as_deref(),
                    region,
                    &amz_date,
                );

                let mut req = self
                    .http
                    .request(method.clone(), &url)
                    .header("x-amz-date", &signed.amz_date)
                    .header("x-amz-content-sha256", &signed.content_sha256)
                    .header("authorization", &signed.authorization);
                if let Some(ct) = content_type {
                    req = req.header("content-type", ct);
                }
                if let Some(tok) = &signed.session_token {
                    req = req.header("x-amz-security-token", tok);
                }
                if !body.is_empty() {
                    req = req.body(body.to_vec());
                }

                let start = Instant::now();
                let resp = req.send().await.map_err(|e| {
                    AttemptError::from(CloudError::transport(
                        CloudProvider::Aws,
                        format!("AWS s3 request failed: {e}"),
                    ))
                })?;
                let status = resp.status().as_u16();
                let retry_after = parse_retry_after(
                    resp.headers()
                        .get("retry-after")
                        .and_then(|v| v.to_str().ok()),
                );
                let err_type = resp
                    .headers()
                    .get("x-amzn-errortype")
                    .and_then(|v| v.to_str().ok())
                    .map(ToString::to_string);
                let text = resp.text().await.map_err(|e| {
                    AttemptError::from(CloudError::transport(
                        CloudProvider::Aws,
                        format!("AWS s3 response read failed: {e}"),
                    ))
                })?;

                push_audit(
                    self.audit.as_ref(),
                    method.as_str(),
                    &url,
                    status,
                    start.elapsed().as_millis() as u64,
                );

                if status >= 400 {
                    let err = parse_aws_error(status, &text, err_type.as_deref());
                    return Err(AttemptError::new(err, retry_after));
                }
                Ok(text)
            },
            || async {
                self.auth.invalidate(account_id).await;
                Ok(())
            },
        )
        .await
    }

    /// Send an S3 streaming/ranged GET request returning the live [`reqwest::Response`].
    #[allow(clippy::too_many_arguments)]
    pub async fn s3_request_stream(
        &self,
        region: &str,
        method: Method,
        bucket: &str,
        key: &str,
        query: &[(String, String)],
        extra_headers: &[(String, String)],
        accept_statuses: &[u16],
        account_id: Option<&str>,
    ) -> Result<reqwest::Response, CloudError> {
        let (base_url, raw_path) = self.s3_target(region, Some(bucket), Some(key));
        let host = extract_host(&base_url);
        let canonical_uri = uri_encode(&raw_path, false);
        let canonical_query = build_canonical_query(query);
        let url = if canonical_query.is_empty() {
            format!("{base_url}{canonical_uri}")
        } else {
            format!("{base_url}{canonical_uri}?{canonical_query}")
        };
        let payload_hash = sha256_hex(b"");

        retry_async(
            &self.retry,
            |_| async {
                let creds = self
                    .auth
                    .credentials_for_account(account_id, false)
                    .await
                    .map_err(AttemptError::from)?;
                let amz_date = amz_date_now();
                let mut sign_headers = vec![("host".to_string(), host.clone())];
                sign_headers.extend(extra_headers.iter().cloned());
                let signed = sign_s3_v4(
                    method.as_str(),
                    &canonical_uri,
                    &canonical_query,
                    &sign_headers,
                    &payload_hash,
                    &creds.access_key_id,
                    &creds.secret_access_key,
                    creds.session_token.as_deref(),
                    region,
                    &amz_date,
                );

                let mut req = self
                    .http
                    .request(method.clone(), &url)
                    .header("x-amz-date", &signed.amz_date)
                    .header("x-amz-content-sha256", &signed.content_sha256)
                    .header("authorization", &signed.authorization);
                for (k, v) in extra_headers {
                    req = req.header(k.as_str(), v.as_str());
                }
                if let Some(tok) = &signed.session_token {
                    req = req.header("x-amz-security-token", tok);
                }

                let start = Instant::now();
                let resp = req.send().await.map_err(|e| {
                    AttemptError::from(CloudError::transport(
                        CloudProvider::Aws,
                        format!("AWS s3 stream request failed: {e}"),
                    ))
                })?;
                let status = resp.status().as_u16();
                push_audit(
                    self.audit.as_ref(),
                    method.as_str(),
                    &url,
                    status,
                    start.elapsed().as_millis() as u64,
                );
                if (200..300).contains(&status) || accept_statuses.contains(&status) {
                    return Ok(resp);
                }
                let retry_after = parse_retry_after(
                    resp.headers()
                        .get("retry-after")
                        .and_then(|v| v.to_str().ok()),
                );
                let err_type = resp
                    .headers()
                    .get("x-amzn-errortype")
                    .and_then(|v| v.to_str().ok())
                    .map(ToString::to_string);
                let text = resp.text().await.unwrap_or_default();
                let err = parse_aws_error(status, &text, err_type.as_deref());
                Err(AttemptError::new(err, retry_after))
            },
            || async {
                self.auth.invalidate(account_id).await;
                Ok(())
            },
        )
        .await
    }

    /// Streaming S3 object PUT from a local file using `x-amz-content-sha256: UNSIGNED-PAYLOAD`.
    /// Never buffers the file in RAM; returns the response `ETag` header if present.
    #[allow(clippy::too_many_arguments)]
    pub async fn s3_upload_file(
        &self,
        region: &str,
        bucket: &str,
        key: &str,
        src: &std::path::Path,
        content_type: &str,
        account_id: Option<&str>,
    ) -> Result<Option<String>, CloudError> {
        let meta = tokio::fs::metadata(src).await.map_err(|e| {
            CloudError::transport(
                CloudProvider::Aws,
                format!("cannot stat {}: {e}", src.display()),
            )
        })?;
        let content_len = meta.len();
        let (base_url, raw_path) = self.s3_target(region, Some(bucket), Some(key));
        let host = extract_host(&base_url);
        let canonical_uri = uri_encode(&raw_path, false);
        let url = format!("{base_url}{canonical_uri}");

        retry_async(
            &self.retry,
            |_| async {
                let creds = self
                    .auth
                    .credentials_for_account(account_id, false)
                    .await
                    .map_err(AttemptError::from)?;
                let file = tokio::fs::File::open(src).await.map_err(|e| {
                    AttemptError::from(CloudError::transport(
                        CloudProvider::Aws,
                        format!("cannot open {}: {e}", src.display()),
                    ))
                })?;
                let amz_date = amz_date_now();
                let sign_headers = vec![
                    ("host".to_string(), host.clone()),
                    ("content-type".to_string(), content_type.to_string()),
                ];
                let signed = sign_s3_v4(
                    "PUT",
                    &canonical_uri,
                    "",
                    &sign_headers,
                    "UNSIGNED-PAYLOAD",
                    &creds.access_key_id,
                    &creds.secret_access_key,
                    creds.session_token.as_deref(),
                    region,
                    &amz_date,
                );

                let mut req = self
                    .http
                    .request(Method::PUT, &url)
                    .header("content-type", content_type)
                    .header("content-length", content_len)
                    .header("x-amz-date", &signed.amz_date)
                    .header("x-amz-content-sha256", &signed.content_sha256)
                    .header("authorization", &signed.authorization)
                    .body(s3_file_body_stream(file));
                if let Some(tok) = &signed.session_token {
                    req = req.header("x-amz-security-token", tok);
                }

                let start = Instant::now();
                let resp = req.send().await.map_err(|e| {
                    AttemptError::from(CloudError::transport(
                        CloudProvider::Aws,
                        format!("AWS s3 upload failed: {e}"),
                    ))
                })?;
                let status = resp.status().as_u16();
                let etag = resp
                    .headers()
                    .get(reqwest::header::ETAG)
                    .and_then(|v| v.to_str().ok())
                    .map(|s| s.trim_matches('"').to_string());
                let retry_after = parse_retry_after(
                    resp.headers()
                        .get("retry-after")
                        .and_then(|v| v.to_str().ok()),
                );
                let err_type = resp
                    .headers()
                    .get("x-amzn-errortype")
                    .and_then(|v| v.to_str().ok())
                    .map(ToString::to_string);
                let text = resp.text().await.unwrap_or_default();

                push_audit(
                    self.audit.as_ref(),
                    "PUT",
                    &url,
                    status,
                    start.elapsed().as_millis() as u64,
                );

                if status >= 400 {
                    let err = parse_aws_error(status, &text, err_type.as_deref());
                    return Err(AttemptError::new(err, retry_after));
                }
                Ok(etag)
            },
            || async {
                self.auth.invalidate(account_id).await;
                Ok(())
            },
        )
        .await
    }
}

fn build_canonical_query(query: &[(String, String)]) -> String {
    let mut encoded: Vec<(String, String)> = query
        .iter()
        .map(|(k, v)| (uri_encode(k, true), uri_encode(v, true)))
        .collect();
    encoded.sort();
    encoded
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&")
}

/// Sign an AWS S3 request with SigV4, always including `x-amz-content-sha256`
/// (exact lowercase hex SHA-256 for buffered payloads or `"UNSIGNED-PAYLOAD"` for streams).
#[allow(clippy::too_many_arguments)]
pub fn sign_s3_v4(
    method: &str,
    canonical_uri: &str,
    canonical_query: &str,
    headers: &[(String, String)],
    payload_hash: &str,
    access_key_id: &str,
    secret_access_key: &str,
    session_token: Option<&str>,
    region: &str,
    amz_date: &str,
) -> SigV4Output {
    let date_stamp = &amz_date[..8.min(amz_date.len())];
    let uri = if canonical_uri.is_empty() {
        "/"
    } else {
        canonical_uri
    };

    let mut hdrs: Vec<(String, String)> = headers
        .iter()
        .map(|(k, v)| (k.trim().to_ascii_lowercase(), collapse_s3_ws(v)))
        .collect();
    if !hdrs.iter().any(|(k, _)| k == "x-amz-date") {
        hdrs.push(("x-amz-date".to_string(), amz_date.to_string()));
    }
    if !hdrs.iter().any(|(k, _)| k == "x-amz-content-sha256") {
        hdrs.push(("x-amz-content-sha256".to_string(), payload_hash.to_string()));
    }
    if let Some(tok) = session_token
        && !tok.is_empty()
        && !hdrs.iter().any(|(k, _)| k == "x-amz-security-token")
    {
        hdrs.push(("x-amz-security-token".to_string(), tok.trim().to_string()));
    }
    hdrs.sort_by(|a, b| a.0.cmp(&b.0));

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
    let mut signed_names = Vec::with_capacity(merged.len());
    for (k, v) in &merged {
        canonical_headers.push_str(k);
        canonical_headers.push(':');
        canonical_headers.push_str(v);
        canonical_headers.push('\n');
        signed_names.push(k.as_str());
    }
    let signed_headers = signed_names.join(";");

    let canonical_request = format!(
        "{}\n{uri}\n{canonical_query}\n{canonical_headers}\n{signed_headers}\n{payload_hash}",
        method.to_ascii_uppercase(),
    );
    let credential_scope = format!("{date_stamp}/{region}/s3/aws4_request");
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{credential_scope}\n{}",
        sha256_hex(canonical_request.as_bytes()),
    );

    let k_secret = format!("AWS4{secret_access_key}");
    let k_date = hmac_sha256(k_secret.as_bytes(), date_stamp.as_bytes());
    let k_region = hmac_sha256(&k_date, region.as_bytes());
    let k_service = hmac_sha256(&k_region, b"s3");
    let k_signing = hmac_sha256(&k_service, b"aws4_request");
    let signature = hex_encode(&hmac_sha256(&k_signing, string_to_sign.as_bytes()));

    let authorization = format!(
        "AWS4-HMAC-SHA256 Credential={access_key_id}/{credential_scope}, SignedHeaders={signed_headers}, Signature={signature}",
    );

    SigV4Output {
        authorization,
        amz_date: amz_date.to_string(),
        content_sha256: payload_hash.to_string(),
        session_token: session_token.map(ToString::to_string),
        signed_headers,
        signature,
    }
}

fn collapse_s3_ws(v: &str) -> String {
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

fn s3_file_body_stream(file: tokio::fs::File) -> reqwest::Body {
    const CHUNK_SIZE: usize = 64 * 1024;
    let stream = futures::stream::try_unfold(file, |mut f| async move {
        let mut buf = vec![0u8; CHUNK_SIZE];
        let n = tokio::io::AsyncReadExt::read(&mut f, &mut buf).await?;
        if n == 0 {
            Ok::<_, std::io::Error>(None)
        } else {
            buf.truncate(n);
            Ok(Some((buf, f)))
        }
    });
    reqwest::Body::wrap_stream(stream)
}
