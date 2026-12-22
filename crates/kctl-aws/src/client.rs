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
use crate::sigv4::{SigV4Input, amz_date_now, sign_v4, uri_encode};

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
}
