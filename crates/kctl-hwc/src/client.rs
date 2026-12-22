//! Huawei Cloud REST transport with SDK-HMAC-SHA256 / X-Auth-Token auth, regional endpoint
//! resolution, region -> iam_project_id caching, retries, and audit logging.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Instant;

use kctl_cloud::audit::{AuditLog, push_audit};
use kctl_cloud::http_pool::{HttpPoolOptions, build_http_client};
use kctl_cloud::retry::{AttemptError, RetrySchedule, retry_async};
use kctl_cloud::{CloudError, CloudProvider};
use reqwest::Method;
use serde::Serialize;
use serde::de::DeserializeOwned;
use tokio::sync::RwLock;

use crate::auth::{HwcAuthMode, HwcAuthProvider};
use crate::error::parse_hwc_error;
use crate::signer::{now_sdk_date, sign_request};

/// Async Huawei Cloud client.
#[derive(Clone)]
pub struct HwcClient {
    http: reqwest::Client,
    auth: HwcAuthProvider,
    endpoint_override: Option<String>,
    retry: RetrySchedule,
    audit: Option<AuditLog>,
    region_projects: Arc<RwLock<HashMap<String, String>>>,
}

impl HwcClient {
    /// Construct a live HWC client from environment variables.
    pub async fn from_env(audit: Option<AuditLog>) -> Result<Self, CloudError> {
        let http = build_http_client(CloudProvider::Hwc, &HttpPoolOptions::default()).await?;
        let auth = HwcAuthProvider::from_env(http.clone())?;
        Ok(Self {
            http,
            auth,
            endpoint_override: None,
            retry: RetrySchedule::default(),
            audit,
            region_projects: Arc::new(RwLock::new(HashMap::new())),
        })
    }

    /// Construct a client pointed at a custom mock/sovereign endpoint.
    pub fn with_endpoint(
        http: reqwest::Client,
        auth: HwcAuthProvider,
        endpoint: impl Into<String>,
        audit: Option<AuditLog>,
    ) -> Self {
        Self {
            http,
            auth,
            endpoint_override: Some(endpoint.into().trim_end_matches('/').to_string()),
            retry: RetrySchedule::fast_for_tests(2),
            audit,
            region_projects: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    /// Resolve base URL for a Huawei Cloud service (e.g. "ecs", "rds", "iam", "eps", "rms").
    pub fn service_base_url(&self, service: &str, region: Option<&str>) -> String {
        if let Some(ov) = &self.endpoint_override {
            return ov.clone();
        }
        match (service, region) {
            ("iam" | "eps" | "rms", None) => format!("https://{service}.myhuaweicloud.com"),
            (svc, Some(r)) if !r.is_empty() => format!("https://{svc}.{r}.myhuaweicloud.com"),
            (svc, _) => format!("https://{svc}.myhuaweicloud.com"),
        }
    }

    /// Cache a region -> IAM project_id mapping.
    pub async fn set_region_project(
        &self,
        region: impl Into<String>,
        project_id: impl Into<String>,
    ) {
        self.region_projects
            .write()
            .await
            .insert(region.into(), project_id.into());
    }

    /// Look up cached IAM project_id for a region.
    pub async fn project_id_for_region(&self, region: &str) -> Option<String> {
        self.region_projects.read().await.get(region).cloned()
    }

    /// Execute a signed or token-authenticated HWC JSON request.
    pub async fn request_json<B: Serialize, T: DeserializeOwned>(
        &self,
        method: Method,
        service: &str,
        region: Option<&str>,
        path: &str,
        query: &[(String, String)],
        body: Option<&B>,
    ) -> Result<T, CloudError> {
        let base = self.service_base_url(service, region);
        let payload_bytes = match body {
            Some(b) => serde_json::to_vec(b).map_err(|e| {
                CloudError::transport(CloudProvider::Hwc, format!("serialize HWC body: {e}"))
            })?,
            None => Vec::new(),
        };
        let payload_arc = Arc::new(payload_bytes);
        let query_arc = Arc::new(query.to_vec());

        let mut url = format!("{base}{path}");
        if !query.is_empty() {
            let qs = crate::signer::canonical_query(query);
            url.push('?');
            url.push_str(&qs);
        }

        let host = base
            .trim_start_matches("https://")
            .trim_start_matches("http://")
            .split('/')
            .next()
            .unwrap_or("")
            .to_string();

        let http = self.http.clone();
        let auth = self.auth.clone();
        let audit = self.audit.clone();
        let method_str = method.as_str().to_string();
        let path_owned = path.to_string();
        let region_owned = region.map(String::from);

        let text = retry_async(
            &self.retry,
            |_attempt| {
                let http = http.clone();
                let auth = auth.clone();
                let audit = audit.clone();
                let url = url.clone();
                let host = host.clone();
                let method = method.clone();
                let method_str = method_str.clone();
                let path_owned = path_owned.clone();
                let region_owned = region_owned.clone();
                let payload_arc = Arc::clone(&payload_arc);
                let query_arc = Arc::clone(&query_arc);

                async move {
                    let mut req = http.request(method, &url);
                    if !payload_arc.is_empty() {
                        req = req
                            .header("content-type", "application/json")
                            .body(payload_arc.as_ref().clone());
                    }

                    match auth.mode() {
                        HwcAuthMode::AkSk {
                            access_key,
                            secret_key,
                            security_token,
                        } => {
                            let sdk_date = now_sdk_date();
                            let mut hdrs = vec![("host".to_string(), host)];
                            if !payload_arc.is_empty() {
                                hdrs.push(("content-type".into(), "application/json".into()));
                            }
                            if let Some(st) = security_token {
                                hdrs.push(("x-security-token".into(), st.clone()));
                                req = req.header("x-security-token", st);
                            }
                            let signed = sign_request(
                                access_key,
                                secret_key,
                                &method_str,
                                &path_owned,
                                &query_arc,
                                &hdrs,
                                &payload_arc,
                                &sdk_date,
                            );
                            req = req
                                .header("X-Sdk-Date", signed.x_sdk_date)
                                .header("Authorization", signed.authorization);
                        }
                        HwcAuthMode::Token { .. } | HwcAuthMode::IamPassword { .. } => {
                            if let Some(tok) = auth
                                .iam_token(region_owned.as_deref(), false)
                                .await
                                .map_err(AttemptError::from)?
                            {
                                req = req.header("X-Auth-Token", tok);
                            }
                        }
                    }

                    let t0 = Instant::now();
                    let resp = req.send().await.map_err(|e| {
                        AttemptError::from(CloudError::transport(
                            CloudProvider::Hwc,
                            format!("HWC request failed: {e}"),
                        ))
                    })?;
                    let status = resp.status().as_u16();
                    let headers = resp.headers().clone();
                    let text = resp.text().await.map_err(|e| {
                        AttemptError::from(CloudError::transport(
                            CloudProvider::Hwc,
                            format!("read HWC body: {e}"),
                        ))
                    })?;

                    push_audit(
                        audit.as_ref(),
                        method_str,
                        url.clone(),
                        status,
                        t0.elapsed().as_millis() as u64,
                    );

                    if (200..300).contains(&status) {
                        Ok(text)
                    } else {
                        Err(parse_hwc_error(status, &headers, &text))
                    }
                }
            },
            || {
                let auth = self.auth.clone();
                let region_owned = region_owned.clone();
                async move {
                    let _ = auth.iam_token(region_owned.as_deref(), true).await?;
                    Ok(())
                }
            },
        )
        .await?;

        if text.trim().is_empty() {
            return serde_json::from_str("null").map_err(|e| {
                CloudError::transport(
                    CloudProvider::Hwc,
                    format!("decode empty HWC response: {e}"),
                )
            });
        }

        serde_json::from_str(&text)
            .map_err(|e| CloudError::transport(CloudProvider::Hwc, format!("decode HWC JSON: {e}")))
    }

    /// Convenience GET helper.
    pub async fn get_json<T: DeserializeOwned>(
        &self,
        service: &str,
        region: Option<&str>,
        path: &str,
        query: &[(String, String)],
    ) -> Result<T, CloudError> {
        self.request_json::<(), T>(Method::GET, service, region, path, query, None)
            .await
    }

    /// Convenience POST helper.
    pub async fn post_json<B: Serialize, T: DeserializeOwned>(
        &self,
        service: &str,
        region: Option<&str>,
        path: &str,
        body: &B,
    ) -> Result<T, CloudError> {
        self.request_json(Method::POST, service, region, path, &[], Some(body))
            .await
    }

    /// Convenience PUT helper.
    pub async fn put_json<B: Serialize, T: DeserializeOwned>(
        &self,
        service: &str,
        region: Option<&str>,
        path: &str,
        body: &B,
    ) -> Result<T, CloudError> {
        self.request_json(Method::PUT, service, region, path, &[], Some(body))
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kctl_cloud::audit::new_audit_log;
    use wiremock::matchers::{header_exists, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[tokio::test]
    async fn aksk_request_attaches_sdk_hmac_headers_and_records_audit() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v1/proj-1/cloudservers/detail"))
            .and(header_exists("X-Sdk-Date"))
            .and(header_exists("Authorization"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "servers": []
            })))
            .mount(&server)
            .await;

        let http = build_http_client(CloudProvider::Hwc, &HttpPoolOptions::default())
            .await
            .unwrap();
        let auth = HwcAuthProvider::new(
            http.clone(),
            HwcAuthMode::AkSk {
                access_key: "AK".into(),
                secret_key: "SK".into(),
                security_token: None,
            },
        );
        let audit = new_audit_log();
        let client = HwcClient::with_endpoint(http, auth, server.uri(), Some(audit.clone()));

        let v: serde_json::Value = client
            .get_json(
                "ecs",
                Some("ap-southeast-3"),
                "/v1/proj-1/cloudservers/detail",
                &[],
            )
            .await
            .unwrap();
        assert!(v["servers"].is_array());
        assert_eq!(audit.lock().unwrap().len(), 1);
    }
}
