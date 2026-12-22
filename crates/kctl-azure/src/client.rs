//! Azure Resource Manager (ARM) JSON REST transport with pagination, retries, and audit logging.

use std::sync::Arc;
use std::time::Instant;

use kctl_cloud::audit::{AuditLog, push_audit};
use kctl_cloud::http_pool::{HttpPoolOptions, build_http_client};
use kctl_cloud::retry::{AttemptError, RetrySchedule, retry_async};
use kctl_cloud::{CloudError, CloudProvider};
use reqwest::Method;
use reqwest::header::HeaderMap;
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::auth::AzureTokenProvider;
use crate::error::parse_azure_error;

/// Default ARM base URL.
pub const ARM_BASE_URL: &str = "https://management.azure.com";

/// Raw HTTP response preserving status and headers (needed for 202 LRO polling).
#[derive(Debug, Clone)]
pub struct ArmRawResponse {
    pub status: u16,
    pub headers: HeaderMap,
    pub body: String,
}

/// Async Azure Resource Manager client.
#[derive(Clone)]
pub struct AzureClient {
    http: reqwest::Client,
    auth: AzureTokenProvider,
    base_url: String,
    retry: RetrySchedule,
    audit: Option<AuditLog>,
}

impl AzureClient {
    /// Create a live ARM client using default environment / CLI auth.
    pub async fn new(
        tenant_id: Option<String>,
        audit: Option<AuditLog>,
    ) -> Result<Self, CloudError> {
        let http = build_http_client(CloudProvider::Azure, &HttpPoolOptions::default()).await?;
        let auth = AzureTokenProvider::from_env(http.clone(), tenant_id);
        Ok(Self {
            http,
            auth,
            base_url: ARM_BASE_URL.to_string(),
            retry: RetrySchedule::default(),
            audit,
        })
    }

    /// Create an ARM client pointed at a custom endpoint (for tests / sovereign clouds).
    pub fn with_endpoint(
        http: reqwest::Client,
        auth: AzureTokenProvider,
        base_url: impl Into<String>,
        audit: Option<AuditLog>,
    ) -> Self {
        Self {
            http,
            auth,
            base_url: base_url.into().trim_end_matches('/').to_string(),
            retry: RetrySchedule::fast_for_tests(2),
            audit,
        }
    }

    /// Access the shared audit log.
    pub fn audit(&self) -> Option<&AuditLog> {
        self.audit.as_ref()
    }

    /// Resolve a relative ARM path (with optional api-version) or an absolute URL (nextLink).
    pub fn resolve_url(&self, path_or_url: &str, api_version: Option<&str>) -> String {
        let mut url = if path_or_url.starts_with("http://") || path_or_url.starts_with("https://") {
            path_or_url.to_string()
        } else {
            let p = if path_or_url.starts_with('/') {
                path_or_url.to_string()
            } else {
                format!("/{path_or_url}")
            };
            format!("{}{p}", self.base_url)
        };
        if let Some(ver) = api_version
            && !url.contains("api-version=")
        {
            let sep = if url.contains('?') { '&' } else { '?' };
            url.push_str(&format!("{sep}api-version={ver}"));
        }
        url
    }

    /// Execute an ARM request and return status + headers + body.
    pub async fn request_raw(
        &self,
        method: Method,
        path_or_url: &str,
        api_version: Option<&str>,
        body: Option<serde_json::Value>,
    ) -> Result<ArmRawResponse, CloudError> {
        let url = self.resolve_url(path_or_url, api_version);
        let auth = self.auth.clone();
        let http = self.http.clone();
        let audit = self.audit.clone();
        let method_str = method.as_str().to_string();
        let body_arc = Arc::new(body);

        retry_async(
            &self.retry,
            |_attempt| {
                let auth = auth.clone();
                let http = http.clone();
                let audit = audit.clone();
                let url = url.clone();
                let method = method.clone();
                let method_str = method_str.clone();
                let body_arc = Arc::clone(&body_arc);
                async move {
                    let token = auth.token(false).await.map_err(AttemptError::from)?;
                    let t0 = Instant::now();
                    let mut req = http.request(method, &url).bearer_auth(token);
                    if let Some(b) = body_arc.as_ref() {
                        req = req.json(b);
                    }
                    let resp = req.send().await.map_err(|e| {
                        AttemptError::from(CloudError::transport(
                            CloudProvider::Azure,
                            format!("ARM request failed: {e}"),
                        ))
                    })?;
                    let status = resp.status().as_u16();
                    let headers = resp.headers().clone();
                    let text = resp.text().await.map_err(|e| {
                        AttemptError::from(CloudError::transport(
                            CloudProvider::Azure,
                            format!("read ARM body: {e}"),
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
                        Ok(ArmRawResponse {
                            status,
                            headers,
                            body: text,
                        })
                    } else {
                        Err(parse_azure_error(status, &headers, &text))
                    }
                }
            },
            || {
                let auth = self.auth.clone();
                async move {
                    let _ = auth.token(true).await?;
                    Ok(())
                }
            },
        )
        .await
    }

    /// Execute an ARM GET request and deserialize JSON.
    pub async fn get_json<T: DeserializeOwned>(
        &self,
        path_or_url: &str,
        api_version: Option<&str>,
    ) -> Result<T, CloudError> {
        let raw = self
            .request_raw(Method::GET, path_or_url, api_version, None)
            .await?;
        serde_json::from_str(&raw.body).map_err(|e| {
            CloudError::transport(CloudProvider::Azure, format!("decode ARM GET: {e}"))
        })
    }

    /// Execute an ARM POST request with JSON body and deserialize JSON.
    pub async fn post_json<B: Serialize, T: DeserializeOwned>(
        &self,
        path_or_url: &str,
        api_version: Option<&str>,
        body: &B,
    ) -> Result<T, CloudError> {
        let val = serde_json::to_value(body).map_err(|e| {
            CloudError::transport(CloudProvider::Azure, format!("serialize ARM POST: {e}"))
        })?;
        let raw = self
            .request_raw(Method::POST, path_or_url, api_version, Some(val))
            .await?;
        serde_json::from_str(&raw.body).map_err(|e| {
            CloudError::transport(CloudProvider::Azure, format!("decode ARM POST: {e}"))
        })
    }

    /// Execute an ARM PATCH request with JSON body, returning raw response (for sync or 202 LRO).
    pub async fn patch_raw<B: Serialize>(
        &self,
        path_or_url: &str,
        api_version: Option<&str>,
        body: &B,
    ) -> Result<ArmRawResponse, CloudError> {
        let val = serde_json::to_value(body).map_err(|e| {
            CloudError::transport(CloudProvider::Azure, format!("serialize ARM PATCH: {e}"))
        })?;
        self.request_raw(Method::PATCH, path_or_url, api_version, Some(val))
            .await
    }

    /// Follow ARM value + nextLink pagination until exhausted.
    pub async fn get_all_pages<T: DeserializeOwned>(
        &self,
        path: &str,
        api_version: &str,
    ) -> Result<Vec<T>, CloudError> {
        let mut out = Vec::new();
        let mut next = Some(self.resolve_url(path, Some(api_version)));
        while let Some(url) = next {
            let page: serde_json::Value = self.get_json(&url, None).await?;
            if let Some(arr) = page.get("value").and_then(|v| v.as_array()) {
                for item in arr {
                    let parsed: T = serde_json::from_value(item.clone()).map_err(|e| {
                        CloudError::transport(CloudProvider::Azure, format!("decode ARM item: {e}"))
                    })?;
                    out.push(parsed);
                }
            }
            next = page
                .get("nextLink")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string());
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kctl_cloud::audit::new_audit_log;
    use wiremock::matchers::{method, path, query_param};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[tokio::test]
    async fn follows_arm_next_link_pagination() {
        let server = MockServer::start().await;
        let page2_url = format!("{}/subscriptions?page=2", server.uri());

        Mock::given(method("GET"))
            .and(path("/subscriptions"))
            .and(query_param("api-version", "2022-12-01"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "value": [{"id": "sub-1"}],
                "nextLink": page2_url
            })))
            .mount(&server)
            .await;

        Mock::given(method("GET"))
            .and(path("/subscriptions"))
            .and(query_param("page", "2"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "value": [{"id": "sub-2"}]
            })))
            .mount(&server)
            .await;

        let http = build_http_client(CloudProvider::Azure, &HttpPoolOptions::default())
            .await
            .unwrap();
        let audit = new_audit_log();
        let client = AzureClient::with_endpoint(
            http.clone(),
            AzureTokenProvider::static_token(http, "tok"),
            server.uri(),
            Some(audit.clone()),
        );

        let items: Vec<serde_json::Value> = client
            .get_all_pages("/subscriptions", "2022-12-01")
            .await
            .unwrap();
        assert_eq!(items.len(), 2);
        assert_eq!(items[0]["id"], "sub-1");
        assert_eq!(items[1]["id"], "sub-2");
        assert_eq!(audit.lock().unwrap().len(), 2);
    }
}
