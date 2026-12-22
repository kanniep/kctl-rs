//! Azure bearer token resolution: env -> cache -> Service Principal OAuth2 -> az CLI.

use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use kctl_cloud::cred_cache::{CachedCredential, CredentialCache};
use kctl_cloud::{CloudError, CloudProvider, ErrorKind};
use serde::{Deserialize, Serialize};
use tokio::process::Command;

/// Default Azure Resource Manager resource audience.
pub const ARM_RESOURCE: &str = "https://management.azure.com/";
/// Default OAuth2 scope for client-credentials flow.
pub const ARM_SCOPE: &str = "https://management.azure.com/.default";

/// Resolved Azure bearer token.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AzureToken {
    pub access_token: String,
    pub expires_at_unix: i64,
}

/// Optional OAuth2 Service Principal credentials (client_credentials grant).
#[derive(Debug, Clone)]
pub struct ServicePrincipalConfig {
    pub tenant_id: String,
    pub client_id: String,
    pub client_secret: String,
    pub authority_base: String,
}

impl ServicePrincipalConfig {
    /// Read from standard AZURE_TENANT_ID / AZURE_CLIENT_ID / AZURE_CLIENT_SECRET env vars.
    pub fn from_env() -> Option<Self> {
        let tenant_id = std::env::var("AZURE_TENANT_ID")
            .ok()
            .filter(|s| !s.is_empty())?;
        let client_id = std::env::var("AZURE_CLIENT_ID")
            .ok()
            .filter(|s| !s.is_empty())?;
        let client_secret = std::env::var("AZURE_CLIENT_SECRET")
            .ok()
            .filter(|s| !s.is_empty())?;
        Some(Self {
            tenant_id,
            client_id,
            client_secret,
            authority_base: "https://login.microsoftonline.com".to_string(),
        })
    }
}

/// Async Azure token provider backed by CredentialCache.
#[derive(Clone)]
pub struct AzureTokenProvider {
    http: reqwest::Client,
    tenant_id: Option<String>,
    sp: Option<ServicePrincipalConfig>,
    static_token: Option<String>,
    cache: Arc<CredentialCache<String, AzureToken>>,
}

impl AzureTokenProvider {
    /// Build a provider from environment variables falling back to az CLI.
    pub fn from_env(http: reqwest::Client, tenant_id: Option<String>) -> Self {
        let static_token = std::env::var("AZURE_ACCESS_TOKEN")
            .ok()
            .filter(|s| !s.trim().is_empty());
        let sp = ServicePrincipalConfig::from_env();
        Self {
            http,
            tenant_id,
            sp,
            static_token,
            cache: Arc::new(CredentialCache::new(Duration::from_secs(300))),
        }
    }

    /// Static bearer token provider (for tests or pre-minted tokens).
    pub fn static_token(http: reqwest::Client, token: impl Into<String>) -> Self {
        Self {
            http,
            tenant_id: None,
            sp: None,
            static_token: Some(token.into()),
            cache: Arc::new(CredentialCache::new(Duration::from_secs(60))),
        }
    }

    /// Explicit Service Principal provider (useful for tests with a mock authority URL).
    pub fn service_principal(http: reqwest::Client, sp: ServicePrincipalConfig) -> Self {
        Self {
            http,
            tenant_id: Some(sp.tenant_id.clone()),
            sp: Some(sp),
            static_token: None,
            cache: Arc::new(CredentialCache::new(Duration::from_secs(300))),
        }
    }

    /// Obtain a valid bearer token for ARM.
    pub async fn token(&self, force_refresh: bool) -> Result<String, CloudError> {
        if let Some(tok) = &self.static_token {
            return Ok(tok.clone());
        }
        let cache_key = format!(
            "azure:{}:{ARM_RESOURCE}",
            self.tenant_id.as_deref().unwrap_or("default")
        );
        let http = self.http.clone();
        let sp = self.sp.clone();
        let tenant = self.tenant_id.clone();

        let tok = self
            .cache
            .get_or_refresh(&cache_key, force_refresh, || async move {
                let t = if let Some(sp) = sp {
                    fetch_sp_token(&http, &sp).await?
                } else {
                    fetch_az_cli_token(tenant.as_deref()).await?
                };
                let exp = t.expires_at_unix;
                Ok(CachedCredential::new(t, exp))
            })
            .await?;
        Ok(tok.access_token)
    }
}

fn auth_err(msg: impl Into<String>) -> CloudError {
    CloudError {
        provider: CloudProvider::Azure,
        kind: ErrorKind::AuthExpired,
        status: 401,
        reason: Some("AzureAuthError".into()),
        message: msg.into(),
        details: vec![],
        minute_quota: false,
    }
}

fn form_encode(pairs: &[(&str, &str)]) -> String {
    pairs
        .iter()
        .map(|(k, v)| format!("{}={}", pct_encode(k), pct_encode(v)))
        .collect::<Vec<_>>()
        .join("&")
}

fn pct_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

#[derive(Deserialize)]
struct OAuthTokenResponse {
    access_token: String,
    #[serde(default = "default_expires_in")]
    expires_in: u64,
}

fn default_expires_in() -> u64 {
    3600
}

async fn fetch_sp_token(
    http: &reqwest::Client,
    sp: &ServicePrincipalConfig,
) -> Result<AzureToken, CloudError> {
    let url = format!(
        "{}/{}/oauth2/v2.0/token",
        sp.authority_base.trim_end_matches('/'),
        sp.tenant_id
    );
    let body_form = form_encode(&[
        ("grant_type", "client_credentials"),
        ("client_id", sp.client_id.as_str()),
        ("client_secret", sp.client_secret.as_str()),
        ("scope", ARM_SCOPE),
    ]);
    let resp = http
        .post(&url)
        .header("content-type", "application/x-www-form-urlencoded")
        .body(body_form)
        .send()
        .await
        .map_err(|e| {
            CloudError::transport(CloudProvider::Azure, format!("SP token request: {e}"))
        })?;

    let status = resp.status().as_u16();
    let body = resp
        .text()
        .await
        .map_err(|e| CloudError::transport(CloudProvider::Azure, format!("read SP token: {e}")))?;
    if !(200..300).contains(&status) {
        return Err(auth_err(format!(
            "Azure SP token exchange failed (HTTP {status}): {body}"
        )));
    }
    let parsed: OAuthTokenResponse = serde_json::from_str(&body)
        .map_err(|e| CloudError::transport(CloudProvider::Azure, format!("parse SP token: {e}")))?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    Ok(AzureToken {
        access_token: parsed.access_token,
        expires_at_unix: now + parsed.expires_in as i64,
    })
}

#[derive(Deserialize)]
struct AzCliToken {
    #[serde(rename = "accessToken")]
    access_token: String,
    #[serde(rename = "expires_on", default)]
    expires_on: Option<i64>,
}

async fn fetch_az_cli_token(tenant_id: Option<&str>) -> Result<AzureToken, CloudError> {
    let mut cmd = Command::new("az");
    cmd.args([
        "account",
        "get-access-token",
        "--resource",
        ARM_RESOURCE,
        "--output",
        "json",
    ]);
    if let Some(t) = tenant_id.filter(|s| !s.is_empty()) {
        cmd.args(["--tenant", t]);
    }
    let out = tokio::time::timeout(Duration::from_secs(15), cmd.output())
        .await
        .map_err(|_| auth_err("az account get-access-token timed out after 15s"))?
        .map_err(|e| {
            auth_err(format!(
                "failed to invoke az CLI: {e} (set AZURE_ACCESS_TOKEN or AZURE_CLIENT_ID/SECRET/TENANT_ID, or install Azure CLI)"
            ))
        })?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(auth_err(format!(
            "az account get-access-token failed: {}",
            stderr.trim()
        )));
    }
    let parsed: AzCliToken = serde_json::from_slice(&out.stdout)
        .map_err(|e| CloudError::transport(CloudProvider::Azure, format!("parse az JSON: {e}")))?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    Ok(AzureToken {
        access_token: parsed.access_token,
        expires_at_unix: parsed.expires_on.unwrap_or(now + 1800),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use kctl_cloud::http_pool::{HttpPoolOptions, build_http_client};
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[tokio::test]
    async fn sp_client_credentials_caches_token() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/tenant-1/oauth2/v2.0/token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "access_token": "tok-sp-123",
                "expires_in": 3600
            })))
            .expect(1)
            .mount(&server)
            .await;

        let http = build_http_client(CloudProvider::Azure, &HttpPoolOptions::default())
            .await
            .unwrap();
        let provider = AzureTokenProvider::service_principal(
            http,
            ServicePrincipalConfig {
                tenant_id: "tenant-1".into(),
                client_id: "cid".into(),
                client_secret: "csec".into(),
                authority_base: server.uri(),
            },
        );

        assert_eq!(provider.token(false).await.unwrap(), "tok-sp-123");
        assert_eq!(provider.token(false).await.unwrap(), "tok-sp-123");
    }

    #[tokio::test]
    async fn static_token_returns_immediately() {
        let http = build_http_client(CloudProvider::Azure, &HttpPoolOptions::default())
            .await
            .unwrap();
        let provider = AzureTokenProvider::static_token(http, "static-tok");
        assert_eq!(provider.token(false).await.unwrap(), "static-tok");
    }
}
