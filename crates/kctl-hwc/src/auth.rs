//! Huawei Cloud authentication: AK/SK (SDK-HMAC-SHA256) primary + IAM X-Subject-Token fallback.

use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use kctl_cloud::cred_cache::{CachedCredential, CredentialCache};
use kctl_cloud::{CloudError, CloudProvider, ErrorKind};
use serde::{Deserialize, Serialize};

/// Huawei Cloud authentication mode.
#[derive(Debug, Clone)]
pub enum HwcAuthMode {
    /// Access Key / Secret Key (preferred, signs each request with SDK-HMAC-SHA256).
    AkSk {
        access_key: String,
        secret_key: String,
        security_token: Option<String>,
    },
    /// Static or IAM-issued X-Auth-Token.
    Token { token: String },
    /// Username/password IAM token exchange via POST /v3/auth/tokens.
    IamPassword {
        iam_endpoint: String,
        domain_name: String,
        username: String,
        password: String,
    },
}

/// Cached IAM token.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CachedIamToken {
    pub token: String,
    pub expires_at_unix: i64,
}

/// Async Huawei Cloud credential manager.
#[derive(Clone)]
pub struct HwcAuthProvider {
    http: reqwest::Client,
    mode: HwcAuthMode,
    token_cache: Arc<CredentialCache<String, CachedIamToken>>,
}

impl HwcAuthProvider {
    /// Construct from standard HWC environment variables:
    /// HUAWEICLOUD_SDK_AK + HUAWEICLOUD_SDK_SK (preferred), or HUAWEICLOUD_SDK_TOKEN.
    pub fn from_env(http: reqwest::Client) -> Result<Self, CloudError> {
        if let (Ok(ak), Ok(sk)) = (
            std::env::var("HUAWEICLOUD_SDK_AK"),
            std::env::var("HUAWEICLOUD_SDK_SK"),
        ) && !ak.trim().is_empty()
            && !sk.trim().is_empty()
        {
            let security_token = std::env::var("HUAWEICLOUD_SDK_SECURITY_TOKEN")
                .ok()
                .filter(|s| !s.trim().is_empty());
            return Ok(Self::new(
                http,
                HwcAuthMode::AkSk {
                    access_key: ak,
                    secret_key: sk,
                    security_token,
                },
            ));
        }

        if let Ok(token) = std::env::var("HUAWEICLOUD_SDK_TOKEN")
            && !token.trim().is_empty()
        {
            return Ok(Self::new(http, HwcAuthMode::Token { token }));
        }

        Err(CloudError {
            provider: CloudProvider::Hwc,
            kind: ErrorKind::AuthExpired,
            status: 401,
            reason: Some("MissingHwcCredentials".into()),
            message: "set HUAWEICLOUD_SDK_AK + HUAWEICLOUD_SDK_SK (or HUAWEICLOUD_SDK_TOKEN)"
                .into(),
            details: vec![],
            minute_quota: false,
        })
    }

    /// Construct with an explicit auth mode (for tests or IAM password flow).
    pub fn new(http: reqwest::Client, mode: HwcAuthMode) -> Self {
        Self {
            http,
            mode,
            token_cache: Arc::new(CredentialCache::new(Duration::from_secs(600))),
        }
    }

    /// Access the configured auth mode.
    pub fn mode(&self) -> &HwcAuthMode {
        &self.mode
    }

    /// Obtain an IAM X-Auth-Token for token-based modes (cached 24h in CredentialCache).
    pub async fn iam_token(
        &self,
        scope_project: Option<&str>,
        force_refresh: bool,
    ) -> Result<Option<String>, CloudError> {
        match &self.mode {
            HwcAuthMode::AkSk { .. } => Ok(None),
            HwcAuthMode::Token { token } => Ok(Some(token.clone())),
            HwcAuthMode::IamPassword {
                iam_endpoint,
                domain_name,
                username,
                password,
            } => {
                let key = format!("hwc:{domain_name}:{}", scope_project.unwrap_or("domain"));
                let http = self.http.clone();
                let iam_endpoint = iam_endpoint.clone();
                let domain_name = domain_name.clone();
                let username = username.clone();
                let password = password.clone();
                let scope_project = scope_project.map(String::from);

                let cached = self
                    .token_cache
                    .get_or_refresh(&key, force_refresh, || async move {
                        let tok = fetch_iam_token(
                            &http,
                            &iam_endpoint,
                            &domain_name,
                            &username,
                            &password,
                            scope_project.as_deref(),
                        )
                        .await?;
                        let exp = tok.expires_at_unix;
                        Ok(CachedCredential::new(tok, exp))
                    })
                    .await?;
                Ok(Some(cached.token))
            }
        }
    }
}

async fn fetch_iam_token(
    http: &reqwest::Client,
    iam_endpoint: &str,
    domain_name: &str,
    username: &str,
    password: &str,
    scope_project: Option<&str>,
) -> Result<CachedIamToken, CloudError> {
    let scope = match scope_project {
        Some(p) => serde_json::json!({ "project": { "name": p } }),
        None => serde_json::json!({ "domain": { "name": domain_name } }),
    };
    let body = serde_json::json!({
        "auth": {
            "identity": {
                "methods": ["password"],
                "password": {
                    "user": {
                        "domain": { "name": domain_name },
                        "name": username,
                        "password": password
                    }
                }
            },
            "scope": scope
        }
    });

    let url = format!("{}/v3/auth/tokens", iam_endpoint.trim_end_matches('/'));
    let resp = http.post(&url).json(&body).send().await.map_err(|e| {
        CloudError::transport(CloudProvider::Hwc, format!("IAM token request: {e}"))
    })?;

    let status = resp.status().as_u16();
    let token = resp
        .headers()
        .get("x-subject-token")
        .and_then(|v| v.to_str().ok())
        .map(String::from);

    if !(200..300).contains(&status) {
        let text = resp.text().await.unwrap_or_default();
        return Err(CloudError {
            provider: CloudProvider::Hwc,
            kind: ErrorKind::AuthExpired,
            status,
            reason: Some("IamTokenFailed".into()),
            message: format!("IAM token exchange failed (HTTP {status}): {text}"),
            details: vec![],
            minute_quota: false,
        });
    }

    let token = token.ok_or_else(|| {
        CloudError::transport(
            CloudProvider::Hwc,
            "IAM response missing X-Subject-Token header",
        )
    })?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    Ok(CachedIamToken {
        token,
        expires_at_unix: now + 86_400,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use kctl_cloud::http_pool::{HttpPoolOptions, build_http_client};
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[tokio::test]
    async fn iam_password_caches_subject_token() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v3/auth/tokens"))
            .respond_with(
                ResponseTemplate::new(201)
                    .insert_header("X-Subject-Token", "hwc-tok-abc")
                    .set_body_json(serde_json::json!({"token": {}})),
            )
            .expect(1)
            .mount(&server)
            .await;

        let http = build_http_client(CloudProvider::Hwc, &HttpPoolOptions::default())
            .await
            .unwrap();
        let auth = HwcAuthProvider::new(
            http,
            HwcAuthMode::IamPassword {
                iam_endpoint: server.uri(),
                domain_name: "dom-1".into(),
                username: "user-1".into(),
                password: "secret".into(),
            },
        );

        assert_eq!(
            auth.iam_token(Some("ap-southeast-3"), false).await.unwrap(),
            Some("hwc-tok-abc".into())
        );
        assert_eq!(
            auth.iam_token(Some("ap-southeast-3"), false).await.unwrap(),
            Some("hwc-tok-abc".into())
        );
    }
}
