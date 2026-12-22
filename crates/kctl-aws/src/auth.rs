//! AWS credential chain + cross-account STS `AssumeRole` cache.
//!
//! Resolution order for base credentials:
//! 1. Explicit static credentials (tests / programmatic override)
//! 2. Environment variables (`AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN`)
//! 3. Shared INI files (`~/.aws/credentials` & `~/.aws/config`, async `tokio::fs`)
//! 4. Process/SSO bootstrap: `aws configure export-credentials --profile <name> --format process`
//!    via `tokio::process` (15s timeout).
//!
//! Member-account elevation calls STS `AssumeRole` (XML parsed via `roxmltree`)
//! and caches sessions in [CredentialCache] with 5-minute early refresh.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use kctl_cloud::cred_cache::{CachedCredential, CredentialCache, DEFAULT_REFRESH_MARGIN};
use kctl_cloud::{CloudError, CloudProvider, ErrorKind};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::parse_aws_error;
use crate::sigv4::{SigV4Input, amz_date_now, sign_v4, uri_encode};

const CLI_TIMEOUT: Duration = Duration::from_secs(15);

/// Resolved AWS signing credentials (static or temporary STS session).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AwsCredentials {
    pub access_key_id: String,
    pub secret_access_key: String,
    pub session_token: Option<String>,
}

/// Configuration for [AwsCredentialProvider].
#[derive(Debug, Clone, Default)]
pub struct AwsAuthConfig {
    pub profile: Option<String>,
    pub assume_role_name: Option<String>,
    pub external_id: Option<String>,
    /// Optional explicit credentials (bypasses env/file/CLI chain; ideal for tests).
    pub static_creds: Option<AwsCredentials>,
    /// Optional STS endpoint override (for wiremock tests).
    pub sts_endpoint: Option<String>,
    /// Optional override for shared credentials file path.
    pub credentials_file: Option<PathBuf>,
}

/// Async AWS credential provider with single-flight STS `AssumeRole` caching.
pub struct AwsCredentialProvider {
    cfg: AwsAuthConfig,
    http: reqwest::Client,
    base_cache: CredentialCache<String, AwsCredentials>,
    sts_cache: CredentialCache<String, AwsCredentials>,
}

impl AwsCredentialProvider {
    pub fn new(http: reqwest::Client, cfg: AwsAuthConfig) -> Self {
        Self {
            cfg,
            http,
            base_cache: CredentialCache::new(DEFAULT_REFRESH_MARGIN),
            sts_cache: CredentialCache::new(DEFAULT_REFRESH_MARGIN),
        }
    }

    pub fn profile_name(&self) -> String {
        self.cfg
            .profile
            .clone()
            .or_else(|| std::env::var("AWS_PROFILE").ok().filter(|s| !s.is_empty()))
            .unwrap_or_else(|| "default".to_string())
    }

    /// Resolve base caller credentials (cached).
    pub async fn base_credentials(
        &self,
        force_refresh: bool,
    ) -> Result<AwsCredentials, CloudError> {
        if let Some(static_c) = &self.cfg.static_creds {
            return Ok(static_c.clone());
        }
        let key = format!("base:{}", self.profile_name());
        self.base_cache
            .get_or_refresh(&key, force_refresh, || self.resolve_base_uncached())
            .await
    }

    /// Resolve credentials for a target AWS account.
    ///
    /// When `account_id` is `Some` and `assume_role_name` is configured,
    /// performs STS `AssumeRole` into `arn:aws:iam::<account>:role/<role>`
    /// (cached per account/role). Otherwise returns base credentials.
    pub async fn credentials_for_account(
        &self,
        account_id: Option<&str>,
        force_refresh: bool,
    ) -> Result<AwsCredentials, CloudError> {
        let Some(acct) = account_id.filter(|a| !a.is_empty()) else {
            return self.base_credentials(force_refresh).await;
        };
        let Some(role_name) = self
            .cfg
            .assume_role_name
            .as_deref()
            .filter(|r| !r.is_empty())
        else {
            return self.base_credentials(force_refresh).await;
        };

        let cache_key = format!("{acct}:{role_name}");
        self.sts_cache
            .get_or_refresh(&cache_key, force_refresh, || async move {
                let base = self.base_credentials(false).await?;
                self.assume_role(&base, acct, role_name).await
            })
            .await
    }

    /// Evict cached credentials for an account (or base credentials if None).
    pub async fn invalidate(&self, account_id: Option<&str>) {
        if let (Some(acct), Some(role)) = (
            account_id.filter(|a| !a.is_empty()),
            self.cfg
                .assume_role_name
                .as_deref()
                .filter(|r| !r.is_empty()),
        ) {
            self.sts_cache.invalidate(&format!("{acct}:{role}")).await;
        } else {
            self.base_cache
                .invalidate(&format!("base:{}", self.profile_name()))
                .await;
        }
    }

    async fn resolve_base_uncached(&self) -> Result<CachedCredential<AwsCredentials>, CloudError> {
        // 1. Environment variables
        if let (Ok(ak), Ok(sk)) = (
            std::env::var("AWS_ACCESS_KEY_ID"),
            std::env::var("AWS_SECRET_ACCESS_KEY"),
        ) && !ak.trim().is_empty()
            && !sk.trim().is_empty()
        {
            let st = std::env::var("AWS_SESSION_TOKEN")
                .ok()
                .filter(|s| !s.trim().is_empty());
            return Ok(CachedCredential::with_ttl(
                AwsCredentials {
                    access_key_id: ak.trim().to_string(),
                    secret_access_key: sk.trim().to_string(),
                    session_token: st,
                },
                Duration::from_secs(3600),
            ));
        }

        // 2. Shared ~/.aws/credentials file
        let profile = self.profile_name();
        let creds_path = self.cfg.credentials_file.clone().or_else(|| {
            std::env::var("AWS_SHARED_CREDENTIALS_FILE")
                .ok()
                .filter(|s| !s.is_empty())
                .map(PathBuf::from)
                .or_else(|| dirs::home_dir().map(|h| h.join(".aws").join("credentials")))
        });
        if let Some(path) = creds_path
            && let Ok(text) = tokio::fs::read_to_string(&path).await
            && let Some(creds) = parse_ini_credentials(&text, &profile)
        {
            return Ok(CachedCredential::with_ttl(creds, Duration::from_secs(3600)));
        }

        // 3. Process / SSO bootstrap via aws CLI
        self.export_credentials_cli(&profile).await
    }

    async fn export_credentials_cli(
        &self,
        profile: &str,
    ) -> Result<CachedCredential<AwsCredentials>, CloudError> {
        let mut cmd = tokio::process::Command::new("aws");
        cmd.args([
            "configure",
            "export-credentials",
            "--profile",
            profile,
            "--format",
            "process",
        ]);
        let output = tokio::time::timeout(CLI_TIMEOUT, cmd.output())
            .await
            .map_err(|_| {
                CloudError::transport(
                    CloudProvider::Aws,
                    "aws configure export-credentials timed out after 15s",
                )
            })?
            .map_err(|e| {
                CloudError::transport(
                    CloudProvider::Aws,
                    format!("cannot run aws CLI for credentials (set AWS_ACCESS_KEY_ID or configure ~/.aws/credentials): {e}"),
                )
            })?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(CloudError {
                provider: CloudProvider::Aws,
                kind: ErrorKind::AuthExpired,
                status: 401,
                reason: Some("AwsCliExportFailed".into()),
                message: format!("aws configure export-credentials failed: {}", stderr.trim()),
                details: vec![],
                minute_quota: false,
            });
        }

        let val: Value = serde_json::from_slice(&output.stdout).map_err(|e| {
            CloudError::transport(
                CloudProvider::Aws,
                format!("invalid JSON from aws configure export-credentials: {e}"),
            )
        })?;
        let ak = val
            .get("AccessKeyId")
            .and_then(Value::as_str)
            .ok_or_else(|| CloudError::transport(CloudProvider::Aws, "missing AccessKeyId"))?;
        let sk = val
            .get("SecretAccessKey")
            .and_then(Value::as_str)
            .ok_or_else(|| CloudError::transport(CloudProvider::Aws, "missing SecretAccessKey"))?;
        let st = val
            .get("SessionToken")
            .and_then(Value::as_str)
            .map(ToString::to_string);
        let expires_at_unix = val
            .get("Expiration")
            .and_then(Value::as_str)
            .and_then(|s| s.parse::<jiff::Timestamp>().ok())
            .map(|ts| ts.as_second())
            .unwrap_or_else(|| jiff::Timestamp::now().as_second() + 3600);

        Ok(CachedCredential::new(
            AwsCredentials {
                access_key_id: ak.to_string(),
                secret_access_key: sk.to_string(),
                session_token: st,
            },
            expires_at_unix,
        ))
    }

    async fn assume_role(
        &self,
        base: &AwsCredentials,
        account_id: &str,
        role_name: &str,
    ) -> Result<CachedCredential<AwsCredentials>, CloudError> {
        let role_arn = if role_name.starts_with("arn:") {
            role_name.to_string()
        } else {
            format!("arn:aws:iam::{account_id}:role/{role_name}")
        };
        let mut form = vec![
            ("Action".to_string(), "AssumeRole".to_string()),
            ("Version".to_string(), "2011-06-15".to_string()),
            ("RoleArn".to_string(), role_arn),
            ("RoleSessionName".to_string(), "kctl-rs".to_string()),
        ];
        if let Some(ext) = self.cfg.external_id.as_deref().filter(|s| !s.is_empty()) {
            form.push(("ExternalId".to_string(), ext.to_string()));
        }
        let body: String = form
            .iter()
            .map(|(k, v)| format!("{}={}", uri_encode(k, true), uri_encode(v, true)))
            .collect::<Vec<_>>()
            .join("&");

        let endpoint = self
            .cfg
            .sts_endpoint
            .clone()
            .unwrap_or_else(|| "https://sts.amazonaws.com".to_string());
        let host = extract_host(&endpoint);
        let amz_date = amz_date_now();
        let headers = vec![
            ("host".to_string(), host),
            (
                "content-type".to_string(),
                "application/x-www-form-urlencoded; charset=utf-8".to_string(),
            ),
        ];
        let signed = sign_v4(&SigV4Input {
            method: "POST",
            path: "/",
            query: &[],
            headers: &headers,
            payload: body.as_bytes(),
            access_key_id: &base.access_key_id,
            secret_access_key: &base.secret_access_key,
            session_token: base.session_token.as_deref(),
            region: "us-east-1",
            service: "sts",
            amz_date: &amz_date,
        });

        let mut req = self
            .http
            .post(format!("{}/", endpoint.trim_end_matches('/')))
            .header(
                "content-type",
                "application/x-www-form-urlencoded; charset=utf-8",
            )
            .header("x-amz-date", &signed.amz_date)
            .header("authorization", &signed.authorization)
            .body(body);
        if let Some(tok) = &signed.session_token {
            req = req.header("x-amz-security-token", tok);
        }

        let resp = req.send().await.map_err(|e| {
            CloudError::transport(CloudProvider::Aws, format!("STS AssumeRole failed: {e}"))
        })?;
        let status = resp.status().as_u16();
        let text = resp.text().await.map_err(|e| {
            CloudError::transport(
                CloudProvider::Aws,
                format!("STS AssumeRole body read failed: {e}"),
            )
        })?;
        if status >= 400 {
            return Err(parse_aws_error(status, &text, None));
        }
        parse_sts_assume_role_xml(&text)
    }
}

/// Parse an INI-style `~/.aws/credentials` file for `profile`.
pub fn parse_ini_credentials(contents: &str, profile: &str) -> Option<AwsCredentials> {
    let mut sections: HashMap<String, HashMap<String, String>> = HashMap::new();
    let mut current: Option<String> = None;

    for raw_line in contents.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if let Some(rest) = line.strip_prefix('[')
            && let Some(name) = rest.strip_suffix(']')
        {
            let clean = name
                .trim()
                .strip_prefix("profile ")
                .unwrap_or(name.trim())
                .trim()
                .to_string();
            current = Some(clean);
            continue;
        }
        if let (Some(sec), Some((k, v))) = (&current, line.split_once('=')) {
            sections
                .entry(sec.clone())
                .or_default()
                .insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    let map = sections.get(profile)?;
    let ak = map.get("aws_access_key_id")?.clone();
    let sk = map.get("aws_secret_access_key")?.clone();
    if ak.is_empty() || sk.is_empty() {
        return None;
    }
    let st = map
        .get("aws_session_token")
        .filter(|s| !s.is_empty())
        .cloned();
    Some(AwsCredentials {
        access_key_id: ak,
        secret_access_key: sk,
        session_token: st,
    })
}

/// Parse STS `AssumeRoleResponse` XML into a cached credential.
pub fn parse_sts_assume_role_xml(
    xml: &str,
) -> Result<CachedCredential<AwsCredentials>, CloudError> {
    let doc = roxmltree::Document::parse(xml)
        .map_err(|e| CloudError::transport(CloudProvider::Aws, format!("invalid STS XML: {e}")))?;
    let creds_node = doc
        .descendants()
        .find(|n| n.has_tag_name("Credentials"))
        .ok_or_else(|| {
            CloudError::transport(CloudProvider::Aws, "STS response missing <Credentials>")
        })?;

    let child_text = |tag: &str| -> Option<String> {
        creds_node
            .children()
            .find(|n| n.has_tag_name(tag))
            .and_then(|n| n.text())
            .map(|s| s.trim().to_string())
    };

    let ak = child_text("AccessKeyId")
        .ok_or_else(|| CloudError::transport(CloudProvider::Aws, "STS missing AccessKeyId"))?;
    let sk = child_text("SecretAccessKey")
        .ok_or_else(|| CloudError::transport(CloudProvider::Aws, "STS missing SecretAccessKey"))?;
    let st = child_text("SessionToken");
    let expires_at_unix = child_text("Expiration")
        .and_then(|s| s.parse::<jiff::Timestamp>().ok())
        .map(|ts| ts.as_second())
        .unwrap_or_else(|| jiff::Timestamp::now().as_second() + 3600);

    Ok(CachedCredential::new(
        AwsCredentials {
            access_key_id: ak,
            secret_access_key: sk,
            session_token: st,
        },
        expires_at_unix,
    ))
}

pub(crate) fn extract_host(url: &str) -> String {
    let without_scheme = url.split_once("://").map(|(_, rest)| rest).unwrap_or(url);
    without_scheme
        .split('/')
        .next()
        .unwrap_or(without_scheme)
        .to_string()
}

pub type SharedAwsAuth = Arc<AwsCredentialProvider>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ini_credentials_default_and_named_profile() {
        let ini = r#"
[default]
aws_access_key_id = AKIA1111111111111111
aws_secret_access_key = secret-default

[profile ops]
aws_access_key_id = ASIA2222222222222222
aws_secret_access_key = secret-ops
aws_session_token = sess-tok
"#;
        let def = parse_ini_credentials(ini, "default").unwrap();
        assert_eq!(def.access_key_id, "AKIA1111111111111111");
        assert!(def.session_token.is_none());

        let ops = parse_ini_credentials(ini, "ops").unwrap();
        assert_eq!(ops.access_key_id, "ASIA2222222222222222");
        assert_eq!(ops.session_token.as_deref(), Some("sess-tok"));
    }

    #[tokio::test]
    async fn sts_assume_role_caches_session_across_calls() {
        let server = wiremock::MockServer::start().await;
        let xml = r#"<AssumeRoleResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">
  <AssumeRoleResult>
    <Credentials>
      <AccessKeyId>TEST_TEMP_ACCESS_KEY</AccessKeyId>
      <SecretAccessKey>temp-secret</SecretAccessKey>
      <SessionToken>temp-session-token</SessionToken>
      <Expiration>2099-01-01T00:00:00Z</Expiration>
    </Credentials>
  </AssumeRoleResult>
</AssumeRoleResponse>"#;
        wiremock::Mock::given(wiremock::matchers::method("POST"))
            .respond_with(wiremock::ResponseTemplate::new(200).set_body_string(xml))
            .expect(1)
            .mount(&server)
            .await;

        kctl_cloud::http_pool::ensure_crypto_provider();
        let http = reqwest::Client::new();
        let auth = AwsCredentialProvider::new(
            http,
            AwsAuthConfig {
                assume_role_name: Some("ReadOnlyOpsRole".into()),
                static_creds: Some(AwsCredentials {
                    access_key_id: "TEST_BASE_ACCESS_KEY".into(),
                    secret_access_key: "base-secret".into(),
                    session_token: None,
                }),
                sts_endpoint: Some(server.uri()),
                ..AwsAuthConfig::default()
            },
        );

        let c1 = auth
            .credentials_for_account(Some("123456789012"), false)
            .await
            .unwrap();
        let c2 = auth
            .credentials_for_account(Some("123456789012"), false)
            .await
            .unwrap();
        assert_eq!(c1.access_key_id, "TEST_TEMP_ACCESS_KEY");
        assert_eq!(c1, c2);
    }
}
