//! OAuth token bootstrap + principal-keyed memory/disk cache.
//!
//! Chain: `CLOUDSDK_AUTH_ACCESS_TOKEN[_FILE]` -> memory cache (55 min) ->
//! disk cache (~/.cache/kctl/tokens, 50 min, 0600) -> GCE/Cloud Shell metadata
//! server fast-path (when `CLOUD_SHELL=true`, `GCE_METADATA_HOST`, or
//! `KCTL_USE_METADATA=1` and no impersonation/override) ->
//! `gcloud auth print-access-token` (with metadata fallback if `gcloud` is absent).
//! The disk cache key includes account + impersonation + credential override so
//! switching gcloud principals never reuses another principal's token.
//!
//! Fully async: disk via tokio::fs, gcloud via tokio::process — no blocking
//! calls and no thread pools on the event loop.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use sha2::{Digest, Sha256};
use tokio::sync::{Mutex, RwLock};

const MEM_TTL: Duration = Duration::from_secs(55 * 60);
const DISK_TTL: Duration = Duration::from_secs(50 * 60);
/// Concurrent forced refreshes within this window reuse the fresh token (stampede guard).
const FORCE_REUSE_WINDOW: Duration = Duration::from_secs(5);
const GCLOUD_TIMEOUT: Duration = Duration::from_secs(15);
const METADATA_CONNECT_TIMEOUT: Duration = Duration::from_millis(500);
const METADATA_TIMEOUT: Duration = Duration::from_secs(2);

/// Authentication bootstrap failures.
#[derive(Debug, thiserror::Error)]
pub enum AuthError {
    #[error("gcloud not found on PATH — required for auth (or set CLOUDSDK_AUTH_ACCESS_TOKEN)")]
    GcloudNotFound,
    #[error("gcloud auth print-access-token failed: {0}")]
    GcloudFailed(String),
    #[error("gcloud auth print-access-token timed out")]
    Timeout,
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

struct MemToken {
    token: String,
    fetched: tokio::time::Instant,
    ttl: Duration,
}

/// Provides bearer tokens with caching and single-flight refresh.
pub struct TokenProvider {
    static_token: Option<String>,
    mem: RwLock<Option<MemToken>>,
    refresh: Mutex<()>,
    tokens_dir: PathBuf,
    no_disk_cache: bool,
}

impl TokenProvider {
    /// Standard provider honoring KCTL_NO_TOKEN_CACHE and KCTL_CACHE_DIR.
    pub fn new() -> Self {
        Self {
            static_token: None,
            mem: RwLock::new(None),
            refresh: Mutex::new(()),
            tokens_dir: kctl_core::paths::tokens_dir(),
            no_disk_cache: std::env::var("KCTL_NO_TOKEN_CACHE").as_deref() == Ok("1"),
        }
    }

    /// Fixed token (tests / embedded callers). Bypasses all caching and gcloud.
    pub fn static_token(token: impl Into<String>) -> Self {
        Self {
            static_token: Some(token.into()),
            mem: RwLock::new(None),
            refresh: Mutex::new(()),
            tokens_dir: PathBuf::new(),
            no_disk_cache: true,
        }
    }

    /// Fetch a bearer token; force=true bypasses caches (401 re-fetch path).
    pub async fn token(&self, force: bool) -> Result<String, AuthError> {
        if let Some(t) = &self.static_token {
            return Ok(t.clone());
        }
        if let Ok(t) = std::env::var("CLOUDSDK_AUTH_ACCESS_TOKEN")
            && !t.trim().is_empty()
        {
            return Ok(t.trim().to_string());
        }
        if let Ok(path) = std::env::var("CLOUDSDK_AUTH_ACCESS_TOKEN_FILE")
            && !path.trim().is_empty()
        {
            return Ok(tokio::fs::read_to_string(path.trim())
                .await?
                .trim()
                .to_string());
        }

        self.token_with(force, fetch_fresh_token).await
    }

    /// Shared fast-path + single-flight cache resolution backed by `fetch`.
    async fn token_with<F, Fut>(&self, force: bool, fetch: F) -> Result<String, AuthError>
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = Result<(String, Duration), AuthError>>,
    {
        // Fast path: warm in-memory hits share a read lock without serializing
        // on the single-flight refresh mutex.
        if !force {
            let mem = self.mem.read().await;
            if let Some(m) = mem.as_ref()
                && m.fetched.elapsed() < m.ttl
            {
                return Ok(m.token.clone());
            }
        }

        // Single-flight: concurrent callers on miss/expiry/force share one refresh.
        let _guard = self.refresh.lock().await;
        {
            let mem = self.mem.read().await;
            if let Some(m) = mem.as_ref() {
                let age = m.fetched.elapsed();
                if (!force && age < m.ttl) || (force && age < FORCE_REUSE_WINDOW) {
                    return Ok(m.token.clone());
                }
            }
        }

        let key = if self.no_disk_cache {
            None
        } else {
            principal_key().await
        };
        if !force
            && !self.no_disk_cache
            && let Some(key) = &key
            && let Some(token) = read_disk_cache(&self.tokens_dir, key).await
        {
            *self.mem.write().await = Some(MemToken {
                token: token.clone(),
                fetched: tokio::time::Instant::now(),
                ttl: MEM_TTL,
            });
            return Ok(token);
        }

        let (token, ttl) = fetch().await?;
        *self.mem.write().await = Some(MemToken {
            token: token.clone(),
            fetched: tokio::time::Instant::now(),
            ttl,
        });
        if !self.no_disk_cache
            && let Some(key) = &key
        {
            let _ = write_disk_cache(&self.tokens_dir, key, &token).await;
        }
        Ok(token)
    }
}

impl Default for TokenProvider {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(serde::Deserialize)]
struct MetadataTokenResp {
    access_token: String,
    #[serde(default)]
    expires_in: u64,
}

fn is_cloud_shell() -> bool {
    std::env::var("CLOUD_SHELL").is_ok_and(|v| v.eq_ignore_ascii_case("true") || v == "1")
}

fn metadata_hint_set() -> bool {
    is_cloud_shell()
        || env_nonempty("GCE_METADATA_HOST").is_some()
        || std::env::var("KCTL_USE_METADATA").as_deref() == Ok("1")
}

fn metadata_base_url() -> String {
    match env_nonempty("GCE_METADATA_HOST") {
        Some(host) => {
            let h = host.trim_end_matches('/');
            if h.starts_with("http://") || h.starts_with("https://") {
                h.to_string()
            } else {
                format!("http://{h}")
            }
        }
        None => "http://metadata.google.internal".to_string(),
    }
}

/// True when service-account impersonation or a custom credential file override
/// is active, in which case the metadata server token would represent the wrong
/// principal and must be bypassed in favor of `gcloud`.
async fn has_impersonation_or_cred_override() -> bool {
    if env_nonempty("CLOUDSDK_AUTH_IMPERSONATE_SERVICE_ACCOUNT").is_some()
        || env_nonempty("CLOUDSDK_AUTH_CREDENTIAL_FILE_OVERRIDE").is_some()
    {
        return true;
    }
    let sections = read_active_gcloud_config().await;
    sections
        .get("auth")
        .and_then(|s| s.get("impersonate_service_account"))
        .is_some_and(|v| !v.trim().is_empty())
}

/// Fetch an OAuth bearer token from the GCE / Cloud Shell metadata server.
/// Returns `None` on any network/HTTP error so callers fall back cleanly.
async fn fetch_metadata_token(base_url: &str) -> Option<(String, Duration)> {
    crate::ensure_crypto_provider();
    let url = format!(
        "{}/computeMetadata/v1/instance/service-accounts/default/token",
        base_url.trim_end_matches('/')
    );
    let client = reqwest::Client::builder()
        .no_proxy()
        .connect_timeout(METADATA_CONNECT_TIMEOUT)
        .timeout(METADATA_TIMEOUT)
        .build()
        .ok()?;
    let resp = match client
        .get(&url)
        .header("Metadata-Flavor", "Google")
        .send()
        .await
    {
        Ok(r) => r,
        Err(e) => {
            tracing::debug!("metadata server token request failed: {e}");
            return None;
        }
    };
    if !resp.status().is_success() {
        tracing::debug!(status = %resp.status(), "metadata server token returned non-200");
        return None;
    }
    let body: MetadataTokenResp = match resp.json().await {
        Ok(b) => b,
        Err(e) => {
            tracing::debug!("metadata server token JSON parse failed: {e}");
            return None;
        }
    };
    let token = body.access_token.trim().to_string();
    if token.is_empty() {
        return None;
    }
    let ttl = if body.expires_in > 90 {
        Duration::from_secs(body.expires_in - 60).min(MEM_TTL)
    } else if body.expires_in > 0 {
        Duration::from_secs(body.expires_in).min(MEM_TTL)
    } else {
        MEM_TTL
    };
    Some((token, ttl))
}

async fn fetch_fresh_token() -> Result<(String, Duration), AuthError> {
    let can_use_metadata = !has_impersonation_or_cred_override().await;
    if can_use_metadata
        && metadata_hint_set()
        && let Some(tok) = fetch_metadata_token(&metadata_base_url()).await
    {
        tracing::debug!("fetched access token from metadata server fast-path");
        return Ok(tok);
    }
    match fetch_gcloud_token().await {
        Ok(tok) => Ok((tok, MEM_TTL)),
        Err(AuthError::GcloudNotFound) if can_use_metadata => {
            if let Some(tok) = fetch_metadata_token(&metadata_base_url()).await {
                tracing::debug!("fetched access token from metadata server fallback (no gcloud)");
                return Ok(tok);
            }
            Err(AuthError::GcloudNotFound)
        }
        Err(e) => Err(e),
    }
}

async fn fetch_gcloud_token() -> Result<String, AuthError> {
    let fut = tokio::process::Command::new("gcloud")
        .args(["auth", "print-access-token"])
        .output();
    let out = match tokio::time::timeout(GCLOUD_TIMEOUT, fut).await {
        Err(_) => return Err(AuthError::Timeout),
        Ok(Err(e)) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(AuthError::GcloudNotFound);
        }
        Ok(Err(e)) => return Err(AuthError::Io(e)),
        Ok(Ok(out)) => out,
    };
    let token = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if !out.status.success() || token.is_empty() {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(AuthError::GcloudFailed(if err.is_empty() {
            "no token".into()
        } else {
            err
        }));
    }
    Ok(token)
}

fn gcloud_config_dir() -> PathBuf {
    match std::env::var("CLOUDSDK_CONFIG") {
        Ok(v) if !v.trim().is_empty() => PathBuf::from(v.trim()),
        _ => dirs::home_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .join(".config")
            .join("gcloud"),
    }
}

/// Parse the active gcloud configuration INI without a subprocess (async reads).
async fn read_active_gcloud_config() -> BTreeMap<String, BTreeMap<String, String>> {
    let cfg_dir = gcloud_config_dir();
    let active = match std::env::var("CLOUDSDK_ACTIVE_CONFIG_NAME") {
        Ok(v) if !v.trim().is_empty() => v.trim().to_string(),
        _ => tokio::fs::read_to_string(cfg_dir.join("active_config"))
            .await
            .map(|s| s.trim().to_string())
            .unwrap_or_default(),
    };
    let active = if active.is_empty() {
        "default".to_string()
    } else {
        active
    };
    let Ok(text) = tokio::fs::read_to_string(
        cfg_dir
            .join("configurations")
            .join(format!("config_{active}")),
    )
    .await
    else {
        return BTreeMap::new();
    };
    let mut sections: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
    let mut current = String::new();
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            current = line[1..line.len() - 1].trim().to_string();
            sections.entry(current.clone()).or_default();
        } else if let Some((k, v)) = line.split_once('=') {
            sections
                .entry(current.clone())
                .or_default()
                .insert(k.trim().to_string(), v.trim().to_string());
        }
    }
    sections
}

fn env_nonempty(key: &str) -> Option<String> {
    std::env::var(key)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

/// Principal-specific cache key (account + impersonation + credential override).
/// None when an explicit env token is set or no account can be determined.
pub async fn principal_key() -> Option<String> {
    if env_nonempty("CLOUDSDK_AUTH_ACCESS_TOKEN").is_some()
        || env_nonempty("CLOUDSDK_AUTH_ACCESS_TOKEN_FILE").is_some()
    {
        return None;
    }
    let sections = read_active_gcloud_config().await;
    let account = env_nonempty("CLOUDSDK_CORE_ACCOUNT")
        .or_else(|| sections.get("core").and_then(|s| s.get("account")).cloned())
        .or_else(|| sections.get("").and_then(|s| s.get("account")).cloned())
        .or_else(|| metadata_hint_set().then(|| "metadata-default".to_string()))?;
    let impersonate = env_nonempty("CLOUDSDK_AUTH_IMPERSONATE_SERVICE_ACCOUNT")
        .or_else(|| {
            sections
                .get("auth")
                .and_then(|s| s.get("impersonate_service_account"))
                .cloned()
        })
        .unwrap_or_default();
    let cred_override = env_nonempty("CLOUDSDK_AUTH_CREDENTIAL_FILE_OVERRIDE").unwrap_or_default();
    if impersonate.is_empty() && cred_override.is_empty() {
        Some(account)
    } else {
        Some(format!("{account}|imp={impersonate}|cred={cred_override}"))
    }
}

/// Active gcloud project (env CLOUDSDK_CORE_PROJECT > active config INI).
/// Used as the TUI default scope when no profile org_id is configured.
pub async fn active_gcloud_project() -> Option<String> {
    if let Some(p) = env_nonempty("CLOUDSDK_CORE_PROJECT") {
        return Some(p);
    }
    let sections = read_active_gcloud_config().await;
    sections
        .get("core")
        .and_then(|s| s.get("project"))
        .cloned()
        .filter(|p| !p.is_empty())
}

fn cache_file(dir: &Path, key: &str) -> PathBuf {
    let hash = hex(&Sha256::digest(key.as_bytes()));
    dir.join(format!("{hash}.json"))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[derive(serde::Serialize, serde::Deserialize)]
struct DiskToken {
    token: String,
    fetched_at: u64,
}

fn now_epoch() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

async fn read_disk_cache(dir: &Path, key: &str) -> Option<String> {
    let raw = tokio::fs::read_to_string(cache_file(dir, key)).await.ok()?;
    let disk: DiskToken = serde_json::from_str(&raw).ok()?;
    let age = now_epoch().saturating_sub(disk.fetched_at);
    if age < DISK_TTL.as_secs() && !disk.token.is_empty() {
        Some(disk.token)
    } else {
        None
    }
}

async fn write_disk_cache(dir: &Path, key: &str, token: &str) -> std::io::Result<()> {
    tokio::fs::create_dir_all(dir).await?;
    let path = cache_file(dir, key);
    let body = serde_json::to_string(&DiskToken {
        token: token.to_string(),
        fetched_at: now_epoch(),
    })
    .unwrap_or_default();
    tokio::fs::write(&path, body).await?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        tokio::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn static_token_bypasses_everything() {
        let p = TokenProvider::static_token("test-token");
        assert_eq!(p.token(false).await.unwrap(), "test-token");
        assert_eq!(p.token(true).await.unwrap(), "test-token");
    }

    #[tokio::test]
    async fn disk_cache_roundtrip_and_ttl() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().to_path_buf();
        write_disk_cache(&dir, "user@example.com", "tok")
            .await
            .unwrap();
        assert_eq!(
            read_disk_cache(&dir, "user@example.com").await.as_deref(),
            Some("tok")
        );
        assert_eq!(read_disk_cache(&dir, "other@example.com").await, None);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = tokio::fs::metadata(cache_file(&dir, "user@example.com"))
                .await
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        // Expired entry is rejected.
        let stale = DiskToken {
            token: "old".into(),
            fetched_at: now_epoch() - DISK_TTL.as_secs() - 10,
        };
        tokio::fs::write(
            cache_file(&dir, "stale"),
            serde_json::to_string(&stale).unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(read_disk_cache(&dir, "stale").await, None);
    }

    // Unix-only: fakes gcloud with a /bin/sh script + chmod + ':' PATH separator.
    #[cfg(unix)]
    #[tokio::test]
    async fn gcloud_config_and_token_paths() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg = tmp.path().join("gcloud-config");
        tokio::fs::create_dir_all(cfg.join("configurations"))
            .await
            .unwrap();
        tokio::fs::write(cfg.join("active_config"), "default")
            .await
            .unwrap();
        tokio::fs::write(
            cfg.join("configurations/config_default"),
            "[core]\naccount = user@example.com\nproject = proj-123\n[auth]\nimpersonate_service_account = sa@x.iam.gserviceaccount.com\n",
        ).await.unwrap();
        let bin = tmp.path().join("bin");
        tokio::fs::create_dir_all(&bin).await.unwrap();
        let gcloud = bin.join("gcloud");
        tokio::fs::write(&gcloud, "#!/bin/sh\necho fake-gcloud-token\n")
            .await
            .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            tokio::fs::set_permissions(&gcloud, std::fs::Permissions::from_mode(0o755))
                .await
                .unwrap();
        }
        let saved_path = std::env::var("PATH").ok();
        unsafe {
            std::env::set_var("CLOUDSDK_CONFIG", &cfg);
            std::env::remove_var("CLOUDSDK_ACTIVE_CONFIG_NAME");
            std::env::remove_var("CLOUDSDK_AUTH_ACCESS_TOKEN");
            std::env::remove_var("CLOUDSDK_AUTH_ACCESS_TOKEN_FILE");
            std::env::remove_var("CLOUDSDK_CORE_ACCOUNT");
            std::env::remove_var("CLOUDSDK_CORE_PROJECT");
            std::env::remove_var("CLOUDSDK_AUTH_IMPERSONATE_SERVICE_ACCOUNT");
            std::env::remove_var("CLOUDSDK_AUTH_CREDENTIAL_FILE_OVERRIDE");
            std::env::set_var("KCTL_CACHE_DIR", tmp.path().join("cache"));
            std::env::remove_var("KCTL_NO_TOKEN_CACHE");
            std::env::set_var(
                "PATH",
                format!(
                    "{}:{}",
                    bin.display(),
                    saved_path.clone().unwrap_or_default()
                ),
            );
        }

        assert_eq!(active_gcloud_project().await.as_deref(), Some("proj-123"));
        let key = principal_key().await.unwrap();
        assert!(
            key.starts_with("user@example.com|imp=sa@x.iam.gserviceaccount.com|cred="),
            "key={key}"
        );

        let p = TokenProvider::new();
        assert_eq!(p.token(false).await.unwrap(), "fake-gcloud-token");
        assert_eq!(p.token(false).await.unwrap(), "fake-gcloud-token");
        assert_eq!(p.token(true).await.unwrap(), "fake-gcloud-token");

        unsafe {
            std::env::set_var("CLOUDSDK_AUTH_ACCESS_TOKEN", "env-tok");
        }
        assert_eq!(p.token(false).await.unwrap(), "env-tok");
        assert!(principal_key().await.is_none());
        unsafe {
            std::env::remove_var("CLOUDSDK_AUTH_ACCESS_TOKEN");
        }

        let tokfile = tmp.path().join("tok");
        tokio::fs::write(&tokfile, "file-tok\n").await.unwrap();
        unsafe {
            std::env::set_var("CLOUDSDK_AUTH_ACCESS_TOKEN_FILE", &tokfile);
        }
        assert_eq!(TokenProvider::new().token(false).await.unwrap(), "file-tok");
        unsafe {
            std::env::remove_var("CLOUDSDK_AUTH_ACCESS_TOKEN_FILE");
        }

        tokio::fs::write(&gcloud, "#!/bin/sh\necho oops >&2\nexit 1\n")
            .await
            .unwrap();
        let err = TokenProvider::new().token(true).await.unwrap_err();
        assert!(matches!(err, AuthError::GcloudFailed(_)), "{err:?}");

        unsafe {
            std::env::set_var("PATH", "/nonexistent-dir-xyz");
        }
        let err = TokenProvider::new().token(true).await.unwrap_err();
        assert!(matches!(err, AuthError::GcloudNotFound), "{err:?}");

        unsafe {
            if let Some(p) = saved_path {
                std::env::set_var("PATH", p);
            }
            std::env::remove_var("CLOUDSDK_CONFIG");
            std::env::remove_var("KCTL_CACHE_DIR");
        }
    }

    #[tokio::test]
    async fn metadata_server_token_fast_path_and_error_fallback() {
        use wiremock::matchers::{header, method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let srv = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(
                "/computeMetadata/v1/instance/service-accounts/default/token",
            ))
            .and(header("Metadata-Flavor", "Google"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "access_token": "meta-tok-123",
                "expires_in": 1800,
                "token_type": "Bearer"
            })))
            .mount(&srv)
            .await;

        let (tok, ttl) = fetch_metadata_token(&srv.uri()).await.unwrap();
        assert_eq!(tok, "meta-tok-123");
        assert_eq!(ttl, Duration::from_secs(1740));

        // Non-200 returns None cleanly so callers fall back to gcloud.
        let bad = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(404))
            .mount(&bad)
            .await;
        assert!(fetch_metadata_token(&bad.uri()).await.is_none());
    }

    fn memory_only_provider() -> TokenProvider {
        TokenProvider {
            static_token: None,
            mem: RwLock::new(None),
            refresh: Mutex::new(()),
            tokens_dir: PathBuf::new(),
            no_disk_cache: true,
        }
    }

    #[tokio::test]
    async fn warm_cache_hit_bypasses_refresh_mutex_under_concurrency() {
        let provider = std::sync::Arc::new(memory_only_provider());
        let first = provider
            .token_with(false, || async { Ok(("warm-tok".to_string(), MEM_TTL)) })
            .await
            .unwrap();
        assert_eq!(first, "warm-tok");

        // Hold the refresh mutex exclusively to prove concurrent warm reads take
        // the RwLock fast-path and never block on self.refresh.
        let _held = provider.refresh.lock().await;
        let futs = (0..16).map(|_| {
            let p = provider.clone();
            async move {
                p.token_with(false, || async {
                    Err(AuthError::GcloudFailed(
                        "warm cache hit must not invoke fetch".into(),
                    ))
                })
                .await
            }
        });
        let results = tokio::time::timeout(Duration::from_secs(1), futures::future::join_all(futs))
            .await
            .expect("warm hits deadlocked on refresh mutex");
        for res in results {
            assert_eq!(res.unwrap(), "warm-tok");
        }
    }

    #[tokio::test]
    async fn single_flight_cold_miss_fetches_once() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let provider = Arc::new(memory_only_provider());
        let fetches = Arc::new(AtomicUsize::new(0));
        let futs = (0..16).map(|_| {
            let p = provider.clone();
            let f = fetches.clone();
            async move {
                p.token_with(false, || async move {
                    let n = f.fetch_add(1, Ordering::SeqCst) + 1;
                    tokio::task::yield_now().await;
                    Ok((format!("tok-{n}"), MEM_TTL))
                })
                .await
            }
        });
        let results = futures::future::join_all(futs).await;
        assert_eq!(fetches.load(Ordering::SeqCst), 1);
        for res in results {
            assert_eq!(res.unwrap(), "tok-1");
        }
    }

    #[tokio::test]
    async fn force_refresh_respects_reuse_window_and_ttl_expiry() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let provider = Arc::new(memory_only_provider());
        let fetches = Arc::new(AtomicUsize::new(0));
        let do_fetch = |f: Arc<AtomicUsize>| async move {
            let n = f.fetch_add(1, Ordering::SeqCst) + 1;
            tokio::task::yield_now().await;
            Ok((format!("tok-{n}"), MEM_TTL))
        };

        assert_eq!(
            provider
                .token_with(false, || do_fetch(fetches.clone()))
                .await
                .unwrap(),
            "tok-1"
        );
        assert_eq!(fetches.load(Ordering::SeqCst), 1);

        // Concurrent forced refreshes within FORCE_REUSE_WINDOW reuse tok-1.
        let within_window = futures::future::join_all((0..8).map(|_| {
            let p = provider.clone();
            let f = fetches.clone();
            async move { p.token_with(true, || do_fetch(f)).await }
        }))
        .await;
        assert_eq!(fetches.load(Ordering::SeqCst), 1);
        for r in within_window {
            assert_eq!(r.unwrap(), "tok-1");
        }

        // Backdate cached token past FORCE_REUSE_WINDOW -> concurrent force=true triggers one fetch.
        if let Some(m) = provider.mem.write().await.as_mut() {
            m.fetched = tokio::time::Instant::now()
                .checked_sub(FORCE_REUSE_WINDOW + Duration::from_secs(1))
                .expect("instant backdate");
        }
        let forced = futures::future::join_all((0..8).map(|_| {
            let p = provider.clone();
            let f = fetches.clone();
            async move { p.token_with(true, || do_fetch(f)).await }
        }))
        .await;
        assert_eq!(fetches.load(Ordering::SeqCst), 2);
        for r in forced {
            assert_eq!(r.unwrap(), "tok-2");
        }

        // Expire cached token TTL -> concurrent force=false triggers one fetch.
        if let Some(m) = provider.mem.write().await.as_mut() {
            m.ttl = Duration::ZERO;
        }
        let expired = futures::future::join_all((0..8).map(|_| {
            let p = provider.clone();
            let f = fetches.clone();
            async move { p.token_with(false, || do_fetch(f)).await }
        }))
        .await;
        assert_eq!(fetches.load(Ordering::SeqCst), 3);
        for r in expired {
            assert_eq!(r.unwrap(), "tok-3");
        }
    }
}
