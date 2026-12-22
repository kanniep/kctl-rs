//! Async single-flight credential cache (in-memory TTL + optional `0600` disk cache).
//!
//! Powers AWS STS `(account_id, role_name)` sessions, Azure Entra bearer tokens,
//! and HWC IAM `X-Subject-Token` caches without stampedes or blocking disk I/O.

use std::collections::HashMap;
use std::fmt::Display;
use std::future::Future;
use std::hash::Hash;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::{Mutex, RwLock};

use crate::error::CloudError;

/// Default early-refresh margin before credential expiry (5 minutes).
pub const DEFAULT_REFRESH_MARGIN: Duration = Duration::from_secs(300);

/// A cached credential paired with its UNIX-epoch expiration timestamp (seconds).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CachedCredential<V> {
    pub value: V,
    pub expires_at_unix: i64,
}

impl<V> CachedCredential<V> {
    pub fn new(value: V, expires_at_unix: i64) -> Self {
        Self {
            value,
            expires_at_unix,
        }
    }

    /// Construct a credential expiring `ttl` seconds from now.
    pub fn with_ttl(value: V, ttl: Duration) -> Self {
        let now = now_unix_secs();
        Self {
            value,
            expires_at_unix: now.saturating_add(ttl.as_secs() as i64),
        }
    }

    /// True if the credential is still valid with at least `margin` remaining.
    pub fn is_fresh(&self, margin: Duration) -> bool {
        let now = now_unix_secs();
        self.expires_at_unix > now.saturating_add(margin.as_secs() as i64)
    }
}

/// Async single-flight credential cache with optional `0600` disk persistence.
pub struct CredentialCache<K, V> {
    in_memory: RwLock<HashMap<K, CachedCredential<V>>>,
    key_locks: Mutex<HashMap<K, Arc<Mutex<()>>>>,
    refresh_margin: Duration,
    disk_dir: Option<PathBuf>,
}

impl<K, V> Default for CredentialCache<K, V>
where
    K: Eq + Hash + Clone + Display,
    V: Clone + Serialize + DeserializeOwned,
{
    fn default() -> Self {
        Self::new(DEFAULT_REFRESH_MARGIN)
    }
}

impl<K, V> CredentialCache<K, V>
where
    K: Eq + Hash + Clone + Display,
    V: Clone + Serialize + DeserializeOwned,
{
    pub fn new(refresh_margin: Duration) -> Self {
        Self {
            in_memory: RwLock::new(HashMap::new()),
            key_locks: Mutex::new(HashMap::new()),
            refresh_margin,
            disk_dir: None,
        }
    }

    /// Enable `0600` SHA-256-keyed disk caching inside `dir`.
    pub fn with_disk_dir(mut self, dir: PathBuf) -> Self {
        self.disk_dir = Some(dir);
        self
    }

    /// Enable `0600` disk caching under `kctl_core::paths::tokens_dir()/<namespace>`.
    pub fn with_default_disk_namespace(self, namespace: &str) -> Self {
        self.with_disk_dir(kctl_core::paths::tokens_dir().join(namespace))
    }

    /// Return a fresh cached credential or invoke `fetch` once under a per-key
    /// single-flight lock.
    pub async fn get_or_refresh<F, Fut>(
        &self,
        key: &K,
        force_refresh: bool,
        fetch: F,
    ) -> Result<V, CloudError>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<CachedCredential<V>, CloudError>>,
    {
        if !force_refresh {
            let guard = self.in_memory.read().await;
            if let Some(entry) = guard.get(key)
                && entry.is_fresh(self.refresh_margin)
            {
                return Ok(entry.value.clone());
            }
        }

        let key_lock = {
            let mut locks = self.key_locks.lock().await;
            Arc::clone(
                locks
                    .entry(key.clone())
                    .or_insert_with(|| Arc::new(Mutex::new(()))),
            )
        };
        let _flight = key_lock.lock().await;

        if !force_refresh {
            let guard = self.in_memory.read().await;
            if let Some(entry) = guard.get(key)
                && entry.is_fresh(self.refresh_margin)
            {
                return Ok(entry.value.clone());
            }
        }

        if !force_refresh
            && let Some(entry) = self.read_disk(key).await
            && entry.is_fresh(self.refresh_margin)
        {
            let val = entry.value.clone();
            self.in_memory.write().await.insert(key.clone(), entry);
            return Ok(val);
        }

        let fresh = fetch().await?;
        let val = fresh.value.clone();
        self.write_disk(key, &fresh).await;
        self.in_memory.write().await.insert(key.clone(), fresh);
        Ok(val)
    }

    /// Evict a single key from memory and disk.
    pub async fn invalidate(&self, key: &K) {
        self.in_memory.write().await.remove(key);
        if let Some(path) = self.disk_path(key) {
            let _ = tokio::fs::remove_file(path).await;
        }
    }

    /// Clear all in-memory cached credentials.
    pub async fn clear(&self) {
        self.in_memory.write().await.clear();
    }

    fn disk_path(&self, key: &K) -> Option<PathBuf> {
        let dir = self.disk_dir.as_ref()?;
        let mut hasher = Sha256::new();
        hasher.update(key.to_string().as_bytes());
        let digest = hasher.finalize();
        let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
        Some(dir.join(format!("{hex}.json")))
    }

    async fn read_disk(&self, key: &K) -> Option<CachedCredential<V>> {
        let path = self.disk_path(key)?;
        let bytes = tokio::fs::read(&path).await.ok()?;
        serde_json::from_slice(&bytes).ok()
    }

    async fn write_disk(&self, key: &K, entry: &CachedCredential<V>) {
        let Some(path) = self.disk_path(key) else {
            return;
        };
        let Some(parent) = path.parent() else {
            return;
        };
        if tokio::fs::create_dir_all(parent).await.is_err() {
            return;
        }
        let Ok(bytes) = serde_json::to_vec(entry) else {
            return;
        };
        if tokio::fs::write(&path, bytes).await.is_ok() {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let perms = std::fs::Permissions::from_mode(0o600);
                let _ = tokio::fs::set_permissions(&path, perms).await;
            }
        }
    }
}

fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    #[tokio::test]
    async fn single_flight_deduplicates_concurrent_fetches() {
        let cache: Arc<CredentialCache<String, String>> =
            Arc::new(CredentialCache::new(Duration::from_secs(60)));
        let fetches = Arc::new(AtomicUsize::new(0));

        let mut handles = Vec::new();
        for _ in 0..8 {
            let c = Arc::clone(&cache);
            let f = Arc::clone(&fetches);
            handles.push(tokio::spawn(async move {
                c.get_or_refresh(&"acct-1:role".to_string(), false, || async move {
                    f.fetch_add(1, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_millis(15)).await;
                    Ok(CachedCredential::with_ttl(
                        "tok-abc".to_string(),
                        Duration::from_secs(3600),
                    ))
                })
                .await
                .unwrap()
            }));
        }

        for h in handles {
            assert_eq!(h.await.unwrap(), "tok-abc");
        }
        assert_eq!(fetches.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn disk_cache_round_trip_and_invalidate() {
        let dir = tempfile::tempdir().unwrap();
        let key = "tenant:sub".to_string();

        let cache1: CredentialCache<String, String> =
            CredentialCache::new(Duration::from_secs(30)).with_disk_dir(dir.path().to_path_buf());
        let v1 = cache1
            .get_or_refresh(&key, false, || async {
                Ok(CachedCredential::with_ttl(
                    "disk-tok".to_string(),
                    Duration::from_secs(3600),
                ))
            })
            .await
            .unwrap();
        assert_eq!(v1, "disk-tok");

        let cache2: CredentialCache<String, String> =
            CredentialCache::new(Duration::from_secs(30)).with_disk_dir(dir.path().to_path_buf());
        let fetched = Arc::new(AtomicUsize::new(0));
        let f_c = Arc::clone(&fetched);
        let v2 = cache2
            .get_or_refresh(&key, false, || async move {
                f_c.fetch_add(1, Ordering::SeqCst);
                Ok(CachedCredential::with_ttl(
                    "should-not-run".to_string(),
                    Duration::from_secs(3600),
                ))
            })
            .await
            .unwrap();
        assert_eq!(v2, "disk-tok");
        assert_eq!(fetched.load(Ordering::SeqCst), 0);

        cache2.invalidate(&key).await;
        let v3 = cache2
            .get_or_refresh(&key, false, || async {
                Ok(CachedCredential::with_ttl(
                    "fresh-tok".to_string(),
                    Duration::from_secs(3600),
                ))
            })
            .await
            .unwrap();
        assert_eq!(v3, "fresh-tok");
    }
}
