//! Pooled HTTP/2 GcpClient: retry/backoff, quota header, streaming pagination, 401 refresh.
//!
//! Spec: docs/plan/02-transport-auth-and-lro.md (sections 1 and 5).
//!
//! Fully async, zero thread pools:
//! - hickory-dns async resolver (reqwest feature) instead of the getaddrinfo
//!   blocking threadpool;
//! - bundled Mozilla X.509 roots via tls_certs_only (no blocking OS cert-store
//!   reads; works in static musl binaries and minimal containers);
//! - optional custom CA bundle (KCTL_CA_BUNDLE / SSL_CERT_FILE) read via tokio::fs;
//! - iter_pages is a lazy async Stream: one page per poll, backpressure-friendly.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use futures::TryStreamExt;
use reqwest::Method;
use serde_json::Value;
use tokio::sync::Semaphore;

use crate::auth::TokenProvider;
use crate::error::GcpApiError;

const RETRYABLE_STATUSES: [u16; 4] = [429, 500, 503, 529];
const DEFAULT_MAX_CONNECTIONS: usize = 40;
const DEFAULT_RETRIES: usize = 4;
const DEFAULT_READ_TIMEOUT: Duration = Duration::from_secs(45);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_PAGES: usize = 10_000;

/// True when a 403 response is specifically caused by the caller lacking
/// `serviceusage.services.use` on the `x-goog-user-project` quota project
/// (common when running under a service account with a human profile configured).
fn is_quota_project_denied(status: u16, body: &str) -> bool {
    if status != 403 {
        return false;
    }
    let lower = body.to_ascii_lowercase();
    lower.contains("user_project_denied")
        || lower.contains("permission to use project")
        || lower.contains("cannot be used for api calls")
        || lower.contains("x-goog-user-project")
}

fn default_backoff() -> Vec<Duration> {
    [1.0, 2.0, 4.0, 8.0]
        .into_iter()
        .map(Duration::from_secs_f64)
        .collect()
}

fn quota_minute_backoff() -> Vec<Duration> {
    [15.0, 25.0, 35.0, 45.0]
        .into_iter()
        .map(Duration::from_secs_f64)
        .collect()
}

/// Per-request options (query params, JSON body, quota header, timeout).
#[derive(Debug, Clone, Default)]
pub struct RequestOpts {
    pub params: Vec<(String, String)>,
    pub body: Option<Value>,
    /// Mark the call as quota-bearing (CAI). The header is sent whenever a
    /// quota project is configured, matching Python kctl semantics.
    pub quota: bool,
    pub timeout: Option<Duration>,
}

impl RequestOpts {
    pub fn with_param(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.params.push((key.into(), value.into()));
        self
    }
    pub fn with_body(mut self, body: Value) -> Self {
        self.body = Some(body);
        self
    }
    pub fn with_quota(mut self) -> Self {
        self.quota = true;
        self
    }
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = Some(timeout);
        self
    }
}

pub use kctl_cloud::audit::{AUDIT_CAP, AuditEntry, AuditLog, new_audit_log, push_audit};

/// Native GCP REST client (HTTP/2 + rustls). All reads and mutations go through it.
pub struct GcpClient {
    http: reqwest::Client,
    tokens: Arc<TokenProvider>,
    quota_project: Option<String>,
    /// Set to true if the active principal gets 403 USER_PROJECT_DENIED on x-goog-user-project.
    quota_disabled: AtomicBool,
    /// CAI scope paths (e.g. "folders/123") that returned 403/denied this session.
    cai_denied_roots: Arc<std::sync::Mutex<std::collections::HashSet<String>>>,
    max_retries: usize,
    retry_delays: Vec<Duration>,
    quota_delays: Vec<Duration>,
    request_sem: Arc<Semaphore>,
    audit: Option<AuditLog>,
}

/// Install the ring crypto provider as the process-wide rustls default.
/// Idempotent (ignored if already installed). reqwest uses rustls-no-provider
/// so static musl builds avoid aws-lc-rs/cmake; a provider must be installed
/// before any TLS client is built.
// ring is chosen over aws-lc-rs for static musl builds (no cmake/C++); the
// deprecation only notes ring lacks post-quantum hybrid KEX, acceptable here.
pub fn ensure_crypto_provider() {
    kctl_cloud::http_pool::ensure_crypto_provider();
}

/// Minimal HTTPS client with bundled Mozilla roots + ring provider (no GCP
/// auth/quota/retry). Used by the self-update engine for GitHub Releases and
/// Artifact Registry Generic downloads.
pub async fn plain_https_client() -> Result<reqwest::Client, GcpApiError> {
    ensure_crypto_provider();
    let roots: Vec<reqwest::tls::Certificate> = webpki_root_certs::TLS_SERVER_ROOT_CERTS
        .iter()
        .filter_map(|c| reqwest::tls::Certificate::from_der(c.as_ref()).ok())
        .collect();
    reqwest::Client::builder()
        .user_agent(concat!("kctl-rs/", env!("CARGO_PKG_VERSION")))
        .tls_certs_only(roots)
        .build()
        .map_err(|e| GcpApiError::transport(format!("cannot build HTTP client: {e}")))
}

impl GcpClient {
    /// Build the pooled client. Async because an optional custom CA bundle is
    /// read with tokio::fs; everything else is non-blocking initialization.
    pub async fn new(
        tokens: Arc<TokenProvider>,
        quota_project: Option<String>,
    ) -> Result<Self, GcpApiError> {
        ensure_crypto_provider();
        let max_conn = std::env::var("KCTL_HTTP_MAX_CONNECTIONS")
            .ok()
            .and_then(|v| v.trim().parse::<usize>().ok())
            .filter(|n| *n > 0)
            .unwrap_or(DEFAULT_MAX_CONNECTIONS);

        // Bundled Mozilla roots: no OS cert-store I/O, static-binary friendly.
        let mut roots: Vec<reqwest::tls::Certificate> = webpki_root_certs::TLS_SERVER_ROOT_CERTS
            .iter()
            .filter_map(|c| reqwest::tls::Certificate::from_der(c.as_ref()).ok())
            .collect();
        let ca_bundle = std::env::var("KCTL_CA_BUNDLE")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .or_else(|| {
                std::env::var("SSL_CERT_FILE")
                    .ok()
                    .filter(|s| !s.trim().is_empty())
            });
        if let Some(path) = ca_bundle {
            let pem = tokio::fs::read(path.trim()).await.map_err(|e| {
                GcpApiError::transport(format!("cannot read CA bundle {path}: {e}"))
            })?;
            let extra = reqwest::tls::Certificate::from_pem_bundle(&pem)
                .map_err(|e| GcpApiError::transport(format!("invalid CA bundle {path}: {e}")))?;
            roots.extend(extra);
        }

        let http = reqwest::Client::builder()
            .connect_timeout(CONNECT_TIMEOUT)
            .pool_max_idle_per_host(max_conn)
            .user_agent(concat!("kctl-rs/", env!("CARGO_PKG_VERSION")))
            .tls_certs_only(roots)
            .build()
            .map_err(|e| GcpApiError::transport(format!("cannot build HTTP client: {e}")))?;
        Ok(Self {
            http,
            tokens,
            quota_project,
            quota_disabled: AtomicBool::new(false),
            cai_denied_roots: Arc::new(std::sync::Mutex::new(std::collections::HashSet::new())),
            max_retries: DEFAULT_RETRIES,
            retry_delays: default_backoff(),
            quota_delays: quota_minute_backoff(),
            request_sem: Arc::new(Semaphore::new(max_conn)),
            audit: None,
        })
    }

    /// Whether a CAI scope path (e.g. `folders/123`) was denied earlier this session.
    pub fn is_cai_denied(&self, scope_path: &str) -> bool {
        self.cai_denied_roots
            .lock()
            .map(|g| g.contains(scope_path))
            .unwrap_or(false)
    }

    /// Remember that a CAI scope path was denied so subsequent views skip retrying it.
    pub fn mark_cai_denied(&self, scope_path: &str) {
        if let Ok(mut g) = self.cai_denied_roots.lock() {
            g.insert(scope_path.to_string());
        }
    }

    /// Override retry backoff schedule (tests use millisecond delays).
    pub fn with_retry_delays(mut self, delays: Vec<Duration>) -> Self {
        self.retry_delays = delays;
        self
    }

    /// Override per-minute-quota backoff schedule (tests).
    pub fn with_quota_delays(mut self, delays: Vec<Duration>) -> Self {
        self.quota_delays = delays;
        self
    }

    /// Attach a shared audit log; every API response is recorded into it.
    pub fn with_audit(mut self, log: AuditLog) -> Self {
        self.audit = Some(log);
        self
    }

    fn record_audit(&self, method: &Method, url: &str, status: u16, ms: u64) {
        push_audit(self.audit.as_ref(), method.as_str(), url, status, ms);
    }

    pub fn quota_project(&self) -> Option<&str> {
        if self.quota_disabled.load(Ordering::Relaxed) {
            None
        } else {
            self.quota_project.as_deref()
        }
    }

    /// Shared GCP token provider (reused by Vertex AI narration/agent clients).
    pub fn tokens(&self) -> Arc<TokenProvider> {
        self.tokens.clone()
    }

    /// One REST call with retry/backoff, quota header (with auto-fallback on 403
    /// USER_PROJECT_DENIED for service accounts), and single 401 re-fetch.
    pub async fn request(
        &self,
        method: Method,
        url: &str,
        opts: RequestOpts,
    ) -> Result<Value, GcpApiError> {
        let mut force_refresh = false;
        let mut refreshed = false;
        let mut dropped_quota = false;
        for attempt in 0..=self.max_retries {
            let token = self
                .tokens
                .token(force_refresh)
                .await
                .map_err(|e| GcpApiError::transport(format!("auth: {e}")))?;
            force_refresh = false;

            let permit = self
                .request_sem
                .acquire()
                .await
                .expect("client semaphore closed");
            let mut req = self
                .http
                .request(method.clone(), url)
                .bearer_auth(token)
                .timeout(opts.timeout.unwrap_or(DEFAULT_READ_TIMEOUT));
            if !opts.params.is_empty() {
                req = req.query(&opts.params);
            }
            if let Some(body) = &opts.body {
                req = req.json(body);
            }
            let sent_quota = self.quota_project().map(str::to_string);
            if let Some(qp) = &sent_quota {
                req = req.header("x-goog-user-project", qp);
            }

            let started = std::time::Instant::now();
            let resp = match req.send().await {
                Ok(r) => r,
                Err(e) => return Err(GcpApiError::transport(format!("{method} {url}: {e}"))),
            };
            let status = resp.status().as_u16();
            self.record_audit(&method, url, status, started.elapsed().as_millis() as u64);
            if (200..300).contains(&status) {
                let text = resp.text().await.unwrap_or_default();
                if text.trim().is_empty() {
                    return Ok(Value::Null);
                }
                return serde_json::from_str(&text).map_err(|e| GcpApiError {
                    status,
                    reason: None,
                    message: format!("invalid JSON response from {url}: {e}"),
                    details: vec![],
                    quota_project: sent_quota,
                });
            }

            let text = resp.text().await.unwrap_or_default();
            if status == 401 && !refreshed {
                refreshed = true;
                force_refresh = true;
                tracing::debug!(url, "401 — refreshing token and replaying once");
                continue;
            }
            if sent_quota.is_some() && !dropped_quota && is_quota_project_denied(status, &text) {
                dropped_quota = true;
                self.quota_disabled.store(true, Ordering::Relaxed);
                tracing::warn!(
                    url,
                    "403 quota project denied — disabling x-goog-user-project and replaying once"
                );
                continue;
            }
            if RETRYABLE_STATUSES.contains(&status) && attempt < self.max_retries {
                let err = GcpApiError::from_body(status, &text, sent_quota.clone());
                let delay = self.retry_delay(attempt, &err);
                tracing::debug!(
                    url,
                    status,
                    attempt,
                    delay_ms = delay.as_millis() as u64,
                    "retrying"
                );
                drop(permit);
                tokio::time::sleep(delay).await;
                continue;
            }
            return Err(GcpApiError::from_body(status, &text, sent_quota));
        }
        unreachable!("retry loop always returns")
    }

    /// Like [`Self::request`] but returns the raw response body (media downloads).
    pub async fn request_bytes(
        &self,
        method: Method,
        url: &str,
        opts: RequestOpts,
    ) -> Result<Vec<u8>, GcpApiError> {
        let mut force_refresh = false;
        let mut refreshed = false;
        let mut dropped_quota = false;
        for attempt in 0..=self.max_retries {
            let token = self
                .tokens
                .token(force_refresh)
                .await
                .map_err(|e| GcpApiError::transport(format!("auth: {e}")))?;
            force_refresh = false;
            let permit = self
                .request_sem
                .acquire()
                .await
                .expect("client semaphore closed");
            let mut req = self
                .http
                .request(method.clone(), url)
                .bearer_auth(token)
                .timeout(opts.timeout.unwrap_or(DEFAULT_READ_TIMEOUT));
            if !opts.params.is_empty() {
                req = req.query(&opts.params);
            }
            let sent_quota = self.quota_project().map(str::to_string);
            if let Some(qp) = &sent_quota {
                req = req.header("x-goog-user-project", qp);
            }
            let started = std::time::Instant::now();
            let resp = match req.send().await {
                Ok(r) => r,
                Err(e) => return Err(GcpApiError::transport(format!("{method} {url}: {e}"))),
            };
            let status = resp.status().as_u16();
            self.record_audit(&method, url, status, started.elapsed().as_millis() as u64);
            if (200..300).contains(&status) {
                return resp
                    .bytes()
                    .await
                    .map(|b| b.to_vec())
                    .map_err(|e| GcpApiError::transport(format!("read body: {e}")));
            }
            let text = resp.text().await.unwrap_or_default();
            if status == 401 && !refreshed {
                refreshed = true;
                force_refresh = true;
                continue;
            }
            if sent_quota.is_some() && !dropped_quota && is_quota_project_denied(status, &text) {
                dropped_quota = true;
                self.quota_disabled.store(true, Ordering::Relaxed);
                continue;
            }
            if RETRYABLE_STATUSES.contains(&status) && attempt < self.max_retries {
                let err = GcpApiError::from_body(status, &text, sent_quota.clone());
                let delay = self.retry_delay(attempt, &err);
                drop(permit);
                tokio::time::sleep(delay).await;
                continue;
            }
            return Err(GcpApiError::from_body(status, &text, sent_quota));
        }
        unreachable!("retry loop always returns")
    }

    /// Like [`Self::request_bytes`] but returns the live [`reqwest::Response`] so
    /// callers can inspect headers/status (e.g. 206 Partial Content, 416 Range Not
    /// Satisfiable) and stream chunks without buffering large objects in RAM.
    pub async fn request_stream(
        &self,
        method: Method,
        url: &str,
        opts: RequestOpts,
        extra_headers: &[(String, String)],
        accept_statuses: &[u16],
    ) -> Result<reqwest::Response, GcpApiError> {
        let mut force_refresh = false;
        let mut refreshed = false;
        let mut dropped_quota = false;
        for attempt in 0..=self.max_retries {
            let token = self
                .tokens
                .token(force_refresh)
                .await
                .map_err(|e| GcpApiError::transport(format!("auth: {e}")))?;
            force_refresh = false;
            let permit = self
                .request_sem
                .acquire()
                .await
                .expect("client semaphore closed");
            let mut req = self
                .http
                .request(method.clone(), url)
                .bearer_auth(token)
                .timeout(opts.timeout.unwrap_or(DEFAULT_READ_TIMEOUT));
            if !opts.params.is_empty() {
                req = req.query(&opts.params);
            }
            for (k, v) in extra_headers {
                req = req.header(k.as_str(), v.as_str());
            }
            let sent_quota = self.quota_project().map(str::to_string);
            if let Some(qp) = &sent_quota {
                req = req.header("x-goog-user-project", qp);
            }
            let started = std::time::Instant::now();
            let resp = match req.send().await {
                Ok(r) => r,
                Err(e) => return Err(GcpApiError::transport(format!("{method} {url}: {e}"))),
            };
            let status = resp.status().as_u16();
            self.record_audit(&method, url, status, started.elapsed().as_millis() as u64);
            if (200..300).contains(&status) || accept_statuses.contains(&status) {
                return Ok(resp);
            }
            let text = resp.text().await.unwrap_or_default();
            if status == 401 && !refreshed {
                refreshed = true;
                force_refresh = true;
                continue;
            }
            if sent_quota.is_some() && !dropped_quota && is_quota_project_denied(status, &text) {
                dropped_quota = true;
                self.quota_disabled.store(true, Ordering::Relaxed);
                continue;
            }
            if RETRYABLE_STATUSES.contains(&status) && attempt < self.max_retries {
                let err = GcpApiError::from_body(status, &text, sent_quota.clone());
                let delay = self.retry_delay(attempt, &err);
                drop(permit);
                tokio::time::sleep(delay).await;
                continue;
            }
            return Err(GcpApiError::from_body(status, &text, sent_quota));
        }
        unreachable!("retry loop always returns")
    }

    /// Stream a local file as an HTTP request body (never buffers the file in RAM)
    /// and parse the JSON response. Re-opens the file if auth refresh or retry occurs.
    pub async fn upload_file(
        &self,
        method: Method,
        url: &str,
        opts: RequestOpts,
        file_path: &std::path::Path,
        content_type: &str,
    ) -> Result<Value, GcpApiError> {
        let meta = tokio::fs::metadata(file_path).await.map_err(|e| {
            GcpApiError::transport(format!("cannot stat {}: {e}", file_path.display()))
        })?;
        let content_len = meta.len();

        let mut force_refresh = false;
        let mut refreshed = false;
        let mut dropped_quota = false;
        for attempt in 0..=self.max_retries {
            let token = self
                .tokens
                .token(force_refresh)
                .await
                .map_err(|e| GcpApiError::transport(format!("auth: {e}")))?;
            force_refresh = false;
            let file = tokio::fs::File::open(file_path).await.map_err(|e| {
                GcpApiError::transport(format!("cannot open {}: {e}", file_path.display()))
            })?;
            let permit = self
                .request_sem
                .acquire()
                .await
                .expect("client semaphore closed");
            let mut req = self
                .http
                .request(method.clone(), url)
                .bearer_auth(token)
                .header("content-type", content_type)
                .header("content-length", content_len)
                .timeout(opts.timeout.unwrap_or(Duration::from_secs(300)))
                .body(file_body_stream(file));
            if !opts.params.is_empty() {
                req = req.query(&opts.params);
            }
            let sent_quota = self.quota_project().map(str::to_string);
            if let Some(qp) = &sent_quota {
                req = req.header("x-goog-user-project", qp);
            }
            let started = std::time::Instant::now();
            let resp = match req.send().await {
                Ok(r) => r,
                Err(e) => return Err(GcpApiError::transport(format!("{method} {url}: {e}"))),
            };
            let status = resp.status().as_u16();
            self.record_audit(&method, url, status, started.elapsed().as_millis() as u64);
            if (200..300).contains(&status) {
                let text = resp.text().await.unwrap_or_default();
                if text.trim().is_empty() {
                    return Ok(Value::Null);
                }
                return serde_json::from_str(&text).map_err(|e| GcpApiError {
                    status,
                    reason: None,
                    message: format!("invalid JSON response from {url}: {e}"),
                    details: vec![],
                    quota_project: sent_quota,
                });
            }
            let text = resp.text().await.unwrap_or_default();
            if status == 401 && !refreshed {
                refreshed = true;
                force_refresh = true;
                continue;
            }
            if sent_quota.is_some() && !dropped_quota && is_quota_project_denied(status, &text) {
                dropped_quota = true;
                self.quota_disabled.store(true, Ordering::Relaxed);
                continue;
            }
            if RETRYABLE_STATUSES.contains(&status) && attempt < self.max_retries {
                let err = GcpApiError::from_body(status, &text, sent_quota.clone());
                let delay = self.retry_delay(attempt, &err);
                drop(permit);
                tokio::time::sleep(delay).await;
                continue;
            }
            return Err(GcpApiError::from_body(status, &text, sent_quota));
        }
        unreachable!("retry loop always returns")
    }

    fn retry_delay(&self, attempt: usize, err: &GcpApiError) -> Duration {
        if let Some(d) = retry_info_delay(&err.details) {
            return d;
        }
        let schedule = if err.is_minute_quota() {
            &self.quota_delays
        } else {
            &self.retry_delays
        };
        let base = schedule[attempt.min(schedule.len() - 1)];
        jitter(base)
    }

    /// Lazy async stream of pages: each poll fetches exactly one page and yields
    /// its `body[list_key]` array. Consumers can stop early (take/filter) without
    /// paying for remaining pages — the streaming backbone for CAI/ETL flows.
    pub fn iter_pages<'a>(
        &'a self,
        url: &str,
        list_key: &str,
        params: Vec<(String, String)>,
        page_size: u32,
        quota: bool,
    ) -> impl futures::Stream<Item = Result<Vec<Value>, GcpApiError>> + use<'a> {
        self.iter_pages_opts(url, list_key, params, page_size, quota, None)
    }

    /// iter_pages with a per-request timeout override (CAI uses 60s reads).
    pub fn iter_pages_opts<'a>(
        &'a self,
        url: &str,
        list_key: &str,
        params: Vec<(String, String)>,
        page_size: u32,
        quota: bool,
        timeout: Option<Duration>,
    ) -> impl futures::Stream<Item = Result<Vec<Value>, GcpApiError>> + use<'a> {
        // Arc-cloned per poll: unfold's closure is FnMut, so the async block
        // must own its captures instead of moving them out on first call.
        let url = Arc::new(url.to_string());
        let list_key = Arc::new(list_key.to_string());
        // Caller may pin the page-size param name (SQL Admin uses maxResults).
        let caller_size = params
            .iter()
            .find(|(k, _)| k == "pageSize" || k == "maxResults")
            .cloned();
        let mut base_params: Vec<(String, String)> = params
            .into_iter()
            .filter(|(k, _)| k != "pageSize" && k != "pageToken" && k != "maxResults")
            .collect();
        match caller_size {
            Some(kv) => base_params.push(kv),
            None => base_params.push(("pageSize".into(), page_size.to_string())),
        }
        let base_params = Arc::new(base_params);
        futures::stream::unfold((None::<String>, 0usize), move |(token, pages)| {
            let url = Arc::clone(&url);
            let list_key = Arc::clone(&list_key);
            let base_params = Arc::clone(&base_params);
            async move {
                if pages >= MAX_PAGES {
                    return None;
                }
                let mut params = (*base_params).clone();
                if let Some(t) = &token {
                    params.push(("pageToken".into(), t.clone()));
                }
                let opts = RequestOpts {
                    params,
                    quota,
                    timeout,
                    ..Default::default()
                };
                match self.request(Method::GET, &url, opts).await {
                    Err(e) => Some((Err(e), (None, MAX_PAGES))),
                    Ok(body) => {
                        let items = body
                            .get(list_key.as_str())
                            .and_then(Value::as_array)
                            .cloned()
                            .unwrap_or_default();
                        let next = body
                            .get("nextPageToken")
                            .and_then(Value::as_str)
                            .filter(|t| !t.is_empty())
                            .map(str::to_string);
                        match next {
                            Some(t) => Some((Ok(items), (Some(t), pages + 1))),
                            None => Some((Ok(items), (None, MAX_PAGES))),
                        }
                    }
                }
            }
        })
    }

    /// Collect all pages (streaming internally; bounded memory per page).
    pub async fn list_all(
        &self,
        url: &str,
        list_key: &str,
        params: Vec<(String, String)>,
        page_size: u32,
        quota: bool,
    ) -> Result<Vec<Value>, GcpApiError> {
        let pages: Vec<Vec<Value>> = self
            .iter_pages(url, list_key, params, page_size, quota)
            .try_collect()
            .await?;
        Ok(pages.into_iter().flatten().collect())
    }
}

/// ±25% jitter without pulling a RNG dependency (nanosecond-seeded).
/// Stream a [`tokio::fs::File`] in fixed 64 KiB chunks without buffering the full file.
fn file_body_stream(file: tokio::fs::File) -> reqwest::Body {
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

fn jitter(base: Duration) -> Duration {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    let factor = 0.75 + f64::from(nanos % 501) / 1000.0;
    base.mul_f64(factor)
}

/// Honor google.rpc.RetryInfo retryDelay when present (e.g. "1.5s", "250ms").
fn retry_info_delay(details: &[Value]) -> Option<Duration> {
    static RE: std::sync::LazyLock<regex::Regex> =
        std::sync::LazyLock::new(|| regex::Regex::new(r"^(\d+(?:\.\d+)?)(s|ms)$").unwrap());
    for d in details {
        let ty = d.get("@type").and_then(Value::as_str).unwrap_or("");
        if !ty.ends_with("google.rpc.RetryInfo") {
            continue;
        }
        let raw = d.get("retryDelay").and_then(Value::as_str)?;
        let caps = RE.captures(raw)?;
        let n: f64 = caps.get(1)?.as_str().parse().ok()?;
        let secs = if caps.get(2)?.as_str() == "ms" {
            n / 1000.0
        } else {
            n
        };
        return Some(Duration::from_secs_f64(secs));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn retry_info_parsing() {
        let details = vec![
            json!({"@type": "type.googleapis.com/google.rpc.RetryInfo", "retryDelay": "2.5s"}),
        ];
        assert_eq!(
            retry_info_delay(&details),
            Some(Duration::from_secs_f64(2.5))
        );
        let details = vec![
            json!({"@type": "type.googleapis.com/google.rpc.RetryInfo", "retryDelay": "250ms"}),
        ];
        assert_eq!(retry_info_delay(&details), Some(Duration::from_millis(250)));
        assert_eq!(retry_info_delay(&[json!({"@type": "other"})]), None);
    }

    #[tokio::test]
    async fn audit_records_calls() {
        let client = GcpClient::new(Arc::new(TokenProvider::new()), None)
            .await
            .unwrap();
        let log: AuditLog = Arc::new(std::sync::Mutex::new(std::collections::VecDeque::new()));
        let client = client.with_audit(log.clone());
        client.record_audit(&Method::GET, "https://run.googleapis.com/v2/x", 200, 12);
        client.record_audit(
            &Method::POST,
            "https://sqladmin.googleapis.com/v1/y",
            403,
            5,
        );
        let q = log.lock().unwrap();
        assert_eq!(q.len(), 2);
        assert_eq!(q[0].method, "GET");
        assert_eq!(q[0].status, 200);
        assert_eq!(q[1].method, "POST");
        assert_eq!(q[1].status, 403);
    }

    #[test]
    fn jitter_stays_within_25_percent() {
        let base = Duration::from_secs(4);
        for _ in 0..50 {
            let d = jitter(base);
            assert!(d >= Duration::from_secs(3) && d <= Duration::from_secs(5));
        }
    }
}
