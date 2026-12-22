//! Shared HTTP/2 + rustls (`ring` + bundled `webpki-root-certs`) client pool.
//!
//! Used by all cloud transports (`kctl-gcp`, `kctl-aws`, `kctl-azure`, `kctl-hwc`)
//! so TLS roots, custom CA bundles (`KCTL_CA_BUNDLE` / `SSL_CERT_FILE`), async
//! DNS (`hickory-dns`), and HTTP/2 pooling behave identically across clouds.

use std::path::PathBuf;
use std::time::Duration;

use crate::error::CloudError;
use crate::provider::CloudProvider;

pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
pub const DEFAULT_READ_TIMEOUT: Duration = Duration::from_secs(45);
pub const DEFAULT_MAX_CONNECTIONS: usize = 40;

/// Configuration for [build_http_client].
#[derive(Debug, Clone)]
pub struct HttpPoolOptions {
    pub connect_timeout: Duration,
    pub read_timeout: Option<Duration>,
    pub max_connections: usize,
    pub user_agent: String,
    /// Explicit custom CA bundle path (takes precedence over env vars).
    pub ca_bundle_path: Option<PathBuf>,
    /// When true, also inspects `KCTL_CA_BUNDLE` and `SSL_CERT_FILE`.
    pub load_env_ca_bundle: bool,
}

impl Default for HttpPoolOptions {
    fn default() -> Self {
        let max_conn = std::env::var("KCTL_HTTP_MAX_CONNECTIONS")
            .ok()
            .and_then(|v| v.trim().parse::<usize>().ok())
            .filter(|n| *n > 0)
            .unwrap_or(DEFAULT_MAX_CONNECTIONS);
        Self {
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            read_timeout: Some(DEFAULT_READ_TIMEOUT),
            max_connections: max_conn,
            user_agent: concat!("kctl-rs/", env!("CARGO_PKG_VERSION")).to_string(),
            ca_bundle_path: None,
            load_env_ca_bundle: true,
        }
    }
}

/// Install the `ring` crypto provider as the process-wide rustls default.
///
/// Idempotent (ignored if already installed). `reqwest` uses
/// `rustls-no-provider` so static musl builds avoid `aws-lc-rs`/cmake; a
/// provider must be installed before any TLS client is built.
#[allow(deprecated)]
pub fn ensure_crypto_provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

/// Build a pooled HTTP/2 client with bundled Mozilla X.509 roots and optional
/// async-loaded custom CA bundle (`tokio::fs`).
pub async fn build_http_client(
    provider: CloudProvider,
    opts: &HttpPoolOptions,
) -> Result<reqwest::Client, CloudError> {
    ensure_crypto_provider();

    let mut roots: Vec<reqwest::tls::Certificate> = webpki_root_certs::TLS_SERVER_ROOT_CERTS
        .iter()
        .filter_map(|c| reqwest::tls::Certificate::from_der(c.as_ref()).ok())
        .collect();

    let ca_path = opts.ca_bundle_path.clone().or_else(|| {
        if !opts.load_env_ca_bundle {
            return None;
        }
        std::env::var("KCTL_CA_BUNDLE")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .or_else(|| {
                std::env::var("SSL_CERT_FILE")
                    .ok()
                    .filter(|s| !s.trim().is_empty())
            })
            .map(|s| PathBuf::from(s.trim()))
    });

    if let Some(path) = ca_path {
        let pem = tokio::fs::read(&path).await.map_err(|e| {
            CloudError::transport(
                provider,
                format!("cannot read CA bundle {}: {e}", path.display()),
            )
        })?;
        let extra = reqwest::tls::Certificate::from_pem_bundle(&pem).map_err(|e| {
            CloudError::transport(
                provider,
                format!("invalid CA bundle {}: {e}", path.display()),
            )
        })?;
        if extra.is_empty() {
            return Err(CloudError::transport(
                provider,
                format!(
                    "invalid CA bundle {}: no PEM certificates found",
                    path.display()
                ),
            ));
        }
        roots.extend(extra);
    }

    let mut builder = reqwest::Client::builder()
        .connect_timeout(opts.connect_timeout)
        .pool_max_idle_per_host(opts.max_connections.max(1))
        .user_agent(&opts.user_agent)
        .tls_certs_only(roots);

    if let Some(timeout) = opts.read_timeout {
        builder = builder.timeout(timeout);
    }

    builder
        .build()
        .map_err(|e| CloudError::transport(provider, format!("cannot build HTTP client: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn builds_client_with_bundled_roots_and_reaches_wiremock() {
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path("/health"))
            .respond_with(wiremock::ResponseTemplate::new(200).set_body_string("ok"))
            .mount(&server)
            .await;

        let opts = HttpPoolOptions {
            load_env_ca_bundle: false,
            ..HttpPoolOptions::default()
        };
        let client = build_http_client(CloudProvider::Aws, &opts).await.unwrap();
        let resp = client
            .get(format!("{}/health", server.uri()))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
        assert_eq!(resp.text().await.unwrap(), "ok");
    }

    #[tokio::test]
    async fn missing_ca_bundle_returns_transport_error() {
        let opts = HttpPoolOptions {
            ca_bundle_path: Some(PathBuf::from("/nonexistent/kctl-test-ca.pem")),
            load_env_ca_bundle: false,
            ..HttpPoolOptions::default()
        };
        let err = build_http_client(CloudProvider::Azure, &opts)
            .await
            .unwrap_err();
        assert_eq!(err.provider, CloudProvider::Azure);
        assert_eq!(err.status, crate::error::STATUS_TRANSPORT);
        assert!(err.message.contains("cannot read CA bundle"));
    }

    #[tokio::test]
    async fn invalid_ca_bundle_returns_transport_error() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("bad.pem");
        tokio::fs::write(&path, b"not a pem cert").await.unwrap();
        let opts = HttpPoolOptions {
            ca_bundle_path: Some(path),
            load_env_ca_bundle: false,
            ..HttpPoolOptions::default()
        };
        let err = build_http_client(CloudProvider::Hwc, &opts)
            .await
            .unwrap_err();
        assert_eq!(err.provider, CloudProvider::Hwc);
        assert!(err.message.contains("invalid CA bundle"));
    }
}
