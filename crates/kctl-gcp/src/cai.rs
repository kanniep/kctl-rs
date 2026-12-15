//! Cloud Asset Inventory v1: scope-native searchAllResources streaming.
//!
//! CAI accepts organizations/{id}, folders/{id} or projects/{id} directly —
//! one paginated HTTP/2 stream covers an entire org/folder fleet (Strategy A
//! of the multi-scope engine, docs/plan/01 section 3.3).

use std::time::Duration;

use serde_json::Value;

use kctl_core::scope::CaiScope;

use crate::client::GcpClient;
use crate::error::GcpApiError;

const DEFAULT_CAI_BASE: &str = "https://cloudasset.googleapis.com";
const CAI_READ_TIMEOUT: Duration = Duration::from_secs(60);
const DEFAULT_PAGE_SIZE: u32 = 500;

/// CAI endpoint (KCTL_CAI_ENDPOINT override for tests/emulators).
pub fn cai_base() -> String {
    std::env::var("KCTL_CAI_ENDPOINT")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| DEFAULT_CAI_BASE.into())
}

/// searchAllResources options.
#[derive(Debug, Clone, Default)]
pub struct CaiSearchOpts {
    /// Server-side asset type filter (repeatable), e.g. run.googleapis.com/Service.
    pub asset_types: Vec<String>,
    /// CAI query syntax (labels, state, location, displayName, network, ...).
    pub query: Option<String>,
    pub page_size: Option<u32>,
}

/// Lazy stream of searchAllResources pages ("results" arrays) for one CAI scope.
/// Always quota-bearing (x-goog-user-project) with 60s read timeout.
pub fn search_resources_stream<'a>(
    client: &'a GcpClient,
    scope: &CaiScope,
    opts: &CaiSearchOpts,
) -> impl futures::Stream<Item = Result<Vec<Value>, GcpApiError>> + use<'a> {
    search_resources_stream_at(client, &cai_base(), scope, opts)
}

/// searchAllResources against an explicit API base (tests / adapter override).
pub fn search_resources_stream_at<'a>(
    client: &'a GcpClient,
    base: &str,
    scope: &CaiScope,
    opts: &CaiSearchOpts,
) -> impl futures::Stream<Item = Result<Vec<Value>, GcpApiError>> + use<'a> {
    let url = format!(
        "{}/v1/{}:searchAllResources",
        base.trim_end_matches('/'),
        scope.as_path()
    );
    let mut params: Vec<(String, String)> = vec![("readMask".into(), "*".into())];
    for t in &opts.asset_types {
        params.push(("assetTypes".into(), t.clone()));
    }
    if let Some(q) = &opts.query {
        if !q.trim().is_empty() {
            params.push(("query".into(), q.clone()));
        }
    }
    client.iter_pages_opts(
        &url,
        "results",
        params,
        opts.page_size.unwrap_or(DEFAULT_PAGE_SIZE),
        true,
        Some(CAI_READ_TIMEOUT),
    )
}
