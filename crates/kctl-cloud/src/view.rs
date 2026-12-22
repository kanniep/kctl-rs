//! Data-driven UI boundary so `kctl-tui` renders any cloud's views without
//! per-cloud `ViewKind` / `Row` enum explosion (docs/plan/09, section 3.6).
//!
//! Both [`TabularRow`] and [`ProviderBackend`] are strictly `dyn`-compatible
//! (verified by compile-time assertions and unit tests), allowing `kctl-tui`
//! to hold `BTreeMap<CloudProvider, Arc<dyn ProviderBackend>>` and
//! `Vec<Box<dyn TabularRow>>` with zero ratatui dependency in domain crates.

use std::borrow::Cow;
use std::fmt::Debug;
use std::future::Future;
use std::pin::Pin;

use serde::Serialize;
use serde_json::Value;

use crate::error::CloudError;
use crate::plan::ResourceId;
use crate::provider::CloudProvider;
use crate::scope::{CloudScopeQuery, CloudScopeTree, ScanTarget};

/// Pin-boxed `Send` future alias used on object-safe async traits (`MSRV 1.88`,
/// zero `async-trait` proc-macro dependency).
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Declarative column width (mapped to ratatui constraints by `kctl-tui`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ColumnWidth {
    Fixed(u16),
    Min(u16),
}

/// Declarative table column metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ColumnSpec {
    pub key: &'static str,
    pub title: &'static str,
    pub width: ColumnWidth,
    /// Hidden when compact mode (`Ctrl-e`) is toggled on.
    pub secondary: bool,
    /// Included in the default layout before `:layout` customization.
    pub default_on: bool,
}

impl ColumnSpec {
    /// Primary or secondary column enabled in the default view layout.
    pub const fn col(
        key: &'static str,
        title: &'static str,
        width: ColumnWidth,
        secondary: bool,
    ) -> Self {
        Self {
            key,
            title,
            width,
            secondary,
            default_on: true,
        }
    }

    /// Opt-in column available via `:layout`.
    pub const fn extra(key: &'static str, title: &'static str, width: ColumnWidth) -> Self {
        Self {
            key,
            title,
            width,
            secondary: true,
            default_on: false,
        }
    }
}

/// Typed sort key value extracted from a [`TabularRow`].
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum SortVal {
    Text(String),
    Num(i64),
}

/// Explicit feature matrix supported by a view (`l` logs, `m` metrics,
/// `X` explain, `I` investigate, mutation actions).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ViewCapabilities {
    pub discover: bool,
    pub mutate: bool,
    pub logs: bool,
    pub metrics: bool,
    pub explain: bool,
    pub investigate: bool,
}

impl ViewCapabilities {
    /// Read-only inventory / explorer view (e.g. CAI, RE2, ARG, RMS).
    pub const fn read_only() -> Self {
        Self {
            discover: true,
            mutate: false,
            logs: false,
            metrics: false,
            explain: false,
            investigate: false,
        }
    }

    /// Full-featured operational service view (discover + mutate + observability).
    pub const fn full_ops() -> Self {
        Self {
            discover: true,
            mutate: true,
            logs: true,
            metrics: true,
            explain: true,
            investigate: true,
        }
    }
}

/// Static metadata describing one explorer view registered by a provider.
#[derive(Debug, Clone, Copy)]
pub struct ViewSpec {
    pub provider: CloudProvider,
    /// Canonical view key (`run`, `sql`, `ec2`, `rds`, `arg`, `rms`, ...).
    pub key: &'static str,
    /// Human-readable tab/header label.
    pub label: &'static str,
    /// Command-palette aliases (`:ec2`, `:instances`, ...).
    pub aliases: &'static [&'static str],
    pub columns: &'static [ColumnSpec],
    pub capabilities: ViewCapabilities,
}

impl ViewSpec {
    /// True when `token` matches `key` or any entry in `aliases` (case-insensitive).
    pub fn matches_command(&self, token: &str) -> bool {
        let t = token.trim();
        self.key.eq_ignore_ascii_case(t) || self.aliases.iter().any(|a| a.eq_ignore_ascii_case(t))
    }
}

/// Multi-cloud discovery progress events (2D-aware successor to `DiscoveryEvent`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum DiscoveryProgress {
    ScopeResolved {
        accounts: usize,
        warnings: usize,
    },
    FleetPreFilter {
        resource_types: Vec<String>,
        matched_targets: usize,
    },
    Chunk {
        target: ScanTarget,
        items: usize,
    },
    Warning {
        scope: String,
        message: String,
    },
    Done {
        total: usize,
    },
}

/// Erased discovery batch returned by [`ProviderBackend::discover_view`].
#[derive(Debug)]
pub struct ViewDiscoveryBatch {
    pub rows: Vec<Box<dyn TabularRow>>,
    pub scanned_targets: Vec<ScanTarget>,
    pub warnings: Vec<String>,
}

/// Object-safe row contract consumed by `kctl-tui` table, filter, sort, and inspector.
pub trait TabularRow: Debug + Send + Sync {
    /// Stable cross-scope resource identity.
    fn resource_id(&self) -> ResourceId;

    /// Formatted cell text for column `col_key`.
    fn cell(&self, col_key: &str) -> Cow<'_, str>;

    /// Typed sort key for column `col_key` (defaults to lowercase cell text).
    fn sort_val(&self, col_key: &str) -> SortVal {
        SortVal::Text(self.cell(col_key).to_ascii_lowercase())
    }

    /// Raw JSON representation for the inspector / detail view.
    fn raw(&self) -> &Value;
}

/// Object-safe cloud backend registered with `kctl-tui` / `kctl-cli`.
pub trait ProviderBackend: Send + Sync {
    fn provider(&self) -> CloudProvider;

    /// Views exposed by this cloud in tab-bar order.
    fn views(&self) -> &'static [ViewSpec];

    /// Default view key when entering this cloud.
    fn default_view_key(&self) -> &'static str;

    /// Resolve a neutral scope query into a hierarchy + account list + fleet roots.
    fn resolve_scope<'a>(
        &'a self,
        query: &'a CloudScopeQuery,
    ) -> BoxFuture<'a, Result<CloudScopeTree, CloudError>>;

    /// Discover rows for `view_key` across the resolved `scope`.
    fn discover_view<'a>(
        &'a self,
        view_key: &'a str,
        scope: &'a CloudScopeTree,
    ) -> BoxFuture<'a, Result<ViewDiscoveryBatch, CloudError>>;

    /// Fetch live raw JSON for a single resource (detail refresh).
    fn inspect_raw<'a>(&'a self, id: &'a ResourceId) -> BoxFuture<'a, Result<Value, CloudError>>;
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    // Compile-time dyn-compatibility assertions.
    const _: fn(&dyn TabularRow) = |_| {};
    const _: fn(&dyn ProviderBackend) = |_| {};

    const COLS: &[ColumnSpec] = &[
        ColumnSpec::col("name", "NAME", ColumnWidth::Min(12), false),
        ColumnSpec::extra("type", "TYPE", ColumnWidth::Fixed(14)),
    ];

    const VIEWS: &[ViewSpec] = &[ViewSpec {
        provider: CloudProvider::Aws,
        key: "ec2",
        label: "EC2 Instances",
        aliases: &["instances", "vm"],
        columns: COLS,
        capabilities: ViewCapabilities::read_only(),
    }];

    #[derive(Debug)]
    struct FakeRow {
        name: String,
        raw: Value,
    }

    impl TabularRow for FakeRow {
        fn resource_id(&self) -> ResourceId {
            ResourceId::for_provider(
                CloudProvider::Aws,
                "ec2",
                "123456789012",
                "us-east-1",
                &self.name,
                format!("arn:aws:ec2:us-east-1:123456789012:instance/{}", self.name),
            )
        }
        fn cell(&self, col_key: &str) -> Cow<'_, str> {
            match col_key {
                "name" => Cow::Borrowed(&self.name),
                _ => Cow::Borrowed("-"),
            }
        }
        fn raw(&self) -> &Value {
            &self.raw
        }
    }

    struct FakeBackend;

    impl ProviderBackend for FakeBackend {
        fn provider(&self) -> CloudProvider {
            CloudProvider::Aws
        }
        fn views(&self) -> &'static [ViewSpec] {
            VIEWS
        }
        fn default_view_key(&self) -> &'static str {
            "ec2"
        }
        fn resolve_scope<'a>(
            &'a self,
            _query: &'a CloudScopeQuery,
        ) -> BoxFuture<'a, Result<CloudScopeTree, CloudError>> {
            Box::pin(async { Ok(CloudScopeTree::default()) })
        }
        fn discover_view<'a>(
            &'a self,
            _view_key: &'a str,
            _scope: &'a CloudScopeTree,
        ) -> BoxFuture<'a, Result<ViewDiscoveryBatch, CloudError>> {
            Box::pin(async {
                Ok(ViewDiscoveryBatch {
                    rows: vec![Box::new(FakeRow {
                        name: "i-01".into(),
                        raw: serde_json::json!({"id": "i-01"}),
                    })],
                    scanned_targets: vec![ScanTarget::regional("123456789012", "us-east-1")],
                    warnings: vec![],
                })
            })
        }
        fn inspect_raw<'a>(
            &'a self,
            id: &'a ResourceId,
        ) -> BoxFuture<'a, Result<Value, CloudError>> {
            let name = id.name.clone();
            Box::pin(async move { Ok(serde_json::json!({"name": name})) })
        }
    }

    #[test]
    fn view_spec_columns_capabilities_and_dyn_row() {
        assert!(COLS[0].default_on && !COLS[0].secondary);
        assert!(!COLS[1].default_on && COLS[1].secondary);
        assert!(VIEWS[0].matches_command("EC2"));
        assert!(VIEWS[0].matches_command("instances"));
        assert!(!VIEWS[0].matches_command("rds"));

        let full = ViewCapabilities::full_ops();
        assert!(full.discover && full.mutate && full.logs && full.metrics && full.investigate);

        let backend: Arc<dyn ProviderBackend> = Arc::new(FakeBackend);
        assert_eq!(backend.provider(), CloudProvider::Aws);
        assert_eq!(backend.default_view_key(), "ec2");
        assert_eq!(backend.views().len(), 1);

        // Exercise dyn ProviderBackend async futures with a noop waker (MSRV 1.88).
        let waker = std::task::Waker::noop();
        let mut cx = std::task::Context::from_waker(waker);
        let query = CloudScopeQuery::default();
        let tree = match backend.resolve_scope(&query).as_mut().poll(&mut cx) {
            std::task::Poll::Ready(Ok(t)) => t,
            other => panic!("unexpected poll: {other:?}"),
        };
        let batch = match backend.discover_view("ec2", &tree).as_mut().poll(&mut cx) {
            std::task::Poll::Ready(Ok(b)) => b,
            other => panic!("unexpected poll: {other:?}"),
        };
        assert_eq!(batch.rows.len(), 1);
        assert_eq!(batch.rows[0].cell("name"), "i-01");
        assert_eq!(batch.rows[0].cell("other"), "-");
        assert_eq!(batch.rows[0].sort_val("name"), SortVal::Text("i-01".into()));
        assert_eq!(batch.rows[0].raw()["id"], "i-01");
        let rid = batch.rows[0].resource_id();
        assert_eq!(rid.account(), "123456789012");
        let raw = match backend.inspect_raw(&rid).as_mut().poll(&mut cx) {
            std::task::Poll::Ready(Ok(v)) => v,
            other => panic!("unexpected poll: {other:?}"),
        };
        assert_eq!(raw["name"], "i-01");
    }
}
