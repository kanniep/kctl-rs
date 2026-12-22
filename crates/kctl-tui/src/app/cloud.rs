//! Multi-cloud TUI state powered by `dyn ProviderBackend` + `dyn TabularRow`.
//!
//! Zero per-cloud match arms: AWS, Azure, and Huawei Cloud all register into
//! `backends: BTreeMap<CloudProvider, Arc<dyn ProviderBackend>>` and render
//! through `ViewSpec::columns` and `TabularRow::cell`.

use std::collections::BTreeMap;
use std::sync::Arc;

use kctl_cloud::{CloudProvider, CloudScopeTree, ProviderBackend, TabularRow, ViewSpec};

/// Provider-neutral explorer state held on `App`.
pub struct CloudState {
    pub active: CloudProvider,
    pub backends: BTreeMap<CloudProvider, Arc<dyn ProviderBackend>>,
    pub active_view_key: String,
    pub scope: Option<CloudScopeTree>,
    pub rows: Vec<Box<dyn TabularRow>>,
    pub warnings: Vec<String>,
    pub filter: String,
    pub sort_col: usize,
    pub sort_desc: bool,
    pub cursor: usize,
}

impl Default for CloudState {
    fn default() -> Self {
        Self {
            active: CloudProvider::Gcp,
            backends: BTreeMap::new(),
            active_view_key: String::new(),
            scope: None,
            rows: Vec::new(),
            warnings: Vec::new(),
            filter: String::new(),
            sort_col: 0,
            sort_desc: false,
            cursor: 0,
        }
    }
}

impl CloudState {
    /// Register a `ProviderBackend` (AWS, Azure, HWC, ...).
    pub fn register_backend(&mut self, backend: Arc<dyn ProviderBackend>) {
        self.backends.insert(backend.provider(), backend);
    }

    /// Switch active cloud provider. Returns a human-readable status message.
    pub fn switch_cloud(&mut self, provider: CloudProvider) -> String {
        if provider == CloudProvider::Gcp {
            self.active = CloudProvider::Gcp;
            return "cloud: GCP".into();
        }
        if let Some(backend) = self.backends.get(&provider) {
            self.active = provider;
            self.active_view_key = backend.default_view_key().to_string();
            self.rows.clear();
            self.warnings.clear();
            self.cursor = 0;
            format!(
                "cloud: {} (view: {})",
                provider.display_name(),
                self.active_view_key
            )
        } else {
            self.active = provider;
            self.active_view_key.clear();
            self.rows.clear();
            format!(
                "cloud: {} (no backend configured — configure [{}] in profile)",
                provider.display_name(),
                provider.id()
            )
        }
    }

    /// Active `ProviderBackend`, if registered for the active cloud.
    pub fn active_backend(&self) -> Option<&Arc<dyn ProviderBackend>> {
        self.backends.get(&self.active)
    }

    /// Active `ViewSpec` for the current non-GCP cloud view.
    pub fn active_view_spec(&self) -> Option<&'static ViewSpec> {
        let backend = self.active_backend()?;
        backend
            .views()
            .iter()
            .find(|v| v.matches_command(&self.active_view_key))
            .or_else(|| backend.views().first())
    }

    /// Switch to a view by key or alias on the active cloud.
    pub fn switch_view(&mut self, token: &str) -> bool {
        let Some(backend) = self.active_backend() else {
            return false;
        };
        if let Some(spec) = backend.views().iter().find(|v| v.matches_command(token)) {
            self.active_view_key = spec.key.to_string();
            self.cursor = 0;
            self.sort_col = 0;
            self.sort_desc = false;
            true
        } else {
            false
        }
    }

    /// Replace discovered rows for the active cloud view.
    pub fn set_rows(&mut self, rows: Vec<Box<dyn TabularRow>>, warnings: Vec<String>) {
        self.rows = rows;
        self.warnings = warnings;
        self.cursor = 0;
    }

    /// Filtered & sorted row indices driven strictly by `ViewSpec::columns` and `TabularRow`.
    pub fn filtered_indices(&self) -> Vec<usize> {
        let needle = self.filter.trim().to_ascii_lowercase();
        let cols = self.active_view_spec().map(|v| v.columns).unwrap_or(&[]);

        let mut idxs: Vec<usize> = (0..self.rows.len())
            .filter(|&i| {
                if needle.is_empty() {
                    return true;
                }
                let row = &self.rows[i];
                cols.iter()
                    .any(|c| row.cell(c.key).to_ascii_lowercase().contains(&needle))
            })
            .collect();

        if let Some(col) = cols.get(self.sort_col) {
            let key = col.key;
            idxs.sort_by(|&a, &b| {
                let ord = self.rows[a].sort_val(key).cmp(&self.rows[b].sort_val(key));
                if self.sort_desc { ord.reverse() } else { ord }
            });
        }
        idxs
    }

    /// Currently highlighted row, if any.
    pub fn selected_row(&self) -> Option<&dyn TabularRow> {
        let idxs = self.filtered_indices();
        let idx = *idxs.get(self.cursor)?;
        Some(self.rows[idx].as_ref())
    }
}

#[cfg(test)]
mod tests {
    use std::borrow::Cow;

    use kctl_cloud::{
        BoxFuture, CloudError, CloudScopeQuery, ColumnSpec, ColumnWidth, ResourceId,
        ViewCapabilities, ViewDiscoveryBatch,
    };
    use serde_json::{Value, json};

    use super::*;

    const COLS: &[ColumnSpec] = &[
        ColumnSpec::col("name", "NAME", ColumnWidth::Min(12), false),
        ColumnSpec::col("state", "STATE", ColumnWidth::Fixed(10), false),
    ];

    const VIEWS: &[ViewSpec] = &[ViewSpec {
        provider: CloudProvider::Aws,
        key: "ec2",
        label: "EC2",
        aliases: &["instances"],
        columns: COLS,
        capabilities: ViewCapabilities::read_only(),
    }];

    #[derive(Debug)]
    struct TestRow(&'static str, &'static str, Value);

    impl TabularRow for TestRow {
        fn resource_id(&self) -> ResourceId {
            ResourceId::for_provider(
                CloudProvider::Aws,
                "ec2",
                "111",
                "us-east-1",
                self.0,
                self.0,
            )
        }
        fn cell(&self, col_key: &str) -> Cow<'_, str> {
            match col_key {
                "name" => Cow::Borrowed(self.0),
                "state" => Cow::Borrowed(self.1),
                _ => Cow::Borrowed("-"),
            }
        }
        fn raw(&self) -> &Value {
            &self.2
        }
    }

    struct StubBackend;
    impl ProviderBackend for StubBackend {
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
            _q: &'a CloudScopeQuery,
        ) -> BoxFuture<'a, Result<CloudScopeTree, CloudError>> {
            Box::pin(async { Ok(CloudScopeTree::default()) })
        }
        fn discover_view<'a>(
            &'a self,
            _v: &'a str,
            _s: &'a CloudScopeTree,
        ) -> BoxFuture<'a, Result<ViewDiscoveryBatch, CloudError>> {
            Box::pin(async {
                Ok(ViewDiscoveryBatch {
                    rows: vec![],
                    scanned_targets: vec![],
                    warnings: vec![],
                })
            })
        }
        fn inspect_raw<'a>(
            &'a self,
            _id: &'a ResourceId,
        ) -> BoxFuture<'a, Result<Value, CloudError>> {
            Box::pin(async { Ok(Value::Null) })
        }
    }

    #[test]
    fn cloud_state_switches_filters_and_sorts_without_provider_match_arms() {
        let mut st = CloudState::default();
        st.register_backend(Arc::new(StubBackend));
        let msg = st.switch_cloud(CloudProvider::Aws);
        assert!(msg.contains("AWS"));
        assert_eq!(st.active_view_key, "ec2");

        st.set_rows(
            vec![
                Box::new(TestRow("web-02", "stopped", json!({"id": "web-02"}))),
                Box::new(TestRow("api-01", "running", json!({"id": "api-01"}))),
            ],
            vec![],
        );
        let idxs = st.filtered_indices();
        assert_eq!(idxs, vec![1, 0]); // sorted by name asc

        st.filter = "running".into();
        let filtered = st.filtered_indices();
        assert_eq!(filtered, vec![1]);
        assert_eq!(st.selected_row().unwrap().cell("name"), "api-01");
    }
}
