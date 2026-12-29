//! Multi-cloud TUI state powered by `dyn ProviderBackend` + `dyn TabularRow`.
//!
//! Zero per-cloud match arms: AWS, Azure, and Huawei Cloud all register into
//! `backends: BTreeMap<CloudProvider, Arc<dyn ProviderBackend>>` and render
//! through `ViewSpec::columns` and `TabularRow::cell`.

use std::collections::BTreeMap;
use std::sync::Arc;

use kctl_cloud::{CloudProvider, CloudScopeTree, ProviderBackend, SortVal, TabularRow, ViewSpec};

/// Provider-neutral explorer state held on `App`.
pub struct CloudState {
    pub active: CloudProvider,
    pub backends: BTreeMap<CloudProvider, Arc<dyn ProviderBackend>>,
    pub active_view_key: String,
    pub scope: Option<CloudScopeTree>,
    pub rows: Vec<Box<dyn TabularRow>>,
    /// Precomputed lowercase cell haystacks per row (built on load/view switch, never per frame).
    haystacks: Vec<String>,
    /// Cached filtered & sorted row indices (recomputed only on row/filter/sort mutation).
    filtered: Vec<usize>,
    /// Lowercased filter text `filtered` was computed from (for incremental narrowing).
    filter_base: String,
    /// `(sort_col, sort_desc)` that `filtered` was sorted by.
    cached_sort: (usize, bool),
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
            haystacks: Vec::new(),
            filtered: Vec::new(),
            filter_base: String::new(),
            cached_sort: (0, false),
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
            self.clear_rows();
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
            self.clear_rows();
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
            self.rebuild_haystacks();
            self.filter_base.clear();
            self.recompute_filtered();
            true
        } else {
            false
        }
    }

    fn clear_rows(&mut self) {
        self.rows.clear();
        self.haystacks.clear();
        self.filtered.clear();
        self.filter_base.clear();
    }

    fn rebuild_haystacks(&mut self) {
        let cols = self.active_view_spec().map(|v| v.columns).unwrap_or(&[]);
        self.haystacks = self
            .rows
            .iter()
            .map(|row| {
                let mut h = String::new();
                for (i, c) in cols.iter().enumerate() {
                    if i > 0 {
                        h.push('\0');
                    }
                    let cell = row.cell(c.key);
                    h.push_str(&cell);
                }
                h.make_ascii_lowercase();
                h
            })
            .collect();
    }

    /// Replace discovered rows for the active cloud view and refresh cached indices.
    pub fn set_rows(&mut self, rows: Vec<Box<dyn TabularRow>>, warnings: Vec<String>) {
        self.rows = rows;
        self.warnings = warnings;
        self.cursor = 0;
        self.rebuild_haystacks();
        self.filter_base.clear();
        self.recompute_filtered();
    }

    /// Update the filter query and refresh cached filtered indices if changed.
    pub fn set_filter(&mut self, filter: impl Into<String>) {
        let next = filter.into();
        if self.filter != next {
            self.filter = next;
            self.recompute_filtered();
        }
    }

    /// Update sort column and direction and refresh cached indices if changed.
    pub fn set_sort(&mut self, col: usize, desc: bool) {
        if self.sort_col != col || self.sort_desc != desc {
            self.sort_col = col;
            self.sort_desc = desc;
            self.recompute_filtered();
        }
    }

    /// Toggle sort on `col` (same column flips direction; new column sorts ascending).
    pub fn toggle_sort(&mut self, col: usize) {
        if self.sort_col == col {
            self.sort_desc = !self.sort_desc;
        } else {
            self.sort_col = col;
            self.sort_desc = false;
        }
        self.recompute_filtered();
    }

    /// Recompute cached filtered & sorted row indices from precomputed haystacks.
    pub fn recompute_filtered(&mut self) {
        if self.haystacks.len() != self.rows.len() {
            self.rebuild_haystacks();
            self.filter_base.clear();
        }
        let needle = self.filter.trim().to_ascii_lowercase();
        let sort_key = (self.sort_col, self.sort_desc);
        let can_narrow = sort_key == self.cached_sort
            && !needle.is_empty()
            && !self.filter_base.is_empty()
            && needle.contains(&self.filter_base);

        if can_narrow {
            // Subsetting an already-sorted match list preserves exact sort order.
            self.filtered
                .retain(|&i| self.haystacks[i].contains(&needle));
            self.filter_base = needle;
            self.cursor = self.cursor.min(self.filtered.len().saturating_sub(1));
            return;
        }

        let idxs: Vec<usize> = if needle.is_empty() {
            (0..self.rows.len()).collect()
        } else {
            (0..self.rows.len())
                .filter(|&i| self.haystacks[i].contains(&needle))
                .collect()
        };

        let cols = self.active_view_spec().map(|v| v.columns).unwrap_or(&[]);
        if let Some(col) = cols.get(self.sort_col) {
            let key = col.key;
            let desc = self.sort_desc;
            let mut keyed: Vec<(usize, SortVal)> = idxs
                .into_iter()
                .map(|i| (i, self.rows[i].sort_val(key)))
                .collect();
            keyed.sort_by(|(ia, ka), (ib, kb)| {
                let ord = ka.cmp(kb);
                let ord = if desc { ord.reverse() } else { ord };
                ord.then_with(|| ia.cmp(ib))
            });
            self.filtered = keyed.into_iter().map(|(i, _)| i).collect();
        } else {
            self.filtered = idxs;
        }

        self.filter_base = needle;
        self.cached_sort = sort_key;
        self.cursor = self.cursor.min(self.filtered.len().saturating_sub(1));
    }

    /// Cached filtered & sorted row indices (O(1), zero allocations).
    pub fn filtered_indices(&self) -> &[usize] {
        &self.filtered
    }

    /// Currently highlighted row in O(1) from the cached index list.
    pub fn selected_row(&self) -> Option<&dyn TabularRow> {
        let idx = *self.filtered.get(self.cursor)?;
        self.rows.get(idx).map(|r| r.as_ref())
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
        assert_eq!(st.filtered_indices(), &[1, 0]); // sorted by name asc

        st.set_filter("running");
        assert_eq!(st.filtered_indices(), &[1]);
        assert_eq!(st.selected_row().unwrap().cell("name"), "api-01");
    }

    #[test]
    fn cloud_state_cache_invalidates_on_filter_sort_and_rows() {
        let mut st = CloudState::default();
        st.register_backend(Arc::new(StubBackend));
        st.switch_cloud(CloudProvider::Aws);
        st.set_rows(
            vec![
                Box::new(TestRow("web-02", "stopped", json!({}))),
                Box::new(TestRow("api-01", "running", json!({}))),
                Box::new(TestRow("api-02", "stopped", json!({}))),
            ],
            vec![],
        );
        // Default sort: col 0 (name) ascending -> api-01 (1), api-02 (2), web-02 (0)
        assert_eq!(st.filtered_indices(), &[1, 2, 0]);
        assert_eq!(st.selected_row().unwrap().cell("name"), "api-01");

        // Sort descending flips order
        st.set_sort(0, true);
        assert_eq!(st.filtered_indices(), &[0, 2, 1]);
        assert_eq!(st.selected_row().unwrap().cell("name"), "web-02");

        // Sort by col 1 (state) ascending: running (1), then stopped (0, 2 in original index order)
        st.set_sort(1, false);
        assert_eq!(st.filtered_indices(), &[1, 0, 2]);

        // Filter narrowing (api -> api-02) preserves order and narrows correctly
        st.set_filter("API");
        assert_eq!(st.filtered_indices(), &[1, 2]);
        st.set_filter("api-02");
        assert_eq!(st.filtered_indices(), &[2]);
        assert_eq!(st.selected_row().unwrap().cell("name"), "api-02");

        // Widening filter back restores all matches
        st.set_filter("");
        assert_eq!(st.filtered_indices(), &[1, 0, 2]);

        // Toggle sort flips direction
        st.toggle_sort(1);
        assert!(st.sort_desc);
        assert_eq!(st.filtered_indices(), &[0, 2, 1]);

        // Replacing rows refreshes haystacks & cache cleanly
        st.set_rows(
            vec![Box::new(TestRow("db-01", "running", json!({})))],
            vec![],
        );
        assert_eq!(st.filtered_indices(), &[0]);
        assert_eq!(st.selected_row().unwrap().cell("name"), "db-01");
    }
}
