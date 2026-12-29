//! Secret Manager view state: Secrets / Versions / Hygiene tabs, masked payload
//! reveal state, metadata-only YAML detail state, and guided dry-run forms.
//! Pure state machine; zero terminal or network I/O.
//!
//! SECURITY INVARIANT:
//! - Discovery and metadata detail NEVER fetch or store payload bytes.
//! - `SecretRevealState` always starts masked (`revealed = false`) even after
//!   `SecretPayload` arrives, and `remask_and_clear()` immediately drops the
//!   `SecretPayload` (whose `Drop` impl zeroes all payload bytes).

use std::collections::BTreeMap;

use tui_input::Input;

use kctl_gcp::secrets::{SecretPayload, SecretRecord, SecretVersionRecord, SecretVersionState};
use kctl_resources::secrets::{
    SecretAuditConfig, SecretHygieneFinding, SecretHygieneSeverity, SecretInventoryItem,
    SecretMutation, SecretMutationPlan, audit_secret_hygiene,
};

/// Active sub-tab in the `:secrets` view.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SecretsTab {
    #[default]
    Secrets,
    Versions,
    Hygiene,
}

impl SecretsTab {
    pub const ALL: [SecretsTab; 3] = [
        SecretsTab::Secrets,
        SecretsTab::Versions,
        SecretsTab::Hygiene,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::Secrets => "Secrets",
            Self::Versions => "Versions",
            Self::Hygiene => "Hygiene",
        }
    }

    pub fn index(self) -> usize {
        match self {
            Self::Secrets => 0,
            Self::Versions => 1,
            Self::Hygiene => 2,
        }
    }

    pub fn next(self) -> Self {
        match self {
            Self::Secrets => Self::Versions,
            Self::Versions => Self::Hygiene,
            Self::Hygiene => Self::Secrets,
        }
    }

    pub fn prev(self) -> Self {
        match self {
            Self::Secrets => Self::Hygiene,
            Self::Versions => Self::Secrets,
            Self::Hygiene => Self::Versions,
        }
    }

    pub fn from_index(idx: usize) -> Self {
        match idx {
            0 => Self::Secrets,
            1 => Self::Versions,
            _ => Self::Hygiene,
        }
    }
}

/// Sort mode for the `:secrets` view tables.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SecretsSort {
    #[default]
    Default,
    Project,
    Name,
    Findings,
    State,
}

impl SecretsSort {
    pub fn label(self) -> &'static str {
        match self {
            Self::Default => "default",
            Self::Project => "project",
            Self::Name => "name",
            Self::Findings => "findings",
            Self::State => "state",
        }
    }

    pub fn next(self) -> Self {
        match self {
            Self::Default => Self::Project,
            Self::Project => Self::Name,
            Self::Name => Self::Findings,
            Self::Findings => Self::State,
            Self::State => Self::Default,
        }
    }
}

/// One flattened hygiene finding row across all discovered secrets in scope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlattenedHygieneRow {
    pub project: String,
    pub secret_id: String,
    pub secret_idx: usize,
    pub finding: SecretHygieneFinding,
}

/// Explicit masked payload reveal state.
///
/// SECURITY: `revealed` ALWAYS starts `false`. Dropping or clearing this state
/// drops `SecretPayload`, which zeroes the underlying byte buffer via `Drop`.
#[derive(Debug)]
pub struct SecretRevealState {
    pub project: String,
    pub secret_id: String,
    pub version_id: String,
    pub loading: bool,
    payload: Option<SecretPayload>,
    revealed: bool,
    pub error: Option<String>,
    pub scroll: u16,
}

impl SecretRevealState {
    /// Start an explicit payload access request (always masked by default).
    pub fn new_loading(project: String, secret_id: String, version_id: String) -> Self {
        Self {
            project,
            secret_id,
            version_id,
            loading: true,
            payload: None,
            revealed: false,
            error: None,
            scroll: 0,
        }
    }

    /// Construct a preloaded (still masked!) reveal state — useful for tests/snapshots.
    pub fn with_payload(
        project: String,
        secret_id: String,
        version_id: String,
        payload: SecretPayload,
    ) -> Self {
        Self {
            project,
            secret_id,
            version_id,
            loading: false,
            payload: Some(payload),
            revealed: false,
            error: None,
            scroll: 0,
        }
    }

    /// Attach a fetched payload; always keeps `revealed = false` until explicit toggle.
    pub fn set_payload(&mut self, payload: SecretPayload) {
        self.payload = Some(payload);
        self.loading = false;
        self.revealed = false;
        self.error = None;
        self.scroll = 0;
    }

    /// Record a payload access error and drop any previous payload.
    pub fn set_error(&mut self, err: String) {
        self.remask_and_clear();
        self.loading = false;
        self.error = Some(err);
    }

    /// Explicitly toggle plaintext visibility (no-op if no payload is loaded).
    pub fn toggle_reveal(&mut self) {
        if self.payload.is_some() {
            self.revealed = !self.revealed;
            self.scroll = 0;
        }
    }

    /// Immediately re-mask and drop/zeroize the underlying `SecretPayload`.
    pub fn remask_and_clear(&mut self) {
        self.revealed = false;
        self.payload = None;
        self.scroll = 0;
    }

    /// Whether plaintext is currently revealed.
    pub fn is_revealed(&self) -> bool {
        self.revealed && self.payload.is_some()
    }

    /// Whether a payload is currently held in memory.
    pub fn has_payload(&self) -> bool {
        self.payload.is_some()
    }

    /// Byte length of the loaded payload.
    pub fn byte_len(&self) -> Option<usize> {
        self.payload.as_ref().map(SecretPayload::len)
    }

    /// Hex-encoded SHA-256 digest of the loaded payload.
    pub fn sha256_hex(&self) -> Option<String> {
        self.payload.as_ref().map(SecretPayload::sha256_hex)
    }

    /// Masked bullet string (never leaks plaintext characters).
    pub fn masked_preview(&self) -> String {
        let count = self
            .payload
            .as_ref()
            .map(|p| p.len().clamp(8, 32))
            .unwrap_or(12);
        "•".repeat(count)
    }

    /// Plaintext lines when explicitly revealed; empty when masked.
    pub fn revealed_lines(&self) -> Vec<String> {
        if !self.is_revealed() {
            return Vec::new();
        }
        let Some(payload) = &self.payload else {
            return Vec::new();
        };
        let text = payload.utf8_lossy();
        if text.is_empty() {
            vec!["(empty payload)".to_string()]
        } else {
            text.lines().map(ToString::to_string).collect()
        }
    }
}

impl Drop for SecretRevealState {
    fn drop(&mut self) {
        self.remask_and_clear();
    }
}

/// Strictly metadata-only YAML detail modal for a secret (NEVER contains payload).
#[derive(Debug, Clone)]
pub struct SecretDetailState {
    pub title: String,
    pub yaml_lines: Vec<String>,
    pub scroll: u16,
}

impl SecretDetailState {
    pub fn from_item(item: &SecretInventoryItem) -> Self {
        Self {
            title: format!("{}/{}", item.secret.project, item.secret.secret_id),
            yaml_lines: format_secret_metadata_yaml(item),
            scroll: 0,
        }
    }
}

/// Guided mutation form kinds for `:secrets`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecretFormKind {
    /// Add a new secret version by reading bytes from a local file path.
    /// SECURITY: never prompts for raw secret text inside a form input.
    AddVersion { project: String, secret_id: String },
    /// Patch secret lifecycle policy (expire_time, rotation_period, labels).
    UpdatePolicy { project: String, secret_id: String },
}

impl SecretFormKind {
    pub fn title(&self) -> String {
        match self {
            Self::AddVersion { project, secret_id } => {
                format!("Add Version from File — {project}/{secret_id}")
            }
            Self::UpdatePolicy { project, secret_id } => {
                format!("Update Secret Policy — {project}/{secret_id}")
            }
        }
    }

    pub fn note(&self) -> &'static str {
        match self {
            Self::AddVersion { .. } => {
                "Reads bytes asynchronously from a local file (never typed in form history). Dry-run diff shows SHA-256 + byte length only."
            }
            Self::UpdatePolicy { .. } => {
                "Leave a field blank to keep unchanged, or enter '-' to clear expire/rotation. Labels use k=v (set) or k- (remove), comma-separated."
            }
        }
    }

    pub fn field_specs(&self) -> Vec<(&'static str, &'static str)> {
        match self {
            Self::AddVersion { .. } => vec![("Local file path", "/path/to/payload.bin")],
            Self::UpdatePolicy { .. } => vec![
                ("Expire time (RFC3339 or -)", "2027-01-01T00:00:00Z"),
                ("Rotation period (e.g. 2592000s or -)", "2592000s"),
                ("Labels patch (k=v,old-)", "env=prod,owner=secops"),
            ],
        }
    }
}

/// One field inside `SecretFormState`.
#[derive(Debug, Clone)]
pub struct SecretFormField {
    pub label: &'static str,
    pub placeholder: &'static str,
    pub input: Input,
}

/// Interactive guided form state for Secret Manager mutations.
#[derive(Debug, Clone)]
pub struct SecretFormState {
    pub kind: SecretFormKind,
    pub fields: Vec<SecretFormField>,
    pub active: usize,
    pub error: Option<String>,
}

impl SecretFormState {
    pub fn new(kind: SecretFormKind) -> Self {
        let fields = kind
            .field_specs()
            .into_iter()
            .map(|(label, placeholder)| SecretFormField {
                label,
                placeholder,
                input: Input::default(),
            })
            .collect();
        Self {
            kind,
            fields,
            active: 0,
            error: None,
        }
    }

    pub fn next_field(&mut self) {
        if !self.fields.is_empty() {
            self.active = (self.active + 1) % self.fields.len();
        }
    }

    pub fn prev_field(&mut self) {
        if !self.fields.is_empty() {
            self.active = (self.active + self.fields.len() - 1) % self.fields.len();
        }
    }

    pub fn active_input_mut(&mut self) -> Option<&mut Input> {
        self.fields.get_mut(self.active).map(|f| &mut f.input)
    }

    pub fn add_version(project: String, secret_id: String) -> Self {
        Self::new(SecretFormKind::AddVersion { project, secret_id })
    }

    pub fn update_policy(secret: &SecretRecord) -> Self {
        let mut form = Self::new(SecretFormKind::UpdatePolicy {
            project: secret.project.clone(),
            secret_id: secret.secret_id.clone(),
        });
        if let Some(exp) = &secret.expire_time
            && let Some(f) = form.fields.get_mut(0)
        {
            f.input = Input::new(exp.clone());
        }
        if let Some(rot) = &secret.rotation_period
            && let Some(f) = form.fields.get_mut(1)
        {
            f.input = Input::new(rot.clone());
        }
        form
    }

    pub fn values(&self) -> Vec<String> {
        self.fields
            .iter()
            .map(|f| f.input.value().trim().to_string())
            .collect()
    }
}

/// Validate a local file path entered in the AddVersion guided form.
pub fn parse_add_version_path(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("local file path is required".into());
    }
    Ok(trimmed.to_string())
}

/// Format current UTC wall-clock time as RFC 3339 (`YYYY-MM-DDTHH:MM:SSZ`) using `std::time`.
pub fn utc_now_rfc3339() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let days = secs.div_euclid(86_400);
    let sod = secs.rem_euclid(86_400);
    let h = sod / 3600;
    let m = (sod % 3600) / 60;
    let s = sod % 60;
    // Civil date from Unix epoch days (Howard Hinnant algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let mo = if mp < 10 { mp + 3 } else { mp - 9 };
    let yr = if mo <= 2 { y + 1 } else { y };
    format!("{yr:04}-{mo:02}-{d:02}T{h:02}:{m:02}:{s:02}Z")
}

/// Per-view Secret Manager state held by `App`.
#[derive(Debug, Default)]
pub struct SecretsState {
    pub generation: u64,
    pub items: Vec<SecretInventoryItem>,
    pub hygiene: Vec<FlattenedHygieneRow>,
    pub warnings: Vec<String>,
    pub tab: SecretsTab,
    pub selected_secret: usize,
    pub selected_version: usize,
    pub selected_hygiene: usize,
    /// Index into `items` whose versions are shown on the Versions tab.
    pub active_secret_idx: Option<usize>,
    pub filter: String,
    pub sort: SecretsSort,
    pub sort_desc: bool,
    pub loading: bool,
    pub loading_versions: bool,
    pub error: Option<String>,
    /// Optional inline/docked reveal state (always cleared on nav/tab/view switch/Esc).
    pub reveal: Option<SecretRevealState>,
}

impl SecretsState {
    pub fn reset(&mut self) {
        self.clear_reveal();
        *self = Self::default();
    }

    /// Immediately re-mask and drop/zeroize any held `SecretPayload`.
    pub fn clear_reveal(&mut self) {
        if let Some(mut r) = self.reveal.take() {
            r.remask_and_clear();
        }
    }

    /// Populate discovered secrets (strictly metadata-only) and rebuild hygiene index.
    pub fn set_items(&mut self, items: Vec<SecretInventoryItem>, warnings: Vec<String>) {
        self.clear_reveal();
        self.items = items;
        self.warnings = warnings;
        self.loading = false;
        self.error = None;
        self.rebuild_hygiene();
        self.clamp_selections();
        self.sync_active_secret();
    }

    /// Update the versions list for a single secret (metadata-only) and recompute hygiene.
    pub fn set_versions_for(
        &mut self,
        project: &str,
        secret_id: &str,
        versions: Vec<SecretVersionRecord>,
        now_rfc3339: &str,
    ) {
        self.clear_reveal();
        self.loading_versions = false;
        if let Some(item) = self
            .items
            .iter_mut()
            .find(|i| i.secret.project == project && i.secret.secret_id == secret_id)
        {
            item.enabled_count = versions
                .iter()
                .filter(|v| v.state == SecretVersionState::Enabled)
                .count();
            item.disabled_count = versions
                .iter()
                .filter(|v| v.state == SecretVersionState::Disabled)
                .count();
            item.destroyed_count = versions
                .iter()
                .filter(|v| v.state == SecretVersionState::Destroyed)
                .count();
            item.findings = audit_secret_hygiene(
                &item.secret,
                Some(&versions),
                now_rfc3339,
                &SecretAuditConfig::default(),
            );
            item.versions = versions;
        }
        self.rebuild_hygiene();
        self.clamp_selections();
    }

    /// Rebuild the flattened, prioritized hygiene findings list across all secrets.
    pub fn rebuild_hygiene(&mut self) {
        let mut rows = Vec::new();
        for (idx, item) in self.items.iter().enumerate() {
            for finding in &item.findings {
                rows.push(FlattenedHygieneRow {
                    project: item.secret.project.clone(),
                    secret_id: item.secret.secret_id.clone(),
                    secret_idx: idx,
                    finding: finding.clone(),
                });
            }
        }
        rows.sort_by(|a, b| {
            severity_rank(a.finding.severity)
                .cmp(&severity_rank(b.finding.severity))
                .then_with(|| a.project.cmp(&b.project))
                .then_with(|| a.secret_id.cmp(&b.secret_id))
                .then_with(|| a.finding.kind.code().cmp(b.finding.kind.code()))
        });
        self.hygiene = rows;
    }

    /// Switch sub-tab and immediately clear/zeroize any revealed payload.
    pub fn switch_tab(&mut self, tab: SecretsTab) {
        self.clear_reveal();
        if tab == SecretsTab::Versions {
            match self.tab {
                SecretsTab::Secrets => self.sync_active_secret(),
                SecretsTab::Hygiene => {
                    if let Some(row) = self.selected_hygiene_row() {
                        self.active_secret_idx = Some(row.secret_idx);
                        self.selected_version = 0;
                    }
                }
                SecretsTab::Versions => {}
            }
        }
        self.tab = tab;
        self.clamp_selections();
    }

    /// Move selection in the active sub-tab; immediately clears any revealed payload.
    pub fn move_selection(&mut self, delta: isize) {
        self.clear_reveal();
        let len = self.active_list_len();
        if len == 0 {
            return;
        }
        let cur = match self.tab {
            SecretsTab::Secrets => &mut self.selected_secret,
            SecretsTab::Versions => &mut self.selected_version,
            SecretsTab::Hygiene => &mut self.selected_hygiene,
        };
        let next = (*cur as isize + delta).clamp(0, (len - 1) as isize) as usize;
        *cur = next;
        if self.tab == SecretsTab::Secrets {
            self.sync_active_secret();
            self.selected_version = 0;
        }
    }

    /// Jump selection to start (0) or end (len-1); clears any revealed payload.
    pub fn jump_selection(&mut self, to_end: bool) {
        self.clear_reveal();
        let len = self.active_list_len();
        let target = if to_end { len.saturating_sub(1) } else { 0 };
        match self.tab {
            SecretsTab::Secrets => {
                self.selected_secret = target;
                self.sync_active_secret();
                self.selected_version = 0;
            }
            SecretsTab::Versions => self.selected_version = target,
            SecretsTab::Hygiene => self.selected_hygiene = target,
        }
    }

    /// Update live filter text; clears any revealed payload and clamps selections.
    pub fn set_filter(&mut self, text: String) {
        self.clear_reveal();
        self.filter = text;
        self.clamp_selections();
        self.sync_active_secret();
    }

    /// Cycle sort column / direction; clears any revealed payload.
    pub fn cycle_sort(&mut self) {
        self.clear_reveal();
        if self.sort == SecretsSort::Default {
            self.sort = SecretsSort::Project;
            self.sort_desc = false;
        } else if !self.sort_desc {
            self.sort_desc = true;
        } else {
            self.sort = self.sort.next();
            self.sort_desc = false;
        }
        self.clamp_selections();
        self.sync_active_secret();
    }

    /// Human-readable label for the active sort column + direction.
    pub fn sort_label(&self) -> String {
        let dir = if self.sort == SecretsSort::Default {
            ""
        } else if self.sort_desc {
            "↓"
        } else {
            "↑"
        };
        format!("{}{dir}", self.sort.label())
    }

    pub fn active_list_len(&self) -> usize {
        match self.tab {
            SecretsTab::Secrets => self.filtered_secret_indices().len(),
            SecretsTab::Versions => self.filtered_version_indices().len(),
            SecretsTab::Hygiene => self.filtered_hygiene_indices().len(),
        }
    }

    pub fn clamp_selections(&mut self) {
        let s_len = self.filtered_secret_indices().len();
        self.selected_secret = if s_len == 0 {
            0
        } else {
            self.selected_secret.min(s_len - 1)
        };
        let v_len = self.filtered_version_indices().len();
        self.selected_version = if v_len == 0 {
            0
        } else {
            self.selected_version.min(v_len - 1)
        };
        let h_len = self.filtered_hygiene_indices().len();
        self.selected_hygiene = if h_len == 0 {
            0
        } else {
            self.selected_hygiene.min(h_len - 1)
        };
    }

    fn sync_active_secret(&mut self) {
        let indices = self.filtered_secret_indices();
        if let Some(&idx) = indices.get(self.selected_secret) {
            self.active_secret_idx = Some(idx);
        } else if !self.items.is_empty() {
            self.active_secret_idx = self
                .active_secret_idx
                .filter(|&i| i < self.items.len())
                .or(Some(0));
        } else {
            self.active_secret_idx = None;
        }
    }

    /// Filtered & sorted indices into `self.items` for the Secrets tab.
    pub fn filtered_secret_indices(&self) -> Vec<usize> {
        let needle = self.filter.trim().to_ascii_lowercase();
        let mut indices: Vec<usize> =
            self.items
                .iter()
                .enumerate()
                .filter(|(_, item)| {
                    if needle.is_empty() {
                        return true;
                    }
                    let cmek = format_cmek(&item.secret).to_ascii_lowercase();
                    let labels_match =
                        item.secret.labels.iter().any(|(k, v)| {
                            format!("{k}={v}").to_ascii_lowercase().contains(&needle)
                        });
                    let finding_match = item.findings.iter().any(|f| {
                        f.kind.code().to_ascii_lowercase().contains(&needle)
                            || f.title.to_ascii_lowercase().contains(&needle)
                    });
                    item.secret.project.to_ascii_lowercase().contains(&needle)
                        || item.secret.secret_id.to_ascii_lowercase().contains(&needle)
                        || item
                            .secret
                            .replication_summary
                            .to_ascii_lowercase()
                            .contains(&needle)
                        || cmek.contains(&needle)
                        || labels_match
                        || finding_match
                })
                .map(|(i, _)| i)
                .collect();

        indices.sort_by(|&a, &b| {
            let ia = &self.items[a];
            let ib = &self.items[b];
            let ord = match self.sort {
                SecretsSort::Default | SecretsSort::Project => ia
                    .secret
                    .project
                    .cmp(&ib.secret.project)
                    .then_with(|| ia.secret.secret_id.cmp(&ib.secret.secret_id)),
                SecretsSort::Name => ia
                    .secret
                    .secret_id
                    .cmp(&ib.secret.secret_id)
                    .then_with(|| ia.secret.project.cmp(&ib.secret.project)),
                SecretsSort::Findings => highest_severity(ia)
                    .map(severity_rank)
                    .unwrap_or(99)
                    .cmp(&highest_severity(ib).map(severity_rank).unwrap_or(99))
                    .then_with(|| ib.findings.len().cmp(&ia.findings.len()))
                    .then_with(|| ia.secret.secret_id.cmp(&ib.secret.secret_id)),
                SecretsSort::State => ib
                    .enabled_count
                    .cmp(&ia.enabled_count)
                    .then_with(|| ia.secret.secret_id.cmp(&ib.secret.secret_id)),
            };
            if self.sort_desc { ord.reverse() } else { ord }
        });
        indices
    }

    /// The secret currently driving the Versions tab.
    pub fn active_secret(&self) -> Option<&SecretInventoryItem> {
        self.active_secret_idx
            .and_then(|idx| self.items.get(idx))
            .or_else(|| self.selected_secret_item())
    }

    /// Filtered & sorted indices into `active_secret().versions`.
    pub fn filtered_version_indices(&self) -> Vec<usize> {
        let Some(item) = self.active_secret() else {
            return Vec::new();
        };
        let needle = self.filter.trim().to_ascii_lowercase();
        let mut indices: Vec<usize> = item
            .versions
            .iter()
            .enumerate()
            .filter(|(_, v)| {
                if needle.is_empty() {
                    return true;
                }
                v.version_id.to_ascii_lowercase().contains(&needle)
                    || v.state.as_str().to_ascii_lowercase().contains(&needle)
                    || v.create_time
                        .as_deref()
                        .unwrap_or_default()
                        .to_ascii_lowercase()
                        .contains(&needle)
                    || v.etag
                        .as_deref()
                        .unwrap_or_default()
                        .to_ascii_lowercase()
                        .contains(&needle)
            })
            .map(|(i, _)| i)
            .collect();

        indices.sort_by(|&a, &b| {
            let va = &item.versions[a];
            let vb = &item.versions[b];
            let ord = match self.sort {
                SecretsSort::State => version_state_rank(va.state)
                    .cmp(&version_state_rank(vb.state))
                    .then_with(|| cmp_version_id_desc(&va.version_id, &vb.version_id)),
                SecretsSort::Name => cmp_version_id_desc(&va.version_id, &vb.version_id),
                _ => cmp_version_id_desc(&va.version_id, &vb.version_id),
            };
            if self.sort_desc { ord.reverse() } else { ord }
        });
        indices
    }

    /// Filtered & sorted indices into `self.hygiene` for the Hygiene tab.
    pub fn filtered_hygiene_indices(&self) -> Vec<usize> {
        let needle = self.filter.trim().to_ascii_lowercase();
        let mut indices: Vec<usize> = self
            .hygiene
            .iter()
            .enumerate()
            .filter(|(_, row)| {
                if needle.is_empty() {
                    return true;
                }
                row.project.to_ascii_lowercase().contains(&needle)
                    || row.secret_id.to_ascii_lowercase().contains(&needle)
                    || row
                        .finding
                        .kind
                        .code()
                        .to_ascii_lowercase()
                        .contains(&needle)
                    || severity_label(row.finding.severity)
                        .to_ascii_lowercase()
                        .contains(&needle)
                    || row.finding.title.to_ascii_lowercase().contains(&needle)
                    || row.finding.detail.to_ascii_lowercase().contains(&needle)
                    || row
                        .finding
                        .recommendation
                        .to_ascii_lowercase()
                        .contains(&needle)
            })
            .map(|(i, _)| i)
            .collect();

        indices.sort_by(|&a, &b| {
            let ha = &self.hygiene[a];
            let hb = &self.hygiene[b];
            let ord = match self.sort {
                SecretsSort::Project => ha
                    .project
                    .cmp(&hb.project)
                    .then_with(|| ha.secret_id.cmp(&hb.secret_id)),
                SecretsSort::Name => ha
                    .secret_id
                    .cmp(&hb.secret_id)
                    .then_with(|| ha.project.cmp(&hb.project)),
                _ => severity_rank(ha.finding.severity)
                    .cmp(&severity_rank(hb.finding.severity))
                    .then_with(|| ha.project.cmp(&hb.project))
                    .then_with(|| ha.secret_id.cmp(&hb.secret_id)),
            };
            if self.sort_desc { ord.reverse() } else { ord }
        });
        indices
    }

    /// Currently highlighted secret on the Secrets tab.
    pub fn selected_secret_item(&self) -> Option<&SecretInventoryItem> {
        let indices = self.filtered_secret_indices();
        indices
            .get(self.selected_secret)
            .and_then(|&idx| self.items.get(idx))
    }

    /// Currently highlighted version (and its parent secret) on the Versions tab.
    pub fn selected_version_record(&self) -> Option<(&SecretInventoryItem, &SecretVersionRecord)> {
        let secret = self.active_secret()?;
        let indices = self.filtered_version_indices();
        let ver = indices
            .get(self.selected_version)
            .and_then(|&idx| secret.versions.get(idx))?;
        Some((secret, ver))
    }

    /// Currently highlighted hygiene row on the Hygiene tab.
    pub fn selected_hygiene_row(&self) -> Option<&FlattenedHygieneRow> {
        let indices = self.filtered_hygiene_indices();
        indices
            .get(self.selected_hygiene)
            .and_then(|&idx| self.hygiene.get(idx))
    }

    /// The secret associated with whichever row is currently highlighted on ANY tab.
    pub fn context_secret_item(&self) -> Option<&SecretInventoryItem> {
        match self.tab {
            SecretsTab::Secrets => self.selected_secret_item(),
            SecretsTab::Versions => self.active_secret(),
            SecretsTab::Hygiene => self
                .selected_hygiene_row()
                .and_then(|r| self.items.get(r.secret_idx)),
        }
    }
}

/// Numeric sort rank for hygiene severity (lower = more severe).
pub fn severity_rank(sev: SecretHygieneSeverity) -> u8 {
    match sev {
        SecretHygieneSeverity::High => 0,
        SecretHygieneSeverity::Medium => 1,
        SecretHygieneSeverity::Low => 2,
        SecretHygieneSeverity::Info => 3,
    }
}

/// Short uppercase severity label.
pub fn severity_label(sev: SecretHygieneSeverity) -> &'static str {
    match sev {
        SecretHygieneSeverity::High => "HIGH",
        SecretHygieneSeverity::Medium => "MED",
        SecretHygieneSeverity::Low => "LOW",
        SecretHygieneSeverity::Info => "INFO",
    }
}

/// Highest severity among a secret's hygiene findings, if any.
pub fn highest_severity(item: &SecretInventoryItem) -> Option<SecretHygieneSeverity> {
    item.findings
        .iter()
        .map(|f| f.severity)
        .min_by_key(|s| severity_rank(*s))
}

fn version_state_rank(state: SecretVersionState) -> u8 {
    match state {
        SecretVersionState::Enabled => 0,
        SecretVersionState::Disabled => 1,
        SecretVersionState::Destroyed => 2,
        SecretVersionState::Unknown => 3,
    }
}

fn cmp_version_id_desc(a: &str, b: &str) -> std::cmp::Ordering {
    match (a.parse::<u64>(), b.parse::<u64>()) {
        (Ok(na), Ok(nb)) => nb.cmp(&na),
        _ => b.cmp(a),
    }
}

/// Format CMEK column text for a secret.
pub fn format_cmek(secret: &SecretRecord) -> String {
    if secret.cmek_keys.is_empty() {
        "Google".to_string()
    } else if secret.cmek_keys.len() == 1 {
        "CMEK".to_string()
    } else {
        format!("CMEK({})", secret.cmek_keys.len())
    }
}

/// Format combined expiry/rotation column summary.
pub fn format_expiry_rotation(secret: &SecretRecord) -> String {
    let exp = secret
        .expire_time
        .as_deref()
        .map(|s| s.get(..10).unwrap_or(s))
        .or(secret.ttl.as_deref());
    let rot = secret.rotation_period.as_deref();
    match (exp, rot) {
        (Some(e), Some(r)) => format!("exp:{e} rot:{r}"),
        (Some(e), None) => format!("exp:{e}"),
        (None, Some(r)) => format!("rot:{r}"),
        (None, None) => "-".to_string(),
    }
}

/// Returns `true` if a `SecretMutationPlan` contains any permanent `DestroyVersion` op.
pub fn secret_plan_has_destroy(plan: &SecretMutationPlan) -> bool {
    plan.operations
        .iter()
        .any(|op| matches!(op, SecretMutation::DestroyVersion { .. }))
}

/// Target project list extracted from a `SecretMutationPlan`.
pub fn secret_plan_projects(plan: &SecretMutationPlan) -> Vec<String> {
    plan.operations
        .iter()
        .map(|op| match op {
            SecretMutation::DisableVersion { project, .. }
            | SecretMutation::EnableVersion { project, .. }
            | SecretMutation::DestroyVersion { project, .. }
            | SecretMutation::AddVersion { project, .. }
            | SecretMutation::UpdatePolicy { project, .. } => project.clone(),
        })
        .collect()
}

/// Validate a non-empty local file path for `AddVersion`.
pub fn parse_add_version_file_path(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("local file path is required".into());
    }
    Ok(trimmed.to_string())
}

/// Parse the guided `UpdatePolicy` form fields into a typed `SecretMutation`.
pub fn parse_policy_update_form(
    project: &str,
    secret_id: &str,
    values: &[String],
) -> Result<SecretMutation, String> {
    let raw_exp = values.first().map(|s| s.trim()).unwrap_or("");
    let raw_rot = values.get(1).map(|s| s.trim()).unwrap_or("");
    let raw_labels = values.get(2).map(|s| s.trim()).unwrap_or("");

    let expire_time = if raw_exp.is_empty() {
        None
    } else if raw_exp == "-" {
        Some(None)
    } else {
        raw_exp
            .parse::<jiff::Timestamp>()
            .map_err(|_| format!("invalid RFC3339 expire_time: {raw_exp}"))?;
        Some(Some(raw_exp.to_string()))
    };

    let rotation_period = if raw_rot.is_empty() {
        None
    } else if raw_rot == "-" {
        Some(None)
    } else {
        if !raw_rot.ends_with('s') || raw_rot[..raw_rot.len() - 1].parse::<u64>().is_err() {
            return Err(format!(
                "rotation_period must be seconds ending in 's' (e.g. 2592000s), got {raw_rot}"
            ));
        }
        Some(Some(raw_rot.to_string()))
    };

    let mut labels_patch = BTreeMap::new();
    if !raw_labels.is_empty() {
        for part in raw_labels
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            if let Some((k, v)) = part.split_once('=') {
                let k = k.trim();
                let v = v.trim();
                if k.is_empty() {
                    return Err("label key cannot be empty".into());
                }
                labels_patch.insert(k.to_string(), Some(v.to_string()));
            } else if let Some(k) = part.strip_suffix('-') {
                let k = k.trim();
                if k.is_empty() {
                    return Err("label removal key cannot be empty".into());
                }
                labels_patch.insert(k.to_string(), None);
            } else {
                return Err(format!(
                    "invalid label patch token {part:?} (expected key=val or key-)"
                ));
            }
        }
    }

    if expire_time.is_none() && rotation_period.is_none() && labels_patch.is_empty() {
        return Err("provide at least one field to update".into());
    }

    Ok(SecretMutation::UpdatePolicy {
        project: project.to_string(),
        secret_id: secret_id.to_string(),
        expire_time,
        rotation_period,
        labels_patch,
    })
}

/// Render strictly metadata-only YAML lines for a secret (NEVER includes payload).
pub fn format_secret_metadata_yaml(item: &SecretInventoryItem) -> Vec<String> {
    let s = &item.secret;
    let mut out = vec![
        "# Secret Manager Metadata (strictly metadata-only; payload never fetched)".to_string(),
        format!("name: {}", s.name),
        format!("project: {}", s.project),
        format!("secret_id: {}", s.secret_id),
        format!(
            "create_time: {}",
            s.create_time.as_deref().unwrap_or("null")
        ),
        format!("replication: {}", s.replication_summary),
        format!("etag: {}", s.etag.as_deref().unwrap_or("null")),
        format!(
            "expire_time: {}",
            s.expire_time.as_deref().unwrap_or("null")
        ),
        format!("ttl: {}", s.ttl.as_deref().unwrap_or("null")),
        format!(
            "rotation_period: {}",
            s.rotation_period.as_deref().unwrap_or("null")
        ),
        format!(
            "next_rotation_time: {}",
            s.next_rotation_time.as_deref().unwrap_or("null")
        ),
    ];

    if s.cmek_keys.is_empty() {
        out.push("cmek_keys: [] # Google-managed encryption".to_string());
    } else {
        out.push("cmek_keys:".to_string());
        for k in &s.cmek_keys {
            out.push(format!("  - {k}"));
        }
    }

    if s.labels.is_empty() {
        out.push("labels: {}".to_string());
    } else {
        out.push("labels:".to_string());
        for (k, v) in &s.labels {
            out.push(format!("  {k}: {v}"));
        }
    }

    if s.version_aliases.is_empty() {
        out.push("version_aliases: {}".to_string());
    } else {
        out.push("version_aliases:".to_string());
        for (alias, ver) in &s.version_aliases {
            out.push(format!("  {alias}: {ver}"));
        }
    }

    out.push(format!(
        "versions_summary: {{ enabled: {}, disabled: {}, destroyed: {}, total: {} }}",
        item.enabled_count,
        item.disabled_count,
        item.destroyed_count,
        item.versions.len()
    ));

    if !item.versions.is_empty() {
        out.push("versions:".to_string());
        for v in &item.versions {
            out.push(format!(
                "  - id: {} | state: {} | created: {} | etag: {}",
                v.version_id,
                v.state.as_str(),
                v.create_time.as_deref().unwrap_or("-"),
                v.etag.as_deref().unwrap_or("-")
            ));
        }
    }

    if item.findings.is_empty() {
        out.push("hygiene_findings: []".to_string());
    } else {
        out.push("hygiene_findings:".to_string());
        for f in &item.findings {
            out.push(format!(
                "  - severity: {} | rule: {} | title: {}",
                severity_label(f.severity),
                f.kind.code(),
                f.title
            ));
            out.push(format!("    detail: {}", f.detail));
            out.push(format!("    remediation: {}", f.recommendation));
        }
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use kctl_resources::secrets::SecretHygieneKind;

    fn sample_items() -> Vec<SecretInventoryItem> {
        vec![
            SecretInventoryItem {
                secret: SecretRecord {
                    name: "projects/demo-prod/secrets/db-password".into(),
                    project: "demo-prod".into(),
                    secret_id: "db-password".into(),
                    create_time: Some("2026-01-10T00:00:00Z".into()),
                    labels: BTreeMap::from([("env".into(), "prod".into())]),
                    replication_summary: "user-managed (2)".into(),
                    cmek_keys: vec![
                        "projects/demo-kms/locations/global/keyRings/r/cryptoKeys/k".into(),
                    ],
                    expire_time: Some("2026-12-31T00:00:00Z".into()),
                    ttl: None,
                    rotation_period: Some("2592000s".into()),
                    next_rotation_time: None,
                    etag: Some("\"e1\"".into()),
                    version_aliases: BTreeMap::from([("latest".into(), "3".into())]),
                },
                versions: vec![
                    SecretVersionRecord {
                        name: "projects/demo-prod/secrets/db-password/versions/3".into(),
                        version_id: "3".into(),
                        state: SecretVersionState::Enabled,
                        create_time: Some("2026-05-01T10:00:00Z".into()),
                        destroy_time: None,
                        scheduled_destroy_time: None,
                        etag: Some("\"v3\"".into()),
                        replication_status: Some("user-managed".into()),
                    },
                    SecretVersionRecord {
                        name: "projects/demo-prod/secrets/db-password/versions/2".into(),
                        version_id: "2".into(),
                        state: SecretVersionState::Disabled,
                        create_time: Some("2026-03-01T10:00:00Z".into()),
                        destroy_time: None,
                        scheduled_destroy_time: None,
                        etag: Some("\"v2\"".into()),
                        replication_status: Some("user-managed".into()),
                    },
                ],
                enabled_count: 1,
                disabled_count: 1,
                destroyed_count: 0,
                findings: vec![SecretHygieneFinding {
                    kind: SecretHygieneKind::ExpiringSoon,
                    severity: SecretHygieneSeverity::Medium,
                    title: "Secret expiring within 30 days".into(),
                    detail: "expire_time is 2026-12-31T00:00:00Z".into(),
                    recommendation: "Rotate and extend expire_time".into(),
                }],
            },
            SecretInventoryItem {
                secret: SecretRecord {
                    name: "projects/demo-alpha/secrets/api-token".into(),
                    project: "demo-alpha".into(),
                    secret_id: "api-token".into(),
                    create_time: Some("2026-02-01T00:00:00Z".into()),
                    labels: BTreeMap::new(),
                    replication_summary: "automatic".into(),
                    cmek_keys: vec![],
                    expire_time: None,
                    ttl: None,
                    rotation_period: None,
                    next_rotation_time: None,
                    etag: None,
                    version_aliases: BTreeMap::new(),
                },
                versions: vec![SecretVersionRecord {
                    name: "projects/demo-alpha/secrets/api-token/versions/1".into(),
                    version_id: "1".into(),
                    state: SecretVersionState::Destroyed,
                    create_time: Some("2026-02-01T00:00:00Z".into()),
                    destroy_time: Some("2026-02-15T00:00:00Z".into()),
                    scheduled_destroy_time: None,
                    etag: Some("\"v1\"".into()),
                    replication_status: None,
                }],
                enabled_count: 0,
                disabled_count: 0,
                destroyed_count: 1,
                findings: vec![
                    SecretHygieneFinding {
                        kind: SecretHygieneKind::NoEnabledVersions,
                        severity: SecretHygieneSeverity::High,
                        title: "Secret has no enabled versions".into(),
                        detail: "0 enabled versions out of 1".into(),
                        recommendation: "Add an enabled version or remove unused secret".into(),
                    },
                    SecretHygieneFinding {
                        kind: SecretHygieneKind::GoogleManagedEncryption,
                        severity: SecretHygieneSeverity::Low,
                        title: "Using Google-managed encryption".into(),
                        detail: "No CMEK key configured".into(),
                        recommendation: "Configure Cloud KMS CMEK".into(),
                    },
                ],
            },
        ]
    }

    #[test]
    fn reveal_starts_masked_toggles_and_clears_on_remask() {
        let mut reveal = SecretRevealState::with_payload(
            "demo-prod".into(),
            "db-password".into(),
            "3".into(),
            SecretPayload::new(b"super-secret-value".to_vec()),
        );
        assert!(reveal.has_payload());
        assert!(!reveal.is_revealed());
        assert!(reveal.revealed_lines().is_empty());
        assert_eq!(reveal.byte_len(), Some(18));
        assert!(reveal.sha256_hex().is_some());
        assert!(!reveal.masked_preview().contains("super"));

        reveal.toggle_reveal();
        assert!(reveal.is_revealed());
        assert_eq!(reveal.revealed_lines(), vec!["super-secret-value"]);

        reveal.remask_and_clear();
        assert!(!reveal.is_revealed());
        assert!(!reveal.has_payload());
        assert!(reveal.revealed_lines().is_empty());
        assert_eq!(reveal.byte_len(), None);
    }

    #[test]
    fn subtab_switch_and_navigation_auto_clear_reveal() {
        let mut state = SecretsState::default();
        state.set_items(sample_items(), vec![]);
        state.reveal = Some(SecretRevealState::with_payload(
            "demo-prod".into(),
            "db-password".into(),
            "3".into(),
            SecretPayload::new(b"tok".to_vec()),
        ));
        state.reveal.as_mut().unwrap().toggle_reveal();
        assert!(state.reveal.as_ref().unwrap().is_revealed());

        // Switching tabs immediately drops payload.
        state.switch_tab(SecretsTab::Versions);
        assert!(state.reveal.is_none());

        // Navigation immediately drops payload.
        state.reveal = Some(SecretRevealState::with_payload(
            "demo-prod".into(),
            "db-password".into(),
            "3".into(),
            SecretPayload::new(b"tok2".to_vec()),
        ));
        state.move_selection(1);
        assert!(state.reveal.is_none());
    }

    #[test]
    fn hygiene_list_is_prioritized_by_severity() {
        let mut state = SecretsState::default();
        state.set_items(sample_items(), vec![]);
        assert_eq!(state.hygiene.len(), 3);
        assert_eq!(
            state.hygiene[0].finding.severity,
            SecretHygieneSeverity::High
        );
        assert_eq!(
            state.hygiene[1].finding.severity,
            SecretHygieneSeverity::Medium
        );
        assert_eq!(
            state.hygiene[2].finding.severity,
            SecretHygieneSeverity::Low
        );
    }

    #[test]
    fn parse_policy_form_validates_and_builds_mutation() {
        let m = parse_policy_update_form(
            "demo-prod",
            "db-password",
            &[
                "2027-01-01T00:00:00Z".into(),
                "2592000s".into(),
                "env=prod,legacy-".into(),
            ],
        )
        .expect("valid policy form");
        match m {
            SecretMutation::UpdatePolicy {
                project,
                secret_id,
                expire_time,
                rotation_period,
                labels_patch,
            } => {
                assert_eq!(project, "demo-prod");
                assert_eq!(secret_id, "db-password");
                assert_eq!(expire_time, Some(Some("2027-01-01T00:00:00Z".into())));
                assert_eq!(rotation_period, Some(Some("2592000s".into())));
                assert_eq!(labels_patch.get("env"), Some(&Some("prod".into())));
                assert_eq!(labels_patch.get("legacy"), Some(&None));
            }
            other => panic!("unexpected mutation: {other:?}"),
        }

        assert!(
            parse_policy_update_form("p", "s", &["bad-ts".into(), "".into(), "".into()]).is_err()
        );
        assert!(parse_policy_update_form("p", "s", &["".into(), "30d".into(), "".into()]).is_err());
        assert!(parse_policy_update_form("p", "s", &["".into(), "".into(), "".into()]).is_err());
    }

    #[test]
    fn metadata_yaml_is_strictly_metadata_only() {
        let items = sample_items();
        let detail = SecretDetailState::from_item(&items[0]);
        let joined = detail.yaml_lines.join("\n");
        assert!(joined.contains("secret_id: db-password"));
        assert!(joined.contains("versions_summary:"));
        assert!(joined.contains("hygiene_findings:"));
        assert!(joined.contains("payload never fetched"));
    }
}
