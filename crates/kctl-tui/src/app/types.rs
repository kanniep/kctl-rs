//! Core TUI state types: rows, views, events, actions, and modal state.

use super::*;
use ratatui::layout::Rect;

/// Which pane border is being dragged with the mouse.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResizeDrag {
    Tree,
    Bottom,
}

/// Last rendered pane geometry (written by ui::render) for mouse hit-testing.
#[derive(Debug, Clone, Copy, Default)]
pub struct PaneLayout {
    pub content: Rect,
    pub tree_border_x: Option<u16>,
    pub right: Rect,
    pub bottom_border_y: Option<u16>,
}

/// One draggable table column separator (published by the table renderer).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ColBorder {
    /// Absolute x of the separator gap column.
    pub x: u16,
    /// Column whose width the separator resizes (the column to its left).
    pub key: String,
    /// Rendered width of that column at publish time.
    pub width: u16,
}

/// Last rendered table geometry for column drag hit-testing.
#[derive(Debug, Clone, Default)]
pub struct TableGeom {
    pub inner: Rect,
    pub borders: Vec<ColBorder>,
    /// First visible row index into `filtered` (render scroll offset).
    pub offset: usize,
    /// Terminal y of the first data row (header occupies `inner.y`).
    pub first_row_y: u16,
}

/// Full-screen resource detail page (`Enter` on a table row).
#[derive(Debug, Clone)]
pub struct DetailState {
    pub title: String,
    pub row: Row,
    /// `false` = structured human-readable sections, `true` = raw JSON.
    pub raw_json: bool,
    pub scroll: u16,
    /// Active case-insensitive search query (`/` in detail view).
    pub search: String,
    /// `true` while typing into the `/` search bar.
    pub searching: bool,
    /// Active match index cycled by `n` / `N`.
    pub match_idx: usize,
    /// Line indices (0-based) matching `search`.
    pub match_lines: Vec<u16>,
    /// Cached rendered lines to avoid cloning/redacting/pretty-printing on every frame.
    pub cached_lines: Vec<ratatui::text::Line<'static>>,
    /// Cache key `(raw_json, search, active_match_line)` for `cached_lines`.
    pub cache_key: Option<(bool, String, Option<u16>)>,
}

/// In-memory cached rows and haystacks for a previously loaded `ViewKind` under the current scope.
#[derive(Debug, Clone)]
pub struct CachedView {
    pub rows: std::sync::Arc<Vec<Row>>,
    pub haystacks: std::sync::Arc<Vec<String>>,
    pub loaded_at: std::time::Instant,
}

/// Cached pretty-printed JSON and split lines for the raw JSON inspector.
#[derive(Debug, Clone)]
pub struct InspectorCache {
    pub text: String,
    pub lines: Vec<ratatui::text::Line<'static>>,
}

impl InspectorCache {
    pub fn from_value(value: &Value) -> Self {
        let text = serde_json::to_string_pretty(value).unwrap_or_default();
        let lines = text
            .lines()
            .map(|l| ratatui::text::Line::raw(l.to_string()))
            .collect();
        Self { text, lines }
    }
}

/// Full-screen Cloud Logging live stream viewer (`l` on a resource).
#[derive(Debug, Clone)]
pub struct LogsState {
    pub target: kctl_resources::observability::ObsTarget,
    pub title: String,
    pub generation: u64,
    pub entries: Vec<kctl_gcp::logging::LogEntry>,
    pub severity: Option<String>,
    pub filter: String,
    pub filtering: bool,
    pub follow: bool,
    pub loading: bool,
    pub error: Option<String>,
    pub scroll: u16,
    pub last_ts: Option<String>,
    pub ticks: u16,
}

impl LogsState {
    pub fn new(
        target: kctl_resources::observability::ObsTarget,
        title: String,
        generation: u64,
    ) -> Self {
        Self {
            target,
            title,
            generation,
            entries: Vec::new(),
            severity: None,
            filter: String::new(),
            filtering: false,
            follow: true,
            loading: true,
            error: None,
            scroll: 0,
            last_ts: None,
            ticks: 0,
        }
    }

    pub fn cycle_severity(&mut self) {
        self.severity = match self.severity.as_deref() {
            None => Some("INFO".into()),
            Some("INFO") => Some("WARNING".into()),
            Some("WARNING") => Some("ERROR".into()),
            _ => None,
        };
    }
}

/// An in-flight column resize drag.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ColDrag {
    pub key: String,
    /// Mouse column where the drag started.
    pub anchor: u16,
    /// Column width when the drag started.
    pub base: u16,
}

/// What activating a welcome-page entry does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WelcomeAction {
    /// Open a resource service view (auto-discovering accessible scopes).
    Service(ViewKind),
}

/// One navigable entry on the service-launcher welcome page.
#[derive(Debug, Clone)]
pub struct WelcomeItem {
    pub shortcut: char,
    pub name: &'static str,
    pub summary: &'static str,
    pub action: WelcomeAction,
}

/// Active tab in the bottom Operations / API / Log drawer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DrawerTab {
    #[default]
    All,
    Ops,
    Api,
    Log,
}

impl DrawerTab {
    pub fn label(self) -> &'static str {
        match self {
            Self::All => "All",
            Self::Ops => "Operations",
            Self::Api => "API Calls",
            Self::Log => "Log",
        }
    }

    pub fn next(self) -> Self {
        match self {
            Self::All => Self::Ops,
            Self::Ops => Self::Api,
            Self::Api => Self::Log,
            Self::Log => Self::All,
        }
    }

    pub fn prev(self) -> Self {
        match self {
            Self::All => Self::Log,
            Self::Ops => Self::All,
            Self::Api => Self::Ops,
            Self::Log => Self::Api,
        }
    }
}

/// Resource views. Cloud Run is the primary default; CAI is secondary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum ViewKind {
    #[default]
    Run,
    Sql,
    Redis,
    AlloyDb,
    Cai,
    Iam,
    Secrets,
    Storage,
}

impl ViewKind {
    pub fn parse(s: &str) -> anyhow::Result<Self> {
        match s.trim().to_lowercase().as_str() {
            "cai" | "resources" | "assets" => Ok(Self::Cai),
            "run" | "cloudrun" => Ok(Self::Run),
            "sql" | "cloudsql" => Ok(Self::Sql),
            "redis" | "memorystore" => Ok(Self::Redis),
            "alloydb" => Ok(Self::AlloyDb),
            "iam" | "iam-view" => Ok(Self::Iam),
            "secrets" | "sm" | "secret" => Ok(Self::Secrets),
            "storage" | "buckets" | "gcs" | "s3" => Ok(Self::Storage),
            other => {
                anyhow::bail!(
                    "unknown view {other:?} (cai|run|sql|redis|alloydb|iam|secrets|storage)"
                )
            }
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Cai => "CAI Resources",
            Self::Run => "Cloud Run",
            Self::Sql => "Cloud SQL",
            Self::Redis => "Memorystore Redis",
            Self::AlloyDb => "AlloyDB",
            Self::Iam => "IAM",
            Self::Secrets => "Secrets",
            Self::Storage => "Storage",
        }
    }

    /// Stable lowercase key for config/serialization (inverse of parse).
    pub fn key(self) -> &'static str {
        match self {
            Self::Cai => "cai",
            Self::Run => "run",
            Self::Sql => "sql",
            Self::Redis => "redis",
            Self::AlloyDb => "alloydb",
            Self::Iam => "iam",
            Self::Secrets => "secrets",
            Self::Storage => "storage",
        }
    }

    pub fn service(self) -> Option<ServiceKind> {
        match self {
            Self::Sql => Some(ServiceKind::Sql),
            Self::Redis => Some(ServiceKind::Redis),
            Self::AlloyDb => Some(ServiceKind::AlloyDb),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Focus {
    Tree,
    Table,
    Inspector,
}

/// Screen zoom mode (k9s/sofka/lazygit pattern: discrete modes, not drag resize).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ScreenMode {
    /// Config-driven pane shares ([defaults.ui]).
    #[default]
    Normal,
    /// Focused pane enlarged (tree 50% width; bottom 60% when focused, 20% otherwise).
    Half,
    /// Focused pane fills the content area; status/hints chrome hidden.
    Full,
}

impl ScreenMode {
    /// Next mode in the `+` cycle.
    pub fn next(self) -> Self {
        match self {
            Self::Normal => Self::Half,
            Self::Half => Self::Full,
            Self::Full => Self::Normal,
        }
    }

    /// Previous mode in the `_` cycle.
    pub fn prev(self) -> Self {
        match self {
            Self::Normal => Self::Full,
            Self::Half => Self::Normal,
            Self::Full => Self::Half,
        }
    }

    /// Status label.
    pub fn label(self) -> &'static str {
        match self {
            Self::Normal => "normal",
            Self::Half => "half",
            Self::Full => "full",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InputMode {
    Normal,
    Command,
    Filter,
}

/// Column a table sort targets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SortKey {
    Name,
    Project,
    Location,
    State,
    Min,
    Max,
}

impl SortKey {
    pub fn label(self) -> &'static str {
        match self {
            Self::Name => "name",
            Self::Project => "project",
            Self::Location => "location",
            Self::State => "state",
            Self::Min => "min",
            Self::Max => "max",
        }
    }
}

/// One table row: a CAI asset or a maintenance resource.
#[derive(Debug, Clone)]
pub enum Row {
    Cai(CaiAsset),
    Ma(MaResource),
    Run(RunResource),
}

impl Row {
    pub fn project(&self) -> &str {
        match self {
            Self::Cai(a) => &a.project,
            Self::Ma(r) => &r.project,
            Self::Run(r) => &r.project,
        }
    }
    pub fn location(&self) -> &str {
        match self {
            Self::Cai(a) => &a.location,
            Self::Ma(r) => &r.location,
            Self::Run(r) => &r.location,
        }
    }
    pub fn name(&self) -> &str {
        match self {
            Self::Cai(a) => &a.name,
            Self::Ma(r) => &r.name,
            Self::Run(r) => &r.name,
        }
    }
    pub fn raw(&self) -> &Value {
        match self {
            Self::Cai(a) => &a.raw,
            Self::Ma(r) => &r.raw,
            Self::Run(r) => &r.raw,
        }
    }
    pub fn full_name(&self) -> String {
        match self {
            Self::Cai(a) => a.full_name.clone(),
            Self::Ma(r) => r.full_name.clone(),
            Self::Run(r) => r.full_name.clone(),
        }
    }
    pub fn resource_id(&self) -> ResourceId {
        match self {
            Self::Cai(a) => kctl_resources::ResourceSummary::resource_id(a),
            Self::Ma(r) => kctl_resources::ResourceSummary::resource_id(r),
            Self::Run(r) => kctl_resources::ResourceSummary::resource_id(r),
        }
    }
    pub fn type_label(&self) -> String {
        match self {
            Self::Cai(a) => short_type(&a.asset_type),
            Self::Ma(r) => r.service.label().to_string(),
            Self::Run(r) => format!("run/{}", r.kind.label()),
        }
    }
    pub fn state(&self) -> String {
        match self {
            Self::Cai(a) => a.state.clone(),
            Self::Ma(r) => r.status.clone(),
            Self::Run(r) => r.status_display(),
        }
    }
    pub fn ma(&self) -> Option<&MaResource> {
        match self {
            Self::Ma(r) => Some(r),
            _ => None,
        }
    }
    pub fn run(&self) -> Option<&RunResource> {
        match self {
            Self::Run(r) => Some(r),
            _ => None,
        }
    }
    pub fn mode(&self, map: &BTreeMap<String, String>) -> Option<String> {
        infer_mode(self.project(), map)
    }
    /// Rewrite a numeric project reference to a project ID once the full scope
    /// tree resolves (CAI assets carry project numbers in name/ancestors).
    pub fn remap_project(&mut self, project_id: &str) {
        let old = self.project().to_string();
        if old == project_id {
            return;
        }
        match self {
            Row::Cai(a) => {
                a.project = project_id.to_string();
                a.full_name =
                    kctl_resources::rewrite_project_in_name(&a.full_name, &old, project_id);
            }
            Row::Ma(m) => {
                m.project = project_id.to_string();
                m.full_name =
                    kctl_resources::rewrite_project_in_name(&m.full_name, &old, project_id);
            }
            Row::Run(r) => {
                r.project = project_id.to_string();
                r.full_name =
                    kctl_resources::rewrite_project_in_name(&r.full_name, &old, project_id);
            }
        }
    }

    pub(crate) fn haystack(&self) -> String {
        match self {
            Self::Cai(a) => format!(
                "{} {} {} {} {} {} {}",
                a.name,
                a.display_name,
                a.full_name,
                a.asset_type,
                a.project,
                a.location,
                a.labels
                    .iter()
                    .map(|(k, v)| format!("{k}={v}"))
                    .collect::<Vec<_>>()
                    .join(" ")
            )
            .to_lowercase(),
            Self::Ma(r) => format!(
                "{} {} {} {} {} {} {}",
                r.name,
                r.full_name,
                r.project,
                r.location,
                r.status,
                r.current_version.clone().unwrap_or_default(),
                r.window_display()
            )
            .to_lowercase(),
            Self::Run(r) => r.haystack(),
        }
    }
}

/// Events delivered by background workers (gen-tagged against stale loads).
#[derive(Debug)]
pub enum AppEvent {
    ScopeResolved {
        generation: u64,
        tree: ScopeTree,
    },
    /// Full hierarchy arrived after an early (partial) scope tree: refresh the
    /// scope pane and remap numeric project references in already-loaded rows.
    ScopeTreeUpdated {
        generation: u64,
        tree: ScopeTree,
    },
    DiscoveryChunk {
        generation: u64,
        root: String,
        added: usize,
    },
    DiscoveryDone {
        generation: u64,
        rows: Vec<Row>,
        warnings: Vec<String>,
    },
    Operation(OperationEvent),
    MonitorData {
        generation: u64,
        metrics: Vec<MetricSeries>,
        logs: Vec<LogEntry>,
    },
    ExplainData {
        generation: u64,
        findings: Vec<Finding>,
    },
    /// A streamed AI narration content delta.
    AiChunk {
        generation: u64,
        text: String,
    },
    /// AI narration stream finished.
    AiDone {
        generation: u64,
    },
    /// AI narration failed.
    AiError {
        generation: u64,
        message: String,
    },
    /// A streamed agent progress event (assistant text / tool call / result).
    AgentProgress {
        generation: u64,
        progress: kctl_ai::AgentProgress,
    },
    /// The agent loop finished.
    AgentDone {
        generation: u64,
        report: kctl_ai::AgentReport,
        proposals: Vec<kctl_ai::StagedProposal>,
    },
    /// The agent loop failed.
    AgentError {
        generation: u64,
        message: String,
    },
    InvestigateData {
        generation: u64,
        data: Investigation,
    },
    InvestigateDrillData {
        generation: u64,
        drill: InvestigateDrill,
    },
    ApplyDone {
        generation: u64,
        report: BatchMutationReport,
    },
    Error {
        generation: u64,
        message: String,
    },
    Log(String),
    StorageBucketsLoaded {
        generation: u64,
        buckets: Vec<UnifiedBucket>,
        warnings: Vec<String>,
        error: Option<String>,
    },
    StorageObjectsPageLoaded {
        generation: u64,
        request_id: u64,
        bucket_key: String,
        prefix: String,
        append: bool,
        result: Result<kctl_cloud::storage::ObjectListingPage, String>,
    },
    StoragePreviewLoaded {
        generation: u64,
        request_id: u64,
        bucket_key: String,
        key: String,
        result: Result<kctl_cloud::storage::ObjectPreview, String>,
    },
    StorageDownloadDone {
        generation: u64,
        bucket: String,
        key: String,
        dest: String,
        result: Result<u64, String>,
    },
    StoragePlanReady {
        generation: u64,
        title: String,
        result: Result<
            (
                Vec<PlannedChange>,
                StorageApplyPayload,
                bool,
                Option<String>,
            ),
            String,
        >,
    },
    StorageApplyDone {
        generation: u64,
        title: String,
        result: Result<StorageApplySummary, String>,
    },
    AccessibleScopesLoaded {
        generation: u64,
        tree: Result<ScopeTree, String>,
    },
    LogsLoaded {
        generation: u64,
        append: bool,
        entries: Vec<kctl_gcp::logging::LogEntry>,
        poll_ts: String,
        error: Option<String>,
    },
    IamBindingsLoaded {
        generation: u64,
        bindings: Vec<kctl_resources::iam::IamBindingRecord>,
        error: Option<String>,
    },
    IamRolesLoaded {
        generation: u64,
        roles: Vec<kctl_resources::iam::IamRoleRecord>,
        error: Option<String>,
    },
    IamDossierLoaded {
        generation: u64,
        member: String,
        result: Result<kctl_resources::iam::PrincipalAccessDossier, String>,
    },
    IamPlanReady {
        generation: u64,
        result: Result<IamPlanKind, String>,
    },
    IamApplyDone {
        generation: u64,
        title: String,
        result: Result<BatchMutationReport, String>,
    },
    SecretsLoaded {
        generation: u64,
        items: Vec<kctl_resources::secrets::SecretInventoryItem>,
        warnings: Vec<String>,
        error: Option<String>,
    },
    SecretVersionsLoaded {
        generation: u64,
        project: String,
        secret_id: String,
        result: Result<Vec<kctl_gcp::secrets::SecretVersionRecord>, String>,
    },
    SecretPayloadLoaded {
        generation: u64,
        project: String,
        secret_id: String,
        version_id: String,
        result: Result<kctl_gcp::secrets::SecretPayload, String>,
    },
    SecretsPlanReady {
        generation: u64,
        result: Result<kctl_resources::secrets::SecretMutationPlan, String>,
    },
}

/// Parsed :command palette input.
#[derive(Debug, Clone, PartialEq)]
pub enum Command {
    Quit,
    View(ViewKind),
    Scope(ScopeSpec),
    Profile(String),
    /// Set the current view's column layout (raw :layout argument).
    Layout(String),
    /// Save the current scope as a named bookmark (`:bookmark <name>`).
    Bookmark(String),
    /// Jump to a saved bookmark scope (`:go <name>`).
    Go(String),
    /// Switch to the multi-scope Storage view filtered to a specific provider (`:gcs` / `:s3`).
    StorageProvider(StorageProviderFilter),
    /// Open the tool-calling agent modal (`:agent`).
    Agent,
    /// Open the interactive accessible-scope picker modal (`:scopes` / `:scope`).
    ScopePicker,
    /// Open the interactive column selector modal (`:cols` / `:columns`).
    Columns,
    /// Switch active cloud provider (`:cloud <gcp|aws|azure|hwc>`).
    Cloud(kctl_cloud::CloudProvider),
}

/// Side effects the event loop must perform after a key/command.
#[derive(Debug)]
pub enum Action {
    Nothing,
    Reload(ScopeSpec),
    /// Step back to a previous scope from `scope_history` without re-pushing.
    PrevScope(ScopeSpec),
    SwitchView(ViewKind),
    PrevView,
    LoadProfile(String),
    Apply {
        mutation: AnyMutation,
        targets: AnyTargets,
    },
    OpenMonitor(ObsTarget),
    RefreshMonitor,
    OpenExplain {
        facts: Box<Facts>,
        target: ObsTarget,
    },
    RefreshExplain,
    /// Request AI narration of the current explain findings (A key).
    AiExplain {
        facts: Box<Facts>,
        findings: Vec<Finding>,
        generation: u64,
    },
    /// Run the tool-calling agent on a question (`:agent` modal Enter).
    RunAgent {
        question: String,
        messages: Vec<kctl_ai::Message>,
        context: Box<kctl_ai::AgentContext>,
        generation: u64,
    },
    /// Cancel an in-flight agent turn (Ctrl-C / Esc).
    CancelAgent,
    OpenInvestigate(ObsTarget),
    RefreshInvestigate,
    DrillTrace {
        project: String,
        trace_id: String,
    },
    DrillGroupLogs {
        name: String,
    },
    /// Persist per-view column layouts to config (view key -> column keys).
    SaveLayouts(std::collections::BTreeMap<String, Vec<String>>),
    /// Persist named scope bookmarks to config (name -> scope string).
    SaveBookmarks(std::collections::BTreeMap<String, String>),
    /// Load one page of prefixes and objects inside a bucket (GCS or S3).
    StorageListObjects {
        bucket: UnifiedBucket,
        prefix: String,
        page_token: Option<String>,
        append: bool,
        generation: u64,
        request_id: u64,
    },
    /// Fetch a bounded (64 KiB) binary-safe preview of an object.
    StoragePreviewObject {
        bucket: UnifiedBucket,
        key: String,
        generation: u64,
        request_id: u64,
    },
    /// Stream-download an object to a local file asynchronously (`tokio::fs`).
    StorageDownloadObject {
        bucket: UnifiedBucket,
        key: String,
        dest_path: String,
        generation: u64,
    },
    /// Read a local file asynchronously and compute a dry-run upload plan.
    StoragePlanUpload {
        bucket: UnifiedBucket,
        object_key: String,
        local_path: String,
        content_type: Option<String>,
        generation: u64,
    },
    /// Compute a dry-run delete plan for one or more object keys.
    StoragePlanDelete {
        bucket: UnifiedBucket,
        keys: Vec<String>,
        generation: u64,
    },
    /// Compute a dry-run bucket hardening plan (PAP / UBLA / versioning / optional KMS).
    StoragePlanHarden {
        bucket: UnifiedBucket,
        spec: kctl_cloud::storage::BucketHardeningSpec,
        kms_key_name: Option<String>,
        generation: u64,
    },
    /// Load accessible folders and projects for the scope picker modal.
    LoadAccessibleScopes,
    /// Fetch or poll Cloud Logging entries for the full-screen stream logs page.
    LoadLogs {
        target: kctl_resources::observability::ObsTarget,
        severity: Option<String>,
        since: Option<String>,
        generation: u64,
    },
    /// Fetch the principal access dossier.
    IamDossier {
        member: String,
        generation: u64,
    },
    /// Plan an IAM policy mutation across concrete targets.
    IamPlanPolicy {
        targets: Vec<kctl_gcp::iam::IamScopeTarget>,
        mutation: kctl_resources::iam::IamPolicyMutation,
        generation: u64,
    },
    /// Plan an IAM role mutation.
    IamPlanRole {
        mutation: kctl_resources::iam::IamRoleMutation,
        generation: u64,
    },
    /// Apply a confirmed IAM mutation plan.
    IamApply {
        title: String,
        plan: IamPlanKind,
        generation: u64,
    },
    /// Refresh versions metadata for one secret (strictly metadata-only).
    SecretLoadVersions {
        project: String,
        secret_id: String,
        generation: u64,
    },
    /// Explicitly access one secret version payload (ONLY on explicit user hotkey).
    SecretAccess {
        project: String,
        secret_id: String,
        version_id: String,
        generation: u64,
    },
    /// Compute dry-run SecretMutationPlan for typed secret operations.
    SecretsPlan {
        ops: Vec<kctl_resources::secrets::SecretMutation>,
        generation: u64,
    },
    /// Read a local file asynchronously and compute an AddVersion dry-run plan.
    SecretsPlanAddVersionFile {
        project: String,
        secret_id: String,
        path: String,
        generation: u64,
    },
    /// Refresh unified multi-cloud storage buckets (works even in AWS-only mode).
    RefreshStorage,
}

/// A confirmed mutation: maintenance (SQL/Redis/AlloyDB), Cloud Run, Secret Manager, or Storage.
#[derive(Debug, Clone)]
pub enum AnyMutation {
    Ma(MaMutation),
    Run(RunMutation),
    Secret(kctl_resources::secrets::SecretMutationPlan),
    Storage {
        title: String,
        payload: StorageApplyPayload,
    },
}

/// Mutation targets paired with their mutation family.
#[derive(Debug, Clone)]
pub enum AnyTargets {
    Ma(Vec<MaResource>),
    Run(Vec<RunResource>),
    Secret(Vec<String>),
    Storage(Vec<String>),
}

impl AnyTargets {
    pub fn len(&self) -> usize {
        match self {
            Self::Ma(v) => v.len(),
            Self::Run(v) => v.len(),
            Self::Secret(v) => v.len(),
            Self::Storage(v) => v.len(),
        }
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
    fn projects(&self) -> Vec<&str> {
        match self {
            Self::Ma(v) => v.iter().map(|t| t.project.as_str()).collect(),
            Self::Run(v) => v.iter().map(|t| t.project.as_str()).collect(),
            Self::Secret(v) => v.iter().map(String::as_str).collect(),
            Self::Storage(v) => v.iter().map(String::as_str).collect(),
        }
    }
    /// Multi-project pro-mode mutations require typing "apply" to confirm.
    pub(crate) fn needs_typed_confirm(&self, mode_map: &BTreeMap<String, String>) -> bool {
        let projects = self.projects();
        let distinct: HashSet<&str> = projects.iter().copied().collect();
        distinct.len() > 1
            && projects
                .iter()
                .any(|p| infer_mode(p, mode_map).as_deref() == Some("pro"))
    }
}

/// Live LRO state for the operations drawer.
#[derive(Debug, Clone)]
pub struct OpState {
    pub op_key: String,
    pub phase: String,
    pub status: Option<String>,
    pub elapsed_ms: u64,
    pub error: Option<String>,
}

/// Action modal: input form -> dry-run diff preview -> explicit confirm.
#[derive(Debug)]
pub enum Modal {
    None,
    Form {
        kind: FormKind,
        input: Input,
        hint: String,
    },
    Diff {
        plan: Vec<PlannedChange>,
        mutation: AnyMutation,
        targets: AnyTargets,
        need_typed_confirm: bool,
        confirm: Input,
    },
    NatAudit {
        summary: NatSummary,
    },
    Monitor(Box<MonitorState>),
    Investigate(Box<InvestigateState>),
    Explain(Box<ExplainState>),
    Xray(Box<XrayState>),
    /// Guided Storage object upload form (produces dry-run Modal::Diff).
    StorageUpload(Box<StorageUploadForm>),
    /// Guided Storage bucket hardening form (produces dry-run Modal::Diff).
    StorageHarden(Box<StorageHardenForm>),
    /// Guided Storage streaming async download form.
    StorageDownload(Box<StorageDownloadForm>),
    Agent(Box<AgentState>),
    ScopePicker(Box<ScopePickerState>),
    /// Interactive column selector for the active view (`C` / `:cols`).
    ColumnPicker(ColumnPickerState),
    /// IAM guided mutation form.
    IamForm(Box<IamFormState>),
    /// IAM dry-run diff preview + explicit confirmation.
    IamDiff(IamDiffState),
    /// Principal access dossier overlay.
    IamDossier(Box<IamDossierState>),
    /// IAM batch mutation result summary.
    IamResult(Box<IamResultState>),
    /// Explicit masked Secret Manager payload reveal modal (auto-clears on Esc/nav/switch).
    SecretReveal(Box<SecretRevealState>),
    /// Strictly metadata-only YAML detail modal for a secret.
    SecretDetail(Box<SecretDetailState>),
    /// Guided Secret Manager mutation form (AddVersion from file / UpdatePolicy).
    SecretForm(Box<SecretFormState>),
}

/// State for the interactive column-selector modal (`C` / `:cols`).
#[derive(Debug, Clone)]
pub struct ColumnPickerState {
    pub view: ViewKind,
    /// Ordered catalog entries: (key, title, enabled, is_default).
    pub items: Vec<(String, String, bool, bool)>,
    pub cursor: usize,
}

impl ColumnPickerState {
    pub fn move_cursor(&mut self, delta: i32) {
        if self.items.is_empty() {
            self.cursor = 0;
            return;
        }
        let max = self.items.len().saturating_sub(1) as i64;
        self.cursor = (self.cursor as i64 + i64::from(delta)).clamp(0, max) as usize;
    }

    pub fn toggle(&mut self) {
        if let Some(it) = self.items.get_mut(self.cursor) {
            it.2 = !it.2;
        }
    }

    pub fn select_all(&mut self) {
        for it in &mut self.items {
            it.2 = true;
        }
    }

    pub fn reset_defaults(&mut self) {
        for it in &mut self.items {
            it.2 = it.3;
        }
    }

    pub fn selected_keys(&self) -> Vec<String> {
        self.items
            .iter()
            .filter(|(_, _, on, _)| *on)
            .map(|(k, _, _, _)| k.clone())
            .collect()
    }
}

/// Kind of entry in the interactive accessible-scope picker modal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScopePickerKind {
    AllAccessible,
    Folder,
    Project,
}

/// One selectable row in the accessible-scope picker modal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScopePickerEntry {
    pub kind: ScopePickerKind,
    pub id: String,
    pub label: String,
    pub detail: String,
}

/// Interactive accessible-scope picker modal state (`P` / `:scopes` / `:scope`).
#[derive(Debug, Clone, Default)]
pub struct ScopePickerState {
    pub generation: u64,
    pub loading: bool,
    pub filter: String,
    pub entries: Vec<ScopePickerEntry>,
    pub selected: usize,
    pub checked: HashSet<usize>,
    pub note: Option<String>,
}

impl ScopePickerState {
    /// Indices into `entries` matching the current filter text.
    pub fn filtered_indices(&self) -> Vec<usize> {
        let q = self.filter.trim().to_lowercase();
        if q.is_empty() {
            return (0..self.entries.len()).collect();
        }
        self.entries
            .iter()
            .enumerate()
            .filter(|(_, e)| {
                e.label.to_lowercase().contains(&q)
                    || e.id.to_lowercase().contains(&q)
                    || e.detail.to_lowercase().contains(&q)
            })
            .map(|(i, _)| i)
            .collect()
    }

    pub fn clamp_selection(&mut self) {
        let len = self.filtered_indices().len();
        if len == 0 {
            self.selected = 0;
        } else if self.selected >= len {
            self.selected = len - 1;
        }
    }

    pub fn move_selection(&mut self, delta: i32) {
        let len = self.filtered_indices().len();
        if len == 0 {
            self.selected = 0;
            return;
        }
        let next = (self.selected as i32 + delta).clamp(0, len as i32 - 1);
        self.selected = next as usize;
    }

    /// Toggle multi-select on the focused folder/project entry (Space).
    pub fn toggle_current(&mut self) {
        let vis = self.filtered_indices();
        let Some(&idx) = vis.get(self.selected) else {
            return;
        };
        if self.entries[idx].kind == ScopePickerKind::AllAccessible {
            return;
        }
        if !self.checked.remove(&idx) {
            self.checked.insert(idx);
        }
    }

    /// Build a ScopeSpec from multi-selected entries, or the focused entry.
    pub fn build_spec(&self) -> Option<ScopeSpec> {
        if !self.checked.is_empty() {
            let mut folders = Vec::new();
            let mut projects = Vec::new();
            let mut indices: Vec<usize> = self.checked.iter().copied().collect();
            indices.sort_unstable();
            for idx in indices {
                let Some(entry) = self.entries.get(idx) else {
                    continue;
                };
                match entry.kind {
                    ScopePickerKind::Folder => folders.push(entry.id.clone()),
                    ScopePickerKind::Project => projects.push(entry.id.clone()),
                    ScopePickerKind::AllAccessible => {}
                }
            }
            if !folders.is_empty() || !projects.is_empty() {
                return Some(ScopeSpec {
                    folders,
                    projects,
                    recursive: true,
                    ..Default::default()
                });
            }
        }
        let vis = self.filtered_indices();
        let &idx = vis.get(self.selected)?;
        let entry = self.entries.get(idx)?;
        match entry.kind {
            ScopePickerKind::AllAccessible => Some(ScopeSpec::accessible()),
            ScopePickerKind::Folder => Some(ScopeSpec {
                folders: vec![entry.id.clone()],
                recursive: true,
                ..Default::default()
            }),
            ScopePickerKind::Project => Some(ScopeSpec {
                projects: vec![entry.id.clone()],
                recursive: true,
                ..Default::default()
            }),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FormKind {
    Window,
    Reschedule,
    Deny,
    Scale,
}

/// Which pane of the monitoring drill-down is focused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MonitorTab {
    Metrics,
    Logs,
}

/// Live observability drill-down for one resource (metrics charts + log tail).
#[derive(Debug)]
pub struct MonitorState {
    pub target: ObsTarget,
    pub tab: MonitorTab,
    pub range: Range,
    pub metrics: Vec<MetricSeries>,
    pub logs: Vec<LogEntry>,
    pub metric_sel: usize,
    pub log_scroll: u16,
    pub severity: Option<String>,
    pub loading: bool,
    pub generation: u64,
    pub next_refresh: Instant,
    pub refresh_secs: u64,
    pub paused: bool,
    pub error: Option<String>,
}

impl MonitorState {
    pub fn new(target: ObsTarget, generation: u64) -> Self {
        Self {
            target,
            tab: MonitorTab::Metrics,
            range: Range::H1,
            metrics: vec![],
            logs: vec![],
            metric_sel: 0,
            log_scroll: 0,
            severity: None,
            loading: true,
            generation,
            next_refresh: Instant::now(),
            refresh_secs: 15,
            paused: false,
            error: None,
        }
    }
}

/// Streaming AI narration state for the explain modal (A key).
#[derive(Debug, Clone, Default)]
pub struct AiNarration {
    /// Accumulated narration text.
    pub text: String,
    /// Whether a stream is in flight.
    pub loading: bool,
    /// Error message if narration failed.
    pub error: Option<String>,
}

/// Per-resource diagnostic findings (X key): pure explain() over facts + logs + alerts.
#[derive(Debug)]
pub struct ExplainState {
    pub title: String,
    pub facts: Facts,
    pub target: Option<ObsTarget>,
    pub findings: Vec<Finding>,
    pub scroll: u16,
    pub loading: bool,
    pub generation: u64,
    /// Optional AI narration (A key); None until requested.
    pub ai: Option<AiNarration>,
}

/// State of the tool-calling agent modal (`:agent`).
#[derive(Debug, Clone)]
pub struct AgentState {
    /// Current question being typed (full cursor movement via `tui_input`).
    pub input: Input,
    /// Conversation transcript (user / assistant / tool turns).
    pub transcript: Vec<AgentEntry>,
    /// Multi-turn LLM message history preserved across turns in this session.
    pub history: Vec<kctl_ai::Message>,
    /// Staged dry-run mutation proposals produced by tools in this session.
    pub proposals: Vec<kctl_ai::StagedProposal>,
    /// Selected proposal index for `Ctrl-P` diff review (`Tab` cycles).
    pub selected_proposal: usize,
    /// Live token-streaming buffer for the active assistant turn.
    pub streaming: String,
    /// Cumulative token usage across turns in this session.
    pub usage: kctl_ai::Usage,
    /// True while an agent run is in flight.
    pub running: bool,
    /// True while pinned to the bottom of the transcript (auto-scroll).
    pub follow: bool,
    /// Generation tag for stale-event rejection.
    pub generation: u64,
    /// Transcript scroll offset (used when `follow` is false).
    pub scroll: u16,
}

impl AgentState {
    /// A fresh, idle agent modal.
    pub fn new(generation: u64) -> Self {
        Self {
            input: Input::default(),
            transcript: Vec::new(),
            history: Vec::new(),
            proposals: Vec::new(),
            selected_proposal: 0,
            streaming: String::new(),
            usage: kctl_ai::Usage::default(),
            running: false,
            follow: true,
            generation,
            scroll: 0,
        }
    }

    /// Clear conversation history, staged proposals, and streaming buffers.
    pub fn clear(&mut self) {
        self.input.reset();
        self.transcript.clear();
        self.history.clear();
        self.proposals.clear();
        self.selected_proposal = 0;
        self.streaming.clear();
        self.usage = kctl_ai::Usage::default();
        self.running = false;
        self.follow = true;
        self.scroll = 0;
    }
}

/// One transcript entry in the agent modal.
#[derive(Debug, Clone)]
pub enum AgentEntry {
    /// The user question.
    User(String),
    /// Assistant prose.
    Assistant(String),
    /// A tool invocation requested by the model.
    ToolCall { name: String, arguments: String },
    /// A tool result (blocked = dry-run preview / denied).
    ToolResult {
        name: String,
        output: String,
        blocked: bool,
    },
    /// An error message.
    Error(String),
    /// A context-management note (observation masking / history compaction).
    Note(String),
}

impl ExplainState {
    pub fn new(
        facts: Facts,
        target: Option<ObsTarget>,
        findings: Vec<Finding>,
        generation: u64,
    ) -> Self {
        let title = format!("{}/{}", facts.kind, facts.name);
        let loading = target.is_some();
        Self {
            title,
            facts,
            target,
            findings,
            scroll: 0,
            loading,
            generation,
            ai: None,
        }
    }
}

/// Which board of the investigation pane is focused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InvestigateTab {
    Errors,
    Alerts,
    Traces,
}

/// A drill-down from the investigation board (trace waterfall or group logs).
#[derive(Debug, Clone)]
pub enum InvestigateDrill {
    Trace {
        detail: TraceDetail,
        logs: Vec<LogEntry>,
    },
    GroupLogs {
        name: String,
        logs: Vec<LogEntry>,
    },
    Pulse(kctl_resources::pulse::Pulse),
}

/// Root-cause investigation drill-down for one resource (error-group board centerpiece).
#[derive(Debug)]
pub struct InvestigateState {
    pub target: ObsTarget,
    pub range: Range,
    pub tab: InvestigateTab,
    pub data: Option<Investigation>,
    pub sel: usize,
    pub drill: Option<InvestigateDrill>,
    pub drill_scroll: u16,
    pub loading: bool,
    pub generation: u64,
    pub next_refresh: Instant,
    pub refresh_secs: u64,
    pub paused: bool,
}

impl InvestigateState {
    pub fn new(target: ObsTarget, generation: u64) -> Self {
        Self {
            target,
            range: Range::H1,
            tab: InvestigateTab::Errors,
            data: None,
            sel: 0,
            drill: None,
            drill_scroll: 0,
            loading: true,
            generation,
            next_refresh: Instant::now(),
            refresh_secs: 30,
            paused: false,
        }
    }
    pub(crate) fn list_len(&self) -> usize {
        match (&self.data, self.tab) {
            (Some(d), InvestigateTab::Errors) => d.error_groups.len(),
            (Some(d), InvestigateTab::Alerts) => d.alerts.len(),
            (Some(d), InvestigateTab::Traces) => d.traces.len(),
            _ => 0,
        }
    }
}

/// run.googleapis.com/Service -> run/Service (compact column).
pub fn short_type(asset_type: &str) -> String {
    match asset_type.split_once(".googleapis.com/") {
        Some((svc, kind)) => format!("{svc}/{kind}"),
        None => asset_type.to_string(),
    }
}

/// Node kind in the Xray inventory tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XrayKind {
    Project,
    Type,
    Resource,
}

/// One rendered Xray tree node: indentation depth + label + kind.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XrayNode {
    pub depth: usize,
    pub text: String,
    pub kind: XrayKind,
}

/// Xray inventory tree modal state.
#[derive(Debug, Clone)]
pub struct XrayState {
    pub title: String,
    pub nodes: Vec<XrayNode>,
    pub scroll: u16,
}

/// Build a project -> type -> resource tree from the current rows (pure).
pub fn build_xray(rows: &[Row]) -> Vec<XrayNode> {
    let mut by_project: std::collections::BTreeMap<
        &str,
        std::collections::BTreeMap<String, Vec<&Row>>,
    > = std::collections::BTreeMap::new();
    for r in rows {
        by_project
            .entry(r.project())
            .or_default()
            .entry(r.type_label())
            .or_default()
            .push(r);
    }
    let mut nodes = Vec::new();
    for (proj, types) in &by_project {
        let total: usize = types.values().map(Vec::len).sum();
        nodes.push(XrayNode {
            depth: 0,
            text: format!("{proj} ({total})"),
            kind: XrayKind::Project,
        });
        for (ty, rs) in types {
            nodes.push(XrayNode {
                depth: 1,
                text: format!("{ty} ({})", rs.len()),
                kind: XrayKind::Type,
            });
            for r in rs {
                nodes.push(XrayNode {
                    depth: 2,
                    text: format!("{} — {}", r.name(), r.state()),
                    kind: XrayKind::Resource,
                });
            }
        }
    }
    nodes
}
