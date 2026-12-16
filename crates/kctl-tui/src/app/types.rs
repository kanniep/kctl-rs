//! Core TUI state types: rows, views, events, actions, and modal state.

use super::*;

/// Resource views. CAI + maintenance live in M2; Cloud Run lands in M3.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ViewKind {
    #[default]
    Cai,
    Run,
    Sql,
    Redis,
    AlloyDb,
}

impl ViewKind {
    pub fn parse(s: &str) -> anyhow::Result<Self> {
        match s.trim().to_lowercase().as_str() {
            "cai" | "resources" | "assets" => Ok(Self::Cai),
            "run" | "cloudrun" => Ok(Self::Run),
            "sql" | "cloudsql" => Ok(Self::Sql),
            "redis" | "memorystore" => Ok(Self::Redis),
            "alloydb" => Ok(Self::AlloyDb),
            other => anyhow::bail!("unknown view {other:?} (cai|run|sql|redis|alloydb)"),
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Cai => "CAI Resources",
            Self::Run => "Cloud Run",
            Self::Sql => "Cloud SQL",
            Self::Redis => "Memorystore Redis",
            Self::AlloyDb => "AlloyDB",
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
    GcsBuckets {
        generation: u64,
        buckets: Vec<Bucket>,
    },
    GcsObjects {
        generation: u64,
        bucket: String,
        prefix: String,
        listing: GcsListing,
    },
    GcsDownload {
        generation: u64,
        result: Result<String, String>,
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
    /// Open the Cloud Storage browser (`:gcs`).
    Gcs,
    /// Open the tool-calling agent modal (`:agent`).
    Agent,
}

/// Side effects the event loop must perform after a key/command.
#[derive(Debug)]
pub enum Action {
    Nothing,
    Reload(ScopeSpec),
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
        generation: u64,
    },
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
    /// Load buckets for the GCS browser.
    LoadGcsBuckets,
    /// Load one folder level of a bucket.
    LoadGcsObjects {
        bucket: String,
        prefix: String,
    },
    /// Download an object to the local downloads dir.
    DownloadGcs {
        bucket: String,
        object: String,
    },
}

/// A confirmed mutation, either maintenance (SQL/Redis/AlloyDB) or Cloud Run.
#[derive(Debug, Clone)]
pub enum AnyMutation {
    Ma(MaMutation),
    Run(RunMutation),
}

/// Mutation targets paired with their mutation family.
#[derive(Debug, Clone)]
pub enum AnyTargets {
    Ma(Vec<MaResource>),
    Run(Vec<RunResource>),
}

impl AnyTargets {
    pub fn len(&self) -> usize {
        match self {
            Self::Ma(v) => v.len(),
            Self::Run(v) => v.len(),
        }
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
    fn projects(&self) -> Vec<&str> {
        match self {
            Self::Ma(v) => v.iter().map(|t| t.project.as_str()).collect(),
            Self::Run(v) => v.iter().map(|t| t.project.as_str()).collect(),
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

/// Cloud Storage browser state: bucket list, then folder-aware object listing.
#[derive(Debug, Clone, Default)]
pub struct GcsState {
    pub generation: u64,
    pub buckets: Vec<Bucket>,
    /// `None` = bucket list; `Some` = objects in `bucket` under `prefix`.
    pub listing: Option<GcsListing>,
    pub bucket: String,
    pub prefix: String,
    pub selected: usize,
    pub scroll: usize,
    pub loading: bool,
    pub note: Option<String>,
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
    Gcs(Box<GcsState>),
    Agent(Box<AgentState>),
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
    /// Current question being typed.
    pub input: String,
    /// Conversation transcript (user / assistant / tool turns).
    pub transcript: Vec<AgentEntry>,
    /// True while an agent run is in flight.
    pub running: bool,
    /// Generation tag for stale-event rejection.
    pub generation: u64,
    /// Transcript scroll offset.
    pub scroll: u16,
}

impl AgentState {
    /// A fresh, idle agent modal.
    pub fn new(generation: u64) -> Self {
        Self {
            input: String::new(),
            transcript: Vec::new(),
            running: false,
            generation,
            scroll: 0,
        }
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
