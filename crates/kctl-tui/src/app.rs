//! TUI application state: pure state machine, no terminal I/O.
//!
//! Background workers deliver AppEvent over mpsc; stale generations are
//! ignored so rapid rescoping never interleaves old discovery results.
//! M2: unified rows (CAI + maintenance), action modals with dry-run diff
//! confirmation, and live LRO operation tracking.

use std::collections::{BTreeMap, HashSet, VecDeque};
use std::time::{Duration, Instant};

use ratatui::widgets::TableState;
use serde_json::Value;
use tui_input::Input;
use tui_tree_widget::{TreeItem, TreeState};

use kctl_core::config::infer_mode;
use kctl_core::scope::{HierarchyNode, NodeKind, ScopeSpec, ScopeTree};
use kctl_gcp::logging::LogEntry;
use kctl_gcp::lro::OperationEvent;
use kctl_gcp::trace::TraceDetail;
use kctl_resources::cloudrun::{self, CloudRunAdapter, NatSummary, RunMutation, RunResource};
use kctl_resources::investigate::Investigation;
use kctl_resources::maintenance::{self, MaMutation};
use kctl_resources::observability::{
    MetricSeries, ObsTarget, Range, target_from_ma, target_from_run,
};
use kctl_resources::{
    BatchMutationReport, CaiAsset, ChangeDisposition, MaResource, MaintenanceAdapter,
    PlannedChange, ResourceAdapter, ResourceId, ServiceKind,
};

pub const SPINNER: [&str; 10] = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];
const LOG_CAP: usize = 500;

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
    fn haystack(&self) -> String {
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
}

/// Parsed :command palette input.
#[derive(Debug, Clone, PartialEq)]
pub enum Command {
    Quit,
    View(ViewKind),
    Scope(ScopeSpec),
    Profile(String),
}

/// Side effects the event loop must perform after a key/command.
#[derive(Debug)]
pub enum Action {
    Nothing,
    Reload(ScopeSpec),
    SwitchView(ViewKind),
    LoadProfile(String),
    Apply {
        mutation: AnyMutation,
        targets: AnyTargets,
    },
    OpenMonitor(ObsTarget),
    RefreshMonitor,
    OpenInvestigate(ObsTarget),
    RefreshInvestigate,
    DrillTrace {
        project: String,
        trace_id: String,
    },
    DrillGroupLogs {
        name: String,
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
    fn needs_typed_confirm(&self, mode_map: &BTreeMap<String, String>) -> bool {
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
            error: None,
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
        }
    }
    fn list_len(&self) -> usize {
        match (&self.data, self.tab) {
            (Some(d), InvestigateTab::Errors) => d.error_groups.len(),
            (Some(d), InvestigateTab::Alerts) => d.alerts.len(),
            (Some(d), InvestigateTab::Traces) => d.traces.len(),
            _ => 0,
        }
    }
}

/// Parse a command-palette line (pure, unit-testable).
pub fn parse_command(raw: &str) -> Result<Command, String> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Err("empty command — try cai, sql, scope org/<id>, profile <name>, q".into());
    }
    let (head, rest) = raw.split_once(' ').unwrap_or((raw, ""));
    let rest = rest.trim();
    match head {
        "q" | "quit" | "exit" => Ok(Command::Quit),
        "cai" | "resources" | "assets" => Ok(Command::View(ViewKind::Cai)),
        "run" | "sql" | "redis" | "alloydb" => ViewKind::parse(head)
            .map(Command::View)
            .map_err(|e| e.to_string()),
        "scope" => parse_scope_arg(rest).map(Command::Scope),
        "profile" => {
            if rest.is_empty() {
                Err("usage: profile <name>".into())
            } else {
                Ok(Command::Profile(rest.to_string()))
            }
        }
        other => Err(format!(
            "unknown command {other:?} — try cai, sql, scope org/<id>, profile <name>, q"
        )),
    }
}

fn parse_scope_arg(rest: &str) -> Result<ScopeSpec, String> {
    let (kind, ids) = rest
        .split_once('/')
        .ok_or_else(|| "usage: scope org/<id> | folder/<id> | proj/<id>".to_string())?;
    let ids: Vec<String> = ids
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if ids.is_empty() {
        return Err("empty scope id".into());
    }
    let numeric = |raw: &str, prefix: &str, what: &str| -> Result<String, String> {
        let id = raw.trim_start_matches(prefix).to_string();
        if id.is_empty() || !id.chars().all(|c| c.is_ascii_digit()) {
            return Err(format!("invalid {what} id {id:?}: expected a numeric id"));
        }
        Ok(id)
    };
    let spec = match kind {
        "org" | "organization" => ScopeSpec {
            org: Some(numeric(&ids[0], "organizations/", "org")?),
            recursive: true,
            ..Default::default()
        },
        "folder" => {
            let mut folders = Vec::new();
            for i in &ids {
                folders.push(numeric(i, "folders/", "folder")?);
            }
            ScopeSpec {
                folders,
                recursive: true,
                ..Default::default()
            }
        }
        "proj" | "project" => ScopeSpec {
            projects: ids,
            recursive: true,
            ..Default::default()
        },
        other => return Err(format!("unknown scope kind {other:?} (org|folder|proj)")),
    };
    spec.validate().map_err(|e| e.to_string())?;
    Ok(spec)
}

/// run.googleapis.com/Service -> run/Service (compact column).
pub fn short_type(asset_type: &str) -> String {
    match asset_type.split_once(".googleapis.com/") {
        Some((svc, kind)) => format!("{svc}/{kind}"),
        None => asset_type.to_string(),
    }
}

fn node_identifier(node: &HierarchyNode) -> String {
    let kind = match node.kind {
        NodeKind::Org => "org",
        NodeKind::Folder => "folder",
        NodeKind::Project => "proj",
    };
    format!("{kind}:{}", node.id)
}

fn build_tree_items(roots: &[HierarchyNode]) -> Vec<TreeItem<'static, String>> {
    roots
        .iter()
        .map(|n| {
            let id = node_identifier(n);
            let label = if n.kind == NodeKind::Project {
                n.id.clone()
            } else {
                n.display_name.clone()
            };
            if n.children.is_empty() {
                TreeItem::new_leaf(id, label)
            } else {
                TreeItem::new(id.clone(), label, build_tree_items(&n.children))
                    .unwrap_or_else(|_| TreeItem::new_leaf(id, n.display_name.clone()))
            }
        })
        .collect()
}

/// The full TUI state. Rendering reads it; keys/events mutate it.
pub struct App {
    pub generation: u64,
    pub view: ViewKind,
    pub spec: Option<ScopeSpec>,
    pub scope_label: String,
    pub tree: Option<ScopeTree>,
    pub tree_items: Vec<TreeItem<'static, String>>,
    pub tree_state: TreeState<String>,
    pub tree_visible: bool,
    pub focus: Focus,
    pub rows: Vec<Row>,
    /// Precomputed lowercase search haystack per row (built once at load, not per keystroke).
    pub haystacks: Vec<String>,
    /// Filter text the current `filtered` set was computed from (incremental narrowing).
    filter_base: String,
    /// Mode filter the current `filtered` set was computed from.
    filter_mode: Option<String>,
    pub filter_text: String,
    pub mode_filter: Option<String>,
    pub mode_map: BTreeMap<String, String>,
    pub filtered: Vec<usize>,
    pub selected: HashSet<usize>,
    pub table_state: TableState,
    pub input: Input,
    pub input_mode: InputMode,
    pub modal: Modal,
    pub inspector: Option<Value>,
    pub inspector_title: String,
    pub inspector_scroll: tui_scrollview::ScrollViewState,
    pub drawer_open: bool,
    pub drawer_scroll: u16,
    pub ops: Vec<OpState>,
    pub log: VecDeque<String>,
    pub loading: bool,
    pub spinner: usize,
    pub status: String,
    pub help_open: bool,
    pub should_quit: bool,
    pub profile_name: String,
    pub quota_label: String,
}

impl App {
    pub fn new(
        profile_name: String,
        quota_label: String,
        mode_map: BTreeMap<String, String>,
        view: ViewKind,
    ) -> Self {
        Self {
            generation: 0,
            view,
            spec: None,
            scope_label: "-".into(),
            tree: None,
            tree_items: vec![],
            tree_state: TreeState::default(),
            tree_visible: true,
            focus: Focus::Table,
            rows: vec![],
            haystacks: vec![],
            filter_base: String::new(),
            filter_mode: None,
            filter_text: String::new(),
            mode_filter: None,
            mode_map,
            filtered: vec![],
            selected: HashSet::new(),
            table_state: TableState::default(),
            input: Input::default(),
            input_mode: InputMode::Normal,
            modal: Modal::None,
            inspector: None,
            inspector_title: String::new(),
            inspector_scroll: tui_scrollview::ScrollViewState::default(),
            drawer_open: false,
            drawer_scroll: 0,
            ops: vec![],
            log: VecDeque::new(),
            loading: false,
            spinner: 0,
            status: String::new(),
            help_open: false,
            should_quit: false,
            profile_name,
            quota_label,
        }
    }

    /// Begin a new scope generation (clears stale data, bumps generation).
    pub fn set_scope(&mut self, spec: ScopeSpec) {
        self.generation += 1;
        self.scope_label = spec.label();
        self.spec = Some(spec);
        self.loading = true;
        self.rows.clear();
        self.haystacks.clear();
        self.filtered.clear();
        self.filter_base = String::new();
        self.filter_mode = None;
        self.selected.clear();
        self.inspector = None;
        self.modal = Modal::None;
        if self.focus == Focus::Inspector {
            self.focus = Focus::Table;
        }
        self.table_state.select(None);
        self.status = "resolving scope…".into();
    }

    pub fn apply(&mut self, ev: AppEvent) {
        match ev {
            AppEvent::Log(msg) => self.push_log(msg),
            AppEvent::Operation(op) => self.track_op(op),
            AppEvent::ScopeResolved { generation, tree } => {
                if generation != self.generation {
                    return;
                }
                for w in &tree.warnings {
                    self.push_log(format!("[warning] {}: {}", w.scope, w.message));
                }
                self.tree_items = build_tree_items(&tree.roots);
                self.tree_state.select_first();
                if let Some(root) = tree.roots.first() {
                    self.tree_state.open(vec![node_identifier(root)]);
                }
                self.tree = Some(tree);
            }
            AppEvent::DiscoveryChunk {
                generation,
                root,
                added,
            } => {
                if generation != self.generation {
                    return;
                }
                self.status = format!("loading {root} (+{added})");
            }
            AppEvent::DiscoveryDone {
                generation,
                rows,
                warnings,
            } => {
                if generation != self.generation {
                    return;
                }
                self.rows = rows;
                self.haystacks = self.rows.iter().map(|r| r.haystack()).collect();
                self.filter_base = String::new(); // rows changed -> force full scan
                self.loading = false;
                self.selected.clear();
                for w in warnings {
                    self.push_log(format!("[warning] {w}"));
                }
                self.recompute_filtered();
                self.status = format!("{} resources", self.filtered.len());
            }
            AppEvent::ApplyDone { generation, report } => {
                if generation != self.generation {
                    return;
                }
                let counts: Vec<String> = report
                    .counts
                    .iter()
                    .map(|(k, v)| format!("{k}:{v}"))
                    .collect();
                self.status = format!("apply done — {}", counts.join(" "));
                self.push_log(format!("[apply] {} {}", report.service, counts.join(" ")));
                for r in &report.results {
                    if r["status"].as_str() == Some("ERROR") {
                        self.push_log(format!(
                            "[error] {}/{}: {}",
                            r["project"].as_str().unwrap_or("-"),
                            r["name"].as_str().unwrap_or("-"),
                            r["error"].as_str().unwrap_or("unknown")
                        ));
                    }
                }
            }
            AppEvent::MonitorData {
                generation,
                metrics,
                logs,
            } => {
                if let Modal::Monitor(state) = &mut self.modal {
                    if state.generation == generation {
                        state.metrics = metrics;
                        state.logs = logs;
                        state.loading = false;
                        state.error = None;
                        state.next_refresh = Instant::now() + Duration::from_secs(15);
                        if state.metric_sel >= state.metrics.len() {
                            state.metric_sel = state.metrics.len().saturating_sub(1);
                        }
                    }
                }
            }
            AppEvent::InvestigateData { generation, data } => {
                if let Modal::Investigate(state) = &mut self.modal {
                    if state.generation == generation {
                        state.data = Some(data);
                        state.loading = false;
                        state.next_refresh = Instant::now() + Duration::from_secs(30);
                        let n = state.list_len();
                        if state.sel >= n {
                            state.sel = n.saturating_sub(1);
                        }
                    }
                }
            }
            AppEvent::InvestigateDrillData { generation, drill } => {
                if let Modal::Investigate(state) = &mut self.modal {
                    if state.generation == generation {
                        state.drill = Some(drill);
                        state.drill_scroll = 0;
                        state.loading = false;
                    }
                }
            }
            AppEvent::Error {
                generation,
                message,
            } => {
                if generation != self.generation {
                    return;
                }
                self.loading = false;
                self.status = format!("error: {message}");
                self.push_log(format!("[error] {message}"));
            }
        }
    }

    fn track_op(&mut self, op: OperationEvent) {
        let (key, phase, status, elapsed_ms, error) = match &op {
            OperationEvent::Started { op_key, .. } => {
                (op_key.clone(), "starting".to_string(), None, 0, None)
            }
            OperationEvent::Polled {
                op_key,
                phase,
                elapsed_ms,
            } => (op_key.clone(), phase.clone(), None, *elapsed_ms, None),
            OperationEvent::Completed {
                op_key,
                outcome,
                elapsed_ms,
            } => (
                op_key.clone(),
                "done".into(),
                Some(outcome.clone()),
                *elapsed_ms,
                None,
            ),
            OperationEvent::Failed {
                op_key,
                error,
                elapsed_ms,
            } => (
                op_key.clone(),
                "failed".into(),
                Some("ERROR".into()),
                *elapsed_ms,
                Some(error.clone()),
            ),
        };
        if let Some(existing) = self.ops.iter_mut().find(|o| o.op_key == key) {
            existing.phase = phase;
            existing.elapsed_ms = elapsed_ms;
            if status.is_some() {
                existing.status = status;
            }
            if error.is_some() {
                existing.error = error;
            }
        } else {
            self.ops.push(OpState {
                op_key: key,
                phase,
                status,
                elapsed_ms,
                error,
            });
        }
    }

    /// Client-side incremental filter + env-mode filter over loaded rows.
    ///
    /// Substring matching is monotonic: when the mode is unchanged and the new
    /// text contains the previous base text, the match set can only shrink, so
    /// we re-filter just the previous matches (O(matches)) instead of the whole
    /// fleet (O(rows)). Widening, mode changes, and reloads fall back to a full scan.
    pub fn recompute_filtered(&mut self) {
        let text = self.filter_text.trim().to_lowercase();
        let mode = self.mode_filter.clone();
        let narrow = mode == self.filter_mode
            && !text.is_empty()
            && !self.filter_base.is_empty()
            && text.contains(&self.filter_base);
        let filtered = if narrow {
            let mut f = Vec::with_capacity(self.filtered.len());
            for &idx in &self.filtered {
                if self.haystacks[idx].contains(&text) {
                    f.push(idx);
                }
            }
            f
        } else {
            let mut f = Vec::with_capacity(self.rows.len());
            for (idx, row) in self.rows.iter().enumerate() {
                if let Some(m) = &mode {
                    if row.mode(&self.mode_map).as_deref() != Some(m.as_str()) {
                        continue;
                    }
                }
                if !text.is_empty() && !self.haystacks[idx].contains(&text) {
                    continue;
                }
                f.push(idx);
            }
            f
        };
        self.filtered = filtered;
        self.filter_base = text;
        self.filter_mode = mode;
        let len = self.filtered.len();
        if len == 0 {
            self.table_state.select(None);
        } else {
            let cur = self.table_state.selected().unwrap_or(0);
            self.table_state.select(Some(cur.min(len - 1)));
        }
    }

    pub fn cycle_mode(&mut self) {
        self.mode_filter = match self.mode_filter.as_deref() {
            None => Some("alpha".into()),
            Some("alpha") => Some("beta".into()),
            Some("beta") => Some("pro".into()),
            _ => None,
        };
        self.recompute_filtered();
        self.status = format!(
            "mode filter: {} ({} shown)",
            self.mode_filter.as_deref().unwrap_or("ALL"),
            self.filtered.len()
        );
    }

    pub fn current_row(&self) -> Option<&Row> {
        let pos = self.table_state.selected()?;
        let idx = *self.filtered.get(pos)?;
        self.rows.get(idx)
    }

    pub fn toggle_selection(&mut self) {
        if let Some(pos) = self.table_state.selected() {
            if let Some(&idx) = self.filtered.get(pos) {
                if !self.selected.insert(idx) {
                    self.selected.remove(&idx);
                }
            }
        }
    }

    pub fn select_all_filtered(&mut self) {
        self.selected.extend(self.filtered.iter().copied());
    }

    pub fn open_inspector(&mut self) {
        let Some(row) = self.current_row() else {
            return;
        };
        let title = row.full_name();
        let raw = row.raw().clone();
        self.inspector_title = title;
        self.inspector = Some(raw);
        self.inspector_scroll = tui_scrollview::ScrollViewState::default();
        self.focus = Focus::Inspector;
    }

    /// Map the selected tree node to a new scope (Enter in the tree pane).
    pub fn selected_tree_scope(&self) -> Option<ScopeSpec> {
        let last = self.tree_state.selected().last()?;
        let (kind, id) = last.split_once(':')?;
        let spec = match kind {
            "org" => ScopeSpec {
                org: Some(id.to_string()),
                recursive: true,
                ..Default::default()
            },
            "folder" => ScopeSpec {
                folders: vec![id.to_string()],
                recursive: true,
                ..Default::default()
            },
            "proj" => ScopeSpec {
                projects: vec![id.to_string()],
                recursive: true,
                ..Default::default()
            },
            _ => return None,
        };
        spec.validate().ok()?;
        Some(spec)
    }

    /// Maintenance targets: selected MA rows, else the current row.
    pub fn ma_targets(&self) -> Vec<MaResource> {
        let mut targets: Vec<MaResource> = if self.selected.is_empty() {
            self.current_row()
                .and_then(|r| r.ma())
                .cloned()
                .into_iter()
                .collect()
        } else {
            self.selected
                .iter()
                .filter_map(|&i| self.rows.get(i))
                .filter_map(|r| r.ma())
                .cloned()
                .collect()
        };
        targets.sort_by(|a, b| {
            (&a.project, &a.location, &a.name).cmp(&(&b.project, &b.location, &b.name))
        });
        targets
    }

    /// Cloud Run targets: selected Run rows, else the current row.
    pub fn run_targets(&self) -> Vec<RunResource> {
        let mut targets: Vec<RunResource> = if self.selected.is_empty() {
            self.current_row()
                .and_then(|r| r.run())
                .cloned()
                .into_iter()
                .collect()
        } else {
            self.selected
                .iter()
                .filter_map(|&i| self.rows.get(i))
                .filter_map(|r| r.run())
                .cloned()
                .collect()
        };
        targets.sort_by(|a, b| {
            (&a.project, &a.location, a.kind.label(), &a.name).cmp(&(
                &b.project,
                &b.location,
                b.kind.label(),
                &b.name,
            ))
        });
        targets
    }

    /// Open an action form (w/r/D/s) or go straight to the diff preview (u).
    pub fn open_action(&mut self, kind: FormKind) {
        if kind == FormKind::Scale {
            if self.view != ViewKind::Run {
                self.status = "scaling requires the :run view".into();
                return;
            }
            if self.run_targets().is_empty() {
                self.status = "no Cloud Run resource selected".into();
                return;
            }
            self.modal = Modal::Form {
                kind,
                input: Input::default(),
                hint: "MIN [MAX]   e.g. 0 10   (- skips a field, Esc cancel)".to_string(),
            };
            return;
        }
        let Some(service) = self.view.service() else {
            self.status = "maintenance actions require the sql/redis/alloydb view".into();
            return;
        };
        if self.ma_targets().is_empty() {
            self.status = "no maintenance resource selected".into();
            return;
        }
        if kind == FormKind::Deny && service != ServiceKind::AlloyDb {
            self.status = "deny-period is AlloyDB-only".into();
            return;
        }
        if kind == FormKind::Reschedule && service == ServiceKind::AlloyDb {
            self.status = "reschedule is SQL/Redis-only; use D (deny-period) for AlloyDB".into();
            return;
        }
        let hint = match kind {
            FormKind::Window => "DAY HOUR [TRACK]   e.g. SUN 2 stable   (Esc cancel)".to_string(),
            FormKind::Reschedule => {
                "immediate | next-window | specific-time [RFC3339]   (Esc cancel)".to_string()
            }
            FormKind::Deny => "YYYY-MM-DD YYYY-MM-DD [HH:MM]  or  clear   (Esc cancel)".to_string(),
            FormKind::Scale => unreachable!("scale handled above"),
        };
        self.modal = Modal::Form {
            kind,
            input: Input::default(),
            hint,
        };
    }

    /// Build the mutation from a form line and open the dry-run diff preview.
    pub fn commit_form(&mut self, kind: FormKind, raw: &str) {
        if kind == FormKind::Scale {
            match parse_scale_form(raw) {
                Ok(m) => self.open_diff_run(m),
                Err(e) => self.status = e,
            }
            return;
        }
        let Some(service) = self.view.service() else {
            return;
        };
        let parsed = match kind {
            FormKind::Window => parse_window_form(service, raw),
            FormKind::Reschedule => parse_reschedule_form(raw),
            FormKind::Deny => parse_deny_form(raw),
            FormKind::Scale => unreachable!("scale handled above"),
        };
        match parsed {
            Ok(m) => self.open_diff(m),
            Err(e) => self.status = e,
        }
    }

    fn open_diff_with(
        &mut self,
        plan: Vec<PlannedChange>,
        mutation: AnyMutation,
        targets: AnyTargets,
    ) {
        let need_typed_confirm = targets.needs_typed_confirm(&self.mode_map);
        self.modal = Modal::Diff {
            plan,
            mutation,
            targets,
            need_typed_confirm,
            confirm: Input::default(),
        };
    }

    /// Plan a maintenance mutation and open the confirmation modal (no writes).
    pub fn open_diff(&mut self, mutation: MaMutation) {
        let Some(service) = self.view.service() else {
            return;
        };
        let targets = self.ma_targets();
        if targets.is_empty() {
            self.status = "no maintenance resource selected".into();
            return;
        }
        let adapter = MaintenanceAdapter::new(service);
        let plan = match adapter.plan_mutation(&targets, &mutation) {
            Ok(p) => p,
            Err(e) => {
                self.status = format!("plan error: {e}");
                return;
            }
        };
        self.open_diff_with(plan, AnyMutation::Ma(mutation), AnyTargets::Ma(targets));
    }

    /// Plan a Cloud Run mutation and open the confirmation modal (no writes).
    pub fn open_diff_run(&mut self, mutation: RunMutation) {
        let targets = self.run_targets();
        if targets.is_empty() {
            self.status = "no Cloud Run resource selected".into();
            return;
        }
        let adapter = CloudRunAdapter::new();
        let plan = match adapter.plan_mutation(&targets, &mutation) {
            Ok(p) => p,
            Err(e) => {
                self.status = format!("plan error: {e}");
                return;
            }
        };
        self.open_diff_with(plan, AnyMutation::Run(mutation), AnyTargets::Run(targets));
    }

    /// Confirm the diff modal: returns the apply action when allowed.
    pub fn confirm_diff(&mut self) -> Action {
        let (mutation, targets, need_typed, confirm_value, will_change) = match &self.modal {
            Modal::Diff {
                plan,
                mutation,
                targets,
                need_typed_confirm,
                confirm,
            } => (
                mutation.clone(),
                targets.clone(),
                *need_typed_confirm,
                confirm.value().to_string(),
                plan.iter()
                    .filter(|p| matches!(p.disposition, ChangeDisposition::WillChange))
                    .count(),
            ),
            _ => return Action::Nothing,
        };
        if need_typed && confirm_value.trim() != "apply" {
            self.status = "multi-project pro mutation — type apply to confirm".into();
            return Action::Nothing;
        }
        if will_change == 0 {
            self.status = "nothing to change (all unchanged/skipped)".into();
            self.modal = Modal::None;
            return Action::Nothing;
        }
        self.modal = Modal::None;
        self.drawer_open = true;
        self.status = format!("applying to {} resources…", targets.len());
        Action::Apply { mutation, targets }
    }

    /// Open the NAT capacity summary modal (production projects, Python parity).
    pub fn open_nat(&mut self) {
        if self.view != ViewKind::Run {
            self.status = "nat-audit requires the :run view".into();
            return;
        }
        let resources: Vec<RunResource> =
            self.rows.iter().filter_map(|r| r.run()).cloned().collect();
        if resources.is_empty() {
            self.status = "no Cloud Run resources loaded".into();
            return;
        }
        let summary =
            cloudrun::nat_summary_from_run(&self.scope_label, &resources, &self.mode_map, true);
        self.modal = Modal::NatAudit { summary };
    }

    /// Open the monitoring drill-down for the current resource (M key).
    pub fn open_monitor(&mut self) -> Action {
        let target = match self.current_row() {
            Some(Row::Run(r)) => target_from_run(r),
            Some(Row::Ma(r)) => target_from_ma(r),
            _ => {
                self.status = "monitoring requires a run/sql/redis/alloydb resource".into();
                return Action::Nothing;
            }
        };
        let generation = self.generation;
        self.modal = Modal::Monitor(Box::new(MonitorState::new(target.clone(), generation)));
        Action::OpenMonitor(target)
    }

    pub fn monitor_toggle_tab(&mut self) {
        if let Modal::Monitor(s) = &mut self.modal {
            s.tab = match s.tab {
                MonitorTab::Metrics => MonitorTab::Logs,
                MonitorTab::Logs => MonitorTab::Metrics,
            };
        }
    }

    pub fn monitor_range(&mut self, next: bool) -> Action {
        if let Modal::Monitor(s) = &mut self.modal {
            s.range = if next { s.range.next() } else { s.range.prev() };
            s.loading = true;
            return Action::RefreshMonitor;
        }
        Action::Nothing
    }

    pub fn monitor_refresh(&mut self) -> Action {
        if let Modal::Monitor(s) = &mut self.modal {
            s.loading = true;
            return Action::RefreshMonitor;
        }
        Action::Nothing
    }

    pub fn monitor_nav(&mut self, delta: i32) {
        if let Modal::Monitor(s) = &mut self.modal {
            match s.tab {
                MonitorTab::Metrics => {
                    let n = s.metrics.len();
                    if n > 0 {
                        let cur = s.metric_sel as i32;
                        s.metric_sel = (cur + delta).clamp(0, n as i32 - 1) as usize;
                    }
                }
                MonitorTab::Logs => {
                    if delta > 0 {
                        s.log_scroll = s.log_scroll.saturating_add(delta as u16);
                    } else {
                        s.log_scroll = s.log_scroll.saturating_sub((-delta) as u16);
                    }
                }
            }
        }
    }

    pub fn monitor_cycle_severity(&mut self) -> Action {
        if let Modal::Monitor(s) = &mut self.modal {
            s.severity = match s.severity.as_deref() {
                None => Some("WARNING".into()),
                Some("WARNING") => Some("ERROR".into()),
                Some("ERROR") => Some("CRITICAL".into()),
                _ => None,
            };
            s.loading = true;
            return Action::RefreshMonitor;
        }
        Action::Nothing
    }

    /// Open the investigation cockpit for the current resource (I key).
    pub fn open_investigate(&mut self) -> Action {
        let target = match self.current_row() {
            Some(Row::Run(r)) => target_from_run(r),
            Some(Row::Ma(r)) => target_from_ma(r),
            _ => {
                self.status = "investigation requires a run/sql/redis/alloydb resource".into();
                return Action::Nothing;
            }
        };
        let generation = self.generation;
        self.modal =
            Modal::Investigate(Box::new(InvestigateState::new(target.clone(), generation)));
        Action::OpenInvestigate(target)
    }

    pub fn investigate_tab_cycle(&mut self) {
        if let Modal::Investigate(s) = &mut self.modal {
            s.tab = match s.tab {
                InvestigateTab::Errors => InvestigateTab::Alerts,
                InvestigateTab::Alerts => InvestigateTab::Traces,
                InvestigateTab::Traces => InvestigateTab::Errors,
            };
            s.sel = 0;
        }
    }

    pub fn investigate_range(&mut self, next: bool) -> Action {
        if let Modal::Investigate(s) = &mut self.modal {
            s.range = if next { s.range.next() } else { s.range.prev() };
            s.loading = true;
            return Action::RefreshInvestigate;
        }
        Action::Nothing
    }

    pub fn investigate_refresh(&mut self) -> Action {
        if let Modal::Investigate(s) = &mut self.modal {
            s.loading = true;
            return Action::RefreshInvestigate;
        }
        Action::Nothing
    }

    pub fn investigate_nav(&mut self, delta: i32) {
        if let Modal::Investigate(s) = &mut self.modal {
            if s.drill.is_some() {
                if delta > 0 {
                    s.drill_scroll = s.drill_scroll.saturating_add(delta as u16);
                } else {
                    s.drill_scroll = s.drill_scroll.saturating_sub((-delta) as u16);
                }
                return;
            }
            let n = s.list_len();
            if n > 0 {
                let cur = s.sel as i32;
                s.sel = (cur + delta).clamp(0, n as i32 - 1) as usize;
            }
        }
    }

    /// Enter drills into the selected trace (waterfall + logs) or error group (logs).
    pub fn investigate_enter(&mut self) -> Action {
        if let Modal::Investigate(s) = &mut self.modal {
            if s.drill.is_some() {
                return Action::Nothing;
            }
            let Some(data) = &s.data else {
                return Action::Nothing;
            };
            match s.tab {
                InvestigateTab::Traces => {
                    if let Some(tr) = data.traces.get(s.sel) {
                        s.loading = true;
                        return Action::DrillTrace {
                            project: s.target.project.clone(),
                            trace_id: tr.trace_id.clone(),
                        };
                    }
                }
                InvestigateTab::Errors => {
                    if let Some(g) = data.error_groups.get(s.sel) {
                        s.loading = true;
                        return Action::DrillGroupLogs {
                            name: g.name.clone(),
                        };
                    }
                }
                InvestigateTab::Alerts => {}
            }
        }
        Action::Nothing
    }

    /// Esc closes a drill first, then the whole investigation pane.
    pub fn investigate_back(&mut self) {
        if let Modal::Investigate(s) = &mut self.modal {
            if s.drill.is_some() {
                s.drill = None;
                s.drill_scroll = 0;
            } else {
                self.modal = Modal::None;
            }
        }
    }

    pub fn execute_command(&mut self, cmd: Command) -> Action {
        match cmd {
            Command::Quit => {
                self.should_quit = true;
                Action::Nothing
            }
            Command::View(v) => Action::SwitchView(v),
            Command::Scope(spec) => Action::Reload(spec),
            Command::Profile(name) => Action::LoadProfile(name),
        }
    }

    pub fn push_log(&mut self, msg: String) {
        if self.log.len() >= LOG_CAP {
            self.log.pop_front();
        }
        self.log.push_back(msg);
    }
}

fn parse_window_form(service: ServiceKind, raw: &str) -> Result<MaMutation, String> {
    let parts: Vec<&str> = raw.split_whitespace().collect();
    if parts.len() < 2 || parts.len() > 3 {
        return Err("usage: DAY HOUR [TRACK]  e.g. SUN 2 stable".into());
    }
    let hour: i64 = parts[1]
        .parse()
        .map_err(|_| format!("invalid hour {:?}", parts[1]))?;
    maintenance::set_window_mutation(service, parts[0], hour, parts.get(2).copied())
}

fn parse_scale_form(raw: &str) -> Result<RunMutation, String> {
    let parts: Vec<&str> = raw.split_whitespace().collect();
    if parts.is_empty() || parts.len() > 2 {
        return Err("usage: MIN [MAX]  e.g. 0 10  (- skips a field)".into());
    }
    let parse = |s: &str| -> Result<Option<i64>, String> {
        if s == "-" {
            Ok(None)
        } else {
            s.parse::<i64>()
                .map(Some)
                .map_err(|_| format!("invalid count {s:?}"))
        }
    };
    let min = parse(parts[0])?;
    let max = if parts.len() > 1 {
        parse(parts[1])?
    } else {
        None
    };
    let m = RunMutation::Scale { min, max };
    cloudrun::validate_mutation(&m).map_err(|e| e.to_string())?;
    Ok(m)
}

fn parse_reschedule_form(raw: &str) -> Result<MaMutation, String> {
    let parts: Vec<&str> = raw.split_whitespace().collect();
    if parts.is_empty() || parts.len() > 2 {
        return Err("usage: immediate | next-window | specific-time [RFC3339]".into());
    }
    maintenance::reschedule_mutation(parts[0], parts.get(1).copied())
}

fn parse_deny_form(raw: &str) -> Result<MaMutation, String> {
    let parts: Vec<&str> = raw.split_whitespace().collect();
    if parts.len() == 1 && parts[0].eq_ignore_ascii_case("clear") {
        return maintenance::deny_period_mutation(None, None, "00:00", true);
    }
    if parts.len() < 2 || parts.len() > 3 {
        return Err("usage: YYYY-MM-DD YYYY-MM-DD [HH:MM]  or  clear".into());
    }
    maintenance::deny_period_mutation(
        Some(parts[0]),
        Some(parts[1]),
        parts.get(2).copied().unwrap_or("00:00"),
        false,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use kctl_core::config::default_mode_map;
    use kctl_core::scope::{CaiScope, ProjectNode};
    use kctl_resources::CaiAdapter;
    use kctl_resources::maintenance::{MaMutation, parse_sql_instance};
    use serde_json::json;

    fn fixture_tree() -> ScopeTree {
        ScopeTree {
            roots: vec![HierarchyNode {
                kind: NodeKind::Org,
                id: "1".into(),
                display_name: "org/1".into(),
                children: vec![HierarchyNode {
                    kind: NodeKind::Folder,
                    id: "100".into(),
                    display_name: "Production".into(),
                    children: vec![HierarchyNode {
                        kind: NodeKind::Project,
                        id: "app-pro".into(),
                        display_name: "app-pro".into(),
                        children: vec![],
                    }],
                }],
            }],
            projects: vec![ProjectNode {
                project_id: "app-pro".into(),
                project_number: "1234".into(),
                display_name: "app-pro".into(),
                parent: None,
                ancestry_path: vec![],
                ancestry_ids: vec![],
                labels: BTreeMap::new(),
                inferred_mode: Some("pro".into()),
            }],
            cai_roots: vec![CaiScope::Organization("1".into())],
            warnings: vec![],
        }
    }

    fn cai_rows() -> Vec<Row> {
        [
            json!({"name": "//run.googleapis.com/projects/app-pro/locations/l/services/api", "assetType": "run.googleapis.com/Service"}),
            json!({"name": "//sqladmin.googleapis.com/projects/app-pro/instances/ledger", "assetType": "sqladmin.googleapis.com/Instance"}),
            json!({"name": "//redis.googleapis.com/projects/dev-alpha/locations/l/instances/cache", "assetType": "redis.googleapis.com/Instance"}),
        ]
        .iter()
        .map(|v| Row::Cai(CaiAdapter::normalize(v)))
        .collect()
    }

    fn loaded_app() -> App {
        let mut app = App::new(
            "acme".into(),
            "ops-alpha".into(),
            default_mode_map(),
            ViewKind::Cai,
        );
        app.set_scope(ScopeSpec {
            org: Some("1".into()),
            recursive: true,
            ..Default::default()
        });
        let generation = app.generation;
        app.apply(AppEvent::ScopeResolved {
            generation,
            tree: fixture_tree(),
        });
        app.apply(AppEvent::DiscoveryDone {
            generation,
            rows: cai_rows(),
            warnings: vec![],
        });
        app
    }

    fn ma_app(projects: &[&str]) -> App {
        let mut app = App::new(
            "acme".into(),
            "ops-alpha".into(),
            default_mode_map(),
            ViewKind::Sql,
        );
        app.set_scope(ScopeSpec {
            org: Some("1".into()),
            recursive: true,
            ..Default::default()
        });
        let generation = app.generation;
        let rows: Vec<Row> = projects
            .iter()
            .enumerate()
            .map(|(i, p)| {
                let raw = json!({
                    "name": format!("db{i}"), "region": "asia-southeast1", "state": "RUNNABLE",
                    "maintenanceVersion": "PG_16_1",
                    "availableMaintenanceVersions": ["PG_16_1", "PG_16_2"],
                    "settings": {"maintenanceWindow": {"day": 1, "hour": 1, "updateTrack": "canary"}}
                });
                Row::Ma(parse_sql_instance(p, &raw))
            })
            .collect();
        app.apply(AppEvent::DiscoveryDone {
            generation,
            rows,
            warnings: vec![],
        });
        app.table_state.select(Some(0));
        app
    }

    #[test]
    fn command_parsing() {
        assert_eq!(parse_command("q").unwrap(), Command::Quit);
        assert_eq!(parse_command("cai").unwrap(), Command::View(ViewKind::Cai));
        assert_eq!(parse_command("sql").unwrap(), Command::View(ViewKind::Sql));
        assert_eq!(
            parse_command("redis").unwrap(),
            Command::View(ViewKind::Redis)
        );
        let Command::Scope(spec) = parse_command("scope org/123").unwrap() else {
            panic!()
        };
        assert_eq!(spec.org.as_deref(), Some("123"));
        assert!(spec.recursive);
        let Command::Scope(spec) = parse_command("scope folder/100,200").unwrap() else {
            panic!()
        };
        assert_eq!(spec.folders, vec!["100", "200"]);
        let Command::Scope(spec) = parse_command("scope proj/app-pro,dev-alpha").unwrap() else {
            panic!()
        };
        assert_eq!(spec.projects, vec!["app-pro", "dev-alpha"]);
        assert_eq!(
            parse_command("profile acme").unwrap(),
            Command::Profile("acme".into())
        );
        assert!(parse_command("bogus").is_err());
        assert!(parse_command("scope").is_err());
        assert!(parse_command("scope org/abc").is_err());
        assert!(parse_command("profile").is_err());
    }

    #[test]
    fn filter_and_mode_and_selection() {
        let mut app = loaded_app();
        assert_eq!(app.filtered.len(), 3);
        app.filter_text = "redis".into();
        app.recompute_filtered();
        assert_eq!(app.filtered.len(), 1);
        app.filter_text.clear();
        app.mode_filter = Some("pro".into());
        app.recompute_filtered();
        assert_eq!(app.filtered.len(), 2);
        app.mode_filter = None;
        app.recompute_filtered();
        app.table_state.select(Some(0));
        app.toggle_selection();
        assert_eq!(app.selected.len(), 1);
        app.toggle_selection();
        assert!(app.selected.is_empty());
        app.select_all_filtered();
        assert_eq!(app.selected.len(), 3);
    }

    #[test]
    fn stale_generations_ignored() {
        let mut app = loaded_app();
        let stale = app.generation - 1;
        app.apply(AppEvent::DiscoveryDone {
            generation: stale,
            rows: vec![],
            warnings: vec![],
        });
        assert_eq!(app.rows.len(), 3);
        app.apply(AppEvent::Error {
            generation: stale,
            message: "old".into(),
        });
        assert!(!app.status.contains("old"));
    }

    #[test]
    fn tree_selection_maps_to_scope() {
        let mut app = loaded_app();
        app.tree_state
            .select(vec!["org:1".into(), "folder:100".into()]);
        let spec = app.selected_tree_scope().unwrap();
        assert_eq!(spec.folders, vec!["100"]);
        app.tree_state.select(vec![
            "org:1".into(),
            "folder:100".into(),
            "proj:app-pro".into(),
        ]);
        let spec = app.selected_tree_scope().unwrap();
        assert_eq!(spec.projects, vec!["app-pro"]);
    }

    #[test]
    fn inspector_opens_raw_payload() {
        let mut app = loaded_app();
        app.table_state.select(Some(0));
        app.open_inspector();
        assert_eq!(app.focus, Focus::Inspector);
        assert!(app.inspector.is_some());
        assert!(app.inspector_title.contains("services/api"));
    }

    #[test]
    fn mode_cycle_order() {
        let mut app = loaded_app();
        app.cycle_mode();
        assert_eq!(app.mode_filter.as_deref(), Some("alpha"));
        app.cycle_mode();
        assert_eq!(app.mode_filter.as_deref(), Some("beta"));
        app.cycle_mode();
        assert_eq!(app.mode_filter.as_deref(), Some("pro"));
        app.cycle_mode();
        assert_eq!(app.mode_filter, None);
    }

    #[test]
    fn form_parsing() {
        let m = parse_window_form(ServiceKind::Sql, "SUN 2 stable").unwrap();
        assert!(
            matches!(m, MaMutation::SetWindow { day: 7, hour: 2, track: Some(t), .. } if t == "stable")
        );
        assert!(parse_window_form(ServiceKind::Sql, "SUN").is_err());
        assert!(parse_window_form(ServiceKind::Sql, "SUN 25").is_err());
        assert!(parse_window_form(ServiceKind::Redis, "SUN 2 stable").is_err());
        assert!(parse_reschedule_form("immediate").is_ok());
        assert!(parse_reschedule_form("specific-time 2026-12-20T02:00:00Z").is_ok());
        assert!(parse_reschedule_form("specific-time").is_err());
        assert!(parse_deny_form("clear").is_ok());
        assert!(parse_deny_form("2026-12-20 2026-12-25 02:30").is_ok());
        assert!(parse_deny_form("2026-12-20").is_err());
    }

    #[test]
    fn diff_confirm_single_project() {
        let mut app = ma_app(&["app-pro"]);
        app.open_diff(MaMutation::ApplyLatest);
        assert!(matches!(
            app.modal,
            Modal::Diff {
                need_typed_confirm: false,
                ..
            }
        ));
        let action = app.confirm_diff();
        assert!(matches!(action, Action::Apply { .. }));
        assert!(matches!(app.modal, Modal::None));
        assert!(app.drawer_open);
    }

    #[test]
    fn diff_confirm_multi_project_pro_requires_typed_apply() {
        let mut app = ma_app(&["app-pro", "other-pro"]);
        app.select_all_filtered();
        app.open_diff(MaMutation::ApplyLatest);
        assert!(matches!(
            app.modal,
            Modal::Diff {
                need_typed_confirm: true,
                ..
            }
        ));
        assert!(matches!(app.confirm_diff(), Action::Nothing));
        assert!(app.status.contains("type apply"));
        if let Modal::Diff { confirm, .. } = &mut app.modal {
            use crossterm::event::{Event, KeyCode, KeyEvent, KeyModifiers};
            use tui_input::backend::crossterm::EventHandler;
            confirm.reset();
            for c in "apply".chars() {
                confirm.handle_event(&Event::Key(KeyEvent::new(
                    KeyCode::Char(c),
                    KeyModifiers::NONE,
                )));
            }
        }
        assert!(matches!(app.confirm_diff(), Action::Apply { .. }));
    }

    #[test]
    fn diff_nothing_to_change() {
        let mut app = ma_app(&["app-pro"]);
        // window already MON 1 canary -> Unchanged only
        let m =
            maintenance::set_window_mutation(ServiceKind::Sql, "MON", 1, Some("canary")).unwrap();
        app.open_diff(m);
        assert!(matches!(app.confirm_diff(), Action::Nothing));
        assert!(app.status.contains("nothing to change"));
    }

    #[test]
    fn ma_targets_selection_vs_current() {
        let mut app = ma_app(&["app-pro", "other-pro"]);
        assert_eq!(app.ma_targets().len(), 1); // current row only
        app.select_all_filtered();
        assert_eq!(app.ma_targets().len(), 2);
    }

    #[test]
    fn action_guards() {
        let mut app = loaded_app(); // CAI view
        app.open_action(FormKind::Window);
        assert!(matches!(app.modal, Modal::None));
        assert!(app.status.contains("sql/redis/alloydb"));
        let mut app = ma_app(&["app-pro"]);
        app.view = ViewKind::AlloyDb;
        app.open_action(FormKind::Reschedule);
        assert!(matches!(app.modal, Modal::None));
        assert!(app.status.contains("AlloyDB"));
    }

    fn run_raw(project: &str, name: &str, min: i64) -> Value {
        json!({
            "name": format!("projects/{project}/locations/asia-southeast1/services/{name}"),
            "uri": "https://x.a.run.app",
            "ingress": "INGRESS_TRAFFIC_ALL",
            "etag": "etag-1",
            "labels": {"env": "pro"},
            "template": {"scaling": {"minInstanceCount": min, "maxInstanceCount": 10}}
        })
    }

    fn run_app(projects: &[&str]) -> App {
        let mut app = App::new(
            "acme".into(),
            "ops-alpha".into(),
            default_mode_map(),
            ViewKind::Run,
        );
        app.set_scope(ScopeSpec {
            org: Some("1".into()),
            recursive: true,
            ..Default::default()
        });
        let generation = app.generation;
        let rows: Vec<Row> = projects
            .iter()
            .enumerate()
            .map(|(i, p)| {
                Row::Run(cloudrun::parse_run_service(
                    p,
                    &run_raw(p, &format!("svc{i}"), 2),
                ))
            })
            .collect();
        app.apply(AppEvent::DiscoveryDone {
            generation,
            rows,
            warnings: vec![],
        });
        app.table_state.select(Some(0));
        app
    }

    #[test]
    fn scale_form_parsing() {
        assert!(matches!(
            parse_scale_form("0 10").unwrap(),
            RunMutation::Scale {
                min: Some(0),
                max: Some(10)
            }
        ));
        assert!(matches!(
            parse_scale_form("0").unwrap(),
            RunMutation::Scale {
                min: Some(0),
                max: None
            }
        ));
        assert!(matches!(
            parse_scale_form("- 10").unwrap(),
            RunMutation::Scale {
                min: None,
                max: Some(10)
            }
        ));
        assert!(parse_scale_form("").is_err());
        assert!(parse_scale_form("5 2").is_err());
        assert!(parse_scale_form("abc").is_err());
    }

    #[test]
    fn run_diff_confirm_single_project() {
        let mut app = run_app(&["app-pro"]);
        app.open_diff_run(RunMutation::Scale {
            min: Some(0),
            max: Some(20),
        });
        assert!(matches!(
            app.modal,
            Modal::Diff {
                need_typed_confirm: false,
                ..
            }
        ));
        let action = app.confirm_diff();
        assert!(matches!(
            action,
            Action::Apply {
                mutation: AnyMutation::Run(_),
                targets: AnyTargets::Run(_)
            }
        ));
        assert!(app.drawer_open);
    }

    #[test]
    fn run_diff_multi_project_pro_requires_typed_apply() {
        let mut app = run_app(&["app-pro", "other-pro"]);
        app.select_all_filtered();
        app.open_diff_run(RunMutation::Scale {
            min: Some(0),
            max: None,
        });
        assert!(matches!(
            app.modal,
            Modal::Diff {
                need_typed_confirm: true,
                ..
            }
        ));
        assert!(matches!(app.confirm_diff(), Action::Nothing));
        assert!(app.status.contains("type apply"));
    }

    #[test]
    fn run_targets_and_nat_modal() {
        let mut app = run_app(&["app-pro", "app-pro"]);
        assert_eq!(app.run_targets().len(), 1);
        app.select_all_filtered();
        assert_eq!(app.run_targets().len(), 2);
        app.open_nat();
        match &app.modal {
            Modal::NatAudit { summary } => {
                assert_eq!(summary.services_and_jobs, 2);
                assert_eq!(summary.total_instances, 4);
                assert_eq!(summary.as_is.total_ports, 256);
            }
            _ => panic!("expected nat modal"),
        }
    }

    #[test]
    fn run_action_guards() {
        let mut app = loaded_app();
        app.open_action(FormKind::Scale);
        assert!(matches!(app.modal, Modal::None));
        assert!(app.status.contains(":run"));
        app.open_nat();
        assert!(matches!(app.modal, Modal::None));
        let mut app = ma_app(&["app-pro"]);
        app.open_action(FormKind::Scale);
        assert!(matches!(app.modal, Modal::None));
    }

    #[test]
    fn incremental_filter_matches_full_scan() {
        let mut app = loaded_app();
        // Narrowing chain: each step's incremental result must equal a full scan.
        for (base, next) in [("", "r"), ("r", "re"), ("re", "red")] {
            app.filter_text = base.into();
            app.filter_base = String::new(); // force full scan to establish base
            app.recompute_filtered();
            app.filter_text = next.into();
            app.recompute_filtered(); // incremental narrow
            let narrow = app.filtered.clone();
            app.filter_base = String::new(); // force full scan for the same text
            app.recompute_filtered();
            assert_eq!(narrow, app.filtered, "narrow != full for {next:?}");
        }
        // Widening (backspace) falls back to full scan and restores the superset.
        app.filter_text = "r".into();
        app.recompute_filtered();
        let wide = app.filtered.clone();
        app.filter_text = "re".into();
        app.recompute_filtered();
        app.filter_text = "r".into();
        app.recompute_filtered();
        assert_eq!(app.filtered, wide);
        // Clearing restores all rows.
        app.filter_text = "".into();
        app.recompute_filtered();
        assert_eq!(app.filtered.len(), app.rows.len());
    }

    #[test]
    fn mode_change_forces_full_scan() {
        let mut app = loaded_app();
        app.filter_text = "a".into();
        app.recompute_filtered();
        app.mode_filter = Some("pro".into());
        app.recompute_filtered(); // mode changed -> full scan
        let with_mode = app.filtered.clone();
        app.filter_base = String::new();
        app.recompute_filtered();
        assert_eq!(with_mode, app.filtered);
        assert!(
            app.filtered
                .iter()
                .all(|&i| app.rows[i].project().ends_with("-pro"))
        );
    }

    #[test]
    fn open_monitor_run_row() {
        let mut app = run_app(&["app-pro"]);
        assert!(matches!(app.open_monitor(), Action::OpenMonitor(_)));
        assert!(matches!(app.modal, Modal::Monitor(_)));
    }

    #[test]
    fn open_monitor_cai_noop() {
        let mut app = loaded_app();
        assert!(matches!(app.open_monitor(), Action::Nothing));
        assert!(matches!(app.modal, Modal::None));
        assert!(app.status.contains("run/sql/redis/alloydb"));
    }

    #[test]
    fn monitor_interactions() {
        let mut app = run_app(&["app-pro"]);
        app.open_monitor();
        app.monitor_toggle_tab();
        assert!(matches!(&app.modal, Modal::Monitor(s) if s.tab == MonitorTab::Logs));
        assert!(matches!(app.monitor_range(true), Action::RefreshMonitor));
        assert!(matches!(&app.modal, Modal::Monitor(s) if s.range == Range::H6));
        assert!(matches!(
            app.monitor_cycle_severity(),
            Action::RefreshMonitor
        ));
        assert!(
            matches!(&app.modal, Modal::Monitor(s) if s.severity.as_deref() == Some("WARNING"))
        );
    }

    #[test]
    fn monitor_data_applies() {
        use kctl_resources::observability::MetricPoint;
        let mut app = run_app(&["app-pro"]);
        app.open_monitor();
        let generation = app.generation;
        let series = MetricSeries {
            key: "cpu".into(),
            title: "CPU".into(),
            unit: "%".into(),
            points: vec![MetricPoint {
                time: 1.0,
                value: 2.0,
            }],
            current: Some(2.0),
        };
        let entry = LogEntry {
            timestamp: "t".into(),
            severity: "ERROR".into(),
            message: "boom".into(),
            log_name: "l".into(),
            resource_type: "cloud_run_revision".into(),
            resource_labels: Default::default(),
        };
        app.apply(AppEvent::MonitorData {
            generation,
            metrics: vec![series],
            logs: vec![entry],
        });
        match &app.modal {
            Modal::Monitor(s) => {
                assert!(!s.loading);
                assert_eq!(s.metrics.len(), 1);
                assert_eq!(s.logs.len(), 1);
            }
            _ => panic!("expected monitor modal"),
        }
    }

    fn investigation_fixture() -> Investigation {
        use kctl_gcp::trace::TraceSummary;
        use kctl_resources::investigate::{GroupSource, TriageGroup};
        Investigation {
            target_display: "app-pro/api".into(),
            project: "app-pro".into(),
            window_label: "1h".into(),
            alerts: vec![],
            error_groups: vec![TriageGroup {
                name: "db connection failed".into(),
                count: 5,
                services: vec!["api".into()],
                first_seen: "a".into(),
                last_seen: "b".into(),
                source: GroupSource::Logs,
                trend: vec![1, 4],
            }],
            traces: vec![TraceSummary {
                trace_id: "abc".into(),
                root_name: "/api".into(),
                latency_ms: 2000.0,
                start: "s".into(),
                span_count: 2,
            }],
            tracing_available: true,
            error_reporting_available: false,
        }
    }

    #[test]
    fn open_investigate_run_row() {
        let mut app = run_app(&["app-pro"]);
        assert!(matches!(app.open_investigate(), Action::OpenInvestigate(_)));
        assert!(matches!(app.modal, Modal::Investigate(_)));
    }

    #[test]
    fn open_investigate_cai_noop() {
        let mut app = loaded_app();
        assert!(matches!(app.open_investigate(), Action::Nothing));
        assert!(matches!(app.modal, Modal::None));
    }

    #[test]
    fn investigate_interactions() {
        let mut app = run_app(&["app-pro"]);
        app.open_investigate();
        app.investigate_tab_cycle();
        assert!(matches!(&app.modal, Modal::Investigate(s) if s.tab == InvestigateTab::Alerts));
        assert!(matches!(
            app.investigate_range(true),
            Action::RefreshInvestigate
        ));
        assert!(matches!(&app.modal, Modal::Investigate(s) if s.range == Range::H6));
    }

    #[test]
    fn investigate_data_and_drill() {
        let mut app = run_app(&["app-pro"]);
        app.open_investigate();
        let generation = app.generation;
        app.apply(AppEvent::InvestigateData {
            generation,
            data: investigation_fixture(),
        });
        assert!(matches!(&app.modal, Modal::Investigate(s) if s.data.is_some() && !s.loading));
        // switch to traces tab and drill into the trace
        app.investigate_tab_cycle(); // Alerts
        app.investigate_tab_cycle(); // Traces
        assert!(matches!(app.investigate_enter(), Action::DrillTrace { .. }));
        // apply a trace drill, then Esc backs out of drill, then closes modal
        let drill = InvestigateDrill::GroupLogs {
            name: "x".into(),
            logs: vec![],
        };
        app.apply(AppEvent::InvestigateDrillData { generation, drill });
        assert!(matches!(&app.modal, Modal::Investigate(s) if s.drill.is_some()));
        app.investigate_back();
        assert!(matches!(&app.modal, Modal::Investigate(s) if s.drill.is_none()));
        app.investigate_back();
        assert!(matches!(app.modal, Modal::None));
    }

    #[test]
    fn ops_tracking() {
        let mut app = loaded_app();
        app.apply(AppEvent::Operation(OperationEvent::Started {
            op_key: "p/i".into(),
            lro_name: "op1".into(),
        }));
        app.apply(AppEvent::Operation(OperationEvent::Polled {
            op_key: "p/i".into(),
            phase: "RUNNING".into(),
            elapsed_ms: 1500,
        }));
        assert_eq!(app.ops.len(), 1);
        assert_eq!(app.ops[0].phase, "RUNNING");
        app.apply(AppEvent::Operation(OperationEvent::Completed {
            op_key: "p/i".into(),
            outcome: "DONE".into(),
            elapsed_ms: 3000,
        }));
        assert_eq!(app.ops.len(), 1);
        assert_eq!(app.ops[0].status.as_deref(), Some("DONE"));
        assert_eq!(app.ops[0].elapsed_ms, 3000);
    }
}
