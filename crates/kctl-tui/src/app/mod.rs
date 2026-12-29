//! TUI application state: pure state machine, no terminal I/O.
//!
//! Background workers deliver AppEvent over mpsc; stale generations are
//! ignored so rapid rescoping never interleaves old discovery results.
//! M2: unified rows (CAI + maintenance), action modals with dry-run diff
//! confirmation, and live LRO operation tracking.

pub mod cloud;
pub mod iam;
pub mod secrets;
pub mod storage;
pub use iam::*;
pub use secrets::*;
pub use storage::*;

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::sync::Arc;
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
use kctl_resources::explain::{self, Facts, Finding};
use kctl_resources::iam::{IamPolicyMutation, IamRoleMutation, build_principal_summaries};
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
const RECENT_CAP: usize = 20;

/// Trim multi-turn LLM history while keeping `messages[0]` (System) and aligning
/// the cut point to a `Role::User` boundary so tool-call / tool-result pairs are never split.
fn trim_agent_history(messages: &mut Vec<kctl_ai::Message>, max_messages: usize) {
    if messages.len() <= max_messages || max_messages < 4 {
        return;
    }
    let drop_target = messages.len() - max_messages;
    let cut = messages
        .iter()
        .enumerate()
        .skip(drop_target.max(1))
        .find(|(_, m)| m.role == kctl_ai::Role::User)
        .map(|(idx, _)| idx);
    if let Some(idx) = cut
        && idx > 1
    {
        messages.drain(1..idx);
    }
}

mod columns;
mod filter;
mod parse;
mod types;

pub use columns::*;
pub use filter::*;
pub use parse::*;
use parse::{parse_deny_form, parse_reschedule_form, parse_scale_form, parse_window_form};
pub use types::*;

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
    /// Session scope cache: (spec, resolved-at, tree). Reused across view
    /// switches / post-apply refreshes so the CRM hierarchy is walked once.
    pub scope_cache: Option<(ScopeSpec, Instant, ScopeTree)>,
    pub tree_items: Vec<TreeItem<'static, String>>,
    pub tree_state: TreeState<String>,
    pub tree_visible: bool,
    pub focus: Focus,
    pub rows: Arc<Vec<Row>>,
    /// Precomputed lowercase search haystack per row (built once at load, not per keystroke).
    pub haystacks: Arc<Vec<String>>,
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
    /// Live command-palette completions for the current : input.
    pub suggestions: Vec<Suggestion>,
    /// Highlighted index into suggestions (Tab accepts, arrows move).
    pub suggestion_sel: usize,
    pub modal: Modal,
    pub inspector: Option<Value>,
    pub inspector_cache: Option<InspectorCache>,
    pub inspector_title: String,
    pub inspector_scroll: tui_scrollview::ScrollViewState,
    pub drawer_open: bool,
    pub drawer_tab: DrawerTab,
    pub drawer_scroll: u16,
    /// Clickable tab pill hitboxes published by `render_drawer` each frame.
    pub drawer_tab_rects: Vec<(ratatui::layout::Rect, DrawerTab)>,
    /// Clickable view pills in the status bar (published each render).
    pub view_tab_rects: Vec<(ratatui::layout::Rect, ViewKind)>,
    /// Pane hit areas for click-to-focus (published each render).
    pub pane_rects: Vec<(ratatui::layout::Rect, Focus)>,
    /// Diff-modal footer buttons: `(rect, is_confirm)`.
    pub diff_btn_rects: Vec<(ratatui::layout::Rect, bool)>,
    /// Last left-click `(time, column, row)` for double-click detection.
    pub last_click: Option<(std::time::Instant, u16, u16)>,
    /// Help overlay scroll offset (mouse wheel).
    pub help_scroll: u16,
    /// Terminal area of the last rendered frame (modal hit-testing).
    pub screen_area: ratatui::layout::Rect,
    pub ops: Vec<OpState>,
    pub log: VecDeque<String>,
    pub loading: bool,
    pub spinner: usize,
    pub status: String,
    pub help_open: bool,
    pub should_quit: bool,
    /// Read-only mode: mutation entry points are blocked.
    pub readonly: bool,
    /// Active table sort: (column, descending).
    pub sort: Option<(SortKey, bool)>,
    /// Previous views for '-' back navigation (most recent last).
    pub view_history: Vec<ViewKind>,
    /// Previous scopes for stepping back with `Backspace` in the scope tree.
    pub scope_history: Vec<ScopeSpec>,
    /// Semantic color palette (skin) used by all renderers.
    pub theme: crate::theme::Palette,
    /// Compact table mode (Ctrl-e): drop secondary columns.
    pub compact: bool,
    /// Screen zoom mode (normal/half/full); `+`/`_` cycle, `F` jumps to full.
    pub screen_mode: ScreenMode,
    /// Scope tree share of terminal width, percent (clamped 15..=60).
    pub tree_percent: u16,
    /// Inspector/drawer share of the table column height, percent (clamped 15..=70).
    pub bottom_percent: u16,
    /// Auto-hide the tree below this terminal width (preference preserved).
    pub tree_min_width: u16,
    /// Wrap long lines in inspector/drawer/diff/help (`w` toggles per session).
    pub detail_wrap: bool,
    /// Diff modal uses the whole terminal (`F` while a diff is open).
    pub modal_fullscreen: bool,
    /// Vertical scroll for the wrapped inspector (display rows).
    pub inspector_vscroll: u16,
    /// Active mouse border drag (None when not resizing).
    pub resizing: Option<ResizeDrag>,
    /// Last rendered pane geometry for mouse drag hit-testing.
    pub pane_layout: PaneLayout,
    /// Lazy welcome page: shown at bare startup until the first load action.
    pub welcome: bool,
    /// Selected welcome-menu entry.
    pub welcome_sel: usize,
    /// Session column-width overrides from mouse separator drags (key -> width).
    pub col_overrides: HashMap<String, u16>,
    /// In-flight column resize drag.
    pub col_drag: Option<ColDrag>,
    /// Last rendered table geometry for column drag hit-testing.
    pub table_geom: TableGeom,
    /// Full-screen structured resource detail page (`Enter` on a table row).
    pub detail: Option<DetailState>,
    /// Full-screen Cloud Logging live stream viewer (`l` on a resource).
    pub logs: Option<LogsState>,
    /// Horizontal column pan offset (skips columns after `sel` when many are visible).
    pub col_scroll: usize,
    /// In-memory per-view row cache for instant `1`-`5` tab switching (cleared on scope change / refresh).
    pub view_cache: std::collections::HashMap<ViewKind, CachedView>,
    /// Per-view user column layouts (:layout); empty = view defaults.
    pub layouts: Vec<(ViewKind, Vec<String>)>,
    /// Named scope bookmarks (`:bookmark <name>` / `:go <name>`); persisted to config.
    pub bookmarks: std::collections::BTreeMap<String, String>,
    /// Recently visited scope strings (most recent first) for `:go` quick-jump.
    pub recent: VecDeque<String>,
    /// Shared API audit trail (rendered in the operations drawer).
    pub audit: kctl_gcp::client::AuditLog,
    pub profile_name: String,
    pub quota_label: String,
    /// LLM narration settings (from config); gates the A key in the explain modal.
    pub ai: kctl_core::config::AiConfig,
    /// Preserved multi-turn agent session across modal transitions (e.g. Ctrl-P -> Diff).
    pub agent_session: Option<AgentState>,
    /// Multi-cloud backend registry & active non-GCP view state (strangler pattern).
    pub cloud: cloud::CloudState,
    /// IAM view state (tabs, scope target tree, guided mutation state).
    pub iam: iam::IamState,
    /// Secret Manager view state (Secrets, Versions, Hygiene + masked reveal).
    pub secrets: secrets::SecretsState,
    /// Multi-scope, multi-cloud Storage view state (GCS + AWS S3).
    pub storage: storage::StorageState,
}

/// Zero-allocation case-insensitive comparison matching `a.to_lowercase().cmp(&b.to_lowercase())`.
#[inline]
fn cmp_case_insensitive(a: &str, b: &str) -> std::cmp::Ordering {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    let min_len = ab.len().min(bb.len());
    for i in 0..min_len {
        let x = ab[i];
        let y = bb[i];
        if x >= 0x80 || y >= 0x80 {
            return a
                .chars()
                .flat_map(char::to_lowercase)
                .cmp(b.chars().flat_map(char::to_lowercase));
        }
        let ord = x.to_ascii_lowercase().cmp(&y.to_ascii_lowercase());
        if ord != std::cmp::Ordering::Equal {
            return ord;
        }
    }
    ab.len().cmp(&bb.len())
}

fn sort_sequence(is_run: bool) -> Vec<(SortKey, bool)> {
    let mut v = vec![
        (SortKey::Name, false),
        (SortKey::Name, true),
        (SortKey::Project, false),
        (SortKey::Project, true),
        (SortKey::State, false),
        (SortKey::State, true),
    ];
    if is_run {
        v.extend([
            (SortKey::Min, false),
            (SortKey::Min, true),
            (SortKey::Max, false),
            (SortKey::Max, true),
        ]);
    }
    v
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
            scope_cache: None,
            tree_items: vec![],
            tree_state: TreeState::default(),
            tree_visible: true,
            focus: Focus::Table,
            rows: Arc::new(Vec::new()),
            haystacks: Arc::new(Vec::new()),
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
            suggestions: vec![],
            suggestion_sel: 0,
            modal: Modal::None,
            inspector: None,
            inspector_cache: None,
            inspector_title: String::new(),
            inspector_scroll: tui_scrollview::ScrollViewState::default(),
            drawer_open: false,
            drawer_tab: DrawerTab::All,
            drawer_scroll: 0,
            drawer_tab_rects: Vec::new(),
            view_tab_rects: Vec::new(),
            pane_rects: Vec::new(),
            diff_btn_rects: Vec::new(),
            last_click: None,
            help_scroll: 0,
            screen_area: ratatui::layout::Rect::default(),
            ops: vec![],
            log: VecDeque::new(),
            bookmarks: std::collections::BTreeMap::new(),
            recent: VecDeque::new(),
            audit: std::sync::Arc::new(std::sync::Mutex::new(VecDeque::new())),
            loading: false,
            spinner: 0,
            status: String::new(),
            help_open: false,
            should_quit: false,
            readonly: false,
            sort: None,
            view_history: vec![],
            scope_history: vec![],
            theme: crate::theme::Palette::default(),
            compact: false,
            screen_mode: ScreenMode::default(),
            tree_percent: 25,
            bottom_percent: 35,
            tree_min_width: 100,
            detail_wrap: true,
            modal_fullscreen: false,
            inspector_vscroll: 0,
            resizing: None,
            pane_layout: PaneLayout::default(),
            welcome: false,
            welcome_sel: 0,
            col_overrides: HashMap::new(),
            col_drag: None,
            table_geom: TableGeom::default(),
            detail: None,
            logs: None,
            col_scroll: 0,
            view_cache: std::collections::HashMap::new(),
            layouts: vec![],
            profile_name,
            quota_label,
            ai: kctl_core::config::AiConfig::default(),
            agent_session: None,
            cloud: cloud::CloudState::default(),
            iam: iam::IamState::default(),
            secrets: secrets::SecretsState::default(),
            storage: storage::StorageState::default(),
        }
    }

    /// Immediately remask and zeroize/drop any revealed secret payload across
    /// both `self.secrets` and `self.modal`.
    pub fn clear_secret_payload(&mut self) {
        self.secrets.clear_reveal();
        if matches!(self.modal, Modal::SecretReveal(_))
            && let Modal::SecretReveal(mut reveal) = std::mem::replace(&mut self.modal, Modal::None)
        {
            reveal.remask_and_clear();
            drop(reveal);
        }
    }

    /// Apply `[defaults.ui]` preferences, clamping to safe ranges.
    pub fn apply_ui_config(&mut self, ui: &kctl_core::config::UiConfig) {
        self.tree_percent = ui.tree_percent.clamp(15, 60);
        self.bottom_percent = ui.bottom_percent.clamp(15, 70);
        self.tree_min_width = ui.min_width;
        self.detail_wrap = ui.detail_wrap;
    }

    /// Tree is shown only when toggled on AND the terminal is wide enough.
    /// Auto-hide preserves the preference; widening the terminal restores it.
    pub fn tree_shown(&self, term_width: u16) -> bool {
        self.tree_visible && term_width >= self.tree_min_width
    }

    /// Cycle screen zoom: Normal -> Half -> Full (lazygit-style discrete modes).
    pub fn cycle_screen_mode(&mut self, forward: bool) {
        self.screen_mode = if forward {
            self.screen_mode.next()
        } else {
            self.screen_mode.prev()
        };
        self.status = format!("screen: {}", self.screen_mode.label());
    }

    /// Nudge the tree width share (Alt+Left/Right), clamped 15..=60.
    pub fn nudge_tree_percent(&mut self, delta: i16) {
        self.tree_percent = (self.tree_percent as i16 + delta).clamp(15, 60) as u16;
    }

    /// Nudge the bottom pane share (Alt+Up/Down), clamped 15..=70.
    pub fn nudge_bottom_percent(&mut self, delta: i16) {
        self.bottom_percent = (self.bottom_percent as i16 + delta).clamp(15, 70) as u16;
    }

    /// Begin a new scope generation (clears stale data, bumps generation).
    pub fn set_scope(&mut self, spec: ScopeSpec) {
        self.generation += 1;
        self.scope_label = spec.label();
        let s = scope_string(&spec);
        self.recent.retain(|x| x != &s);
        self.recent.push_front(s);
        if self.recent.len() > RECENT_CAP {
            self.recent.truncate(RECENT_CAP);
        }
        self.spec = Some(spec);
        self.loading = true;
        self.rows = Arc::new(Vec::new());
        self.haystacks = Arc::new(Vec::new());
        self.filtered.clear();
        self.filter_base = String::new();
        self.filter_mode = None;
        self.selected.clear();
        self.close_inspector();
        if !matches!(self.modal, Modal::IamResult(_)) {
            self.modal = Modal::None;
        }
        self.iam.reset();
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
                if let Some(spec) = self.spec.clone() {
                    self.scope_cache = Some((spec, Instant::now(), tree.clone()));
                }
                self.iam.rebuild_scope_tree(&tree);
                self.tree = Some(tree);
            }
            AppEvent::ScopeTreeUpdated { generation, tree } => {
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
                self.iam.rebuild_scope_tree(&tree);
                // CAI-derived rows carry project numbers until the full tree
                // lands; rewrite them (and their full names) to project IDs.
                let needs_remap = self
                    .rows
                    .iter()
                    .any(|row| tree.project_id_for(row.project()) != row.project());
                if needs_remap {
                    // Drop the cache's Arc ref before mutating so Arc::make_mut updates in-place
                    // without cloning the Vec<Row>.
                    let cached_at = self.view_cache.remove(&self.view).map(|c| c.loaded_at);
                    let rows_mut = Arc::make_mut(&mut self.rows);
                    for row in rows_mut.iter_mut() {
                        let resolved = tree.project_id_for(row.project());
                        if resolved != row.project() {
                            row.remap_project(&resolved);
                        }
                    }
                    self.haystacks = Arc::new(self.rows.iter().map(|r| r.haystack()).collect());
                    self.filter_base = String::new();
                    self.recompute_filtered();
                    if let Some(loaded_at) = cached_at {
                        self.view_cache.insert(
                            self.view,
                            CachedView {
                                rows: Arc::clone(&self.rows),
                                haystacks: Arc::clone(&self.haystacks),
                                loaded_at,
                            },
                        );
                    }
                }
                if let Some(spec) = self.spec.clone() {
                    self.scope_cache = Some((spec, Instant::now(), tree.clone()));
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
                let rows = Arc::new(rows);
                let haystacks = Arc::new(rows.iter().map(|r| r.haystack()).collect());
                self.rows = Arc::clone(&rows);
                self.haystacks = Arc::clone(&haystacks);
                self.filter_base = String::new(); // rows changed -> force full scan
                self.loading = false;
                self.selected.clear();
                for w in warnings {
                    self.push_log(format!("[warning] {w}"));
                }
                self.recompute_filtered();
                self.view_cache.insert(
                    self.view,
                    CachedView {
                        rows,
                        haystacks,
                        loaded_at: Instant::now(),
                    },
                );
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
            AppEvent::IamBindingsLoaded {
                generation,
                bindings,
                error,
            } => {
                if generation != self.generation {
                    return;
                }
                self.iam.generation = generation;
                self.iam.bindings = bindings;
                self.iam.principals = build_principal_summaries(&self.iam.bindings);
                self.iam.loading_bindings = false;
                self.iam.clamp_selection();
                if let Some(e) = error {
                    self.iam.error = Some(e.clone());
                    self.push_log(format!("[error] iam bindings: {e}"));
                    self.status = format!("iam bindings error: {e}");
                } else {
                    self.status = format!(
                        "iam: {} bindings, {} principals, {} roles",
                        self.iam.bindings.len(),
                        self.iam.principals.len(),
                        self.iam.roles.len()
                    );
                    self.push_log(format!(
                        "[iam] loaded {} bindings ({} principals)",
                        self.iam.bindings.len(),
                        self.iam.principals.len()
                    ));
                }
            }
            AppEvent::IamRolesLoaded {
                generation,
                roles,
                error,
            } => {
                if generation != self.generation {
                    return;
                }
                self.iam.roles = roles;
                self.iam.loading_roles = false;
                self.iam.clamp_selection();
                if let Some(e) = error {
                    self.push_log(format!("[error] iam roles: {e}"));
                    self.status = format!("iam roles error: {e}");
                } else {
                    self.status = format!(
                        "iam: {} bindings, {} principals, {} roles",
                        self.iam.bindings.len(),
                        self.iam.principals.len(),
                        self.iam.roles.len()
                    );
                    self.push_log(format!("[iam] loaded {} roles", self.iam.roles.len()));
                }
            }
            AppEvent::IamDossierLoaded {
                generation,
                member,
                result,
            } => {
                if let Modal::IamDossier(state) = &mut self.modal
                    && state.generation == generation
                    && state.member == member
                {
                    state.loading = false;
                    match result {
                        Ok(d) => {
                            state.dossier = Some(d);
                            state.error = None;
                        }
                        Err(e) => {
                            state.error = Some(e.clone());
                            self.push_log(format!("[error] iam dossier {member}: {e}"));
                        }
                    }
                }
            }
            AppEvent::IamPlanReady { generation, result } => {
                if generation != self.generation {
                    return;
                }
                match result {
                    Ok(plan) => {
                        self.open_iam_diff(plan);
                    }
                    Err(e) => {
                        self.modal = Modal::None;
                        self.status = format!("plan error: {e}");
                        self.push_log(format!("[error] iam plan: {e}"));
                    }
                }
            }
            AppEvent::IamApplyDone {
                generation,
                title,
                result,
            } => {
                if generation != self.generation {
                    return;
                }
                match result {
                    Ok(report) => {
                        let counts: Vec<String> = report
                            .counts
                            .iter()
                            .map(|(k, v)| format!("{k}:{v}"))
                            .collect();
                        let failed = report
                            .results
                            .iter()
                            .filter(|r| r["status"].as_str() == Some("ERROR"))
                            .count();
                        for w in &report.warnings {
                            self.push_log(format!("[warning] {w}"));
                        }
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
                        self.push_log(format!("[iam] {title} applied — {}", counts.join(" ")));
                        if failed > 0 {
                            self.status = format!("{title}: {failed} failed — see log");
                        } else {
                            self.status = format!("{title} done — {}", counts.join(" "));
                        }
                        self.drawer_open = true;
                        self.modal = Modal::IamResult(Box::new(IamResultState {
                            title,
                            report,
                            scroll: 0,
                        }));
                    }
                    Err(e) => {
                        self.modal = Modal::None;
                        self.status = format!("apply error: {e}");
                        self.push_log(format!("[error] iam apply: {e}"));
                    }
                }
            }
            AppEvent::SecretsLoaded {
                generation,
                items,
                warnings,
                error,
            } => {
                if generation != self.generation {
                    return;
                }
                self.loading = false;
                self.clear_secret_payload();
                for w in &warnings {
                    self.push_log(format!("[warning] {w}"));
                }
                if let Some(err) = error {
                    self.secrets.loading = false;
                    self.secrets.error = Some(err.clone());
                    self.status = format!("secrets error: {err}");
                    self.push_log(format!("[error] secrets: {err}"));
                } else {
                    let count = items.len();
                    let warn_count = warnings.len();
                    self.secrets.set_items(items, warnings);
                    let findings = self.secrets.hygiene.len();
                    self.status = if warn_count > 0 {
                        format!(
                            "{count} secrets · {findings} findings · {warn_count} warnings (metadata only)"
                        )
                    } else {
                        format!("{count} secrets · {findings} findings (metadata only)")
                    };
                }
            }
            AppEvent::SecretVersionsLoaded {
                generation,
                project,
                secret_id,
                result,
            } => {
                if generation != self.generation {
                    return;
                }
                self.secrets.loading_versions = false;
                self.clear_secret_payload();
                match result {
                    Ok(versions) => {
                        let count = versions.len();
                        let now = secrets::utc_now_rfc3339();
                        self.secrets
                            .set_versions_for(&project, &secret_id, versions, &now);
                        self.status = format!("loaded {count} versions for {project}/{secret_id}");
                    }
                    Err(e) => {
                        self.status = format!("versions error: {e}");
                        self.push_log(format!("[error] secret versions: {e}"));
                    }
                }
            }
            AppEvent::SecretPayloadLoaded {
                generation,
                project,
                secret_id,
                version_id,
                result,
            } => {
                if generation != self.generation {
                    // Drop payload immediately without exposing it.
                    drop(result);
                    return;
                }
                if let Modal::SecretReveal(state) = &mut self.modal
                    && state.project == project
                    && state.secret_id == secret_id
                    && state.version_id == version_id
                {
                    match result {
                        Ok(payload) => {
                            let len = payload.len();
                            state.set_payload(payload);
                            self.status = format!(
                                "loaded {len}B payload (masked) for {project}/{secret_id}@{version_id} — [x/v] reveal, [Esc] clear"
                            );
                        }
                        Err(e) => {
                            state.set_error(e.clone());
                            self.status = format!("secret access error: {e}");
                            self.push_log(format!("[error] secret access: {e}"));
                        }
                    }
                } else {
                    // Modal was closed or user navigated away: drop & zeroize immediately.
                    drop(result);
                }
            }
            AppEvent::SecretsPlanReady { generation, result } => {
                if generation != self.generation {
                    return;
                }
                self.loading = false;
                match result {
                    Ok(plan) => {
                        let projects: Vec<String> = plan
                            .changes
                            .iter()
                            .map(|c| c.resource_id.project.clone())
                            .collect();
                        let targets = AnyTargets::Secret(projects);
                        let has_destroy = plan.operations.iter().any(|op| {
                            matches!(
                                op,
                                kctl_resources::secrets::SecretMutation::DestroyVersion { .. }
                            )
                        });
                        let need_typed_confirm =
                            has_destroy || targets.needs_typed_confirm(&self.mode_map);
                        let will_change = plan
                            .changes
                            .iter()
                            .filter(|c| matches!(c.disposition, ChangeDisposition::WillChange))
                            .count();
                        let changes = plan.changes.clone();
                        self.modal = Modal::Diff {
                            plan: changes,
                            mutation: AnyMutation::Secret(plan),
                            targets,
                            need_typed_confirm,
                            confirm: Input::default(),
                        };
                        self.status = if has_destroy {
                            format!(
                                "dry-run ready ({will_change} destroy) — permanent destruction, type apply to confirm"
                            )
                        } else {
                            format!("dry-run ready ({will_change} to change) — Enter to apply")
                        };
                    }
                    Err(e) => {
                        self.status = format!("secret plan failed: {e}");
                        self.push_log(format!("[error] secret plan: {e}"));
                    }
                }
            }
            AppEvent::MonitorData {
                generation,
                metrics,
                mut logs,
            } => {
                if let Modal::Monitor(state) = &mut self.modal
                    && state.generation == generation
                {
                    for e in &mut logs {
                        e.message = kctl_core::redact::redact_text(&e.message);
                    }
                    state.metrics = metrics;
                    state.logs = logs;
                    state.loading = false;
                    state.error = None;
                    state.next_refresh = Instant::now() + Duration::from_secs(state.refresh_secs);
                    if state.metric_sel >= state.metrics.len() {
                        state.metric_sel = state.metrics.len().saturating_sub(1);
                    }
                }
            }
            AppEvent::ExplainData {
                generation,
                findings,
            } => {
                if let Modal::Explain(state) = &mut self.modal
                    && state.generation == generation
                {
                    state.findings = findings;
                    state.loading = false;
                }
            }
            AppEvent::AiChunk { generation, text } => {
                if let Modal::Explain(state) = &mut self.modal
                    && state.generation == generation
                    && let Some(ai) = &mut state.ai
                {
                    ai.text.push_str(&text);
                }
            }
            AppEvent::AiDone { generation } => {
                if let Modal::Explain(state) = &mut self.modal
                    && state.generation == generation
                    && let Some(ai) = &mut state.ai
                {
                    ai.loading = false;
                }
            }
            AppEvent::AiError {
                generation,
                message,
            } => {
                if let Modal::Explain(state) = &mut self.modal
                    && state.generation == generation
                {
                    state.ai = Some(AiNarration {
                        text: String::new(),
                        loading: false,
                        error: Some(message),
                    });
                }
            }
            AppEvent::AgentProgress {
                generation,
                progress,
            } => {
                if let Modal::Agent(state) = &mut self.modal
                    && state.generation == generation
                {
                    match progress {
                        kctl_ai::AgentProgress::AssistantDelta(chunk) => {
                            state.streaming.push_str(&chunk);
                        }
                        kctl_ai::AgentProgress::Assistant(text) => {
                            state.streaming.clear();
                            if !text.is_empty() {
                                state.transcript.push(AgentEntry::Assistant(text));
                            }
                        }
                        kctl_ai::AgentProgress::ToolCall { name, arguments } => {
                            state.streaming.clear();
                            state.transcript.push(AgentEntry::ToolCall {
                                name,
                                arguments: arguments.to_string(),
                            });
                        }
                        kctl_ai::AgentProgress::ToolResult {
                            name,
                            output,
                            blocked,
                        } => {
                            state.transcript.push(AgentEntry::ToolResult {
                                name,
                                output,
                                blocked,
                            });
                        }
                        kctl_ai::AgentProgress::ContextManaged { masked, compacted } => {
                            let mut note =
                                format!("context managed: {masked} older tool output(s) masked");
                            if compacted {
                                note.push_str(", history compacted");
                            }
                            state.transcript.push(AgentEntry::Note(note));
                        }
                    }
                }
            }
            AppEvent::AgentDone {
                generation,
                report,
                proposals,
            } => {
                if let Modal::Agent(state) = &mut self.modal
                    && state.generation == generation
                {
                    state.streaming.clear();
                    state.running = false;
                    if !report.messages.is_empty() {
                        state.history = report.messages;
                    }
                    state.usage.add_assign(report.usage);
                    if !proposals.is_empty() {
                        state.proposals.extend(proposals);
                        state.selected_proposal = state.proposals.len() - 1;
                    }
                }
            }
            AppEvent::AgentError {
                generation,
                message,
            } => {
                if let Modal::Agent(state) = &mut self.modal
                    && state.generation == generation
                {
                    if !state.streaming.is_empty() {
                        let partial = std::mem::take(&mut state.streaming);
                        state.transcript.push(AgentEntry::Assistant(partial));
                    }
                    state.transcript.push(AgentEntry::Error(message));
                    state.running = false;
                }
            }
            AppEvent::InvestigateData { generation, data } => {
                if let Modal::Investigate(state) = &mut self.modal
                    && state.generation == generation
                {
                    state.data = Some(data);
                    state.loading = false;
                    state.next_refresh = Instant::now() + Duration::from_secs(state.refresh_secs);
                    let n = state.list_len();
                    if state.sel >= n {
                        state.sel = n.saturating_sub(1);
                    }
                }
            }
            AppEvent::InvestigateDrillData {
                generation,
                mut drill,
            } => {
                if let Modal::Investigate(state) = &mut self.modal
                    && state.generation == generation
                {
                    match &mut drill {
                        InvestigateDrill::Trace { logs, .. }
                        | InvestigateDrill::GroupLogs { logs, .. } => {
                            for e in logs {
                                e.message = kctl_core::redact::redact_text(&e.message);
                            }
                        }
                        InvestigateDrill::Pulse(_) => {}
                    }
                    state.drill = Some(drill);
                    state.drill_scroll = 0;
                    state.loading = false;
                }
            }
            AppEvent::StorageBucketsLoaded {
                generation,
                buckets,
                warnings,
                error,
            } => {
                if generation != self.generation {
                    return;
                }
                self.loading = false;
                self.storage.loading = false;
                for w in &warnings {
                    self.push_log(format!("[warning] storage: {w}"));
                }
                self.storage.warnings = warnings;
                if let Some(err) = error {
                    self.storage.error = Some(err.clone());
                    self.status = format!("storage error: {err}");
                    self.push_log(format!("[error] storage: {err}"));
                } else {
                    let count = buckets.len();
                    let warn_count = self.storage.warnings.len();
                    self.storage.error = None;
                    self.storage.buckets = buckets;
                    self.storage.clamp_selections(&self.filter_text);
                    let (crit, high, med, low) = self.storage.severity_counts();
                    let findings = crit + high + med + low;
                    self.status = if warn_count > 0 {
                        format!("{count} buckets · {findings} findings · {warn_count} warnings")
                    } else {
                        format!("{count} buckets · {findings} findings")
                    };
                }
            }
            AppEvent::StorageObjectsPageLoaded {
                generation,
                request_id,
                bucket_key,
                prefix,
                append,
                result,
            } => {
                if generation != self.generation
                    || request_id != self.storage.request_seq
                    || self.storage.active_bucket_key.as_deref() != Some(bucket_key.as_str())
                    || self.storage.prefix != prefix
                {
                    return;
                }
                match result {
                    Ok(page) => {
                        let has_more = page.next_page_token.is_some();
                        self.storage.apply_objects_page(page, append);
                        self.storage.clamp_selections(&self.filter_text);
                        let p_count = self.storage.prefixes.len();
                        let o_count = self.storage.objects.len();
                        self.status = if has_more {
                            format!(
                                "{p_count} prefixes, {o_count} objects loaded (press n for next page)"
                            )
                        } else {
                            format!("{p_count} prefixes, {o_count} objects")
                        };
                    }
                    Err(e) => {
                        self.storage.objects_loading = false;
                        self.storage.objects_error = Some(e.clone());
                        self.status = format!("list objects failed: {e}");
                        self.push_log(format!("[error] storage list: {e}"));
                    }
                }
            }
            AppEvent::StoragePreviewLoaded {
                generation,
                request_id,
                bucket_key,
                key,
                result,
            } => {
                if generation != self.generation
                    || request_id != self.storage.request_seq
                    || !self.storage.preview.open
                    || self.storage.preview.bucket_key != bucket_key
                    || self.storage.preview.key != key
                {
                    return;
                }
                self.storage.preview.loading = false;
                match result {
                    Ok(preview) => {
                        let is_bin = preview.is_binary;
                        let len = preview.bytes.len();
                        let trunc = preview.truncated;
                        self.storage.preview.hex_mode = is_bin;
                        self.storage.preview.error = None;
                        self.storage.preview.preview = Some(preview);
                        self.storage.preview.scroll = 0;
                        self.status = format!(
                            "preview {key}: {}{}",
                            storage::format_bytes(len as u64),
                            if trunc { " (truncated to 64 KiB)" } else { "" }
                        );
                    }
                    Err(e) => {
                        self.storage.preview.error = Some(e.clone());
                        self.status = format!("preview failed: {e}");
                        self.push_log(format!("[error] storage preview: {e}"));
                    }
                }
            }
            AppEvent::StorageDownloadDone {
                generation,
                bucket,
                key,
                dest,
                result,
            } => {
                if generation != self.generation {
                    return;
                }
                self.storage.downloading = None;
                match result {
                    Ok(bytes) => {
                        let msg = format!(
                            "downloaded {bucket}/{key} ({}) → {dest}",
                            storage::format_bytes(bytes)
                        );
                        self.push_log(format!("[storage] {msg}"));
                        self.status = msg;
                    }
                    Err(e) => {
                        let msg = format!("download {bucket}/{key} failed: {e}");
                        self.push_log(format!("[error] {msg}"));
                        self.status = msg;
                    }
                }
            }
            AppEvent::StoragePlanReady {
                generation,
                title,
                result,
            } => {
                if generation != self.generation {
                    return;
                }
                self.loading = false;
                match result {
                    Ok((plan, payload, need_typed_confirm, _destroy_msg)) => {
                        let target_labels: Vec<String> =
                            plan.iter().map(|c| c.resource_id.name.clone()).collect();
                        if plan.is_empty() {
                            self.status = format!("{title}: no changes required");
                        } else {
                            self.modal = Modal::Diff {
                                plan,
                                mutation: AnyMutation::Storage {
                                    title: title.clone(),
                                    payload,
                                },
                                targets: AnyTargets::Storage(target_labels),
                                need_typed_confirm,
                                confirm: Input::default(),
                            };
                            self.status = format!("{title}: review dry-run diff");
                        }
                    }
                    Err(e) => {
                        self.status = format!("{title} plan failed: {e}");
                        self.push_log(format!("[error] storage plan: {e}"));
                    }
                }
            }
            AppEvent::StorageApplyDone {
                generation,
                title,
                result,
            } => {
                if generation != self.generation {
                    return;
                }
                self.loading = false;
                match result {
                    Ok(summary) => {
                        for m in &summary.messages {
                            self.push_log(format!("[storage] {m}"));
                        }
                        for f in &summary.failed {
                            self.push_log(format!("[error] storage apply: {f}"));
                        }
                        if summary.failed.is_empty() {
                            self.status = format!(
                                "{title}: applied {} (skipped {}) — press r to refresh",
                                summary.applied, summary.skipped
                            );
                        } else {
                            self.status = format!(
                                "{title}: applied {}, {} failed (see [o] logs)",
                                summary.applied,
                                summary.failed.len()
                            );
                        }
                    }
                    Err(e) => {
                        self.status = format!("{title} failed: {e}");
                        self.push_log(format!("[error] storage apply: {e}"));
                    }
                }
            }
            AppEvent::LogsLoaded {
                generation,
                append,
                entries,
                poll_ts,
                error,
            } => {
                if let Some(s) = &mut self.logs
                    && s.generation == generation
                {
                    s.loading = false;
                    s.error = error;
                    if append {
                        for e in entries {
                            if s.last_ts.as_deref() != Some(e.timestamp.as_str())
                                || !s.entries.iter().rev().take(5).any(|prev| {
                                    prev.timestamp == e.timestamp && prev.message == e.message
                                })
                            {
                                if !e.timestamp.is_empty() {
                                    s.last_ts = Some(e.timestamp.clone());
                                }
                                s.entries.push(e);
                            }
                        }
                        if s.entries.len() > 2000 {
                            let drop = s.entries.len() - 2000;
                            s.entries.drain(0..drop);
                        }
                    } else {
                        // Always advance last_ts (even when 0 entries returned) so
                        // live-tail polls only scan new entries instead of re-scanning 24h.
                        s.last_ts = entries
                            .last()
                            .map(|e| e.timestamp.clone())
                            .or(Some(poll_ts));
                        s.entries = entries;
                        s.scroll = 0;
                    }
                }
            }
            AppEvent::AccessibleScopesLoaded { generation, tree } => {
                if let Modal::ScopePicker(state) = &mut self.modal
                    && state.generation == generation
                {
                    state.loading = false;
                    match tree {
                        Ok(tree) => {
                            let mut entries = Vec::new();
                            entries.push(ScopePickerEntry {
                                kind: ScopePickerKind::AllAccessible,
                                id: "auto".into(),
                                label: format!("All accessible ({} projects)", tree.projects.len()),
                                detail: "auto-discover".into(),
                            });
                            let mut seen = std::collections::HashSet::new();
                            collect_picker_scopes(&tree.roots, 0, &mut entries, &mut seen);
                            for p in &tree.projects {
                                if !seen.insert(p.project_id.clone()) {
                                    continue;
                                }
                                let detail = if p.ancestry_path.is_empty() {
                                    p.display_name.clone()
                                } else {
                                    p.ancestry_path.join(" / ")
                                };
                                entries.push(ScopePickerEntry {
                                    kind: ScopePickerKind::Project,
                                    id: p.project_id.clone(),
                                    label: format!("proj/{}", p.project_id),
                                    detail,
                                });
                            }
                            state.entries = entries;
                            state.checked.clear();
                            state.clamp_selection();
                            state.note = if tree.warnings.is_empty() {
                                None
                            } else {
                                Some(format!(
                                    "{} warning(s) — see [o] log drawer",
                                    tree.warnings.len()
                                ))
                            };
                            for w in tree.warnings {
                                self.push_log(format!("[warning] {}: {}", w.scope, w.message));
                            }
                        }
                        Err(e) => {
                            state.note = Some(format!("failed to list scopes: {e}"));
                        }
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
        let raw = self.filter_text.trim();
        let text = raw.to_lowercase();
        let mode = self.mode_filter.clone();
        let query = parse_filter(raw);
        let narrow = query.plain_substring().is_some()
            && mode == self.filter_mode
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
                if let Some(m) = &mode
                    && row.mode(&self.mode_map).as_deref() != Some(m.as_str())
                {
                    continue;
                }
                if !query.matches(row, &self.haystacks[idx]) {
                    continue;
                }
                f.push(idx);
            }
            f
        };
        self.filtered = filtered;
        self.apply_sort();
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
        if let Some(pos) = self.table_state.selected()
            && let Some(&idx) = self.filtered.get(pos)
            && !self.selected.insert(idx)
        {
            self.selected.remove(&idx);
        }
    }

    pub fn select_all_filtered(&mut self) {
        self.selected.extend(self.filtered.iter().copied());
    }

    /// Open the full-screen human-readable resource detail page (`Enter`).
    pub fn open_inspector(&mut self) {
        let Some(row) = self.current_row().cloned() else {
            return;
        };
        let title = format!("{} / {}", row.project(), row.name());
        let mut raw = row.raw().clone();
        kctl_core::redact::redact_value(&mut raw);
        self.inspector_title = row.full_name();
        self.inspector_cache = Some(InspectorCache::from_value(&raw));
        self.inspector = Some(raw);
        self.inspector_scroll = tui_scrollview::ScrollViewState::default();
        self.inspector_vscroll = 0;
        self.detail = Some(DetailState {
            title,
            row,
            raw_json: false,
            scroll: 0,
            search: String::new(),
            searching: false,
            match_idx: 0,
            match_lines: Vec::new(),
            cached_lines: Vec::new(),
            cache_key: None,
        });
        self.focus = Focus::Inspector;
    }

    /// Open the full-screen Cloud Logging live stream page (`l`) for the
    /// active resource (either the detail page row or the highlighted table row).
    pub fn open_logs(&mut self) -> Action {
        let row = self
            .detail
            .as_ref()
            .map(|d| &d.row)
            .or_else(|| self.current_row());
        let target = match row {
            Some(Row::Run(r)) => target_from_run(r),
            Some(Row::Ma(r)) => target_from_ma(r),
            Some(Row::Cai(a)) => kctl_resources::observability::ObsTarget {
                project: a.project.clone(),
                location: a.location.clone(),
                resource_type: "audited_resource".into(),
                labels: std::collections::BTreeMap::new(),
                display: format!("{}/{}", a.project, a.name),
                service: kctl_resources::observability::ObsService::Run,
            },
            None => {
                self.status = "no resource selected for logs".into();
                return Action::Nothing;
            }
        };
        let generation = self.generation.wrapping_add(1);
        self.generation = generation;
        let title = target.display.clone();
        self.logs = Some(LogsState::new(target.clone(), title, generation));
        Action::LoadLogs {
            target,
            severity: None,
            since: None,
            generation,
        }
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
        if self.readonly {
            self.status = "read-only mode — mutations disabled".into();
            return;
        }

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
        if self.readonly {
            self.status = "read-only mode — mutations disabled".into();
            return;
        }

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
        if self.readonly {
            self.status = "read-only mode — mutations disabled".into();
            return;
        }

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
        if self.readonly {
            self.status = "read-only mode — mutations disabled".into();
            return Action::Nothing;
        }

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
            let is_secret_destroy = matches!(
                &mutation,
                AnyMutation::Secret(plan)
                    if plan.operations.iter().any(|op| matches!(
                        op,
                        kctl_resources::secrets::SecretMutation::DestroyVersion { .. }
                    ))
            );
            let is_storage_delete = matches!(
                &mutation,
                AnyMutation::Storage {
                    payload: StorageApplyPayload::Gcs { plan, .. },
                    ..
                } if plan.mutations.iter().any(|op| matches!(
                    op,
                    kctl_resources::storage::StorageMutation::DeleteObject { .. }
                ))
            ) || matches!(
                &mutation,
                AnyMutation::Storage {
                    payload: StorageApplyPayload::S3 { plan },
                    ..
                } if plan.mutations.iter().any(|op| matches!(
                    op,
                    kctl_aws::services::s3::S3Mutation::DeleteObject { .. }
                ))
            );
            self.status = if is_secret_destroy {
                "permanent destruction — type apply to confirm".into()
            } else if is_storage_delete {
                "permanent deletion — type apply to confirm".into()
            } else {
                "multi-project pro mutation — type apply to confirm".into()
            };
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

    /// Open the Xray inventory tree for the current view (x key): project -> type -> resource.
    pub fn open_xray(&mut self) -> Action {
        let nodes = build_xray(&self.rows);
        let title = format!(
            "Xray — {} ({} resources)",
            self.scope_label,
            self.rows.len()
        );
        self.modal = Modal::Xray(Box::new(XrayState {
            title,
            nodes,
            scroll: 0,
        }));
        Action::Nothing
    }

    /// Build live redacted agent context from the current TUI scope, view, and row.
    pub fn agent_context(&self) -> kctl_ai::AgentContext {
        let scope_label = if !self.scope_label.is_empty() {
            self.scope_label.clone()
        } else {
            self.spec.as_ref().map(|s| s.label()).unwrap_or_default()
        };
        let default_project = self
            .current_row()
            .map(|r| r.project().to_string())
            .or_else(|| {
                self.tree
                    .as_ref()
                    .and_then(|t| (t.projects.len() == 1).then(|| t.projects[0].project_id.clone()))
            })
            .or_else(|| {
                self.spec
                    .as_ref()
                    .and_then(|s| (s.projects.len() == 1).then(|| s.projects[0].clone()))
            });
        let selected_resource = self.current_row().map(|row| match row {
            Row::Run(r) => kctl_ai::SelectedResourceContext {
                kind: format!("cloudrun/{:?}", r.kind),
                name: r.name.clone(),
                project: r.project.clone(),
                location: r.location.clone(),
                summary: Some(format!(
                    "min={:?} max={:?} ingress={:?} egress={:?}",
                    r.min_instances, r.max_instances, r.ingress, r.vpc_egress
                )),
            },
            Row::Ma(r) => kctl_ai::SelectedResourceContext {
                kind: format!("{:?}/Instance", r.service),
                name: r.name.clone(),
                project: r.project.clone(),
                location: r.location.clone(),
                summary: Some(format!(
                    "state={:?} version={:?} pending_updates={}",
                    r.state,
                    r.current_version,
                    r.available_versions.len()
                )),
            },
            Row::Cai(a) => kctl_ai::SelectedResourceContext {
                kind: a.asset_type.clone(),
                name: a.display_name.clone(),
                project: a.project.clone(),
                location: a.location.clone(),
                summary: Some(format!("state={}", a.state)),
            },
        });
        kctl_ai::AgentContext {
            scope_label: (!scope_label.is_empty()).then_some(scope_label),
            scope_tree: self.tree.clone(),
            default_project,
            project_mode_map: self.mode_map.clone(),
            active_view: Some(self.view.label().to_string()),
            selected_resource,
        }
    }

    /// Open (or resume) the tool-calling agent modal (`:agent`).
    pub fn open_agent(&mut self) {
        let state = match self.agent_session.take() {
            Some(mut saved) => {
                saved.generation = self.generation;
                saved.running = false;
                saved.streaming.clear();
                saved
            }
            None => AgentState::new(self.generation),
        };
        self.modal = Modal::Agent(Box::new(state));
    }

    /// Close the agent modal, preserving conversation history & cancelling any active turn.
    pub fn close_agent(&mut self) -> Action {
        let Modal::Agent(mut state) = std::mem::replace(&mut self.modal, Modal::None) else {
            return Action::Nothing;
        };
        let was_running = state.running;
        state.running = false;
        state.streaming.clear();
        self.agent_session = Some(*state);
        if was_running {
            Action::CancelAgent
        } else {
            Action::Nothing
        }
    }

    /// Cancel an in-flight agent turn without closing the modal (`Ctrl-C`).
    pub fn agent_cancel_turn(&mut self) -> Action {
        if let Modal::Agent(state) = &mut self.modal
            && state.running
        {
            if !state.streaming.is_empty() {
                let mut partial = std::mem::take(&mut state.streaming);
                partial.push_str(" …[cancelled]");
                state.transcript.push(AgentEntry::Assistant(partial));
            }
            state.running = false;
            state.generation = state.generation.wrapping_add(1);
            return Action::CancelAgent;
        }
        Action::Nothing
    }

    /// Clear agent conversation history and staged proposals (`Ctrl-L` or `/clear`).
    pub fn agent_clear(&mut self) -> Action {
        self.agent_session = None;
        if let Modal::Agent(state) = &mut self.modal {
            let was_running = state.running;
            state.clear();
            if was_running {
                state.generation = state.generation.wrapping_add(1);
                return Action::CancelAgent;
            }
        }
        Action::Nothing
    }

    /// Cycle through staged proposals when multiple dry-run plans exist (`Tab`).
    pub fn agent_cycle_proposal(&mut self) {
        if let Modal::Agent(state) = &mut self.modal
            && !state.proposals.is_empty()
        {
            state.selected_proposal = (state.selected_proposal + 1) % state.proposals.len();
        }
    }

    /// Hand off the selected staged proposal to the interactive `Modal::Diff` (`Ctrl-P` or `/review`).
    pub fn agent_review_proposal(&mut self) -> Action {
        if self.readonly {
            self.status = "read-only mode — mutations disabled".into();
            return Action::Nothing;
        }
        let proposal = match &self.modal {
            Modal::Agent(state) => {
                if state.running {
                    self.status = "wait for agent turn to finish (or Ctrl-C to cancel)".into();
                    return Action::Nothing;
                }
                if state.proposals.is_empty() {
                    self.status = "no staged dry-run proposal to review".into();
                    return Action::Nothing;
                }
                let idx = state
                    .selected_proposal
                    .min(state.proposals.len().saturating_sub(1));
                state.proposals[idx].clone()
            }
            _ => return Action::Nothing,
        };
        if let Modal::Agent(mut state) = std::mem::replace(&mut self.modal, Modal::None) {
            state.running = false;
            state.streaming.clear();
            self.agent_session = Some(*state);
        }
        match proposal.payload {
            kctl_ai::StagedPayload::CloudRun { mutation, targets } => {
                self.open_diff_with(
                    proposal.plan,
                    AnyMutation::Run(mutation),
                    AnyTargets::Run(targets),
                );
            }
            kctl_ai::StagedPayload::Maintenance {
                mutation, targets, ..
            } => {
                self.open_diff_with(
                    proposal.plan,
                    AnyMutation::Ma(mutation),
                    AnyTargets::Ma(targets),
                );
            }
        }
        Action::Nothing
    }

    /// Submit the typed question to the agent (Enter in the agent modal).
    pub fn agent_submit(&mut self) -> Action {
        let cmd_or_question = match &mut self.modal {
            Modal::Agent(state) => {
                let q = state.input.value().trim().to_string();
                if state.running || q.is_empty() {
                    return Action::Nothing;
                }
                state.input.reset();
                q
            }
            _ => return Action::Nothing,
        };

        match cmd_or_question.as_str() {
            "/clear" => return self.agent_clear(),
            "/review" | "/diff" => return self.agent_review_proposal(),
            _ => {}
        }

        let context = self.agent_context();
        let sys_prompt = kctl_ai::build_system_prompt(&context);

        if let Modal::Agent(state) = &mut self.modal {
            let mut messages = if state.history.is_empty() {
                vec![kctl_ai::Message::system(sys_prompt)]
            } else {
                let mut m = state.history.clone();
                if m.first().map(|x| x.role) == Some(kctl_ai::Role::System) {
                    m[0] = kctl_ai::Message::system(sys_prompt);
                } else {
                    m.insert(0, kctl_ai::Message::system(sys_prompt));
                }
                trim_agent_history(&mut m, 60);
                m
            };
            messages.push(kctl_ai::Message::user(cmd_or_question.clone()));
            state
                .transcript
                .push(AgentEntry::User(cmd_or_question.clone()));
            state.streaming.clear();
            state.follow = true;
            state.running = true;
            return Action::RunAgent {
                question: cmd_or_question,
                messages,
                context: Box::new(context),
                generation: state.generation,
            };
        }
        Action::Nothing
    }

    /// Scroll the agent transcript (scrolling up disables auto-follow; reaching bottom re-enables).
    pub fn agent_scroll(&mut self, delta: i32) {
        if let Modal::Agent(state) = &mut self.modal {
            let line_est: usize = state
                .transcript
                .iter()
                .map(|e| match e {
                    AgentEntry::Assistant(t) => t.lines().count().max(1) + 1,
                    _ => 2,
                })
                .sum::<usize>()
                + state.streaming.lines().count();
            let max = (line_est as u16).saturating_sub(1);
            if delta < 0 {
                if state.follow {
                    state.scroll = max;
                }
                state.follow = false;
            }
            let next = (state.scroll as i32 + delta).clamp(0, max as i32) as u16;
            state.scroll = next;
            if delta > 0 && next >= max {
                state.follow = true;
            }
        }
    }

    /// Open the per-resource explain modal (X key): facts now, logs+alerts enrich async.
    pub fn open_explain(&mut self) -> Action {
        let (facts, target) = match self.current_row() {
            Some(Row::Run(r)) => (explain::facts_from_run(r), Some(target_from_run(r))),
            Some(Row::Ma(r)) => (explain::facts_from_ma(r), Some(target_from_ma(r))),
            Some(Row::Cai(a)) => (explain::facts_from_cai(a), None),
            None => return Action::Nothing,
        };
        let findings = explain::explain(&facts, &[], &[], None);
        let generation = self.generation;
        self.modal = Modal::Explain(Box::new(ExplainState::new(
            facts.clone(),
            target.clone(),
            findings,
            generation,
        )));
        match target {
            Some(t) => Action::OpenExplain {
                facts: Box::new(facts),
                target: t,
            },
            None => Action::Nothing,
        }
    }

    pub fn explain_scroll(&mut self, delta: i32) {
        if let Modal::Explain(s) = &mut self.modal {
            let max = (s.findings.len() as u16)
                .saturating_mul(6)
                .saturating_sub(1);
            s.scroll = (s.scroll as i32 + delta).clamp(0, max as i32) as u16;
        }
    }

    pub fn explain_refresh(&mut self) -> Action {
        if let Modal::Explain(s) = &mut self.modal
            && s.target.is_some()
        {
            s.loading = true;
            return Action::RefreshExplain;
        }
        Action::Nothing
    }

    /// Request AI narration of the current explain findings (A key).
    pub fn explain_ai(&mut self) -> Action {
        if let Modal::Explain(s) = &mut self.modal {
            if !self.ai.enabled {
                s.ai = Some(AiNarration {
                    text: String::new(),
                    loading: false,
                    error: Some("AI disabled — set [defaults.ai] enabled = true".into()),
                });
                return Action::Nothing;
            }
            if s.ai.as_ref().is_some_and(|a| a.loading) {
                return Action::Nothing;
            }
            s.ai = Some(AiNarration {
                text: String::new(),
                loading: true,
                error: None,
            });
            return Action::AiExplain {
                facts: Box::new(s.facts.clone()),
                findings: s.findings.clone(),
                generation: s.generation,
            };
        }
        Action::Nothing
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

    /// Pause/resume monitor auto-refresh (p). Resuming refreshes immediately.
    pub fn monitor_toggle_pause(&mut self) {
        if let Modal::Monitor(s) = &mut self.modal {
            s.paused = !s.paused;
            if !s.paused {
                s.next_refresh = Instant::now();
            }
        }
    }

    /// Cycle monitor auto-refresh rate 5/15/30/60s (R).
    pub fn monitor_cycle_refresh(&mut self) {
        if let Modal::Monitor(s) = &mut self.modal {
            s.refresh_secs = match s.refresh_secs {
                5 => 15,
                15 => 30,
                30 => 60,
                _ => 5,
            };
            s.next_refresh = Instant::now() + Duration::from_secs(s.refresh_secs);
        }
    }

    /// Pause/resume investigation auto-refresh (p).
    pub fn investigate_toggle_pause(&mut self) {
        if let Modal::Investigate(s) = &mut self.modal {
            s.paused = !s.paused;
            if !s.paused {
                s.next_refresh = Instant::now();
            }
        }
    }

    /// Cycle investigation auto-refresh rate 5/15/30/60s (R).
    pub fn investigate_cycle_refresh(&mut self) {
        if let Modal::Investigate(s) = &mut self.modal {
            s.refresh_secs = match s.refresh_secs {
                5 => 15,
                15 => 30,
                30 => 60,
                _ => 5,
            };
            s.next_refresh = Instant::now() + Duration::from_secs(s.refresh_secs);
        }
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

    /// Open the Pulse health dashboard for the current investigation (`P` key).
    pub fn investigate_pulse(&mut self) {
        if let Modal::Investigate(s) = &mut self.modal
            && let Some(d) = &s.data
        {
            s.drill = Some(InvestigateDrill::Pulse(kctl_resources::pulse::pulse(d)));
            s.drill_scroll = 0;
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

    /// Recompute command-palette suggestions from the current input.
    pub fn refresh_suggestions(&mut self) {
        self.suggestions = command_suggestions(self.input.value());
        if let Some(rest) = self.input.value().trim_start().strip_prefix("go ") {
            let prefix = rest.trim_start();
            let mut seen = HashSet::new();
            let mut out = Vec::new();
            for (name, _) in self.bookmarks.iter().filter(|(n, _)| n.starts_with(prefix)) {
                if seen.insert(format!("go {name}")) {
                    out.push(Suggestion {
                        text: format!("go {name}"),
                        hint: "saved scope",
                    });
                }
            }
            for s in self.recent.iter().filter(|s| s.starts_with(prefix)) {
                if seen.insert(format!("go {s}")) {
                    out.push(Suggestion {
                        text: format!("go {s}"),
                        hint: "recent scope",
                    });
                }
            }
            self.suggestions = out;
        }
        self.suggestion_sel = 0;
    }

    /// Accept the highlighted suggestion, replacing the input and re-completing.
    pub fn accept_suggestion(&mut self) {
        if let Some(s) = self.suggestions.get(self.suggestion_sel) {
            let text = s.text.clone();
            self.input = Input::new(text);
            self.refresh_suggestions();
        }
    }

    /// Cycle the table sort column/direction (S key); wraps back to none.
    pub fn cycle_sort(&mut self) {
        let seq = sort_sequence(self.view == ViewKind::Run);
        self.sort = match self.sort {
            None => seq.first().copied(),
            Some(cur) => match seq.iter().position(|&s| s == cur) {
                Some(i) if i + 1 < seq.len() => Some(seq[i + 1]),
                _ => None,
            },
        };
        self.apply_sort();
        self.table_state.select(if self.filtered.is_empty() {
            None
        } else {
            Some(0)
        });
        self.status = match self.sort {
            Some((k, d)) => format!("sort: {} {}", k.label(), if d { "desc" } else { "asc" }),
            None => "sort: none".into(),
        };
    }

    /// Clear the raw JSON inspector and its formatted-text cache.
    pub fn close_inspector(&mut self) {
        self.inspector = None;
        self.inspector_cache = None;
    }

    /// Reorder the filtered indices by the active sort (stable).
    pub fn apply_sort(&mut self) {
        let Some((key, desc)) = self.sort else { return };
        let rows = &self.rows;
        match key {
            SortKey::Name | SortKey::Project | SortKey::Location => {
                // Borrow &str keys into a cache-friendly contiguous slice once (O(N), zero String allocs)
                // to avoid O(N log N) random cache misses into the large Vec<Row>.
                let mut keyed: Vec<(&str, usize)> = self
                    .filtered
                    .iter()
                    .map(|&i| {
                        let s = match key {
                            SortKey::Name => rows[i].name(),
                            SortKey::Project => rows[i].project(),
                            SortKey::Location => rows[i].location(),
                            _ => unreachable!(),
                        };
                        (s, i)
                    })
                    .collect();
                keyed.sort_by(|(a, _), (b, _)| {
                    let ord = cmp_case_insensitive(a, b);
                    if desc { ord.reverse() } else { ord }
                });
                self.filtered.clear();
                self.filtered.extend(keyed.into_iter().map(|(_, i)| i));
            }
            SortKey::State => {
                let mut keyed: Vec<(String, usize)> = self
                    .filtered
                    .iter()
                    .map(|&i| (rows[i].state().to_lowercase(), i))
                    .collect();
                keyed.sort_by(|(a, _), (b, _)| {
                    let ord = a.cmp(b);
                    if desc { ord.reverse() } else { ord }
                });
                self.filtered.clear();
                self.filtered.extend(keyed.into_iter().map(|(_, i)| i));
            }
            SortKey::Min | SortKey::Max => {
                let mut keyed: Vec<(i64, usize)> = self
                    .filtered
                    .iter()
                    .map(|&i| {
                        let n = match key {
                            SortKey::Min => rows[i]
                                .run()
                                .and_then(|r| r.min_instances)
                                .unwrap_or(i64::MAX),
                            SortKey::Max => rows[i]
                                .run()
                                .and_then(|r| r.max_instances)
                                .unwrap_or(i64::MAX),
                            _ => unreachable!(),
                        };
                        (n, i)
                    })
                    .collect();
                keyed.sort_by(|(a, _), (b, _)| {
                    let ord = a.cmp(b);
                    if desc { ord.reverse() } else { ord }
                });
                self.filtered.clear();
                self.filtered.extend(keyed.into_iter().map(|(_, i)| i));
            }
        }
    }

    /// Columns for the current view: user :layout order, or the view default.
    pub fn active_columns(&self) -> Vec<Column> {
        let catalog = all_columns(self.view);
        let mut cols: Vec<Column> =
            if let Some((_, keys)) = self.layouts.iter().find(|(v, _)| *v == self.view) {
                keys.iter()
                    .filter_map(|k| catalog.iter().find(|c| c.key == k).copied())
                    .collect()
            } else {
                default_columns(self.view)
            };
        // Mouse-dragged widths pin the column (session-only).
        for c in &mut cols {
            if let Some(&w) = self.col_overrides.get(c.key) {
                c.width = Width::Fixed(w);
            }
        }
        cols
    }

    /// Restore cached rows for `view` (if present) for instant 0ms tab switching.
    /// Returns `true` if restored from cache, `false` if a live load is needed.
    pub fn restore_cached_view(&mut self, view: ViewKind) -> bool {
        let Some(cached) = self.view_cache.get(&view).cloned() else {
            return false;
        };
        self.view = view;
        self.col_scroll = 0;
        self.rows = cached.rows;
        self.haystacks = cached.haystacks;
        self.filter_base = String::new();
        self.loading = false;
        self.selected.clear();
        self.detail = None;
        self.close_inspector();
        self.recompute_filtered();
        let age = cached.loaded_at.elapsed().as_secs();
        self.status = format!(
            "{} resources (cached {age}s ago · R to refresh)",
            self.filtered.len()
        );
        true
    }

    /// Whether the user has customized the column layout for the current view.
    pub fn has_custom_layout(&self) -> bool {
        self.layouts.iter().any(|(v, _)| *v == self.view)
    }

    /// Store a user column layout for the current view.
    pub fn set_layout(&mut self, keys: Vec<String>) {
        self.col_scroll = 0;
        if let Some(entry) = self.layouts.iter_mut().find(|(v, _)| *v == self.view) {
            entry.1 = keys;
        } else {
            self.layouts.push((self.view, keys));
        }
    }

    /// Serialize per-view layouts for config persistence (view key -> column keys).
    pub fn layouts_to_config(&self) -> std::collections::BTreeMap<String, Vec<String>> {
        self.layouts
            .iter()
            .map(|(v, keys)| (v.key().to_string(), keys.clone()))
            .collect()
    }

    /// Load persisted layouts, keeping only known views and valid column keys.
    pub fn load_layouts(&mut self, map: &std::collections::BTreeMap<String, Vec<String>>) {
        for (k, keys) in map {
            let Ok(view) = ViewKind::parse(k) else {
                continue;
            };
            let catalog = all_columns(view);
            let valid: Vec<String> = keys
                .iter()
                .filter(|key| catalog.iter().any(|c| c.key == key.as_str()))
                .cloned()
                .collect();
            if valid.is_empty() {
                continue;
            }
            if let Some(entry) = self.layouts.iter_mut().find(|(v, _)| *v == view) {
                entry.1 = valid;
            } else {
                self.layouts.push((view, valid));
            }
        }
    }

    /// Load persisted bookmarks (name -> scope string).
    pub fn load_bookmarks(&mut self, map: &std::collections::BTreeMap<String, String>) {
        self.bookmarks = map.clone();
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
            Command::Columns => {
                self.open_column_picker();
                Action::Nothing
            }
            Command::Layout(raw) => {
                if raw.trim() == "reset-cols" {
                    self.col_overrides.clear();
                    self.status = "column widths reset".into();
                    return Action::Nothing;
                }
                match parse_layout(&raw, self.view) {
                    Ok(keys) => {
                        let n = keys.len();
                        self.set_layout(keys);
                        self.status = format!("layout: {n} columns — :layout default to reset");
                    }
                    Err(e) => self.status = e,
                }
                Action::SaveLayouts(self.layouts_to_config())
            }
            Command::Bookmark(name) => {
                let name = name.trim().to_string();
                if name.is_empty() {
                    self.status = "usage: :bookmark <name> (saves the current scope)".into();
                    return Action::Nothing;
                }
                match &self.spec {
                    Some(spec) => {
                        let s = scope_string(spec);
                        self.bookmarks.insert(name.clone(), s.clone());
                        self.status = format!("bookmark '{name}' -> {s}");
                        Action::SaveBookmarks(self.bookmarks.clone())
                    }
                    None => {
                        self.status = "set a scope first: :scope org/<id>".into();
                        Action::Nothing
                    }
                }
            }
            Command::StorageProvider(provider) => {
                self.storage.provider_filter = provider;
                self.storage.error = None;
                self.storage.clamp_selections(&self.filter_text);
                Action::SwitchView(ViewKind::Storage)
            }
            Command::Agent => {
                self.open_agent();
                Action::Nothing
            }
            Command::ScopePicker => self.open_scope_picker(),
            Command::Cloud(provider) => {
                self.status = self.cloud.switch_cloud(provider);
                Action::Nothing
            }
            Command::Go(name) => {
                let name = name.trim();
                let target = self
                    .bookmarks
                    .get(name)
                    .cloned()
                    .unwrap_or_else(|| name.to_string());
                match parse_command(&format!("scope {target}")) {
                    Ok(Command::Scope(spec)) => Action::Reload(spec),
                    _ => {
                        self.status = format!("no bookmark or scope '{name}'");
                        Action::Nothing
                    }
                }
            }
        }
    }

    /// Open the interactive column selector modal for the active view.
    pub fn open_column_picker(&mut self) {
        let active: HashSet<String> = self
            .active_columns()
            .into_iter()
            .map(|c| c.key.to_string())
            .collect();
        let items = all_columns(self.view)
            .into_iter()
            .map(|c| {
                let on = active.contains(c.key);
                (c.key.to_string(), c.title.to_string(), on, c.default_on)
            })
            .collect();
        self.modal = Modal::ColumnPicker(ColumnPickerState {
            view: self.view,
            items,
            cursor: 0,
        });
    }

    /// Apply and persist the column picker selection.
    pub fn apply_column_picker(&mut self) -> Action {
        let Modal::ColumnPicker(ref state) = self.modal else {
            return Action::Nothing;
        };
        let keys = state.selected_keys();
        if keys.is_empty() {
            self.status = "select at least one column".into();
            return Action::Nothing;
        }
        let n = keys.len();
        self.set_layout(keys);
        self.modal = Modal::None;
        self.status = format!("columns: {n} visible (saved) — C to customize");
        Action::SaveLayouts(self.layouts_to_config())
    }

    /// Service launcher entries for the lazy welcome landing page (zero API calls).
    pub fn welcome_items(&self) -> Vec<WelcomeItem> {
        vec![
            WelcomeItem {
                shortcut: '1',
                name: "Cloud Run",
                summary: "services & jobs, scaling, NAT, revisions",
                action: WelcomeAction::Service(ViewKind::Run),
            },
            WelcomeItem {
                shortcut: '2',
                name: "Cloud SQL",
                summary: "instances, versions, maintenance windows",
                action: WelcomeAction::Service(ViewKind::Sql),
            },
            WelcomeItem {
                shortcut: '3',
                name: "Memorystore Redis",
                summary: "instances, tiers, maintenance windows",
                action: WelcomeAction::Service(ViewKind::Redis),
            },
            WelcomeItem {
                shortcut: '4',
                name: "AlloyDB",
                summary: "clusters, versions, maintenance windows",
                action: WelcomeAction::Service(ViewKind::AlloyDb),
            },
            WelcomeItem {
                shortcut: '5',
                name: "Cloud Asset (CAI)",
                summary: "cross-project resource inventory search",
                action: WelcomeAction::Service(ViewKind::Cai),
            },
            WelcomeItem {
                shortcut: '6',
                name: "IAM",
                summary: "principals, bindings, custom roles, access dossier",
                action: WelcomeAction::Service(ViewKind::Iam),
            },
            WelcomeItem {
                shortcut: '7',
                name: "Secrets",
                summary: "Secret Manager inventory, versions, hygiene audit",
                action: WelcomeAction::Service(ViewKind::Secrets),
            },
            WelcomeItem {
                shortcut: '8',
                name: "Storage",
                summary: "GCS & S3 buckets, paginated objects, preview & posture",
                action: WelcomeAction::Service(ViewKind::Storage),
            },
        ]
    }

    /// Move the welcome-menu selection (clamped to the item count).
    pub fn welcome_nav(&mut self, delta: i32) {
        let n = self.welcome_items().len();
        if n == 0 {
            return;
        }
        let next = self.welcome_sel as i64 + i64::from(delta);
        self.welcome_sel = next.clamp(0, n as i64 - 1) as usize;
    }

    /// Activate the highlighted service on the welcome page.
    pub fn welcome_activate(&mut self) -> Action {
        let items = self.welcome_items();
        let Some(item) = items.get(self.welcome_sel) else {
            return Action::Nothing;
        };
        match item.action {
            WelcomeAction::Service(view) => {
                self.welcome = false;
                Action::SwitchView(view)
            }
        }
    }

    pub fn open_scope_picker(&mut self) -> Action {
        self.modal = Modal::ScopePicker(Box::new(ScopePickerState {
            generation: self.generation,
            loading: true,
            ..Default::default()
        }));
        Action::LoadAccessibleScopes
    }

    /// Fresh session scope cache for the given spec, if any (TTL-bounded).
    pub fn fresh_scope_cache(&self, spec: &ScopeSpec) -> Option<ScopeTree> {
        const TTL: std::time::Duration = std::time::Duration::from_secs(600);
        match &self.scope_cache {
            Some((s, at, t)) if s == spec && at.elapsed() < TTL => Some(t.clone()),
            _ => None,
        }
    }

    /// Open the principal access dossier overlay for `member`.
    pub fn open_iam_dossier(&mut self, member: String) -> Action {
        let generation = self.generation;
        self.modal = Modal::IamDossier(Box::new(IamDossierState::new(
            generation,
            member.clone(),
            self.spec.clone(),
        )));
        Action::IamDossier { member, generation }
    }

    /// Open a guided IAM mutation form (blocked in read-only mode).
    pub fn open_iam_form(&mut self, kind: IamFormKind) {
        if self.readonly {
            self.status = "read-only mode — mutation disabled".into();
            return;
        }
        self.modal = Modal::IamForm(Box::new(IamFormState::new(kind)));
    }

    /// Validate the active IAM form and return the plan action to dispatch.
    pub fn submit_iam_form(&mut self, kind: IamFormKind, values: &[String]) -> Action {
        if self.readonly {
            self.status = "read-only mode — mutation disabled".into();
            return Action::Nothing;
        }
        let generation = self.generation;
        let built: Result<Result<IamPolicyMutation, IamRoleMutation>, String> = match kind {
            IamFormKind::Grant | IamFormKind::Revoke | IamFormKind::SyncRoles => {
                build_policy_mutation(kind, values).map(Ok)
            }
            IamFormKind::UpdateRole | IamFormKind::CreateRole | IamFormKind::DeleteRole => {
                build_role_mutation(kind, values).map(Err)
            }
        };
        match built {
            Ok(Ok(mutation)) => {
                let targets = self
                    .iam
                    .concrete_targets(self.spec.as_ref(), self.tree.as_ref());
                if targets.is_empty() {
                    self.status = "no IAM targets selected".into();
                    self.push_log("[error] iam: no targets selected".into());
                    return Action::Nothing;
                }
                self.modal = Modal::None;
                self.status = format!(
                    "planning {} across {} target(s)…",
                    kind.title(),
                    targets.len()
                );
                Action::IamPlanPolicy {
                    targets,
                    mutation,
                    generation,
                }
            }
            Ok(Err(mutation)) => {
                self.modal = Modal::None;
                self.status = format!("planning {}…", kind.title());
                Action::IamPlanRole {
                    mutation,
                    generation,
                }
            }
            Err(e) => {
                self.status = format!("form error: {e}");
                self.push_log(format!("[error] iam form: {e}"));
                Action::Nothing
            }
        }
    }

    /// Open the IAM dry-run diff modal for a planned mutation.
    pub fn open_iam_diff(&mut self, plan: IamPlanKind) {
        let need_typed_confirm = plan.need_typed_confirm();
        self.modal = Modal::IamDiff(IamDiffState {
            plan,
            need_typed_confirm,
            confirm: Input::default(),
        });
        self.status = "review dry-run diff — confirm to apply, Esc cancels".into();
    }

    /// Confirm the IAM diff modal: returns the apply action when allowed.
    pub fn confirm_iam_diff(&mut self) -> Action {
        if self.readonly {
            self.status = "read-only mode — mutation disabled".into();
            return Action::Nothing;
        }
        let Modal::IamDiff(state) = &self.modal else {
            return Action::Nothing;
        };
        if state.need_typed_confirm && !state.confirm.value().trim().eq_ignore_ascii_case("apply") {
            self.status = "type APPLY to confirm this broad mutation".into();
            return Action::Nothing;
        }
        if state.plan.will_change_count() == 0 {
            self.modal = Modal::None;
            self.status = "nothing to change".into();
            self.push_log("[iam] no changes planned".into());
            return Action::Nothing;
        }
        let title = state.plan.title();
        let plan = state.plan.clone();
        let generation = self.generation;
        self.modal = Modal::None;
        self.drawer_open = true;
        self.status = format!("applying {title}…");
        Action::IamApply {
            title,
            plan,
            generation,
        }
    }

    /// Cancel an open IAM modal without applying.
    pub fn cancel_iam_modal(&mut self) {
        if matches!(
            self.modal,
            Modal::IamForm(_) | Modal::IamDiff(_) | Modal::IamDossier(_) | Modal::IamResult(_)
        ) {
            self.modal = Modal::None;
            self.status = "cancelled".into();
        }
    }

    pub fn push_log(&mut self, msg: String) {
        if self.log.len() >= LOG_CAP {
            self.log.pop_front();
        }
        self.log.push_back(msg);
    }
}

/// Flatten the accessible hierarchy into ScopePicker entries: folders with
/// their projects interleaved (indented) in tree order, so projects are
/// visible next to their parent folder instead of buried below every folder.
fn collect_picker_scopes(
    nodes: &[HierarchyNode],
    depth: usize,
    out: &mut Vec<ScopePickerEntry>,
    seen: &mut std::collections::HashSet<String>,
) {
    for n in nodes {
        let indent = "  ".repeat(depth);
        match n.kind {
            NodeKind::Folder => {
                out.push(ScopePickerEntry {
                    kind: ScopePickerKind::Folder,
                    id: n.id.clone(),
                    label: format!("{indent}folder/{}", n.id),
                    detail: n.display_name.clone(),
                });
                collect_picker_scopes(&n.children, depth + 1, out, seen);
            }
            NodeKind::Project => {
                seen.insert(n.id.clone());
                out.push(ScopePickerEntry {
                    kind: ScopePickerKind::Project,
                    id: n.id.clone(),
                    label: format!("{indent}proj/{}", n.id),
                    detail: n.display_name.clone(),
                });
            }
            NodeKind::Org => collect_picker_scopes(&n.children, depth, out, seen),
        }
    }
}

/// Canonical scope string for a spec (reverse of parse_scope_arg), for bookmarks.
fn scope_string(spec: &ScopeSpec) -> String {
    if spec.accessible {
        "auto".into()
    } else if let Some(org) = &spec.org {
        format!("org/{org}")
    } else if !spec.folders.is_empty() {
        format!("folder/{}", spec.folders.join(","))
    } else {
        format!("proj/{}", spec.projects.join(","))
    }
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

    #[test]
    fn layout_config_roundtrip_and_validation() {
        let mut app = App::new("p".into(), "q".into(), default_mode_map(), ViewKind::Run);
        app.set_layout(vec!["name".into(), "min".into(), "status".into()]);
        let map = app.layouts_to_config();
        assert_eq!(map.get("run").unwrap(), &vec!["name", "min", "status"]);
        let mut app2 = App::new("p".into(), "q".into(), default_mode_map(), ViewKind::Run);
        app2.load_layouts(&map);
        let keys: Vec<&str> = app2.active_columns().iter().map(|c| c.key).collect();
        assert_eq!(keys, vec!["name", "min", "status"]);
        // Unknown view + invalid keys are ignored; prior valid layout preserved.
        let mut bad = std::collections::BTreeMap::new();
        bad.insert("nope".to_string(), vec!["name".to_string()]);
        bad.insert("run".to_string(), vec!["bogus".to_string()]);
        app2.load_layouts(&bad);
        let keys: Vec<&str> = app2.active_columns().iter().map(|c| c.key).collect();
        assert_eq!(keys, vec!["name", "min", "status"]);
    }

    #[test]
    fn bookmark_save_go_and_suggestions() {
        let mut app = loaded_app();
        let action = app.execute_command(Command::Bookmark("prod".into()));
        assert!(matches!(action, Action::SaveBookmarks(_)));
        assert_eq!(app.bookmarks.get("prod").unwrap(), "org/1");
        assert!(matches!(
            app.execute_command(Command::Go("prod".into())),
            Action::Reload(_)
        ));
        assert!(matches!(
            app.execute_command(Command::Go("missing".into())),
            Action::Nothing
        ));
        app.input = Input::new("go pr".into());
        app.refresh_suggestions();
        assert!(app.suggestions.iter().any(|s| s.text == "go prod"));
    }

    #[test]
    fn frecency_recent_scopes_and_go() {
        let mut app = App::new("p".into(), "q".into(), default_mode_map(), ViewKind::Run);
        app.set_scope(ScopeSpec {
            org: Some("1".into()),
            ..Default::default()
        });
        app.set_scope(ScopeSpec {
            projects: vec!["proj-a".into()],
            ..Default::default()
        });
        assert_eq!(app.recent.front().unwrap(), "proj/proj-a");
        assert!(app.recent.contains(&"org/1".to_string()));
        assert!(matches!(
            app.execute_command(Command::Go("org/1".into())),
            Action::Reload(_)
        ));
        app.input = Input::new("go org".into());
        app.refresh_suggestions();
        assert!(
            app.suggestions
                .iter()
                .any(|s| s.text == "go org/1" && s.hint == "recent scope")
        );
    }

    #[test]
    fn picker_entries_interleave_projects_under_folders() {
        let tree = fixture_tree();
        let mut entries = Vec::new();
        let mut seen = std::collections::HashSet::new();
        collect_picker_scopes(&tree.roots, 0, &mut entries, &mut seen);
        let labels: Vec<&str> = entries.iter().map(|e| e.label.as_str()).collect();
        assert_eq!(labels, vec!["folder/100", "  proj/app-pro"]);
        assert!(seen.contains("app-pro"));
        assert!(matches!(entries[1].kind, ScopePickerKind::Project));
    }

    #[test]
    fn scope_tree_updated_remaps_numeric_projects() {
        let mut app = App::new("p".into(), "q".into(), default_mode_map(), ViewKind::Cai);
        app.generation = 1;
        app.spec = Some(ScopeSpec {
            org: Some("1".into()),
            ..Default::default()
        });
        app.rows = Arc::new(vec![Row::Cai(kctl_resources::cai::CaiAsset {
            asset_type: "run.googleapis.com/Service".into(),
            project: "1234".into(),
            location: "asia-southeast1".into(),
            name: "api".into(),
            display_name: "api".into(),
            full_name: "//run.googleapis.com/projects/1234/locations/asia-southeast1/services/api"
                .into(),
            state: "READY".into(),
            labels: BTreeMap::new(),
            raw: json!({}),
        })]);
        app.haystacks = Arc::new(app.rows.iter().map(|r| r.haystack()).collect());
        app.apply(AppEvent::ScopeTreeUpdated {
            generation: 1,
            tree: fixture_tree(),
        });
        assert_eq!(app.rows[0].project(), "app-pro");
        assert!(app.rows[0].full_name().contains("projects/app-pro/"));
        assert!(app.scope_cache.is_some());
        assert!(app.fresh_scope_cache(app.spec.as_ref().unwrap()).is_some());
        // Stale generations never touch state.
        app.apply(AppEvent::ScopeTreeUpdated {
            generation: 99,
            tree: fixture_tree(),
        });
        assert_eq!(app.rows[0].project(), "app-pro");
    }

    #[test]
    fn xray_tree_groups_by_project_and_type() {
        let rows = cai_rows();
        let nodes = build_xray(&rows);
        let projects: Vec<&str> = nodes
            .iter()
            .filter(|n| n.kind == XrayKind::Project)
            .map(|n| n.text.as_str())
            .collect();
        assert_eq!(projects.len(), 2);
        assert!(projects[0].starts_with("app-pro (2)"));
        assert!(projects[1].starts_with("dev-alpha (1)"));
        assert_eq!(nodes.iter().filter(|n| n.kind == XrayKind::Type).count(), 3);
        let res: Vec<&XrayNode> = nodes
            .iter()
            .filter(|n| n.kind == XrayKind::Resource)
            .collect();
        assert_eq!(res.len(), 3);
        assert!(res.iter().all(|n| n.depth == 2));
        assert!(res.iter().any(|n| n.text.starts_with("api")));
    }

    #[test]
    fn xray_modal_opens() {
        let mut app = loaded_app();
        app.open_xray();
        assert!(matches!(&app.modal, Modal::Xray(s) if !s.nodes.is_empty()));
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
        assert_eq!(parse_command("scope").unwrap(), Command::ScopePicker);
        assert_eq!(parse_command("scopes").unwrap(), Command::ScopePicker);
        assert_eq!(
            parse_command("scope auto").unwrap(),
            Command::Scope(ScopeSpec::accessible())
        );
        assert_eq!(
            parse_command("scope accessible").unwrap(),
            Command::Scope(ScopeSpec::accessible())
        );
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

    #[test]
    fn gcs_browser_open_load_and_download() {
        let mut app = App::new(
            "acme".into(),
            "ops".into(),
            default_mode_map(),
            ViewKind::Cai,
        );
        app.set_scope(ScopeSpec {
            projects: vec!["p".into()],
            ..Default::default()
        });
        assert!(matches!(
            app.execute_command(Command::StorageProvider(StorageProviderFilter::Gcp)),
            Action::SwitchView(ViewKind::Storage)
        ));
        assert_eq!(app.storage.provider_filter, StorageProviderFilter::Gcp);
        let g = app.generation;
        let bucket = UnifiedBucket::from_storage_bucket(kctl_cloud::storage::StorageBucket {
            provider: kctl_cloud::CloudProvider::Gcp,
            name: "b1".into(),
            account: "p".into(),
            location: "US".into(),
            storage_class: "STANDARD".into(),
            created_at: String::new(),
            labels: BTreeMap::new(),
            posture: kctl_cloud::storage::BucketPosture::default(),
        });
        app.apply(AppEvent::StorageBucketsLoaded {
            generation: g,
            buckets: vec![bucket.clone()],
            warnings: vec![],
            error: None,
        });
        assert_eq!(app.storage.buckets.len(), 1);
        app.storage.enter_bucket(&bucket);
        let req_id = app.storage.next_request_id();
        app.apply(AppEvent::StorageObjectsPageLoaded {
            generation: g,
            request_id: req_id,
            bucket_key: bucket.key(),
            prefix: String::new(),
            append: false,
            result: Ok(kctl_cloud::storage::ObjectListingPage {
                prefixes: vec!["logs/".into()],
                objects: vec![],
                next_page_token: None,
                truncated: false,
            }),
        });
        assert_eq!(app.storage.prefixes, vec!["logs/"]);
        app.apply(AppEvent::StorageDownloadDone {
            generation: g,
            bucket: "b1".into(),
            key: "a.txt".into(),
            dest: "/tmp/a.txt".into(),
            result: Ok(42),
        });
        assert!(app.status.contains("downloaded"));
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
    fn agent_modal_submit_and_progress_events() {
        let mut app = loaded_app();
        app.execute_command(Command::Agent);
        assert!(matches!(app.modal, Modal::Agent(_)));
        if let Modal::Agent(s) = &mut app.modal {
            s.input = Input::new("any alerts?".into());
        }
        let g = app.generation;
        assert!(matches!(
            app.agent_submit(),
            Action::RunAgent { question, generation, .. } if question == "any alerts?" && generation == g
        ));
        app.apply(AppEvent::AgentProgress {
            generation: g,
            progress: kctl_ai::AgentProgress::Assistant("checking".into()),
        });
        app.apply(AppEvent::AgentProgress {
            generation: g,
            progress: kctl_ai::AgentProgress::ToolCall {
                name: "list_alerts".into(),
                arguments: json!({"project":"p"}),
            },
        });
        app.apply(AppEvent::AgentProgress {
            generation: g,
            progress: kctl_ai::AgentProgress::ToolResult {
                name: "list_alerts".into(),
                output: "{}".into(),
                blocked: false,
            },
        });
        app.apply(AppEvent::AgentDone {
            generation: g,
            report: kctl_ai::AgentReport {
                final_text: "checking".into(),
                turns: 1,
                ..Default::default()
            },
            proposals: vec![],
        });
        match &app.modal {
            Modal::Agent(s) => {
                assert!(!s.running);
                assert_eq!(s.transcript.len(), 4);
                assert!(matches!(s.transcript[0], AgentEntry::User(_)));
                assert!(matches!(
                    s.transcript[3],
                    AgentEntry::ToolResult { blocked: false, .. }
                ));
            }
            _ => panic!("expected agent modal"),
        }
        app.apply(AppEvent::AgentError {
            generation: g + 99,
            message: "stale".into(),
        });
        assert!(matches!(&app.modal, Modal::Agent(s) if s.transcript.len() == 4));
        app.apply(AppEvent::AgentError {
            generation: g,
            message: "boom".into(),
        });
        assert!(
            matches!(&app.modal, Modal::Agent(s) if matches!(s.transcript.last(), Some(AgentEntry::Error(m)) if m == "boom"))
        );
    }

    #[test]
    fn agent_streaming_multi_turn_and_staged_proposal_diff_handoff() {
        let mut app = loaded_app();
        app.open_agent();
        let g = app.generation;

        // Turn 1: live AssistantDelta streaming -> Assistant flush + staged CloudRun proposal
        if let Modal::Agent(s) = &mut app.modal {
            s.input = Input::new("scale api to min 2".into());
        }
        let act = app.agent_submit();
        assert!(matches!(
            act,
            Action::RunAgent { ref messages, .. } if messages.len() == 2 && messages[0].role == kctl_ai::Role::System
        ));

        app.apply(AppEvent::AgentProgress {
            generation: g,
            progress: kctl_ai::AgentProgress::AssistantDelta("Staging ".into()),
        });
        app.apply(AppEvent::AgentProgress {
            generation: g,
            progress: kctl_ai::AgentProgress::AssistantDelta("scale preview.".into()),
        });
        assert!(matches!(&app.modal, Modal::Agent(s) if s.streaming == "Staging scale preview."));

        app.apply(AppEvent::AgentProgress {
            generation: g,
            progress: kctl_ai::AgentProgress::Assistant("Staging scale preview.".into()),
        });
        assert!(matches!(&app.modal, Modal::Agent(s) if s.streaming.is_empty()));

        let target = cloudrun::parse_run_service("app-alpha", &run_raw("app-alpha", "api", 0));
        let mutation = RunMutation::Scale {
            min: Some(2),
            max: None,
        };
        let plan = CloudRunAdapter::new()
            .plan_mutation(std::slice::from_ref(&target), &mutation)
            .unwrap();
        let proposal = kctl_ai::StagedProposal {
            tool: "scale_service".into(),
            summary: "scale cloudrun/api (min=2)".into(),
            plan,
            payload: kctl_ai::StagedPayload::CloudRun {
                mutation,
                targets: vec![target],
            },
        };
        app.apply(AppEvent::AgentDone {
            generation: g,
            report: kctl_ai::AgentReport {
                final_text: "Staging scale preview.".into(),
                turns: 2,
                usage: kctl_ai::Usage {
                    prompt_tokens: 100,
                    completion_tokens: 40,
                    total_tokens: 140,
                    cached_tokens: 0,
                    cache_write_tokens: 0,
                },
                messages: vec![
                    kctl_ai::Message::system("sys"),
                    kctl_ai::Message::user("scale api to min 2"),
                    kctl_ai::Message::assistant("Staging scale preview."),
                ],
                ..Default::default()
            },
            proposals: vec![proposal],
        });

        // Turn 2 preserves multi-turn history
        if let Modal::Agent(s) = &mut app.modal {
            assert_eq!(s.proposals.len(), 1);
            assert_eq!(s.usage.total_tokens, 140);
            s.input = Input::new("why min 2?".into());
        }
        let act2 = app.agent_submit();
        assert!(matches!(
            act2,
            Action::RunAgent { ref messages, .. } if messages.len() == 4
        ));
        // Cancel turn 2 cleanly
        assert!(matches!(app.agent_cancel_turn(), Action::CancelAgent));

        // Ctrl-P / agent_review_proposal transitions to Modal::Diff while saving agent_session
        app.agent_review_proposal();
        assert!(matches!(app.modal, Modal::Diff { .. }));
        assert!(app.agent_session.is_some());

        // Reopening :agent restores the multi-turn transcript and proposals
        app.open_agent();
        match &app.modal {
            Modal::Agent(s) => {
                assert_eq!(s.proposals.len(), 1);
                assert_eq!(s.history.len(), 3);
            }
            _ => panic!("expected restored agent modal"),
        }

        // /clear resets the session
        if let Modal::Agent(s) = &mut app.modal {
            s.input = Input::new("/clear".into());
        }
        app.agent_submit();
        assert!(matches!(
            &app.modal,
            Modal::Agent(s) if s.transcript.is_empty() && s.proposals.is_empty() && s.history.is_empty()
        ));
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
    fn explain_ai_disabled_sets_hint() {
        let mut app = loaded_app();
        app.open_explain();
        app.ai.enabled = false;
        assert!(matches!(app.explain_ai(), Action::Nothing));
        if let Modal::Explain(s) = &app.modal {
            let ai = s.ai.as_ref().unwrap();
            assert!(ai.error.is_some());
            assert!(!ai.loading);
        } else {
            panic!("expected explain modal");
        }
    }

    #[test]
    fn explain_ai_enabled_streams_action_and_guards_reload() {
        let mut app = loaded_app();
        app.open_explain();
        app.ai.enabled = true;
        assert!(matches!(app.explain_ai(), Action::AiExplain { .. }));
        if let Modal::Explain(s) = &app.modal {
            assert!(s.ai.as_ref().unwrap().loading);
        } else {
            panic!("expected explain modal");
        }
        assert!(matches!(app.explain_ai(), Action::Nothing));
    }

    #[test]
    fn ai_events_stream_into_narration_and_ignore_stale() {
        let mut app = loaded_app();
        app.open_explain();
        app.ai.enabled = true;
        let g = match &app.modal {
            Modal::Explain(s) => s.generation,
            _ => panic!("expected explain modal"),
        };
        app.explain_ai();
        app.apply(AppEvent::AiChunk {
            generation: g,
            text: "Hello ".into(),
        });
        app.apply(AppEvent::AiChunk {
            generation: g,
            text: "world".into(),
        });
        app.apply(AppEvent::AiDone { generation: g });
        app.apply(AppEvent::AiChunk {
            generation: g + 1,
            text: "stale".into(),
        });
        if let Modal::Explain(s) = &app.modal {
            let ai = s.ai.as_ref().unwrap();
            assert_eq!(ai.text, "Hello world");
            assert!(!ai.loading);
            assert!(ai.error.is_none());
        } else {
            panic!("expected explain modal");
        }
    }

    #[test]
    fn ai_error_event_sets_error() {
        let mut app = loaded_app();
        app.open_explain();
        let g = match &app.modal {
            Modal::Explain(s) => s.generation,
            _ => panic!("expected explain modal"),
        };
        app.apply(AppEvent::AiError {
            generation: g,
            message: "boom".into(),
        });
        if let Modal::Explain(s) = &app.modal {
            let ai = s.ai.as_ref().unwrap();
            assert_eq!(ai.error.as_deref(), Some("boom"));
            assert!(!ai.loading);
        } else {
            panic!("expected explain modal");
        }
    }

    #[test]
    fn monitor_pause_and_refresh_rate() {
        let mut app = run_app(&["app-pro"]);
        app.open_monitor();
        assert!(matches!(&app.modal, Modal::Monitor(s) if s.refresh_secs == 15 && !s.paused));
        app.monitor_toggle_pause();
        assert!(matches!(&app.modal, Modal::Monitor(s) if s.paused));
        app.monitor_toggle_pause();
        assert!(matches!(&app.modal, Modal::Monitor(s) if !s.paused));
        // cycle 15 -> 30 -> 60 -> 5 -> 15
        app.monitor_cycle_refresh();
        assert!(matches!(&app.modal, Modal::Monitor(s) if s.refresh_secs == 30));
        app.monitor_cycle_refresh();
        app.monitor_cycle_refresh();
        assert!(matches!(&app.modal, Modal::Monitor(s) if s.refresh_secs == 5));
        app.monitor_cycle_refresh();
        assert!(matches!(&app.modal, Modal::Monitor(s) if s.refresh_secs == 15));
    }

    #[test]
    fn investigate_pause_and_refresh_rate() {
        let mut app = run_app(&["app-pro"]);
        app.open_investigate();
        assert!(matches!(&app.modal, Modal::Investigate(s) if s.refresh_secs == 30 && !s.paused));
        app.investigate_toggle_pause();
        assert!(matches!(&app.modal, Modal::Investigate(s) if s.paused));
        app.investigate_toggle_pause();
        assert!(matches!(&app.modal, Modal::Investigate(s) if !s.paused));
        app.investigate_cycle_refresh();
        assert!(matches!(&app.modal, Modal::Investigate(s) if s.refresh_secs == 60));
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
    fn investigate_pulse_opens_drill() {
        let mut app = run_app(&["app-pro"]);
        app.open_investigate();
        let generation = app.generation;
        app.apply(AppEvent::InvestigateData {
            generation,
            data: investigation_fixture(),
        });
        app.investigate_pulse();
        assert!(matches!(
            &app.modal,
            Modal::Investigate(s) if matches!(s.drill, Some(InvestigateDrill::Pulse(_)))
        ));
        app.investigate_back();
        assert!(matches!(&app.modal, Modal::Investigate(s) if s.drill.is_none()));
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

    #[test]
    fn inspector_cache_refreshes_on_new_row_and_clears_on_close() {
        let mut app = loaded_app();
        assert!(app.inspector.is_none());
        assert!(app.inspector_cache.is_none());

        app.table_state.select(Some(0));
        app.open_inspector();
        let expected0 = serde_json::to_string_pretty(app.inspector.as_ref().unwrap()).unwrap();
        let cache0_text = app
            .inspector_cache
            .as_ref()
            .expect("cache populated on open")
            .text
            .clone();
        assert_eq!(cache0_text, expected0);
        assert!(!app.inspector_cache.as_ref().unwrap().lines.is_empty());

        // Switching selection and opening inspector refreshes the cache for the new row.
        assert!(app.filtered.len() >= 2);
        app.table_state.select(Some(1));
        app.open_inspector();
        let expected1 = serde_json::to_string_pretty(app.inspector.as_ref().unwrap()).unwrap();
        let cache1 = app
            .inspector_cache
            .as_ref()
            .expect("cache refreshed on second row");
        assert_ne!(cache0_text, cache1.text);
        assert_eq!(cache1.text, expected1);

        app.close_inspector();
        assert!(app.inspector.is_none());
        assert!(app.inspector_cache.is_none());
    }

    #[test]
    fn monitor_and_investigate_redact_once_on_ingestion() {
        let secret = "Authorization: Bearer ya29.super-secret-token-value-1234567890";
        let expected = kctl_core::redact::redact_text(secret);
        assert_ne!(expected, secret);

        // MonitorData redacts logs on ingestion.
        let mut app = run_app(&["app-pro"]);
        app.open_monitor();
        let mon_gen = app.generation;
        app.apply(AppEvent::MonitorData {
            generation: mon_gen,
            metrics: vec![],
            logs: vec![LogEntry {
                timestamp: "2026-01-01T00:00:00Z".into(),
                severity: "ERROR".into(),
                message: secret.into(),
                log_name: "l".into(),
                resource_type: "cloud_run_revision".into(),
                resource_labels: Default::default(),
            }],
        });
        match &app.modal {
            Modal::Monitor(s) => {
                assert_eq!(s.logs.len(), 1);
                assert_eq!(s.logs[0].message, expected);
                assert!(!s.logs[0].message.contains("ya29.super-secret"));
            }
            _ => panic!("expected monitor modal"),
        }

        // InvestigateDrillData redacts Trace and GroupLogs on ingestion.
        app.modal = Modal::None;
        app.open_investigate();
        let inv_gen = app.generation;
        app.apply(AppEvent::InvestigateDrillData {
            generation: inv_gen,
            drill: InvestigateDrill::GroupLogs {
                name: "err".into(),
                logs: vec![LogEntry {
                    timestamp: "2026-01-01T00:00:00Z".into(),
                    severity: "ERROR".into(),
                    message: secret.into(),
                    log_name: "l".into(),
                    resource_type: "cloud_run_revision".into(),
                    resource_labels: Default::default(),
                }],
            },
        });
        match &app.modal {
            Modal::Investigate(s) => match s.drill.as_ref() {
                Some(InvestigateDrill::GroupLogs { logs, .. }) => {
                    assert_eq!(logs[0].message, expected);
                }
                other => panic!("expected GroupLogs drill, got {other:?}"),
            },
            _ => panic!("expected investigate modal"),
        }
    }

    #[test]
    fn apply_sort_ordering_parity_all_keys() {
        let make_run = |project: &str,
                        location: &str,
                        name: &str,
                        reconciling: bool,
                        min: Option<i64>,
                        max: Option<i64>| {
            let mut r = cloudrun::parse_run_service(project, &run_raw(project, name, 2));
            r.location = location.into();
            r.reconciling = reconciling;
            r.min_instances = min;
            r.max_instances = max;
            Row::Run(r)
        };

        let input = vec![
            make_run("proj-B", "us-west1", "Beta", true, Some(5), Some(20)),
            make_run("proj-a", "asia-east1", "alpha", false, None, Some(10)),
            make_run("proj-a", "europe-west1", "CHARLIE", false, Some(1), None),
            make_run("proj-C", "us-east1", "Äpfel", true, Some(1), Some(10)),
            make_run("proj-c", "us-east1", "äther", false, Some(0), Some(5)),
        ];

        let mut app = App::new("p".into(), "q".into(), default_mode_map(), ViewKind::Run);
        app.set_scope(ScopeSpec {
            org: Some("1".into()),
            ..Default::default()
        });
        let g = app.generation;
        app.apply(AppEvent::DiscoveryDone {
            generation: g,
            rows: input,
            warnings: vec![],
        });

        let keys = [
            SortKey::Name,
            SortKey::Project,
            SortKey::Location,
            SortKey::State,
            SortKey::Min,
            SortKey::Max,
        ];
        for key in keys {
            for desc in [false, true] {
                app.filtered = (0..app.rows.len()).collect();
                app.sort = Some((key, desc));
                app.apply_sort();

                let mut expected: Vec<usize> = (0..app.rows.len()).collect();
                expected.sort_by(|&a, &b| {
                    let ord = match key {
                        SortKey::Name => app.rows[a]
                            .name()
                            .to_lowercase()
                            .cmp(&app.rows[b].name().to_lowercase()),
                        SortKey::Project => app.rows[a]
                            .project()
                            .to_lowercase()
                            .cmp(&app.rows[b].project().to_lowercase()),
                        SortKey::Location => app.rows[a]
                            .location()
                            .to_lowercase()
                            .cmp(&app.rows[b].location().to_lowercase()),
                        SortKey::State => app.rows[a]
                            .state()
                            .to_lowercase()
                            .cmp(&app.rows[b].state().to_lowercase()),
                        SortKey::Min => app.rows[a]
                            .run()
                            .and_then(|r| r.min_instances)
                            .unwrap_or(i64::MAX)
                            .cmp(
                                &app.rows[b]
                                    .run()
                                    .and_then(|r| r.min_instances)
                                    .unwrap_or(i64::MAX),
                            ),
                        SortKey::Max => app.rows[a]
                            .run()
                            .and_then(|r| r.max_instances)
                            .unwrap_or(i64::MAX)
                            .cmp(
                                &app.rows[b]
                                    .run()
                                    .and_then(|r| r.max_instances)
                                    .unwrap_or(i64::MAX),
                            ),
                    };
                    if desc { ord.reverse() } else { ord }
                });
                assert_eq!(
                    app.filtered, expected,
                    "mismatch for key={key:?} desc={desc}"
                );
            }
        }
    }

    #[test]
    fn view_cache_shares_arc_without_cloning_rows() {
        let mut app = loaded_app();
        let cached = app.view_cache.get(&ViewKind::Cai).expect("cached view");
        assert!(Arc::ptr_eq(&app.rows, &cached.rows));
        assert!(Arc::ptr_eq(&app.haystacks, &cached.haystacks));

        let orig_rows_ptr = Arc::as_ptr(&app.rows);
        let orig_haystacks_ptr = Arc::as_ptr(&app.haystacks);

        // Switch away and restore from cache — must reuse exact same Arc allocations.
        app.view = ViewKind::Run;
        app.rows = Arc::new(Vec::new());
        app.haystacks = Arc::new(Vec::new());
        assert!(app.restore_cached_view(ViewKind::Cai));
        assert_eq!(Arc::as_ptr(&app.rows), orig_rows_ptr);
        assert_eq!(Arc::as_ptr(&app.haystacks), orig_haystacks_ptr);
    }
}
