//! Rendering: status bar, scope tree, resource table, inspector/ops drawer,
//! action modals (form + dry-run diff), overlays. Pure over App state.

use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect, Size};
use ratatui::style::{Modifier, Style, Stylize};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Clear, List, ListItem, Paragraph, Wrap};
use tui_scrollview::ScrollView;
use tui_tree_widget::Tree;

use crate::app::{
    App, Focus, InputMode, Modal, PaneLayout, SPINNER, ScreenMode, TableGeom, ViewKind,
};

mod cloud_table;
pub use cloud_table::render_cloud_view;
mod investigate;
mod monitor;
use investigate::render_investigate;
use monitor::render_monitor;
pub(crate) mod detail;
mod drawer;
mod help;
mod iam;
mod logo;
mod logs;
mod modals;
mod secrets;
mod storage;
mod table;
mod welcome;
use detail::render_detail;
use drawer::render_drawer;
use help::render_help;
use iam::render_iam;
use logs::render_logs;
use modals::{
    render_agent, render_column_picker, render_diff, render_explain, render_form, render_iam_diff,
    render_iam_form, render_iam_result, render_nat, render_scope_picker, render_xray,
};
use table::render_table;
use welcome::render_welcome;

/// Draw one frame.
pub fn render(f: &mut Frame, app: &mut App) {
    let area = f.area();
    app.screen_area = area;
    app.view_tab_rects.clear();
    app.pane_rects.clear();
    app.diff_btn_rects.clear();
    let input_active = app.input_mode != InputMode::Normal;
    // Full screen mode hides the status/hints chrome (sofka/lazygit pattern).
    let chrome = app.screen_mode != ScreenMode::Full;
    let rows = Layout::vertical([
        Constraint::Length(u16::from(chrome)),
        Constraint::Min(6),
        Constraint::Length(u16::from(input_active)),
        Constraint::Length(u16::from(chrome)),
    ])
    .split(area);
    if chrome {
        render_status(f, rows[0], app);
    }
    let content = rows[1];
    let tree_shown = app.tree_shown(area.width);
    if let Some(mut logs_state) = app.logs.take() {
        render_logs(f, content, &mut logs_state, app);
        app.logs = Some(logs_state);
        app.pane_layout = PaneLayout::default();
        app.table_geom = TableGeom::default();
    } else if let Some(mut detail_state) = app.detail.take() {
        render_detail(f, content, &mut detail_state, app);
        app.detail = Some(detail_state);
        app.pane_layout = PaneLayout::default();
        app.table_geom = TableGeom::default();
    } else if app.cloud.active != kctl_cloud::CloudProvider::Gcp {
        cloud_table::render_cloud_view(f, content, app);
        app.pane_layout = PaneLayout::default();
        app.table_geom = TableGeom::default();
    } else if app.welcome {
        render_welcome(f, content, app);
        app.pane_layout = PaneLayout::default();
        app.table_geom = TableGeom::default();
    } else if app.view == ViewKind::Iam {
        render_iam(f, content, app);
        app.pane_layout = PaneLayout::default();
        app.table_geom = TableGeom::default();
    } else if app.view == ViewKind::Secrets {
        secrets::render_secrets(f, content, app);
        app.pane_layout = PaneLayout::default();
        app.table_geom = TableGeom::default();
    } else if app.view == ViewKind::Storage {
        storage::render_storage(f, content, app);
        app.pane_layout = PaneLayout::default();
        app.table_geom = TableGeom::default();
    } else if app.screen_mode == ScreenMode::Full {
        // Full: the focused pane (or open document) fills the content area.
        app.table_geom = TableGeom::default(); // re-published if the table renders
        if app.inspector.is_some() && app.focus == Focus::Inspector {
            render_inspector(f, content, app);
        } else if app.drawer_open && app.focus == Focus::Table {
            render_drawer(f, content, app);
        } else if app.focus == Focus::Tree && tree_shown {
            render_tree(f, content, app);
        } else {
            render_table(f, content, app);
        }
        app.pane_rects.push((
            content,
            if app.inspector.is_some() && app.focus == Focus::Inspector {
                Focus::Inspector
            } else if app.focus == Focus::Tree && tree_shown {
                Focus::Tree
            } else {
                Focus::Table
            },
        ));
        app.pane_layout = PaneLayout {
            content,
            tree_border_x: None,
            right: content,
            bottom_border_y: None,
        };
    } else {
        // Normal/Half: config-driven pane shares; Half enlarges the focused pane.
        let tree_pct = if app.screen_mode == ScreenMode::Half && app.focus == Focus::Tree {
            50
        } else {
            app.tree_percent
        };
        let cols = Layout::horizontal([
            Constraint::Percentage(if tree_shown { tree_pct } else { 0 }),
            Constraint::Min(40),
        ])
        .split(content);
        if tree_shown {
            render_tree(f, cols[0], app);
        }
        let bottom_open = app.inspector.is_some() || app.drawer_open;
        let bottom_pct = if !bottom_open {
            0
        } else if app.screen_mode == ScreenMode::Half {
            if app.focus == Focus::Inspector {
                60
            } else {
                20
            }
        } else {
            app.bottom_percent
        };
        let right = Layout::vertical([Constraint::Min(5), Constraint::Percentage(bottom_pct)])
            .split(cols[1]);
        render_table(f, right[0], app);
        if app.inspector.is_some() {
            render_inspector(f, right[1], app);
        } else if app.drawer_open {
            render_drawer(f, right[1], app);
        }
        if tree_shown {
            app.pane_rects.push((cols[0], Focus::Tree));
        }
        app.pane_rects.push((right[0], Focus::Table));
        if app.inspector.is_some() {
            app.pane_rects.push((right[1], Focus::Inspector));
        } else if app.drawer_open {
            app.pane_rects.push((right[1], Focus::Table));
        }
        // Publish geometry for mouse border-drag hit-testing (keys.rs).
        app.pane_layout = PaneLayout {
            content,
            tree_border_x: tree_shown.then(|| cols[0].right().saturating_sub(1)),
            right: cols[1],
            bottom_border_y: bottom_open.then(|| right[1].y),
        };
    }
    if input_active {
        render_input(f, rows[2], app);
    }
    if app.input_mode == InputMode::Command {
        render_suggestions(f, area, app);
    }
    if chrome {
        render_hints(f, rows[3], app);
    }
    let mut diff_btns: Vec<(Rect, bool)> = Vec::new();
    match &app.modal {
        Modal::None => {}
        Modal::Form { kind, input, hint } => {
            render_form(f, area, *kind, input.value(), hint, &app.theme)
        }
        Modal::Diff {
            plan,
            mutation,
            need_typed_confirm,
            confirm,
            targets,
        } => {
            let destroy_warning = match mutation {
                crate::app::AnyMutation::Secret(p)
                    if p.operations.iter().any(|op| {
                        matches!(
                            op,
                            kctl_resources::secrets::SecretMutation::DestroyVersion { .. }
                        )
                    }) =>
                {
                    Some(
                        " ⚠ PERMANENT DESTRUCTION: destroyed secret versions cannot be recovered — type apply to confirm:",
                    )
                }
                crate::app::AnyMutation::Storage { payload, .. } if payload.is_destructive() => {
                    Some(
                        " ⚠ DESTRUCTIVE OBJECT DELETE: deleted objects cannot be recovered without bucket versioning — type apply to confirm:",
                    )
                }
                _ => None,
            };
            diff_btns = render_diff(
                f,
                area,
                plan,
                *need_typed_confirm,
                destroy_warning,
                confirm.value(),
                targets.len(),
                app.modal_fullscreen,
                &app.theme,
            );
        }
        Modal::NatAudit { summary } => render_nat(f, area, summary, &app.theme),
        Modal::Monitor(state) => render_monitor(f, area, state, &app.theme),
        Modal::Investigate(state) => render_investigate(f, area, state, &app.theme),
        Modal::Explain(state) => render_explain(f, area, state, &app.theme),
        Modal::Xray(state) => render_xray(f, area, state, &app.theme),
        Modal::StorageUpload(form) => {
            storage::render_storage_upload_modal(f, area, form, &app.theme)
        }
        Modal::StorageHarden(form) => {
            storage::render_storage_harden_modal(f, area, form, &app.theme)
        }
        Modal::StorageDownload(form) => {
            storage::render_storage_download_modal(f, area, form, &app.theme)
        }
        Modal::Agent(state) => render_agent(f, area, state, app.spinner, &app.theme),
        Modal::ScopePicker(state) => render_scope_picker(f, area, state, &app.theme),
        Modal::ColumnPicker(state) => render_column_picker(f, area, state, &app.theme),
        Modal::IamForm(state) => render_iam_form(f, area, state, &app.theme),
        Modal::IamDiff(state) => render_iam_diff(f, area, state, &app.theme),
        Modal::IamDossier(state) => iam::render_iam_dossier(f, area, state, &app.theme),
        Modal::IamResult(state) => render_iam_result(f, area, state, &app.theme),
        Modal::SecretReveal(state) => {
            secrets::render_secret_reveal(f, area, state, app.spinner, &app.theme)
        }
        Modal::SecretDetail(state) => secrets::render_secret_detail(f, area, state, &app.theme),
        Modal::SecretForm(state) => secrets::render_secret_form(f, area, state, &app.theme),
    }
    app.diff_btn_rects = diff_btns;
    if app.help_open {
        render_help(f, area, app.help_scroll);
    }
}

fn render_status(f: &mut Frame, area: Rect, app: &mut App) {
    let mut spans = vec![
        Span::styled(
            " kctl ",
            Style::default()
                .fg(app.theme.selection_fg)
                .bg(app.theme.info)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw(format!(
            " {} │ profile: {} │ quota: {} │ scope: {} ",
            env!("CARGO_PKG_VERSION"),
            app.profile_name,
            app.quota_label,
            app.scope_label
        )),
    ];
    // Clickable view pills (mouse parity with keys 1-7).
    let pills: Vec<(String, ViewKind)> = [
        ViewKind::Run,
        ViewKind::Sql,
        ViewKind::Redis,
        ViewKind::AlloyDb,
        ViewKind::Cai,
        ViewKind::Iam,
        ViewKind::Secrets,
        ViewKind::Storage,
    ]
    .into_iter()
    .map(|v| {
        let short = match v {
            ViewKind::Run => "Run",
            ViewKind::Sql => "SQL",
            ViewKind::Redis => "Redis",
            ViewKind::AlloyDb => "AlloyDB",
            ViewKind::Cai => "CAI",
            ViewKind::Iam => "IAM",
            ViewKind::Secrets => "Secrets",
            ViewKind::Storage => "Storage",
        };
        (format!(" {short} "), v)
    })
    .collect();
    spans.push(Span::raw("│"));
    for (text, v) in &pills {
        spans.push(Span::styled(
            text.clone(),
            if *v == app.view {
                Style::default()
                    .fg(app.theme.selection_fg)
                    .bg(app.theme.selection_bg)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(app.theme.dim)
            },
        ));
    }
    if !app.view_history.is_empty() {
        let trail: Vec<&str> = app
            .view_history
            .iter()
            .rev()
            .take(3)
            .rev()
            .map(|v| v.label())
            .collect();
        spans.push(Span::styled(
            format!("│ {} › {} ", trail.join(" › "), app.view.label()),
            Style::default().fg(app.theme.dim),
        ));
    }
    if app.loading {
        spans.push(Span::styled(
            format!("{} {} ", SPINNER[app.spinner], app.status),
            Style::default().fg(app.theme.warn),
        ));
    } else {
        spans.push(Span::styled(
            format!("{} ", app.status),
            Style::default().fg(app.theme.ok),
        ));
    }
    spans.push(Span::styled(
        format!(
            "│ {}/{} shown │ {} sel ",
            app.filtered.len(),
            app.rows.len(),
            app.selected.len()
        ),
        Style::default().fg(app.theme.dim),
    ));
    let fitted = fit_spans(spans, area.width);
    // Record pill hit rects from the *fitted* line so truncation stays honest.
    let mut x = area.x;
    for s in &fitted {
        let w = s.content.chars().count() as u16;
        if let Some((_, v)) = pills.iter().find(|(text, _)| *text == s.content)
            && x + w <= area.right()
        {
            app.view_tab_rects.push((
                Rect {
                    x,
                    y: area.y,
                    width: w,
                    height: 1,
                },
                *v,
            ));
        }
        x += w;
    }
    f.render_widget(Paragraph::new(Line::from(fitted)), area);
}

/// Zero-allocation ASCII case-insensitive substring check.
/// Matches `haystack.to_ascii_lowercase().contains(&needle.to_ascii_lowercase())`.
pub(crate) fn contains_ascii_ignore_case(haystack: &str, needle: &str) -> bool {
    if needle.is_empty() {
        return true;
    }
    let h = haystack.as_bytes();
    let n = needle.as_bytes();
    if n.len() > h.len() {
        return false;
    }
    h.windows(n.len()).any(|w| w.eq_ignore_ascii_case(n))
}

/// Borrow the first `max_chars` Unicode scalar values without allocating.
pub(crate) fn truncate_chars(s: &str, max_chars: usize) -> &str {
    match s.char_indices().nth(max_chars) {
        Some((idx, _)) => &s[..idx],
        None => s,
    }
}

/// Approximate display rows under `Wrap { trim: false }` (greedy word wrap,
/// long words hard-split). Used only for scroll clamping, so a close estimate
/// is sufficient; ratatui's own line_count is behind an unstable feature.
fn wrapped_line_count(lines: &[Line<'_>], width: u16) -> u16 {
    let w = usize::from(width.max(1));
    let mut rows: usize = 0;
    for line in lines {
        let text: String = line.spans.iter().map(|s| s.content.as_ref()).collect();
        let mut cur = 0usize;
        let mut had_words = false;
        for word in text.split(' ') {
            let wl = word.chars().count();
            if wl == 0 {
                continue;
            }
            had_words = true;
            if cur > 0 && cur + 1 + wl > w {
                rows += 1;
                cur = 0;
            }
            let add = if cur > 0 { 1 + wl } else { wl };
            rows += add / w;
            cur = add % w;
        }
        if cur > 0 || !had_words {
            rows += 1;
        }
    }
    rows.min(usize::from(u16::MAX)) as u16
}

/// Keep the status bar inside the terminal: drop the history trail first, then
/// the counts segment, and finally truncate the widest segment with an ellipsis.
fn fit_spans(mut spans: Vec<Span<'static>>, width: u16) -> Vec<Span<'static>> {
    fn total(spans: &[Span<'static>]) -> usize {
        spans.iter().map(|s| s.content.chars().count()).sum()
    }
    let w = usize::from(width);
    if total(&spans) > w
        && let Some(i) = spans.iter().position(|s| s.content.contains('›'))
    {
        spans.remove(i);
    }
    if total(&spans) > w
        && let Some(i) = spans.iter().position(|s| s.content.contains("shown"))
    {
        spans.remove(i);
    }
    if total(&spans) > w
        && let Some(i) = spans
            .iter()
            .enumerate()
            .max_by_key(|(_, s)| s.content.chars().count())
            .map(|(i, _)| i)
    {
        let over = total(&spans) - w;
        let keep = spans[i].content.chars().count().saturating_sub(over + 1);
        let truncated: String = spans[i].content.chars().take(keep).collect();
        spans[i] = Span::styled(format!("{truncated}…"), spans[i].style);
    }
    spans
}

fn render_tree(f: &mut Frame, area: Rect, app: &mut App) {
    let border = if app.focus == Focus::Tree {
        app.theme.border_focused
    } else {
        app.theme.dim
    };
    let block = Block::bordered()
        .border_style(Style::default().fg(border))
        .title(Line::from(" Scope [t] ").bold());
    if app.tree_items.is_empty() {
        f.render_widget(Paragraph::new("resolving scope…").block(block), area);
        return;
    }
    match Tree::new(&app.tree_items) {
        Ok(tree) => {
            let tree = tree
                .block(block)
                .highlight_style(Style::default().add_modifier(Modifier::REVERSED))
                .highlight_symbol("▶ ");
            f.render_stateful_widget(tree, area, &mut app.tree_state);
        }
        Err(_) => f.render_widget(Paragraph::new("tree error").block(block), area),
    }
}

fn render_inspector(f: &mut Frame, area: Rect, app: &mut App) {
    let block = Block::bordered()
        .border_style(Style::default().fg(app.theme.border))
        .title(Line::from(format!(" {} [Esc close] ", app.inspector_title)).bold());
    let inner = block.inner(area);
    f.render_widget(block, area);
    let Some(value) = &app.inspector else { return };
    if app.inspector_cache.is_none() {
        app.inspector_cache = Some(crate::app::InspectorCache::from_value(value));
    }
    let cache = app
        .inspector_cache
        .as_ref()
        .expect("inspector_cache populated above");
    if app.detail_wrap {
        // Wrapped document: vertical scroll by display rows, clamped to content.
        let total = wrapped_line_count(&cache.lines, inner.width.max(1));
        let mut p = Paragraph::new(cache.text.as_str()).wrap(Wrap { trim: false });
        let max_scroll = total.saturating_sub(inner.height);
        app.inspector_vscroll = app.inspector_vscroll.min(max_scroll);
        p = p.scroll((app.inspector_vscroll, 0));
        f.render_widget(p, inner);
        return;
    }
    let width = inner.width.max(1);
    let height = cache.lines.len().max(1) as u16;
    let mut sv = ScrollView::new(Size::new(width, height));
    sv.render_widget(
        Paragraph::new(cache.text.as_str()),
        Rect::new(0, 0, width, height),
    );
    f.render_stateful_widget(&sv, inner, &mut app.inspector_scroll);
}

fn render_input(f: &mut Frame, area: Rect, app: &App) {
    let prompt = if app.input_mode == InputMode::Command {
        ":"
    } else {
        "/"
    };
    let line = Line::from(vec![
        Span::styled(
            prompt,
            Style::default()
                .fg(app.theme.accent)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw(app.input.value().to_string()),
        Span::styled("█", Style::default().fg(app.theme.dim)),
    ]);
    f.render_widget(Paragraph::new(line), area);
}

/// Command-palette suggestion popup geometry (shared with mouse hit-testing).
pub(crate) fn suggestions_rect(area: Rect, app: &App) -> Option<Rect> {
    let n = app.suggestions.len();
    if n == 0 {
        return None;
    }
    let height = (n as u16 + 2).min(12).min(area.height.saturating_sub(2));
    // Width follows the widest suggestion (14-char command column + hint),
    // clamped to the terminal instead of a fixed 66 columns.
    let content_w = app
        .suggestions
        .iter()
        .map(|s| 16 + s.hint.chars().count())
        .max()
        .unwrap_or(40) as u16;
    let width = (content_w + 4).min(area.width.saturating_sub(2)).max(1);
    let input_y = area.height.saturating_sub(2);
    Some(Rect {
        x: area.x + 1,
        y: input_y.saturating_sub(height),
        width,
        height,
    })
}

fn render_suggestions(f: &mut Frame, area: Rect, app: &App) {
    let Some(rect) = suggestions_rect(area, app) else {
        return;
    };
    f.render_widget(Clear, rect);
    let items: Vec<ListItem> = app
        .suggestions
        .iter()
        .enumerate()
        .map(|(i, s)| {
            let selected = i == app.suggestion_sel;
            let base = if selected {
                Style::default()
                    .fg(app.theme.selection_fg)
                    .bg(app.theme.selection_bg)
            } else {
                Style::default()
            };
            ListItem::new(Line::from(vec![
                Span::styled(
                    format!(" {:<14}", s.text),
                    base.add_modifier(Modifier::BOLD),
                ),
                Span::styled(
                    s.hint,
                    if selected {
                        base
                    } else {
                        Style::default().fg(app.theme.dim)
                    },
                ),
            ]))
        })
        .collect();
    let list = List::new(items).block(
        Block::bordered()
            .border_style(Style::default().fg(app.theme.accent))
            .title(Line::from(" Tab complete | Up/Down select | Enter run ").bold()),
    );
    f.render_widget(list, rect);
}

fn render_hints(f: &mut Frame, area: Rect, app: &App) {
    if app.logs.is_some() {
        let line = Line::from(
            " [j/k] scroll [f/Space] follow [s] severity [/] filter [w] wrap [r] refresh [Esc] back ",
        )
        .dim();
        f.render_widget(Paragraph::new(line), area);
        return;
    }
    if app.detail.is_some() {
        let line = Line::from(
            " [j/k] scroll [J/Tab] raw JSON [w] wrap [l] stream logs [M] monitor [Esc] back ",
        )
        .dim();
        f.render_widget(Paragraph::new(line), area);
        return;
    }
    if app.welcome {
        let line = Line::from(
            " [j/k] move [Enter] open [1-7] service [P] scope picker [:] cmd [?] help [q] quit ",
        )
        .dim();
        f.render_widget(Paragraph::new(line), area);
        return;
    }
    let full = if app.focus == Focus::Tree {
        " [j/k] move  [h/l/←/→/Space] fold  [Enter] scope  [Backspace] back  [Tab/Esc] table  [t] hide  [P] picker  [?] help"
    } else if app.view == ViewKind::Iam {
        " [Tab] tab [j/k] move [Enter] dossier [Space] check [m] mode [g/r/s] policy [u/c/d] roles [o] log [?] help"
    } else if app.view == ViewKind::Secrets {
        match app.secrets.tab {
            crate::app::SecretsTab::Secrets => {
                " [Tab/1-3] tab [j/k] move [Enter/d] meta [v] versions [/] filter [S] sort [a] add-ver [u] policy [?] help"
            }
            crate::app::SecretsTab::Versions => {
                " [Tab/1-3] tab [j/k] move [r/Enter] reveal(x/v) [D] disable [E] enable [X] destroy [a] add-ver [d] meta"
            }
            crate::app::SecretsTab::Hygiene => {
                " [Tab/1-3] tab [j/k] move [Enter/d] meta [v] versions [/] filter [S] sort [u] policy [o] log [?] help"
            }
        }
    } else if app.view == ViewKind::Storage {
        match app.storage.tab {
            crate::app::StorageTab::Buckets => {
                " [Tab/1-3] tab [j/k] move [Enter] objects [p] provider [/] filter [u] up [h] harden [r] refresh [?] help"
            }
            crate::app::StorageTab::Objects => {
                " [Tab/1-3] tab [j/k] move [Enter] open/preview [Backspace] up [n] more [x] hex/txt [d] dl [u] up [D] del"
            }
            crate::app::StorageTab::Posture => {
                " [Tab/1-3] tab [j/k] move [Enter] bucket [s] sev [h] harden [p] provider [/] filter [r] refresh [?] help"
            }
        }
    } else if app.view == ViewKind::Run {
        " [:] cmd  [/] filter  [Enter] detail  [l] logs  [C] cols  [s] scale  [n] nat  [M] mon  [o] TUI log  [?] help  [q] quit"
    } else if app.view.service().is_some() {
        " [:] cmd  [/] filter  [Enter] detail  [l] logs  [C] cols  [w] win  [u] apply  [r] resched  [M] mon  [o] TUI log  [?] help"
    } else {
        " [:] cmd  [/] filter  [Enter] detail  [l] logs  [C] cols  [t] tree  [m] mode  [o] TUI log  [R] refresh  [?] help  [q] quit"
    };
    // Responsive: fall back to a short hint set on narrow terminals instead of
    // clipping mid-word.
    let short = if app.focus == Focus::Tree {
        " [j/k] move  [Enter] scope  [Tab] table  [?] help  [q] quit"
    } else {
        " [Enter] detail  [l] logs  [C] cols  [o] TUI log  [?] help  [q] quit"
    };
    let fits = |s: &str| (s.chars().count() as u16) <= area.width;
    let text = if fits(full) {
        full
    } else if fits(short) {
        short
    } else {
        " [:] cmd  [?] help  [q] quit"
    };
    f.render_widget(Paragraph::new(Line::from(text).dim()), area);
}

pub(crate) fn popup(area: Rect, width_pct: u16, height_pct: u16) -> Rect {
    // Percentage-based, clamped so modals stay usable on small terminals:
    // at least min(available, 60x20), never larger than the available area.
    let avail_w = area.width.saturating_sub(2);
    let avail_h = area.height.saturating_sub(2);
    let w = ((u32::from(area.width) * u32::from(width_pct) / 100) as u16)
        .max(avail_w.min(60))
        .min(avail_w);
    let h = ((u32::from(area.height) * u32::from(height_pct) / 100) as u16)
        .max(avail_h.min(20))
        .min(avail_h);
    Rect::new(
        area.x + (area.width.saturating_sub(w)) / 2,
        area.y + (area.height.saturating_sub(h)) / 2,
        w,
        h,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wrap_count_matches_greedy_word_wrap() {
        let lines = vec![Line::raw("aaaa bbbb cccc")];
        assert_eq!(wrapped_line_count(&lines, 9), 2); // "aaaa bbbb" / "cccc"
        assert_eq!(wrapped_line_count(&lines, 4), 3); // each word fills a row
        assert_eq!(wrapped_line_count(&[Line::raw("abcdefghij")], 4), 3);
        assert_eq!(wrapped_line_count(&[Line::raw("")], 10), 1);
        assert_eq!(wrapped_line_count(&[Line::raw("a")], 9), 1);
    }

    #[test]
    fn popup_clamps_on_small_terminals() {
        let small = Rect::new(0, 0, 40, 12);
        let r = popup(small, 70, 22);
        assert_eq!(r.width, 38);
        assert_eq!(r.height, 10);
        let big = Rect::new(0, 0, 200, 60);
        let r = popup(big, 76, 80);
        assert_eq!(r.width, 152);
        assert_eq!(r.height, 48);
    }

    #[test]
    fn status_fits_narrow_width() {
        let spans = vec![
            Span::raw(" kctl "),
            Span::raw(" core info ".repeat(10)),
            Span::raw("│ a › b › c "),
            Span::raw("│ 10/20 shown │ 0 sel "),
        ];
        let out = fit_spans(spans, 30);
        let total: usize = out.iter().map(|s| s.content.chars().count()).sum();
        assert!(total <= 30);
    }

    #[test]
    fn contains_ascii_ignore_case_matches_lowercase_contains() {
        let cases = [
            ("Hello World", "world", true),
            ("Hello World", "HELLO", true),
            ("Hello World", "", true),
            ("short", "longer-needle", false),
            ("[ERROR] failed to connect", "error", true),
            ("[WARN] all good", "error", false),
            ("café ERROR café", "error", true),
            ("café ÉRREUR", "érreur", false), // ASCII-only folding matches to_ascii_lowercase
        ];
        for (h, n, expected) in cases {
            assert_eq!(contains_ascii_ignore_case(h, n), expected, "{h:?} vs {n:?}");
            assert_eq!(
                contains_ascii_ignore_case(h, n),
                h.to_ascii_lowercase().contains(&n.to_ascii_lowercase())
            );
        }
    }

    #[test]
    fn truncate_chars_handles_ascii_and_multibyte() {
        assert_eq!(truncate_chars("abcdef", 3), "abc");
        assert_eq!(truncate_chars("abc", 10), "abc");
        assert_eq!(truncate_chars("αβγδε", 3), "αβγ");
        assert_eq!(truncate_chars("", 5), "");
    }

    #[test]
    fn render_inspector_uses_and_lazily_populates_cache() {
        let mut app = App::new(
            "demo".into(),
            "quota".into(),
            std::collections::BTreeMap::new(),
            ViewKind::Cai,
        );
        app.inspector = Some(serde_json::json!({"hello": "world"}));
        app.inspector_title = "test-item".into();
        assert!(app.inspector_cache.is_none());

        let backend = ratatui::backend::TestBackend::new(60, 12);
        let mut term = ratatui::Terminal::new(backend).unwrap();
        term.draw(|f| render_inspector(f, f.area(), &mut app))
            .unwrap();
        assert!(app.inspector_cache.is_some());

        // Wrapped path uses the same cache cleanly.
        app.detail_wrap = true;
        term.draw(|f| render_inspector(f, f.area(), &mut app))
            .unwrap();
        let buf = term.backend().buffer();
        let mut rendered = String::new();
        for y in 0..12 {
            for x in 0..60 {
                rendered.push_str(buf[(x, y)].symbol());
            }
        }
        assert!(rendered.contains("hello"));
        assert!(rendered.contains("world"));
    }
}
