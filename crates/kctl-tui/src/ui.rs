//! Rendering: status bar, scope tree, resource table, inspector/ops drawer,
//! action modals (form + dry-run diff), overlays. Pure over App state.

use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect, Size};
use ratatui::style::{Modifier, Style, Stylize};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Clear, List, ListItem, Paragraph};
use tui_scrollview::ScrollView;
use tui_tree_widget::Tree;

use crate::app::{App, Focus, InputMode, Modal, SPINNER, ViewKind};

mod investigate;
mod monitor;
use investigate::render_investigate;
use monitor::render_monitor;
mod help;
mod modals;
mod table;
use help::render_help;
use modals::{
    render_agent, render_diff, render_explain, render_form, render_gcs, render_nat, render_xray,
};
use table::render_table;

/// Draw one frame.
pub fn render(f: &mut Frame, app: &mut App) {
    let area = f.area();
    let input_active = app.input_mode != InputMode::Normal;
    let rows = Layout::vertical([
        Constraint::Length(1),
        Constraint::Min(6),
        Constraint::Length(u16::from(input_active)),
        Constraint::Length(1),
    ])
    .split(area);
    render_status(f, rows[0], app);
    let cols = Layout::horizontal([
        Constraint::Length(if app.tree_visible { 30 } else { 0 }),
        Constraint::Min(40),
    ])
    .split(rows[1]);
    if app.tree_visible {
        render_tree(f, cols[0], app);
    }
    let bottom_h = if app.inspector.is_some() || app.drawer_open {
        14
    } else {
        0
    };
    let right = Layout::vertical([Constraint::Min(5), Constraint::Length(bottom_h)]).split(cols[1]);
    render_table(f, right[0], app);
    if app.inspector.is_some() {
        render_inspector(f, right[1], app);
    } else if app.drawer_open {
        render_drawer(f, right[1], app);
    }
    if input_active {
        render_input(f, rows[2], app);
    }
    if app.input_mode == InputMode::Command {
        render_suggestions(f, area, app);
    }
    render_hints(f, rows[3], app);
    match &app.modal {
        Modal::None => {}
        Modal::Form { kind, input, hint } => {
            render_form(f, area, *kind, input.value(), hint, &app.theme)
        }
        Modal::Diff {
            plan,
            need_typed_confirm,
            confirm,
            targets,
            ..
        } => {
            render_diff(
                f,
                area,
                plan,
                *need_typed_confirm,
                confirm.value(),
                targets.len(),
                &app.theme,
            );
        }
        Modal::NatAudit { summary } => render_nat(f, area, summary, &app.theme),
        Modal::Monitor(state) => render_monitor(f, area, state, &app.theme),
        Modal::Investigate(state) => render_investigate(f, area, state, &app.theme),
        Modal::Explain(state) => render_explain(f, area, state, &app.theme),
        Modal::Xray(state) => render_xray(f, area, state, &app.theme),
        Modal::Gcs(state) => render_gcs(f, area, state, &app.theme),
        Modal::Agent(state) => render_agent(f, area, state, &app.theme),
    }
    if app.help_open {
        render_help(f, area);
    }
}

fn render_status(f: &mut Frame, area: Rect, app: &App) {
    let mut spans = vec![
        Span::styled(
            " kctl ",
            Style::default()
                .fg(app.theme.selection_fg)
                .bg(app.theme.info)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw(format!(
            " {} │ profile: {} │ quota: {} │ scope: {} │ view: {} ",
            env!("CARGO_PKG_VERSION"),
            app.profile_name,
            app.quota_label,
            app.scope_label,
            app.view.label()
        )),
    ];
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
    f.render_widget(Paragraph::new(Line::from(spans)), area);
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
    let text = serde_json::to_string_pretty(value).unwrap_or_default();
    let width = inner.width.max(1);
    let height = text.lines().count().max(1) as u16;
    let mut sv = ScrollView::new(Size::new(width, height));
    sv.render_widget(Paragraph::new(text), Rect::new(0, 0, width, height));
    f.render_stateful_widget(&sv, inner, &mut app.inspector_scroll);
}

fn render_drawer(f: &mut Frame, area: Rect, app: &App) {
    let mut lines: Vec<Line> = Vec::new();
    if !app.ops.is_empty() {
        lines.push(Line::from(" Operations (LRO)").bold());
        for op in &app.ops {
            let status = op.status.as_deref().unwrap_or(&op.phase);
            let color = if op.error.is_some() || status == "ERROR" {
                app.theme.error
            } else if op.status.is_some() {
                app.theme.ok
            } else {
                app.theme.warn
            };
            let mut text = format!(
                " {} — {} ({:.1}s)",
                op.op_key,
                status,
                op.elapsed_ms as f64 / 1000.0
            );
            if let Some(err) = &op.error {
                text.push_str(&format!(" — {err}"));
            }
            lines.push(Line::from(Span::styled(text, Style::default().fg(color))));
        }
        lines.push(Line::from(""));
    }
    {
        let q = app.audit.lock().unwrap();
        if !q.is_empty() {
            lines.push(Line::from(" API calls").bold());
            for e in q.iter().rev().take(50) {
                let color = if (200..300).contains(&e.status) {
                    app.theme.ok
                } else {
                    app.theme.error
                };
                let target = e.url.split_once("://").map(|(_, r)| r).unwrap_or(&e.url);
                let text = format!(" {} {} — {} ({}ms)", e.method, target, e.status, e.ms);
                lines.push(Line::from(Span::styled(text, Style::default().fg(color))));
            }
            lines.push(Line::from(""));
        }
    }
    lines.push(Line::from(" Log").bold());
    for msg in &app.log {
        lines.push(Line::from(msg.clone()));
    }
    let p = Paragraph::new(lines)
        .block(Block::bordered().title(Line::from(" Operations, API & Log [o] ").bold()))
        .scroll((app.drawer_scroll, 0));
    f.render_widget(p, area);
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

fn render_suggestions(f: &mut Frame, area: Rect, app: &App) {
    let n = app.suggestions.len();
    if n == 0 {
        return;
    }
    let height = (n as u16 + 2).min(12);
    let width = 66u16.min(area.width.saturating_sub(2));
    let input_y = area.height.saturating_sub(2);
    let rect = Rect {
        x: area.x + 1,
        y: input_y.saturating_sub(height),
        width,
        height,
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
    let text = if app.view == ViewKind::Run {
        " [:] cmd  [/] filter  [s] scale  [n] nat  [M] monitor  [I] invest  [X] explain  [Space] sel  [Enter] inspect  [o] ops  [?] help  [q] quit"
    } else if app.view.service().is_some() {
        " [:] cmd  [/] filter  [w] window  [u] apply-ma  [r] resched  [D] deny  [M] monitor  [I] invest  [X] explain  [Space] sel  [Enter] inspect  [o] ops  [?] help  [q] quit"
    } else {
        " [:] cmd  [/] filter  [t] tree  [Space] select  [Enter] inspect  [m] mode  [o] log  [R] refresh  [?] help  [q] quit"
    };
    f.render_widget(Paragraph::new(Line::from(text).dim()), area);
}

pub(super) fn popup(area: Rect, width_pct: u16, height_pct: u16) -> Rect {
    let v = Layout::vertical([
        Constraint::Percentage((100 - height_pct) / 2),
        Constraint::Percentage(height_pct),
        Constraint::Percentage((100 - height_pct) / 2),
    ])
    .split(area);
    let h = Layout::horizontal([
        Constraint::Percentage((100 - width_pct) / 2),
        Constraint::Percentage(width_pct),
        Constraint::Percentage((100 - width_pct) / 2),
    ])
    .split(v[1]);
    h[1]
}
