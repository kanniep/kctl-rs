//! Rendering: status bar, scope tree, resource table, inspector/ops drawer,
//! action modals (form + dry-run diff), overlays. Pure over App state.

use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect, Size};
use ratatui::style::{Color, Modifier, Style, Stylize};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Cell, Clear, List, ListItem, Paragraph, Row, Table, Wrap};
use tui_scrollview::ScrollView;
use tui_tree_widget::Tree;

use crate::app::{
    App, Focus, FormKind, InputMode, Modal, Row as DataRow, SPINNER, ViewKind, short_type,
};
use crate::theme::Palette;
use kctl_core::thresholds::{Band, min_instances_band};
use kctl_resources::ChangeDisposition;
use kctl_resources::NatSummary;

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

fn render_table(f: &mut Frame, area: Rect, app: &mut App) {
    let border = if app.focus == Focus::Table {
        app.theme.border_focused
    } else {
        app.theme.dim
    };
    let filter = if app.filter_text.is_empty() {
        "-".to_string()
    } else {
        app.filter_text.clone()
    };
    let mut title = format!(" {} — /: {} ", app.view.label(), filter);
    if let Some((k, d)) = app.sort {
        title.push_str(&format!(
            "· sort:{}{} ",
            k.label(),
            if d { "↓" } else { "↑" }
        ));
    }
    if !app.view_history.is_empty() {
        title.push_str("· [-] back ");
    }
    if app.compact {
        title.push_str("· compact ");
    }
    let run_view = app.view == ViewKind::Run;
    let ma_view = app.view.service().is_some();
    let (headers, widths, hide): (Vec<&str>, Vec<Constraint>, Vec<usize>) = if run_view {
        (
            vec![
                "SEL", "PROJECT", "LOCATION", "KIND", "NAME", "MIN", "MAX", "INGRESS", "STATUS",
            ],
            vec![
                Constraint::Length(4),
                Constraint::Length(18),
                Constraint::Length(17),
                Constraint::Length(8),
                Constraint::Min(12),
                Constraint::Length(7),
                Constraint::Length(7),
                Constraint::Length(30),
                Constraint::Length(12),
            ],
            vec![1, 2, 3, 7],
        )
    } else if ma_view {
        (
            vec![
                "SEL", "PROJECT", "LOCATION", "NAME", "VERSION", "WINDOW", "STATUS",
            ],
            vec![
                Constraint::Length(4),
                Constraint::Length(18),
                Constraint::Length(17),
                Constraint::Min(14),
                Constraint::Length(14),
                Constraint::Length(20),
                Constraint::Length(17),
            ],
            vec![1, 2, 5],
        )
    } else {
        (
            vec!["SEL", "PROJECT", "TYPE", "LOCATION", "NAME", "STATE"],
            vec![
                Constraint::Length(4),
                Constraint::Length(20),
                Constraint::Length(24),
                Constraint::Length(18),
                Constraint::Min(16),
                Constraint::Length(10),
            ],
            vec![1, 3],
        )
    };
    // Compact mode (Ctrl-e) drops secondary columns for a dense one-line view.
    let compact = app.compact;
    let keep = |i: usize| !compact || !hide.contains(&i);
    let header = Row::new(
        headers
            .iter()
            .enumerate()
            .filter(|(i, _)| keep(*i))
            .map(|(_, h)| Cell::from(*h))
            .collect::<Vec<_>>(),
    )
    .style(Style::default().add_modifier(Modifier::BOLD));
    let widths: Vec<Constraint> = widths
        .into_iter()
        .enumerate()
        .filter(|(i, _)| keep(*i))
        .map(|(_, w)| w)
        .collect();
    // Window to the visible viewport: construct only ~viewport rows per frame
    // instead of the whole filtered fleet (ratatui paints only the viewport).
    // Offset is derived from the selection so it needs no persisted state.
    let visible = area.height.saturating_sub(3) as usize; // 2 borders + 1 header
    let total = app.filtered.len();
    let sel = app.table_state.selected().unwrap_or(0);
    let offset = if visible == 0 || total <= visible || sel < visible {
        0
    } else {
        (sel + 1 - visible).min(total - visible)
    };
    let end = (offset + visible).min(total);
    let rows: Vec<Row> = app.filtered[offset..end]
        .iter()
        .map(|&idx| {
            let row = &app.rows[idx];
            let marker = if app.selected.contains(&idx) {
                "[x]"
            } else {
                "[ ]"
            };
            let cells: Vec<Cell> = if let Some(run) = row.run() {
                let status = run.status_display();
                let color = if status == "RECONCILING" {
                    app.theme.warn
                } else {
                    app.theme.ok
                };
                let min_color = match min_instances_band(run.min_instances) {
                    Band::Ok => app.theme.ok,
                    Band::Warn => app.theme.warn,
                    Band::Critical => app.theme.error,
                };
                vec![
                    Cell::from(marker),
                    Cell::from(run.project.as_str()),
                    Cell::from(run.location.as_str()),
                    Cell::from(run.kind.label()),
                    Cell::from(run.name.as_str()),
                    Cell::from(run.min_display()).fg(min_color),
                    Cell::from(run.max_display()),
                    Cell::from(run.ingress.as_deref().unwrap_or("-")),
                    Cell::from(status).fg(color),
                ]
            } else if let Some(ma) = row.ma() {
                let color = match ma.status.as_str() {
                    "UPDATE_AVAILABLE" => app.theme.warn,
                    "NO_WINDOW" => app.theme.error,
                    "SCHEDULED" => app.theme.info,
                    _ => app.theme.ok,
                };
                vec![
                    Cell::from(marker),
                    Cell::from(ma.project.as_str()),
                    Cell::from(ma.location.as_str()),
                    Cell::from(ma.name.as_str()),
                    Cell::from(ma.current_version.as_deref().unwrap_or("-")),
                    Cell::from(ma.window_display()),
                    Cell::from(ma.status.as_str()).fg(color),
                ]
            } else {
                vec![
                    Cell::from(marker),
                    Cell::from(row.project()),
                    Cell::from(short_type(match row {
                        DataRow::Cai(a) => a.asset_type.as_str(),
                        _ => "",
                    })),
                    Cell::from(row.location()),
                    Cell::from(row.name()),
                    Cell::from(row.state()),
                ]
            };
            Row::new(
                cells
                    .into_iter()
                    .enumerate()
                    .filter(|(i, _)| keep(*i))
                    .map(|(_, c)| c)
                    .collect::<Vec<_>>(),
            )
        })
        .collect();
    let table = Table::new(rows, widths)
        .header(header)
        .block(
            Block::bordered()
                .border_style(Style::default().fg(border))
                .title(Line::from(title).bold()),
        )
        .row_highlight_style(Style::default().add_modifier(Modifier::REVERSED))
        .highlight_symbol("▶ ");
    // Render the window with a viewport-local state (offset 0); the global
    // selection lives in app.table_state and drives navigation/offset above.
    let mut window_state = ratatui::widgets::TableState::default().with_selected(if total == 0 {
        None
    } else {
        Some(sel - offset)
    });
    f.render_stateful_widget(table, area, &mut window_state);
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
    lines.push(Line::from(" Log").bold());
    for msg in &app.log {
        lines.push(Line::from(msg.clone()));
    }
    let p = Paragraph::new(lines)
        .block(Block::bordered().title(Line::from(" Operations & Log [o] ").bold()))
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

fn popup(area: Rect, width_pct: u16, height_pct: u16) -> Rect {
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

fn render_form(
    f: &mut Frame,
    area: Rect,
    kind: FormKind,
    value: &str,
    hint: &str,
    theme: &Palette,
) {
    let title = match kind {
        FormKind::Window => " Set maintenance window ",
        FormKind::Reschedule => " Reschedule maintenance ",
        FormKind::Deny => " Deny maintenance period ",
        FormKind::Scale => " Scale instances ",
    };
    let rect = popup(area, 70, 22);
    f.render_widget(Clear, rect);
    let lines = vec![
        Line::from(hint.to_string()).dim(),
        Line::from(""),
        Line::from(vec![
            Span::styled(
                "> ",
                Style::default()
                    .fg(theme.accent)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw(value.to_string()),
            Span::styled("█", Style::default().fg(theme.dim)),
        ]),
        Line::from(""),
        Line::from("Enter: preview dry-run diff   Esc: cancel").dim(),
    ];
    let p = Paragraph::new(lines).block(
        Block::bordered()
            .border_style(Style::default().fg(theme.border))
            .title(Line::from(title).bold()),
    );
    f.render_widget(p, rect);
}

fn render_diff(
    f: &mut Frame,
    area: Rect,
    plan: &[kctl_resources::PlannedChange],
    need_typed_confirm: bool,
    confirm_value: &str,
    target_count: usize,
    theme: &Palette,
) {
    let rect = popup(area, 86, 72);
    f.render_widget(Clear, rect);
    let will_change = plan
        .iter()
        .filter(|p| matches!(p.disposition, ChangeDisposition::WillChange))
        .count();
    let unchanged = plan
        .iter()
        .filter(|p| matches!(p.disposition, ChangeDisposition::Unchanged))
        .count();
    let skipped = plan.len().saturating_sub(will_change + unchanged);
    let mut lines: Vec<Line> = vec![
        Line::from(format!(
            " {target_count} targets — {will_change} will change | {unchanged} unchanged | {skipped} skipped"
        ))
        .bold(),
        Line::from(""),
    ];
    for p in plan.iter().take(18) {
        let (label, color) = match &p.disposition {
            ChangeDisposition::WillChange => ("CHANGE", theme.ok),
            ChangeDisposition::Unchanged => ("SAME  ", theme.dim),
            ChangeDisposition::NotApplicable { .. } => ("SKIP  ", theme.warn),
        };
        if p.fields.is_empty() {
            lines.push(Line::from(vec![
                Span::styled(format!(" {label} "), Style::default().fg(color)),
                Span::raw(p.resource_id.display_key()),
            ]));
        }
        for fld in &p.fields {
            lines.push(Line::from(vec![
                Span::styled(format!(" {label} "), Style::default().fg(color)),
                Span::raw(format!(
                    "{}  {}: {} -> {}",
                    p.resource_id.display_key(),
                    fld.field,
                    fld.before,
                    fld.after
                )),
            ]));
        }
    }
    if plan.len() > 18 {
        lines.push(Line::from(format!(" … {} more", plan.len() - 18)).dim());
    }
    lines.push(Line::from(""));
    if need_typed_confirm {
        lines.push(Line::from(Span::styled(
            " ⚠ multi-project pro-mode mutation — type apply to confirm:",
            Style::default()
                .fg(theme.error)
                .add_modifier(Modifier::BOLD),
        )));
        lines.push(Line::from(vec![
            Span::raw(" > "),
            Span::raw(confirm_value.to_string()),
            Span::styled("█", Style::default().fg(theme.dim)),
        ]));
    } else {
        lines.push(Line::from(" Enter: APPLY   Esc: cancel").bold());
    }
    let p = Paragraph::new(lines)
        .block(
            Block::bordered()
                .border_style(Style::default().fg(theme.accent))
                .title(Line::from(" Dry-run diff preview ").bold()),
        )
        .wrap(Wrap { trim: false });
    f.render_widget(p, rect);
}

fn render_help(f: &mut Frame, area: Rect) {
    let rect = popup(area, 70, 76);
    f.render_widget(Clear, rect);
    let text = "Views\n  1 CAI resources   2 Cloud Run   3 Cloud SQL\n  4 Memorystore Redis   5 AlloyDB\n  :cai / :run / :sql / :redis / :alloydb\n  : palette - Tab completes, Up/Down select, Enter runs\n\nScope\n  t toggle/focus scope tree; arrows navigate; Enter rescopes\n  :scope org/<id> | folder/<id> | proj/<id>[,<id>...]\n  :profile <name> switch org profile\n  m cycle env-mode filter (ALL/alpha/beta/pro)\n\nResources\n  / live filter: text, ~fuzzy, a|b, key=val, min>0, label:k=v; Esc clears\n  j/k g/G PgUp/PgDn navigate; Space select; Ctrl-a select all; Ctrl-e compact\n  S cycle sort column/direction; - back to previous view\n  Enter inspect raw JSON (arrows scroll, Esc close); y show id\n\nCloud Run (:run view)\n  s scale min/max instances (MIN [MAX], - skips a field)\n  n NAT port capacity audit (production projects)\n\nMaintenance (sql/redis/alloydb views)\n  w set window (DAY HOUR [TRACK])   u apply latest maintenance\n  r reschedule (SQL/Redis)   D deny period (AlloyDB)\n  every action previews a dry-run diff; Enter confirms\n  multi-project pro mutations require typing apply\n\nMonitoring (run/sql/redis/alloydb views)\n  M metrics + logs drill-down for the selected resource\n  Tab metrics/logs; [ ] range 1h/6h/24h/7d; r refresh; s severity\n  j/k navigate charts/logs; Esc close\n\nInvestigation (run/sql/redis/alloydb views)\n  I root-cause cockpit: error groups + alerts + slow traces\n  Tab errors/alerts/traces; Enter drill (trace waterfall + logs)\n  [ ] range; r refresh; Esc back/close. Works without tracing.\n\nDiagnose\n  X per-resource explain: ranked findings from config + logs + alerts\n  j/k scroll; r refresh; Esc close\n\nOperations\n  o toggle operations & log drawer (live LRO tracking)\n  R / Ctrl-R refresh discovery + scope\n  --readonly / defaults.readonly disables all mutations\n  q quit   ? this help";
    let p = Paragraph::new(text)
        .block(Block::bordered().title(Line::from(" Keybindings — Esc to close ").bold()))
        .wrap(Wrap { trim: true });
    f.render_widget(p, rect);
}

fn render_nat(f: &mut Frame, area: Rect, s: &NatSummary, theme: &Palette) {
    let rect = popup(area, 82, 66);
    f.render_widget(Clear, rect);
    let mut lines: Vec<Line> = vec![
        Line::from(format!(
            " {} — {} services/jobs | {} total instances (production)",
            s.scope, s.services_and_jobs, s.total_instances
        ))
        .bold(),
        Line::from(""),
        Line::from(format!(
            " AS-IS  ({} ports/inst): {} ports — {}% of 1 NAT IP, {} instances remaining",
            s.as_is.ports_per_instance,
            s.as_is.total_ports,
            s.as_is.nat_ip_capacity_pct,
            s.as_is.remaining_instances_per_nat_ip
        )),
        Line::from(format!(
            " TO-BE  ({} ports/inst): {} ports — {}% of 1 NAT IP, {} instances remaining",
            s.to_be.ports_per_instance,
            s.to_be.total_ports,
            s.to_be.nat_ip_capacity_pct,
            s.to_be.remaining_instances_per_nat_ip
        )),
        Line::from(""),
    ];
    for i in s.items.iter().take(12) {
        lines.push(Line::from(format!(
            " {:<20} {:<8} {:<26} {}",
            i.project, i.kind, i.name, i.instances
        )));
    }
    if s.items.len() > 12 {
        lines.push(Line::from(format!(" … {} more", s.items.len() - 12)).dim());
    }
    lines.push(Line::from(""));
    lines.push(Line::from(" Esc / n: close").dim());
    let p = Paragraph::new(lines)
        .block(
            Block::bordered()
                .border_style(Style::default().fg(theme.border))
                .title(Line::from(" NAT port capacity audit ").bold()),
        )
        .wrap(Wrap { trim: false });
    f.render_widget(p, rect);
}

fn sev_color(theme: &Palette, sev: &str) -> Color {
    match sev {
        "ERROR" | "CRITICAL" | "ALERT" | "EMERGENCY" => theme.error,
        "WARNING" => theme.warn,
        "INFO" | "NOTICE" => theme.ok,
        "DEBUG" => theme.dim,
        _ => theme.fg,
    }
}

fn metric_value(v: Option<f64>, unit: &str) -> String {
    match v {
        Some(x) if unit == "B" => format!("{:.0}", x),
        Some(x) => format!("{:.2}", x),
        None => "-".into(),
    }
}

fn render_metric_chart(
    f: &mut Frame,
    area: Rect,
    s: &kctl_resources::observability::MetricSeries,
    selected: bool,
    theme: &Palette,
) {
    let data: Vec<(f64, f64)> = s.points.iter().map(|p| (p.time, p.value)).collect();
    let (xmin, xmax) = match (data.first(), data.last()) {
        (Some(a), Some(b)) => (a.0, b.0.max(a.0 + 1.0)),
        _ => (0.0, 1.0),
    };
    let (mut ymin, mut ymax) = (f64::INFINITY, f64::NEG_INFINITY);
    for (_, v) in &data {
        ymin = ymin.min(*v);
        ymax = ymax.max(*v);
    }
    if !ymin.is_finite() {
        ymin = 0.0;
        ymax = 1.0;
    }
    if (ymax - ymin).abs() < 1e-9 {
        ymax = ymin + 1.0;
    }
    let border = if selected {
        theme.border_focused
    } else {
        theme.dim
    };
    let title = format!(
        " {}: {}{} ",
        s.title,
        metric_value(s.current, &s.unit),
        s.unit
    );
    let ds = ratatui::widgets::Dataset::default()
        .marker(ratatui::symbols::Marker::Braille)
        .graph_type(ratatui::widgets::GraphType::Line)
        .style(Style::default().fg(theme.accent))
        .data(&data);
    let chart = ratatui::widgets::Chart::new(vec![ds])
        .block(
            Block::bordered()
                .border_style(Style::default().fg(border))
                .title(Line::from(title).bold()),
        )
        .x_axis(ratatui::widgets::Axis::default().bounds([xmin, xmax]))
        .y_axis(
            ratatui::widgets::Axis::default()
                .bounds([ymin, ymax])
                .labels(vec![
                    Span::from(format!("{:.1}", ymin)),
                    Span::from(format!("{:.1}", ymax)),
                ]),
        );
    f.render_widget(chart, area);
}

fn render_explain(f: &mut Frame, area: Rect, state: &crate::app::ExplainState, theme: &Palette) {
    let rect = popup(area, 86, 82);
    f.render_widget(Clear, rect);
    let title = format!(
        " Explain: {} — [r] refresh  [j/k] scroll  [Esc] close ",
        state.title
    );
    let block = Block::bordered()
        .border_style(Style::default().fg(theme.border))
        .title(Line::from(title).bold());
    let inner = block.inner(rect);
    f.render_widget(block, rect);
    let parts = Layout::vertical([Constraint::Length(1), Constraint::Min(3)]).split(inner);
    let (crit, warn, info) =
        state
            .findings
            .iter()
            .fold((0, 0, 0), |(c, w, i), fnd| match fnd.severity {
                kctl_resources::explain::Severity::Critical => (c + 1, w, i),
                kctl_resources::explain::Severity::Warning => (c, w + 1, i),
                kctl_resources::explain::Severity::Info => (c, w, i + 1),
            });
    let status = if state.loading {
        format!(" {} gathering logs + alerts…", SPINNER[0])
    } else {
        format!(
            " {} findings — {} critical / {} warning / {} info",
            state.findings.len(),
            crit,
            warn,
            info
        )
    };
    f.render_widget(Paragraph::new(Line::from(status).dim()), parts[0]);
    let mut lines: Vec<Line> = Vec::new();
    if state.findings.is_empty() {
        lines.push(Line::from("no findings — resource looks healthy").dim());
    }
    for fnd in &state.findings {
        let (label, color) = match fnd.severity {
            kctl_resources::explain::Severity::Critical => ("CRITICAL", theme.error),
            kctl_resources::explain::Severity::Warning => ("WARNING", theme.warn),
            kctl_resources::explain::Severity::Info => ("INFO", theme.info),
        };
        lines.push(Line::from(vec![
            Span::styled(
                format!(" {label:8} "),
                Style::default().fg(color).add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                fnd.title.clone(),
                Style::default().add_modifier(Modifier::BOLD),
            ),
        ]));
        lines.push(Line::from(format!("          {}", fnd.detail)).dim());
        lines.push(Line::from(Span::styled(
            format!("          → {}", fnd.recommendation),
            Style::default().fg(theme.ok),
        )));
        lines.push(Line::from(""));
    }
    let p = Paragraph::new(lines)
        .scroll((state.scroll, 0))
        .wrap(Wrap { trim: true });
    f.render_widget(p, parts[1]);
}

fn render_monitor(f: &mut Frame, area: Rect, state: &crate::app::MonitorState, theme: &Palette) {
    let rect = popup(area, 94, 90);
    f.render_widget(Clear, rect);
    let title = format!(
        " Monitor: {} — {} [Tab] metrics/logs  [/] range  [r] refresh  [s] severity  [Esc] close ",
        state.target.display,
        state.range.label()
    );
    let block = Block::bordered()
        .border_style(Style::default().fg(theme.border))
        .title(Line::from(title).bold());
    let inner = block.inner(rect);
    f.render_widget(block, rect);
    let parts = Layout::vertical([Constraint::Length(1), Constraint::Min(3)]).split(inner);
    let status = if state.loading {
        format!(" {} loading…", SPINNER[0])
    } else {
        format!(
            " {} metrics • {} log entries • severity: {} • auto-refresh 15s",
            state.metrics.len(),
            state.logs.len(),
            state.severity.as_deref().unwrap_or("ALL")
        )
    };
    f.render_widget(Paragraph::new(Line::from(status).dim()), parts[0]);
    let body = parts[1];
    match state.tab {
        crate::app::MonitorTab::Metrics => {
            let n = state.metrics.len();
            if n == 0 {
                f.render_widget(Paragraph::new("no metric data (yet)"), body);
                return;
            }
            let cols = 2usize;
            let rows = n.div_ceil(cols);
            let row_constraints: Vec<Constraint> = (0..rows)
                .map(|_| Constraint::Ratio(1, rows as u32))
                .collect();
            let row_areas = Layout::vertical(row_constraints).split(body);
            for (ri, row_area) in row_areas.iter().enumerate() {
                let col_areas =
                    Layout::horizontal([Constraint::Percentage(50), Constraint::Percentage(50)])
                        .split(*row_area);
                for ci in 0..cols {
                    let idx = ri * cols + ci;
                    if idx >= n {
                        break;
                    }
                    render_metric_chart(
                        f,
                        col_areas[ci],
                        &state.metrics[idx],
                        idx == state.metric_sel,
                        theme,
                    );
                }
            }
        }
        crate::app::MonitorTab::Logs => {
            let lines: Vec<Line> = state
                .logs
                .iter()
                .map(|e| {
                    Line::from(vec![
                        Span::styled(format!("{} ", e.timestamp), Style::default().fg(theme.dim)),
                        Span::styled(
                            format!("{:9} ", e.severity),
                            Style::default().fg(sev_color(theme, &e.severity)),
                        ),
                        Span::raw(
                            kctl_core::redact::redact_text(&e.message)
                                .chars()
                                .take(140)
                                .collect::<String>(),
                        ),
                    ])
                })
                .collect();
            let p = Paragraph::new(lines)
                .block(Block::bordered().title(Line::from(" Logs (newest first) ").bold()))
                .scroll((state.log_scroll, 0))
                .wrap(Wrap { trim: false });
            f.render_widget(p, body);
        }
    }
}

fn inv_trend_spark(trend: &[i64]) -> String {
    const B: [char; 8] = ['▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'];
    if trend.is_empty() {
        return "-".into();
    }
    let max = *trend.iter().max().unwrap_or(&1).max(&1);
    trend
        .iter()
        .map(|v| B[(((*v as f64 / max as f64) * 7.0).round() as usize).min(7)])
        .collect()
}

fn inv_log_line(theme: &Palette, e: &kctl_gcp::logging::LogEntry) -> Line<'static> {
    Line::from(vec![
        Span::styled(format!("{} ", e.timestamp), Style::default().fg(theme.dim)),
        Span::styled(
            format!("{:9} ", e.severity),
            Style::default().fg(sev_color(theme, &e.severity)),
        ),
        Span::raw(
            kctl_core::redact::redact_text(&e.message)
                .chars()
                .take(160)
                .collect::<String>(),
        ),
    ])
}

fn span_depth(detail: &kctl_gcp::trace::TraceDetail, span: &kctl_gcp::trace::TraceSpan) -> usize {
    let mut d = 0;
    let mut pid = span.parent_span_id.clone();
    while !pid.is_empty() && d < 32 {
        d += 1;
        match detail.spans.iter().find(|s| s.span_id == pid) {
            Some(p) => pid = p.parent_span_id.clone(),
            None => break,
        }
    }
    d
}

fn render_investigate_drill(
    f: &mut Frame,
    area: Rect,
    drill: &crate::app::InvestigateDrill,
    scroll: u16,
    theme: &Palette,
) {
    let lines: Vec<Line> = match drill {
        crate::app::InvestigateDrill::Trace { detail, logs } => {
            let mut lines = vec![
                Line::from(format!(
                    " Trace {} — {} spans",
                    detail.trace_id,
                    detail.spans.len()
                ))
                .bold(),
                Line::from(""),
            ];
            for s in &detail.spans {
                let dur = (s.end - s.start) * 1000.0;
                let status = s.status_code.as_deref().unwrap_or("");
                let bad = status.starts_with('5') || status.starts_with('4');
                let color = if bad { theme.error } else { theme.fg };
                lines.push(Line::from(Span::styled(
                    format!(
                        "{}{}  {:.0}ms {}",
                        "  ".repeat(span_depth(detail, s)),
                        s.name,
                        dur,
                        status
                    ),
                    Style::default().fg(color),
                )));
            }
            lines.push(Line::from(""));
            lines.push(
                Line::from(format!(
                    " {} correlated logs (by trace id, across services):",
                    logs.len()
                ))
                .bold(),
            );
            for e in logs {
                lines.push(inv_log_line(theme, e));
            }
            lines
        }
        crate::app::InvestigateDrill::GroupLogs { name, logs } => {
            let mut lines = vec![
                Line::from(format!(" ERROR logs matching: {}", name)).bold(),
                Line::from(""),
            ];
            for e in logs {
                lines.push(inv_log_line(theme, e));
            }
            lines
        }
    };
    let p = Paragraph::new(lines)
        .block(Block::bordered().title(Line::from(" Drill-down — Esc back ").bold()))
        .scroll((scroll, 0))
        .wrap(Wrap { trim: false });
    f.render_widget(p, area);
}

fn render_investigate(
    f: &mut Frame,
    area: Rect,
    state: &crate::app::InvestigateState,
    theme: &Palette,
) {
    let rect = popup(area, 94, 90);
    f.render_widget(Clear, rect);
    let title = format!(
        " Investigate: {} — {}  [Tab] errors/alerts/traces  [Enter] drill  [/] range  [r] refresh  [Esc] back ",
        state.target.display,
        state.range.label()
    );
    let block = Block::bordered()
        .border_style(Style::default().fg(theme.border))
        .title(Line::from(title).bold());
    let inner = block.inner(rect);
    f.render_widget(block, rect);
    if let Some(drill) = &state.drill {
        render_investigate_drill(f, inner, drill, state.drill_scroll, theme);
        return;
    }
    let parts = Layout::vertical([
        Constraint::Length(1),
        Constraint::Length(1),
        Constraint::Min(3),
    ])
    .split(inner);
    let status = match &state.data {
        Some(d) => format!(
            " {} error groups ({}) • {} open alerts • {} traces{}",
            d.error_groups.len(),
            if d.error_reporting_available {
                "Error Reporting"
            } else {
                "log fallback"
            },
            d.alerts.len(),
            d.traces.len(),
            if d.tracing_available {
                ""
            } else {
                " • tracing not enabled"
            }
        ),
        None => " loading…".to_string(),
    };
    f.render_widget(Paragraph::new(Line::from(status).dim()), parts[0]);
    let mark = |t: crate::app::InvestigateTab| if state.tab == t { "*" } else { " " };
    let tabs = format!(
        " [{}] Errors   [{}] Alerts   [{}] Traces ",
        mark(crate::app::InvestigateTab::Errors),
        mark(crate::app::InvestigateTab::Alerts),
        mark(crate::app::InvestigateTab::Traces)
    );
    f.render_widget(Paragraph::new(Line::from(tabs).bold()), parts[1]);
    let body = parts[2];
    let Some(d) = &state.data else {
        f.render_widget(Paragraph::new("gathering signals…"), body);
        return;
    };
    let mut local = ratatui::widgets::TableState::default().with_selected(Some(state.sel));
    let table = match state.tab {
        crate::app::InvestigateTab::Errors => {
            let rows: Vec<Row> = d
                .error_groups
                .iter()
                .enumerate()
                .map(|(i, g)| {
                    let src = match g.source {
                        kctl_resources::investigate::GroupSource::ErrorReporting => "ER",
                        kctl_resources::investigate::GroupSource::Logs => "logs",
                    };
                    Row::new([
                        Cell::from((i + 1).to_string()),
                        Cell::from(g.count.to_string()).fg(theme.error),
                        Cell::from(inv_trend_spark(&g.trend)),
                        Cell::from(g.services.join(",")),
                        Cell::from(src),
                        Cell::from(g.name.chars().take(80).collect::<String>()),
                    ])
                })
                .collect();
            Table::new(
                rows,
                [
                    Constraint::Length(4),
                    Constraint::Length(8),
                    Constraint::Length(12),
                    Constraint::Length(18),
                    Constraint::Length(6),
                    Constraint::Min(20),
                ],
            )
            .header(
                Row::new(["#", "Count", "Trend", "Services", "Src", "Error"])
                    .style(Style::default().add_modifier(Modifier::BOLD)),
            )
        }
        crate::app::InvestigateTab::Alerts => {
            let rows: Vec<Row> = d
                .alerts
                .iter()
                .map(|a| {
                    Row::new([
                        Cell::from(a.state.clone()).fg(theme.error),
                        Cell::from(a.policy_name.clone()),
                        Cell::from(a.condition_name.clone()),
                        Cell::from(a.start_time.clone()),
                    ])
                })
                .collect();
            Table::new(
                rows,
                [
                    Constraint::Length(8),
                    Constraint::Length(28),
                    Constraint::Min(24),
                    Constraint::Length(24),
                ],
            )
            .header(
                Row::new(["State", "Policy", "Condition", "Start"])
                    .style(Style::default().add_modifier(Modifier::BOLD)),
            )
        }
        crate::app::InvestigateTab::Traces => {
            let rows: Vec<Row> = d
                .traces
                .iter()
                .map(|tr| {
                    Row::new([
                        Cell::from(format!("{:.0}", tr.latency_ms)).fg(theme.warn),
                        Cell::from(tr.root_name.clone()),
                        Cell::from(tr.span_count.to_string()),
                        Cell::from(tr.trace_id.clone()),
                    ])
                })
                .collect();
            Table::new(
                rows,
                [
                    Constraint::Length(12),
                    Constraint::Min(24),
                    Constraint::Length(7),
                    Constraint::Length(34),
                ],
            )
            .header(
                Row::new(["Latency(ms)", "Root span", "Spans", "Trace id"])
                    .style(Style::default().add_modifier(Modifier::BOLD)),
            )
        }
    };
    let table = table
        .block(Block::bordered())
        .row_highlight_style(Style::default().add_modifier(Modifier::REVERSED))
        .highlight_symbol("▶ ");
    f.render_stateful_widget(table, body, &mut local);
}
