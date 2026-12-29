//! Operations, API & Log bottom drawer renderer.
//!
//! Separates the three streams (Operations LRO, HTTP API audit calls, and
//! Application Log) with a pinned tab bar (`All | Ops | API | Log`),
//! live item/error counts, colored section dividers, and aligned status pills.

use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Modifier, Style, Stylize};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Paragraph, Wrap};

use crate::app::{App, DrawerTab};
use crate::theme::Palette;
use crate::ui::wrapped_line_count;

/// Max API calls shown inline in the combined `All` tab so API traffic never buries Log.
const ALL_TAB_API_LIMIT: usize = 12;

pub(super) fn render_drawer(f: &mut Frame, area: Rect, app: &mut App) {
    let audit_entries: Vec<kctl_gcp::client::AuditEntry> = {
        let q = app.audit.lock().unwrap();
        q.iter().rev().cloned().collect()
    };

    let ops_count = app.ops.len();
    let ops_errs = app
        .ops
        .iter()
        .filter(|o| o.error.is_some() || o.status.as_deref() == Some("ERROR"))
        .count();
    let api_count = audit_entries.len();
    let api_errs = audit_entries
        .iter()
        .filter(|e| !(200..300).contains(&e.status))
        .count();
    let log_count = app.log.len();
    let log_warns = app
        .log
        .iter()
        .filter(|m| m.starts_with("[warning]") || super::contains_ascii_ignore_case(m, "error"))
        .count();

    let title = format!(
        " Operations, API & Log · {} ([ ] tab · click tab · w wrap · o close) ",
        app.drawer_tab.label()
    );
    let block = Block::bordered()
        .border_style(Style::default().fg(app.theme.border))
        .title(Line::from(title).bold());
    let inner = block.inner(area);
    f.render_widget(block, area);
    if inner.height == 0 || inner.width == 0 {
        return;
    }

    let (tab_area, body_area) = if inner.height >= 2 {
        let rows = Layout::vertical([Constraint::Length(1), Constraint::Min(1)]).split(inner);
        (Some(rows[0]), rows[1])
    } else {
        (None, inner)
    };

    app.drawer_tab_rects.clear();
    if let Some(tabs_rect) = tab_area {
        render_tab_bar(
            f,
            tabs_rect,
            app.drawer_tab,
            &app.theme,
            (ops_count, ops_errs),
            (api_count, api_errs),
            (log_count, log_warns),
            &mut app.drawer_tab_rects,
        );
    }

    let mut lines: Vec<Line<'static>> = Vec::new();
    let width = body_area.width as usize;

    match app.drawer_tab {
        DrawerTab::All => {
            push_ops_section(&mut lines, app, width, true);
            push_api_section(
                &mut lines,
                &audit_entries,
                api_errs,
                &app.theme,
                width,
                true,
                Some(ALL_TAB_API_LIMIT),
            );
            push_log_section(&mut lines, app, log_warns, width, true);
        }
        DrawerTab::Ops => {
            push_ops_section(&mut lines, app, width, false);
        }
        DrawerTab::Api => {
            push_api_section(
                &mut lines,
                &audit_entries,
                api_errs,
                &app.theme,
                width,
                false,
                None,
            );
        }
        DrawerTab::Log => {
            push_log_section(&mut lines, app, log_warns, width, false);
        }
    }

    let inner_w = body_area.width.max(1);
    let total = wrapped_line_count(&lines, inner_w);
    let inner_h = body_area.height;
    app.drawer_scroll = app.drawer_scroll.min(total.saturating_sub(inner_h));

    let mut p = Paragraph::new(lines);
    if app.detail_wrap {
        p = p.wrap(Wrap { trim: false });
    }
    f.render_widget(p.scroll((app.drawer_scroll, 0)), body_area);
}

#[allow(clippy::too_many_arguments)]
fn render_tab_bar(
    f: &mut Frame,
    area: Rect,
    active: DrawerTab,
    theme: &Palette,
    (ops_n, ops_err): (usize, usize),
    (api_n, api_err): (usize, usize),
    (log_n, log_warn): (usize, usize),
    hitboxes: &mut Vec<(Rect, DrawerTab)>,
) {
    let mut spans: Vec<Span<'static>> = vec![Span::raw(" ")];
    let mut x = area.x.saturating_add(1);

    let tab_spec = [
        (DrawerTab::All, "All".to_string(), 0usize, theme.fg),
        (
            DrawerTab::Ops,
            if ops_err > 0 {
                format!("Ops ({ops_n} · {ops_err} err)")
            } else {
                format!("Ops ({ops_n})")
            },
            ops_err,
            theme.accent,
        ),
        (
            DrawerTab::Api,
            if api_err > 0 {
                format!("API ({api_n} · {api_err} err)")
            } else {
                format!("API ({api_n})")
            },
            api_err,
            theme.info,
        ),
        (
            DrawerTab::Log,
            if log_warn > 0 {
                format!("Log ({log_n} · {log_warn} warn)")
            } else {
                format!("Log ({log_n})")
            },
            log_warn,
            theme.warn,
        ),
    ];

    for (tab, label, alerts, accent) in tab_spec {
        let is_active = tab == active;
        let style = if is_active {
            Style::default()
                .bg(theme.selection_bg)
                .fg(theme.selection_fg)
                .add_modifier(Modifier::BOLD)
        } else if alerts > 0 && tab != DrawerTab::Log {
            Style::default().fg(theme.error)
        } else if alerts > 0 {
            Style::default().fg(theme.warn)
        } else {
            Style::default().fg(accent)
        };
        let pill = format!(" {label} ");
        let w = pill.chars().count() as u16;
        if x < area.right() {
            let clipped_w = w.min(area.right().saturating_sub(x));
            hitboxes.push((Rect::new(x, area.y, clipped_w, 1), tab));
        }
        x = x.saturating_add(w).saturating_add(3);
        spans.push(Span::styled(pill, style));
        spans.push(Span::styled(" │ ", Style::default().fg(theme.dim)));
    }
    // Remove trailing separator.
    if spans.len() > 1 {
        spans.pop();
    }
    f.render_widget(Paragraph::new(Line::from(spans)), area);
}

fn section_divider(title: &str, color: ratatui::style::Color, width: usize) -> Line<'static> {
    let prefix = format!("━━ {title} ");
    let used = prefix.chars().count();
    let fill = width.saturating_sub(used + 1).min(120);
    let rule = "━".repeat(fill);
    Line::from(Span::styled(
        format!("{prefix}{rule}"),
        Style::default().fg(color).add_modifier(Modifier::BOLD),
    ))
}

fn push_ops_section(lines: &mut Vec<Line<'static>>, app: &App, width: usize, show_header: bool) {
    if show_header {
        if app.ops.is_empty() {
            return;
        }
        lines.push(section_divider(
            &format!("Operations (LRO) ({})", app.ops.len()),
            app.theme.accent,
            width,
        ));
    }
    if app.ops.is_empty() {
        lines.push(Line::from(Span::styled(
            "  No long-running operations recorded yet.",
            Style::default().fg(app.theme.dim),
        )));
        return;
    }
    for op in &app.ops {
        let status = op.status.as_deref().unwrap_or(&op.phase);
        let (badge, color) = if op.error.is_some() || status == "ERROR" {
            ("FAIL", app.theme.error)
        } else if op.status.is_some() {
            ("DONE", app.theme.ok)
        } else {
            ("RUN ", app.theme.warn)
        };
        let mut spans = vec![
            Span::raw(" "),
            Span::styled(
                format!(" {badge} "),
                Style::default()
                    .fg(app.theme.selection_fg)
                    .bg(color)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw(" "),
            Span::styled(op.op_key.clone(), Style::default().fg(app.theme.fg)),
            Span::styled(
                format!("  {status} ({:.1}s)", op.elapsed_ms as f64 / 1000.0),
                Style::default().fg(app.theme.dim),
            ),
        ];
        if let Some(err) = &op.error {
            spans.push(Span::styled(
                format!("  {err}"),
                Style::default().fg(app.theme.error),
            ));
        }
        lines.push(Line::from(spans));
    }
    if show_header {
        lines.push(Line::from(""));
    }
}

/// Split `https://run.googleapis.com/v2/projects/...` into `("run", "v2/projects/...")`.
fn split_api_url(url: &str) -> (String, String) {
    let stripped = url.split_once("://").map(|(_, r)| r).unwrap_or(url);
    let Some((host, path)) = stripped.split_once('/') else {
        return (stripped.to_string(), String::new());
    };
    let svc = host
        .strip_suffix(".googleapis.com")
        .unwrap_or(host)
        .to_string();
    (svc, format!("/{path}"))
}

fn push_api_section(
    lines: &mut Vec<Line<'static>>,
    entries: &[kctl_gcp::client::AuditEntry],
    err_count: usize,
    theme: &Palette,
    width: usize,
    show_header: bool,
    limit: Option<usize>,
) {
    if show_header {
        if entries.is_empty() {
            return;
        }
        let heading = if err_count > 0 {
            format!("API Calls ({} · {err_count} err)", entries.len())
        } else {
            format!("API Calls ({})", entries.len())
        };
        lines.push(section_divider(&heading, theme.info, width));
    }
    if entries.is_empty() {
        lines.push(Line::from(Span::styled(
            "  No API calls recorded yet.",
            Style::default().fg(theme.dim),
        )));
        return;
    }

    let shown = limit.map(|l| entries.len().min(l)).unwrap_or(entries.len());
    for e in entries.iter().take(shown) {
        let status_color = if (200..300).contains(&e.status) {
            theme.ok
        } else if e.status == 429 {
            theme.warn
        } else {
            theme.error
        };
        let latency_color = if e.ms >= 1500 { theme.warn } else { theme.dim };
        let (svc, path) = split_api_url(&e.url);

        let spans = vec![
            Span::raw(" "),
            Span::styled(
                format!(" {:>3} ", e.status),
                Style::default()
                    .fg(theme.selection_fg)
                    .bg(status_color)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw(" "),
            Span::styled(
                format!("{:<6}", e.method),
                Style::default().fg(theme.fg).add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                format!("{:>5}ms ", e.ms),
                Style::default().fg(latency_color),
            ),
            Span::styled(
                format!("[{svc}] "),
                Style::default().fg(theme.info).add_modifier(Modifier::BOLD),
            ),
            Span::styled(path, Style::default().fg(theme.fg)),
        ];
        lines.push(Line::from(spans));
    }
    if let Some(lim) = limit
        && entries.len() > lim
    {
        lines.push(Line::from(Span::styled(
            format!(
                "  … +{} older API calls (press ] to open API tab)",
                entries.len() - lim
            ),
            Style::default().fg(theme.dim),
        )));
    }
    if show_header {
        lines.push(Line::from(""));
    }
}

fn push_log_section(
    lines: &mut Vec<Line<'static>>,
    app: &App,
    warn_count: usize,
    width: usize,
    show_header: bool,
) {
    if show_header {
        let heading = if warn_count > 0 {
            format!("Log ({} · {warn_count} warn)", app.log.len())
        } else {
            format!("Log ({})", app.log.len())
        };
        lines.push(section_divider(&heading, app.theme.warn, width));
    }
    if app.log.is_empty() {
        lines.push(Line::from(Span::styled(
            "  No log entries yet.",
            Style::default().fg(app.theme.dim),
        )));
        return;
    }
    for msg in &app.log {
        let (badge, color, body) = if let Some(rest) = msg.strip_prefix("[warning]") {
            ("WARN", app.theme.warn, rest.trim_start())
        } else if super::contains_ascii_ignore_case(msg, "error")
            || super::contains_ascii_ignore_case(msg, "failed")
        {
            ("ERR ", app.theme.error, msg.as_str())
        } else {
            ("INFO", app.theme.dim, msg.as_str())
        };
        lines.push(Line::from(vec![
            Span::raw(" "),
            Span::styled(
                format!("[{badge}]"),
                Style::default().fg(color).add_modifier(Modifier::BOLD),
            ),
            Span::raw(" "),
            Span::styled(
                body.to_string(),
                Style::default().fg(if badge == "INFO" { app.theme.fg } else { color }),
            ),
        ]));
    }
}
