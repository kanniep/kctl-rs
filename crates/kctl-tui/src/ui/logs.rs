//! Full-screen Cloud Logging live stream viewer (`l` on a resource).
//! Polls Cloud Logging v2 asynchronously when following, with severity filter,
//! client-side text search (`/`), pause/resume (`f`/`Space`), and wrap (`w`).

use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Modifier, Style, Stylize};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Paragraph, Wrap};

use super::monitor::sev_color;
use crate::app::{App, LogsState, SPINNER};

fn short_ts(ts: &str) -> &str {
    // 2026-04-12T10:15:30.123456Z -> 10:15:30
    ts.split('T')
        .nth(1)
        .map(|t| t.get(..8).unwrap_or(t))
        .unwrap_or(ts)
}

pub(super) fn render_logs(f: &mut Frame, area: Rect, state: &mut LogsState, app: &App) {
    let live_tag = if state.loading {
        format!("{} FETCH", SPINNER[app.spinner % SPINNER.len()])
    } else if state.follow {
        "● LIVE".into()
    } else {
        "⏸ PAUSED".into()
    };
    let sev_label = state.severity.as_deref().unwrap_or("ALL");
    let filt = if state.filter.is_empty() {
        String::new()
    } else {
        format!(" · /{}", state.filter)
    };
    let title = format!(
        " Logs: {} · {live_tag} · sev:{sev_label}{filt} ({} lines) [f follow · s sev · / filter · w wrap · r refresh · Esc back] ",
        state.title,
        state.entries.len()
    );
    let block = Block::bordered()
        .border_style(Style::default().fg(app.theme.border_focused))
        .title(Line::from(title).bold());
    let inner = block.inner(area);
    f.render_widget(block, area);
    if inner.height == 0 || inner.width == 0 {
        return;
    }

    let (body_area, filter_area) = if state.filtering {
        let parts = Layout::vertical([Constraint::Min(1), Constraint::Length(1)]).split(inner);
        (parts[0], Some(parts[1]))
    } else {
        (inner, None)
    };

    if let Some(err) = &state.error
        && state.entries.is_empty()
    {
        let p = Paragraph::new(Line::from(Span::styled(
            format!(" error fetching logs: {err}"),
            Style::default().fg(app.theme.error),
        )))
        .wrap(Wrap { trim: false });
        f.render_widget(p, body_area);
    } else {
        let needle = state.filter.to_ascii_lowercase();
        let mut lines: Vec<Line> = state
            .entries
            .iter()
            .filter(|e| {
                needle.is_empty()
                    || e.message.to_ascii_lowercase().contains(&needle)
                    || e.severity.to_ascii_lowercase().contains(&needle)
            })
            .map(|e| {
                let sev = e.severity.as_str();
                let color = sev_color(&app.theme, sev);
                Line::from(vec![
                    Span::styled(
                        format!("{} ", short_ts(&e.timestamp)),
                        Style::default().fg(app.theme.dim),
                    ),
                    Span::styled(
                        format!("{sev:<8} "),
                        Style::default().fg(color).add_modifier(Modifier::BOLD),
                    ),
                    Span::raw(e.message.replace('\n', " ↵ ")),
                ])
            })
            .collect();
        if lines.is_empty() {
            let msg = if state.loading {
                " Loading Cloud Logging entries…"
            } else {
                " (no log entries matching current filter)"
            };
            lines.push(Line::from(msg).dim());
        }
        let visible_h = usize::from(body_area.height);
        let max_scroll = lines.len().saturating_sub(visible_h) as u16;
        if state.follow || state.scroll > max_scroll {
            state.scroll = max_scroll;
        }
        let mut p = Paragraph::new(lines).scroll((state.scroll, 0));
        if app.detail_wrap {
            p = p.wrap(Wrap { trim: false });
        }
        f.render_widget(p, body_area);
    }

    if let Some(fa) = filter_area {
        let prompt = Line::from(vec![
            Span::styled(
                " /",
                Style::default()
                    .fg(app.theme.accent)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw(state.filter.as_str()),
            Span::styled("█", Style::default().fg(app.theme.accent)),
        ]);
        f.render_widget(Paragraph::new(prompt), fa);
    }
}
