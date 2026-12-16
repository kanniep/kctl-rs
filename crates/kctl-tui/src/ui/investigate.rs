//! Investigation cockpit rendering (error groups / alerts / traces + drill).

use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Modifier, Style, Stylize};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Cell, Clear, Paragraph, Row, Table, Wrap};

use crate::theme::Palette;

use super::monitor::sev_color;
use super::popup;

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
        crate::app::InvestigateDrill::Pulse(p) => render_pulse_lines(p, theme),
    };
    let p = Paragraph::new(lines)
        .block(Block::bordered().title(Line::from(" Drill-down — Esc back ").bold()))
        .scroll((scroll, 0))
        .wrap(Wrap { trim: false });
    f.render_widget(p, area);
}

fn render_pulse_lines(p: &kctl_resources::pulse::Pulse, theme: &Palette) -> Vec<Line<'static>> {
    use kctl_resources::pulse::Health;
    let (label, color) = match p.health {
        Health::Critical => ("CRITICAL", theme.error),
        Health::Degraded => ("DEGRADED", theme.warn),
        Health::Healthy => ("HEALTHY", theme.ok),
    };
    let mut lines = vec![
        Line::from(vec![
            Span::raw(" Health: "),
            Span::styled(label, Style::default().fg(color).bold()),
        ]),
        Line::from(""),
        Line::from(format!(" Firing alerts:   {}", p.firing_alerts)),
        Line::from(format!(
            " Error groups:    {} ({} occurrences)",
            p.error_groups, p.error_occurrences
        )),
        Line::from(format!(
            " Slow traces:     {} (slowest {:.0}ms)",
            p.slow_traces, p.slowest_ms
        )),
        Line::from(""),
    ];
    if let Some(a) = &p.top_alert {
        lines.push(Line::from(format!(" Top alert:       {a}")));
    }
    if let Some(e) = &p.top_error {
        lines.push(Line::from(format!(" Top error:       {e}")));
    }
    lines.push(Line::from(""));
    lines.push(Line::from(format!(
        " Tracing: {}   Error Reporting: {}",
        if p.tracing_available {
            "available"
        } else {
            "disabled"
        },
        if p.error_reporting_available {
            "available"
        } else {
            "logs fallback"
        },
    )));
    lines
}

pub(super) fn render_investigate(
    f: &mut Frame,
    area: Rect,
    state: &crate::app::InvestigateState,
    theme: &Palette,
) {
    let rect = popup(area, 94, 90);
    f.render_widget(Clear, rect);
    let title = format!(
        " Investigate: {} — {}  [Tab] errors/alerts/traces  [Enter] drill  [P] pulse  [/] range  [r] refresh  [Esc] back ",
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
        Some(d) => {
            let refresh = if state.paused {
                "paused ([p] resume)".to_string()
            } else {
                format!("{}s ([R] rate, [p] pause)", state.refresh_secs)
            };
            format!(
                " {} error groups ({}) • {} open alerts • {} traces{} • auto-refresh {}",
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
                },
                refresh
            )
        }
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
