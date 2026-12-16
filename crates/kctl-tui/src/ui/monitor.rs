//! Monitor modal rendering (metrics grid + log tail).

use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Style, Stylize};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Clear, Paragraph, Wrap};

use crate::app::SPINNER;
use crate::theme::Palette;

use super::popup;

pub(super) fn sev_color(theme: &Palette, sev: &str) -> Color {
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

pub(super) fn render_monitor(
    f: &mut Frame,
    area: Rect,
    state: &crate::app::MonitorState,
    theme: &Palette,
) {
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
        let refresh = if state.paused {
            "paused ([p] resume)".to_string()
        } else {
            format!("{}s ([R] rate, [p] pause)", state.refresh_secs)
        };
        format!(
            " {} metrics • {} log entries • severity: {} • auto-refresh {}",
            state.metrics.len(),
            state.logs.len(),
            state.severity.as_deref().unwrap_or("ALL"),
            refresh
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
