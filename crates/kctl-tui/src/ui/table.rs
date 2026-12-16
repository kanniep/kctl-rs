//! Resource table: a thin data-driven driver over the columns engine.

use ratatui::Frame;
use ratatui::layout::{Constraint, Rect};
use ratatui::style::{Modifier, Style, Stylize};
use ratatui::text::Line;
use ratatui::widgets::{Block, Cell, Row, Table};

use crate::app::{App, Column, Focus, Width, cell_value};
use kctl_core::thresholds::{Band, min_instances_band};

pub(super) fn render_table(f: &mut Frame, area: Rect, app: &mut App) {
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
    // Data-driven columns: user :layout order (or view default); compact mode
    // hides secondary columns. The renderer is a thin driver over columns.rs.
    let columns = app.active_columns();
    let compact = app.compact;
    let cols: Vec<Column> = columns
        .into_iter()
        .filter(|c| !compact || !c.secondary)
        .collect();
    let header = Row::new(cols.iter().map(|c| Cell::from(c.title)).collect::<Vec<_>>())
        .style(Style::default().add_modifier(Modifier::BOLD));
    let widths: Vec<Constraint> = cols
        .iter()
        .map(|c| match c.width {
            Width::Fixed(n) => Constraint::Length(n),
            Width::Min(n) => Constraint::Min(n),
        })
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
            let cells: Vec<Cell> = cols
                .iter()
                .map(|c| {
                    if c.key == "sel" {
                        return Cell::from(marker);
                    }
                    let cell = Cell::from(cell_value(row, c.key));
                    match c.key {
                        "min" => {
                            let color = match row.run().map(|r| min_instances_band(r.min_instances))
                            {
                                Some(Band::Warn) => app.theme.warn,
                                Some(Band::Critical) => app.theme.error,
                                _ => app.theme.ok,
                            };
                            cell.fg(color)
                        }
                        "status" => {
                            let color = if let Some(run) = row.run() {
                                if run.status_display() == "RECONCILING" {
                                    app.theme.warn
                                } else {
                                    app.theme.ok
                                }
                            } else if let Some(ma) = row.ma() {
                                match ma.status.as_str() {
                                    "UPDATE_AVAILABLE" => app.theme.warn,
                                    "NO_WINDOW" => app.theme.error,
                                    "SCHEDULED" => app.theme.info,
                                    _ => app.theme.ok,
                                }
                            } else {
                                app.theme.ok
                            };
                            cell.fg(color)
                        }
                        _ => cell,
                    }
                })
                .collect();
            Row::new(cells)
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
