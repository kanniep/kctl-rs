//! Resource table: a thin data-driven driver over the columns engine.

use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Modifier, Style, Stylize};
use ratatui::text::Line;
use ratatui::widgets::{Block, Cell, Row, Table};

use crate::app::{App, ColBorder, Column, Focus, TableGeom, Width, cell_value};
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
    // Data-driven columns: user :layout order (or view default); compact mode
    // hides secondary columns. The renderer is a thin driver over columns.rs.
    let columns = app.active_columns();
    // Auto-compact: when the pane cannot fit every column, drop secondary
    // columns by priority (sofka-style narrow-terminal degradation) instead
    // of squeezing cells. Explicit Ctrl-e compact still forces it.
    let needed: u32 = columns
        .iter()
        .map(|c| match c.width {
            Width::Fixed(n) | Width::Min(n) => u32::from(n),
        })
        .sum();
    // Never auto-compact away columns the user explicitly picked via C / :layout.
    let auto_compact = !app.has_custom_layout() && u32::from(area.width) < needed;
    let compact = app.compact || auto_compact;
    let cols: Vec<Column> = columns
        .into_iter()
        .filter(|c| !compact || !c.secondary)
        .collect();
    let visible = area.height.saturating_sub(3) as usize; // 2 borders + 1 header
    let total = app.filtered.len();
    let sel = app.table_state.selected().unwrap_or(0);
    let inner = Block::bordered().inner(area);
    let selection_width = if total == 0 { 0u16 } else { 2 }; // "▶ "
    let [_selection_area, columns_area] =
        Layout::horizontal([Constraint::Length(selection_width), Constraint::Fill(0)])
            .areas(Rect::new(0, 0, inner.width, 1));

    // Apply horizontal column pan (keeping `sel` pinned on the left) and
    // viewport-window columns to those that fit in `columns_area.width`.
    // Without viewport windowing, ratatui's Cassowary solver squashes all
    // columns proportionally when sum(widths) > width, breaking drag-resize.
    let pinned = usize::from(cols.first().is_some_and(|c| c.key == "sel"));
    let max_pan = cols.len().saturating_sub(pinned + 1);
    app.col_scroll = app.col_scroll.min(max_pan);
    let mut visible_cols: Vec<Column> = cols[..pinned].to_vec();
    let mut used: u16 = visible_cols
        .iter()
        .map(|c| match c.width {
            Width::Fixed(n) | Width::Min(n) => n,
        })
        .sum();
    let mut hidden_right: usize = 0;
    let tail = &cols[pinned + app.col_scroll..];
    for (idx, c) in tail.iter().enumerate() {
        let w = match c.width {
            Width::Fixed(n) | Width::Min(n) => n,
        };
        let sep = u16::from(!visible_cols.is_empty());
        // Always include at least one data column so the table is never empty.
        if idx > 0 && used.saturating_add(sep).saturating_add(w) > columns_area.width {
            hidden_right = tail.len() - idx;
            break;
        }
        used = used.saturating_add(sep).saturating_add(w);
        visible_cols.push(*c);
    }
    let cols = visible_cols;
    match (app.col_scroll, hidden_right) {
        (0, 0) => {}
        (l, 0) => title.push_str(&format!("· ← +{l} ")),
        (0, r) => title.push_str(&format!("· +{r} → ")),
        (l, r) => title.push_str(&format!("· ← +{l} / +{r} → ")),
    }
    if app.compact {
        title.push_str("· compact ");
    } else if auto_compact {
        title.push_str("· auto-compact ");
    }
    let header = Row::new(cols.iter().map(|c| Cell::from(c.title)).collect::<Vec<_>>())
        .style(Style::default().add_modifier(Modifier::BOLD));
    // When more columns exist off-screen, keep Min columns at their base width
    // so dragging any separator resizes predictably instead of fighting Fill.
    let widths: Vec<Constraint> = cols
        .iter()
        .map(|c| match c.width {
            Width::Fixed(n) => Constraint::Length(n),
            Width::Min(n) if hidden_right > 0 => Constraint::Length(n),
            Width::Min(n) => Constraint::Min(n),
        })
        .collect();
    let col_rects = Layout::horizontal(widths.clone())
        .spacing(1)
        .split(columns_area);
    app.table_geom = TableGeom {
        inner,
        offset: 0,
        first_row_y: inner.y + 1,
        borders: cols
            .iter()
            .enumerate()
            .filter(|(_, c)| c.key != "sel")
            .map(|(i, c)| {
                // Every column's separator sits immediately to its right
                // (col_rects already include the selection-symbol offset).
                // When the last column is flush with the pane border, clamp to
                // inner.right() (the table's right border line) so it stays draggable.
                let x = (inner.x + col_rects[i].x + col_rects[i].width).min(inner.right());
                ColBorder {
                    x,
                    key: c.key.to_string(),
                    width: col_rects[i].width,
                }
            })
            .collect(),
    };
    let offset = if visible == 0 || total <= visible || sel < visible {
        0
    } else {
        (sel + 1 - visible).min(total - visible)
    };
    let end = (offset + visible).min(total);
    app.table_geom.offset = offset;
    app.table_geom.first_row_y = inner.y + 1;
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
    // Visible grab handles: ratatui leaves the 1-cell column gap blank, so
    // paint a separator into it — solid in the header, faint in the body —
    // so users can see exactly where to drag to resize a column.
    let buf = f.buffer_mut();
    for b in &app.table_geom.borders {
        // Skip only when flush with the pane's right border (already drawn).
        if b.x >= inner.right() {
            continue;
        }
        for y in inner.y..inner.bottom() {
            let (ch, color) = if y == inner.y {
                ('│', app.theme.border)
            } else {
                ('┊', app.theme.dim)
            };
            buf[(b.x, y)]
                .set_char(ch)
                .set_style(Style::default().fg(color));
        }
    }
}
