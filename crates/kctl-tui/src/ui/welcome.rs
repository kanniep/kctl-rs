//! Service launcher landing page: lazy startup — zero API calls until the
//! user picks a GCP service (Cloud Run, Cloud SQL, Redis, AlloyDB, or CAI).
//! Degrades gracefully on short terminals.

use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Modifier, Style, Stylize};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, List, ListItem, Paragraph};

use crate::app::App;

pub(super) fn render_welcome(f: &mut Frame, area: Rect, app: &mut App) {
    let block = Block::bordered()
        .border_style(Style::default().fg(app.theme.border))
        .title(Line::from(" kctl — Choose a Service ").bold());
    let inner = block.inner(area);
    f.render_widget(block, area);
    if inner.height < 3 || inner.width < 20 {
        return;
    }
    let items = app.welcome_items();
    let header_h: u16 = if inner.height >= 12 {
        3
    } else if inner.height >= 8 {
        2
    } else {
        1
    };
    let show_hints = inner.height >= header_h + 4;
    let rows = Layout::vertical([
        Constraint::Length(header_h),
        Constraint::Min(3),
        Constraint::Length(u16::from(show_hints)),
    ])
    .split(inner);

    let header = vec![
        Line::from(Span::styled(
            " Select a GCP service to explore (auto-discovers accessible scopes) ",
            Style::default()
                .fg(app.theme.accent)
                .add_modifier(Modifier::BOLD),
        )),
        Line::from(format!(
            " profile: {}   quota: {}",
            app.profile_name, app.quota_label
        ))
        .dim(),
        Line::from(" Press 1-5 or Enter to open · P to narrow scope first · : for commands").dim(),
    ];
    let header: Vec<Line> = header.into_iter().take(usize::from(header_h)).collect();
    f.render_widget(Paragraph::new(header), rows[0]);

    let list_inner_h = usize::from(rows[1].height.saturating_sub(2));
    let sel = app.welcome_sel.min(items.len().saturating_sub(1));
    let offset = if list_inner_h == 0 || items.len() <= list_inner_h {
        0
    } else {
        sel.saturating_sub(list_inner_h / 2)
            .min(items.len() - list_inner_h)
    };
    let end = (offset + list_inner_h).min(items.len());
    let visible: Vec<ListItem> = items[offset..end]
        .iter()
        .enumerate()
        .map(|(i, it)| {
            let line_text = format!("  [{}] {:<20} {}", it.shortcut, it.name, it.summary);
            let style = if offset + i == sel {
                Style::default()
                    .fg(app.theme.accent)
                    .add_modifier(Modifier::BOLD | Modifier::REVERSED)
            } else {
                Style::default()
            };
            ListItem::new(Line::from(Span::styled(line_text, style)))
        })
        .collect();
    let list = List::new(visible).block(
        Block::bordered()
            .border_style(Style::default().fg(app.theme.border))
            .title(Line::from(" Services ").bold()),
    );
    f.render_widget(list, rows[1]);

    if show_hints {
        let hints = Line::from(
            " 1 Run · 2 SQL · 3 Redis · 4 AlloyDB · 5 CAI · P scope picker · : cmd · ? help ",
        )
        .dim();
        f.render_widget(Paragraph::new(hints), rows[2]);
    }
}
