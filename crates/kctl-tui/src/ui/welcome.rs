//! Service launcher landing page: lazy startup — zero API calls until the
//! user picks a GCP service (Cloud Run, Cloud SQL, Redis, AlloyDB, or CAI).
//! Shows the 3D block ASCII logo on roomy terminals; degrades gracefully
//! (compact banner / no banner) on short or narrow ones.

use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Modifier, Style, Stylize};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, List, ListItem, Paragraph};

use crate::app::App;
use crate::ui::logo;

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

    // Logo tiers: wide block art (7 rows incl. tagline), compact banner (1),
    // or none — always leaving room for the header and >= 4 service rows.
    let show_wide_logo = logo::wide_fits(inner.width, inner.height);
    let show_compact_logo = !show_wide_logo && inner.width >= 44 && inner.height >= 14;
    let logo_h: u16 = if show_wide_logo {
        logo::LOGO_WIDE_HEIGHT + 1
    } else if show_compact_logo {
        1
    } else {
        0
    };

    let header_h: u16 = if inner.height >= logo_h + 12 {
        3
    } else if inner.height >= logo_h + 8 {
        2
    } else {
        1
    };
    let show_hints = inner.height >= logo_h + header_h + 4;
    let rows = Layout::vertical([
        Constraint::Length(logo_h),
        Constraint::Length(header_h),
        Constraint::Min(3),
        Constraint::Length(u16::from(show_hints)),
    ])
    .split(inner);

    if show_wide_logo {
        f.render_widget(
            Paragraph::new(logo::wide_logo_lines(inner.width, &app.theme)),
            rows[0],
        );
    } else if show_compact_logo {
        f.render_widget(Paragraph::new(logo::compact_logo_line(&app.theme)), rows[0]);
    }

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
        Line::from(" Press 1-6 or Enter to open · P to narrow scope first · : for commands").dim(),
    ];
    let header: Vec<Line> = header.into_iter().take(usize::from(header_h)).collect();
    f.render_widget(Paragraph::new(header), rows[1]);

    let list_inner_h = usize::from(rows[2].height.saturating_sub(2));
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
    f.render_widget(list, rows[2]);

    if show_hints {
        let hints = Line::from(
            " 1 Run · 2 SQL · 3 Redis · 4 AlloyDB · 5 CAI · 6 IAM · 7 Secrets · 8 Storage · P picker · : cmd · ? help ",
        )
        .dim();
        f.render_widget(Paragraph::new(hints), rows[3]);
    }
}
