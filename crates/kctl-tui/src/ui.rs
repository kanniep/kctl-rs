//! Rendering: status bar, scope tree, resource table, inspector/drawer, overlays.
//! Pure functions over App state — no I/O, snapshot-testable with TestBackend.

use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect, Size};
use ratatui::style::{Color, Modifier, Style, Stylize};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Cell, Clear, Paragraph, Row, Table, Wrap};
use tui_scrollview::ScrollView;
use tui_tree_widget::Tree;

use crate::app::{App, Focus, InputMode, SPINNER, short_type};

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
    render_hints(f, rows[3]);
    if app.help_open {
        render_help(f, area);
    }
}

fn render_status(f: &mut Frame, area: Rect, app: &App) {
    let mut spans = vec![
        Span::styled(
            " kctl ",
            Style::default()
                .fg(Color::Black)
                .bg(Color::Cyan)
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
    if app.loading {
        spans.push(Span::styled(
            format!("{} {} ", SPINNER[app.spinner], app.status),
            Style::default().fg(Color::Yellow),
        ));
    } else {
        spans.push(Span::styled(
            format!("{} ", app.status),
            Style::default().fg(Color::Green),
        ));
    }
    spans.push(Span::styled(
        format!(
            "│ {}/{} shown │ {} sel ",
            app.filtered.len(),
            app.assets.len(),
            app.selected.len()
        ),
        Style::default().fg(Color::DarkGray),
    ));
    f.render_widget(Paragraph::new(Line::from(spans)), area);
}

fn render_tree(f: &mut Frame, area: Rect, app: &mut App) {
    let border = if app.focus == Focus::Tree {
        Color::Cyan
    } else {
        Color::DarkGray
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
        Color::Cyan
    } else {
        Color::DarkGray
    };
    let filter = if app.filter_text.is_empty() {
        "-".to_string()
    } else {
        app.filter_text.clone()
    };
    let title = format!(" {} — /: {} ", app.view.label(), filter);
    let header = Row::new(["SEL", "PROJECT", "TYPE", "LOCATION", "NAME", "STATE"])
        .style(Style::default().add_modifier(Modifier::BOLD));
    let rows: Vec<Row> = app
        .filtered
        .iter()
        .map(|&idx| {
            let a = &app.assets[idx];
            let marker = if app.selected.contains(&idx) {
                "[x]"
            } else {
                "[ ]"
            };
            Row::new([
                Cell::from(marker),
                Cell::from(a.project.clone()),
                Cell::from(short_type(&a.asset_type)),
                Cell::from(a.location.clone()),
                Cell::from(a.name.clone()),
                Cell::from(a.state.clone()),
            ])
        })
        .collect();
    let widths = [
        Constraint::Length(4),
        Constraint::Length(20),
        Constraint::Length(24),
        Constraint::Length(18),
        Constraint::Min(16),
        Constraint::Length(10),
    ];
    let table = Table::new(rows, widths)
        .header(header)
        .block(
            Block::bordered()
                .border_style(Style::default().fg(border))
                .title(Line::from(title).bold()),
        )
        .row_highlight_style(Style::default().add_modifier(Modifier::REVERSED))
        .highlight_symbol("▶ ");
    f.render_stateful_widget(table, area, &mut app.table_state);
}

fn render_inspector(f: &mut Frame, area: Rect, app: &mut App) {
    let block = Block::bordered()
        .border_style(Style::default().fg(Color::Cyan))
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
    let text = app.log.iter().cloned().collect::<Vec<_>>().join("\n");
    let p = Paragraph::new(text)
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
                .fg(Color::Yellow)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw(app.input.value().to_string()),
        Span::styled("█", Style::default().fg(Color::DarkGray)),
    ]);
    f.render_widget(Paragraph::new(line), area);
}

fn render_hints(f: &mut Frame, area: Rect) {
    let line = Line::from(
        " [:] cmd  [/] filter  [t] tree  [Space] select  [Enter] inspect  [m] mode  [o] log  [R] refresh  [?] help  [q] quit",
    )
    .dim();
    f.render_widget(Paragraph::new(line), area);
}

fn render_help(f: &mut Frame, area: Rect) {
    let v = Layout::vertical([
        Constraint::Percentage(12),
        Constraint::Percentage(76),
        Constraint::Percentage(12),
    ])
    .split(area);
    let h = Layout::horizontal([
        Constraint::Percentage(15),
        Constraint::Percentage(70),
        Constraint::Percentage(15),
    ])
    .split(v[1]);
    let popup = h[1];
    f.render_widget(Clear, popup);
    let text = "Views\n  1 CAI resources   2 Cloud Run (M3)   3 Cloud SQL (M2)\n  4 Redis (M2)   5 AlloyDB (M2)   :cai / :run / :sql ...\n\nScope\n  t toggle/focus scope tree; arrows navigate; Enter rescopes\n  :scope org/<id> | folder/<id> | proj/<id>[,<id>...]\n  :profile <name> switch org profile\n  m cycle env-mode filter (ALL/alpha/beta/pro)\n\nResources\n  / live filter; Esc clears; Enter locks\n  j/k g/G PgUp/PgDn navigate; Space select; Ctrl-a select all\n  Enter inspect raw JSON (arrows scroll, Esc close); y show id\n\nOperations\n  o toggle operations & log drawer\n  R / Ctrl-R refresh discovery + scope\n  q quit   ? this help";
    let p = Paragraph::new(text)
        .block(Block::bordered().title(Line::from(" Keybindings — Esc to close ").bold()))
        .wrap(Wrap { trim: true });
    f.render_widget(p, popup);
}
