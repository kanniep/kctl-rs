//! Data-driven multi-cloud table renderer consuming `ViewSpec` + `&dyn TabularRow`.
//!
//! Renders AWS, Azure, and Huawei Cloud views with zero provider-specific match arms.

use kctl_cloud::ColumnWidth;
use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Cell, Paragraph, Row as TuiRow, Table, TableState};

use crate::app::App;

/// Render the active non-GCP cloud view (cloud badge, view tabs, generic table).
pub fn render_cloud_view(f: &mut Frame, area: Rect, app: &App) {
    let chunks = Layout::vertical([Constraint::Length(1), Constraint::Min(4)]).split(area);

    // Header strip: [CLOUD] badge + view pills
    let mut spans = vec![
        Span::styled(
            format!(" [{}] ", app.cloud.active.display_name().to_uppercase()),
            Style::default()
                .fg(app.theme.accent)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw(" "),
    ];
    if let Some(backend) = app.cloud.active_backend() {
        for spec in backend.views() {
            let active = spec.key == app.cloud.active_view_key;
            let style = if active {
                Style::default()
                    .fg(app.theme.accent)
                    .add_modifier(Modifier::BOLD | Modifier::UNDERLINED)
            } else {
                Style::default().fg(app.theme.dim)
            };
            spans.push(Span::styled(format!(" {} ", spec.label), style));
            spans.push(Span::raw(" "));
        }
    }
    f.render_widget(Paragraph::new(Line::from(spans)), chunks[0]);

    let Some(spec) = app.cloud.active_view_spec() else {
        let block = Block::default()
            .borders(Borders::ALL)
            .title(Line::from(format!(" {} ", app.cloud.active.display_name())));
        let msg = Paragraph::new(format!(
            "No backend active for {}. Use :cloud gcp to return or configure [{}] in your profile.",
            app.cloud.active.display_name(),
            app.cloud.active.id()
        ))
        .block(block);
        f.render_widget(msg, chunks[1]);
        return;
    };

    let cols: Vec<_> = spec.columns.iter().filter(|c| c.default_on).collect();
    let header = TuiRow::new(cols.iter().map(|c| {
        Cell::from(c.title).style(
            Style::default()
                .fg(app.theme.accent)
                .add_modifier(Modifier::BOLD),
        )
    }));

    let idxs = app.cloud.filtered_indices();
    let total = idxs.len();
    let visible = chunks[1].height.saturating_sub(3) as usize; // 2 borders + 1 header
    let sel = if total == 0 {
        0
    } else {
        app.cloud.cursor.min(total - 1)
    };
    let offset = if visible == 0 || total <= visible || sel < visible {
        0
    } else {
        (sel + 1 - visible).min(total - visible)
    };
    let end = (offset + visible).min(total);

    let rows: Vec<TuiRow<'_>> = idxs[offset..end]
        .iter()
        .map(|&row_idx| {
            let row = &app.cloud.rows[row_idx];
            TuiRow::new(cols.iter().map(|c| Cell::from(row.cell(c.key))))
        })
        .collect();

    let widths: Vec<Constraint> = cols
        .iter()
        .map(|c| match c.width {
            ColumnWidth::Fixed(w) => Constraint::Length(w),
            ColumnWidth::Min(w) => Constraint::Min(w),
        })
        .collect();

    let title = format!(" {} ({}) ", spec.label, total);
    let table = Table::new(rows, widths)
        .header(header)
        .row_highlight_style(Style::default().add_modifier(Modifier::REVERSED))
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(Line::from(title)),
        );
    let mut window_state = TableState::default().with_selected(
        (total > 0 && app.cloud.cursor < total).then(|| app.cloud.cursor.saturating_sub(offset)),
    );
    f.render_stateful_widget(table, chunks[1], &mut window_state);
}

#[cfg(test)]
mod tests {
    use super::*;
    use kctl_cloud::{
        BoxFuture, CloudError, CloudProvider, CloudScopeQuery, CloudScopeTree, ColumnSpec,
        ProviderBackend, ResourceId, TabularRow, ViewCapabilities, ViewDiscoveryBatch, ViewSpec,
    };
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;
    use serde_json::Value;
    use std::borrow::Cow;
    use std::sync::Arc;

    const COLS: &[ColumnSpec] = &[
        ColumnSpec::col("name", "NAME", ColumnWidth::Min(12), false),
        ColumnSpec::col("state", "STATE", ColumnWidth::Fixed(10), false),
        ColumnSpec::extra("extra", "EXTRA", ColumnWidth::Fixed(8)),
    ];
    const VIEWS: &[ViewSpec] = &[ViewSpec {
        provider: CloudProvider::Aws,
        key: "ec2",
        label: "EC2 Instances",
        aliases: &["instances"],
        columns: COLS,
        capabilities: ViewCapabilities::read_only(),
    }];

    #[derive(Debug)]
    struct MockRow {
        name: String,
        state: String,
        raw: Value,
    }
    impl TabularRow for MockRow {
        fn resource_id(&self) -> ResourceId {
            ResourceId::for_provider(
                CloudProvider::Aws,
                "ec2",
                "111122223333",
                "us-east-1",
                &self.name,
                &self.name,
            )
        }
        fn cell(&self, col_key: &str) -> Cow<'_, str> {
            match col_key {
                "name" => Cow::Borrowed(&self.name),
                "state" => Cow::Borrowed(&self.state),
                _ => Cow::Borrowed("-"),
            }
        }
        fn raw(&self) -> &Value {
            &self.raw
        }
    }

    struct MockBackend;
    impl ProviderBackend for MockBackend {
        fn provider(&self) -> CloudProvider {
            CloudProvider::Aws
        }
        fn views(&self) -> &'static [ViewSpec] {
            VIEWS
        }
        fn default_view_key(&self) -> &'static str {
            "ec2"
        }
        fn resolve_scope<'a>(
            &'a self,
            _q: &'a CloudScopeQuery,
        ) -> BoxFuture<'a, Result<CloudScopeTree, CloudError>> {
            Box::pin(async { Ok(CloudScopeTree::default()) })
        }
        fn discover_view<'a>(
            &'a self,
            _view: &'a str,
            _scope: &'a CloudScopeTree,
        ) -> BoxFuture<'a, Result<ViewDiscoveryBatch, CloudError>> {
            Box::pin(async {
                Ok(ViewDiscoveryBatch {
                    rows: Vec::new(),
                    scanned_targets: Vec::new(),
                    warnings: Vec::new(),
                })
            })
        }
        fn inspect_raw<'a>(
            &'a self,
            _id: &'a ResourceId,
        ) -> BoxFuture<'a, Result<Value, CloudError>> {
            Box::pin(async { Ok(Value::Null) })
        }
    }

    #[test]
    fn render_cloud_view_renders_empty_and_populated_states() {
        let mut app = crate::app::App::new(
            "demo".into(),
            "quota".into(),
            std::collections::BTreeMap::new(),
            crate::app::ViewKind::default(),
        );
        let backend = TestBackend::new(80, 12);
        let mut terminal = Terminal::new(backend).unwrap();

        // Unregistered provider branch
        let msg = app.cloud.switch_cloud(CloudProvider::Azure);
        assert!(msg.contains("no backend"));
        terminal
            .draw(|f| render_cloud_view(f, f.area(), &app))
            .unwrap();

        // Register AWS backend, switch to it, populate rows, enable wide + filter
        app.cloud.register_backend(Arc::new(MockBackend));
        let msg = app.cloud.switch_cloud(CloudProvider::Aws);
        assert!(msg.contains("AWS"));
        app.cloud.set_rows(
            vec![
                Box::new(MockRow {
                    name: "web-1".into(),
                    state: "running".into(),
                    raw: serde_json::json!({"id": "i-1"}),
                }),
                Box::new(MockRow {
                    name: "db-1".into(),
                    state: "stopped".into(),
                    raw: serde_json::json!({"id": "i-2"}),
                }),
            ],
            vec!["denied OU".into()],
        );
        app.cloud.cursor = 1;
        assert!(app.cloud.selected_row().is_some());
        assert!(app.cloud.switch_view("instances"));
        app.cloud.cursor = 0;

        terminal
            .draw(|f| render_cloud_view(f, f.area(), &app))
            .unwrap();

        let buf = terminal.backend().buffer();
        let mut rendered = String::new();
        for y in 0..12 {
            for x in 0..80 {
                rendered.push_str(buf[(x, y)].symbol());
            }
        }
        assert!(rendered.contains("EC2 Instances"));
        assert!(rendered.contains("web-1"));
        assert!(rendered.contains("running"));

        // Filtered branch
        app.cloud.set_filter("db");
        assert_eq!(app.cloud.filtered_indices().len(), 1);
        terminal
            .draw(|f| render_cloud_view(f, f.area(), &app))
            .unwrap();
    }

    #[test]
    fn render_cloud_view_windows_large_fleet_around_cursor() {
        let mut app = crate::app::App::new(
            "demo".into(),
            "quota".into(),
            std::collections::BTreeMap::new(),
            crate::app::ViewKind::default(),
        );
        app.cloud.register_backend(Arc::new(MockBackend));
        app.cloud.switch_cloud(CloudProvider::Aws);
        let rows: Vec<Box<dyn TabularRow>> = (0..500)
            .map(|i| {
                Box::new(MockRow {
                    name: format!("inst-{i:04}"),
                    state: "running".into(),
                    raw: serde_json::json!({}),
                }) as Box<dyn TabularRow>
            })
            .collect();
        app.cloud.set_rows(rows, vec![]);
        app.cloud.cursor = 350;

        let backend = TestBackend::new(80, 12);
        let mut terminal = Terminal::new(backend).unwrap();
        terminal
            .draw(|f| render_cloud_view(f, f.area(), &app))
            .unwrap();

        let buf = terminal.backend().buffer();
        let mut rendered = String::new();
        for y in 0..12 {
            for x in 0..80 {
                rendered.push_str(buf[(x, y)].symbol());
            }
        }
        assert!(rendered.contains("EC2 Instances (500)"));
        assert!(rendered.contains("inst-0350"));
        assert!(!rendered.contains("inst-0000"));
    }
}
