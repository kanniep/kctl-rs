//! Multi-scope, multi-cloud Storage (`:storage`) view and guided modals.
//!
//! Renders Buckets, paginated Objects (with prefix breadcrumbs + bounded 64 KiB
//! binary-safe preview drawer), and Posture audit tabs for both GCP Cloud Storage
//! and AWS S3.

use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style, Stylize};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Cell, Clear, Paragraph, Row as TableRow, Table, Wrap};

use kctl_cloud::CloudProvider;
use kctl_cloud::storage::{PublicAccessPrevention, StorageSeverity};

use super::popup;
use crate::app::{
    App, SPINNER, STORAGE_PREVIEW_MAX_BYTES, StorageDownloadForm, StorageHardenForm,
    StorageObjectEntry, StorageTab, StorageUploadForm, UnifiedBucket, format_bytes,
    format_encryption, format_hex_dump, format_pap, prefix_breadcrumbs, relative_object_label,
    relative_prefix_label, sanitize_preview_text, storage_severity_label,
};
use crate::theme::Palette;

/// Render the `:storage` view (sub-tab bar + context/breadcrumbs + optional scope tree
/// + active tab table + inspector or preview drawer).
pub(super) fn render_storage(f: &mut Frame, area: Rect, app: &mut App) {
    let rows = Layout::vertical([
        Constraint::Length(1),
        Constraint::Length(1),
        Constraint::Min(6),
    ])
    .split(area);

    render_subtab_bar(f, rows[0], app);
    render_context_line(f, rows[1], app);

    let show_tree = app.tree_shown(area.width) && !app.tree_items.is_empty();
    let main_area = if show_tree {
        let cols = Layout::horizontal([
            Constraint::Percentage(app.tree_percent),
            Constraint::Percentage(100 - app.tree_percent),
        ])
        .split(rows[2]);
        super::render_tree(f, cols[0], app);
        cols[1]
    } else {
        rows[2]
    };

    match app.storage.tab {
        StorageTab::Buckets => render_buckets_tab(f, main_area, app),
        StorageTab::Objects => render_objects_tab(f, main_area, app),
        StorageTab::Posture => render_posture_tab(f, main_area, app),
    }
}

fn render_subtab_bar(f: &mut Frame, area: Rect, app: &App) {
    let theme = &app.theme;
    let st = &app.storage;
    let bucket_count = st.filtered_bucket_indices(&app.filter_text).len();
    let object_count = st.prefixes.len() + st.objects.len();
    let posture_count = st.filtered_posture_rows(&app.filter_text).len();

    let mut spans: Vec<Span> = vec![Span::styled(
        " STORAGE ",
        Style::default()
            .fg(theme.selection_fg)
            .bg(theme.info)
            .add_modifier(Modifier::BOLD),
    )];

    let tabs = [
        (StorageTab::Buckets, "1", bucket_count),
        (StorageTab::Objects, "2", object_count),
        (StorageTab::Posture, "3", posture_count),
    ];

    for (tab, key, count) in tabs {
        spans.push(Span::raw(" "));
        let label = format!(" [{key}] {} ({count}) ", tab.label());
        if st.tab == tab {
            spans.push(Span::styled(
                label,
                Style::default()
                    .fg(theme.selection_fg)
                    .bg(theme.accent)
                    .add_modifier(Modifier::BOLD),
            ));
        } else {
            spans.push(Span::styled(label, Style::default().fg(theme.dim)));
        }
    }

    spans.push(Span::raw("  "));
    spans.push(Span::styled(
        format!(" [p] Provider: {} ", st.provider_filter.label()),
        Style::default()
            .fg(theme.accent)
            .add_modifier(Modifier::BOLD),
    ));

    if st.tab == StorageTab::Posture {
        let sev_txt = st
            .severity_filter
            .map(storage_severity_label)
            .unwrap_or("ALL");
        spans.push(Span::raw(" "));
        spans.push(Span::styled(
            format!(" [s] Sev: {sev_txt} "),
            Style::default().fg(theme.warn),
        ));
    }

    if st.loading || st.objects_loading {
        spans.push(Span::styled(
            format!("  {} loading…", SPINNER[app.spinner]),
            Style::default().fg(theme.warn),
        ));
    }

    if let Some(dl) = &st.downloading {
        spans.push(Span::styled(
            format!("  ↓ {dl}"),
            Style::default().fg(theme.ok).add_modifier(Modifier::BOLD),
        ));
    }

    if !st.warnings.is_empty() {
        spans.push(Span::styled(
            format!("  ⚠ {} warnings", st.warnings.len()),
            Style::default().fg(theme.warn),
        ));
    }

    f.render_widget(Paragraph::new(Line::from(spans)), area);
}

fn render_context_line(f: &mut Frame, area: Rect, app: &App) {
    let theme = &app.theme;
    let st = &app.storage;

    let mut spans: Vec<Span> = Vec::new();
    match st.tab {
        StorageTab::Buckets => {
            let (crit, high, med, low) = st.severity_counts();
            spans.push(Span::styled(
                format!(" Scope: {} ", app.scope_label),
                Style::default().fg(theme.dim),
            ));
            spans.push(Span::raw("│ "));
            spans.push(Span::styled(
                format!("CRIT:{crit} "),
                Style::default().fg(if crit > 0 { theme.error } else { theme.dim }),
            ));
            spans.push(Span::styled(
                format!("HIGH:{high} "),
                Style::default().fg(if high > 0 { theme.warn } else { theme.dim }),
            ));
            spans.push(Span::styled(
                format!("MED:{med} "),
                Style::default().fg(if med > 0 { theme.info } else { theme.dim }),
            ));
            spans.push(Span::styled(
                format!("LOW:{low}"),
                Style::default().fg(theme.dim),
            ));
        }
        StorageTab::Objects => {
            if let Some(bucket) = st.active_bucket() {
                spans.push(Span::styled(
                    format!(" {} ", bucket.provider_badge()),
                    Style::default()
                        .fg(theme.selection_fg)
                        .bg(provider_color(bucket.bucket.provider, theme))
                        .add_modifier(Modifier::BOLD),
                ));
                spans.push(Span::raw(" "));
                spans.push(Span::styled(
                    format!("{}/", bucket.uri()),
                    Style::default()
                        .fg(theme.accent)
                        .add_modifier(Modifier::BOLD),
                ));
                let crumbs = prefix_breadcrumbs(&st.prefix);
                for (i, seg) in crumbs.iter().enumerate() {
                    if i > 0 {
                        spans.push(Span::styled(" › ", Style::default().fg(theme.dim)));
                    }
                    spans.push(Span::styled(
                        format!("{seg}/"),
                        Style::default().fg(theme.ok),
                    ));
                }
                if !st.selected_objects.is_empty() {
                    spans.push(Span::styled(
                        format!("  [{} selected]", st.selected_objects.len()),
                        Style::default().fg(theme.warn).add_modifier(Modifier::BOLD),
                    ));
                }
                if st.next_page_token.is_some() {
                    spans.push(Span::styled(
                        "  [n: next page]",
                        Style::default().fg(theme.info),
                    ));
                }
            } else {
                spans.push(Span::styled(
                    " No bucket selected — press [1] Buckets and Enter on a bucket to browse objects",
                    Style::default().fg(theme.dim),
                ));
            }
        }
        StorageTab::Posture => {
            let (crit, high, med, low) = st.severity_counts();
            spans.push(Span::styled(
                " Posture audit: ",
                Style::default().fg(theme.dim),
            ));
            spans.push(Span::styled(
                format!("{crit} critical"),
                Style::default().fg(if crit > 0 { theme.error } else { theme.dim }),
            ));
            spans.push(Span::raw(" · "));
            spans.push(Span::styled(
                format!("{high} high"),
                Style::default().fg(if high > 0 { theme.warn } else { theme.dim }),
            ));
            spans.push(Span::raw(" · "));
            spans.push(Span::styled(
                format!("{med} medium"),
                Style::default().fg(if med > 0 { theme.info } else { theme.dim }),
            ));
            spans.push(Span::raw(" · "));
            spans.push(Span::styled(
                format!("{low} low"),
                Style::default().fg(theme.dim),
            ));
            spans.push(Span::styled(
                "  │  h: harden bucket  Enter: browse objects",
                Style::default().fg(theme.dim),
            ));
        }
    }

    if !app.filter_text.is_empty() {
        spans.push(Span::styled(
            format!("  │  filter: {:?}", app.filter_text),
            Style::default().fg(theme.accent),
        ));
    }

    f.render_widget(Paragraph::new(Line::from(spans)), area);
}

// ---------------------------------------------------------------------------
// Tab 1: Buckets
// ---------------------------------------------------------------------------

fn render_buckets_tab(f: &mut Frame, area: Rect, app: &mut App) {
    let inspector_h = if area.height >= 16 { 7 } else { 0 };
    let (table_area, inspector_area) = if inspector_h > 0 {
        let parts =
            Layout::vertical([Constraint::Min(6), Constraint::Length(inspector_h)]).split(area);
        (parts[0], Some(parts[1]))
    } else {
        (area, None)
    };

    render_buckets_table(f, table_area, app);
    if let Some(insp) = inspector_area {
        render_bucket_inspector(f, insp, app);
    }
}

fn render_buckets_table(f: &mut Frame, area: Rect, app: &mut App) {
    let theme = &app.theme;
    let idxs = app.storage.filtered_bucket_indices(&app.filter_text);

    let title = format!(" Buckets ({}) ", idxs.len());
    let block = Block::bordered()
        .border_style(Style::default().fg(theme.border))
        .title(Line::from(title).bold());

    if let Some(err) = &app.storage.error
        && idxs.is_empty()
    {
        let p = Paragraph::new(vec![
            Line::from(Span::styled(
                format!(" Storage discovery error: {err}"),
                Style::default().fg(theme.error),
            )),
            Line::from(" Press r to retry or p to switch provider filter (All / GCP / AWS).").dim(),
        ])
        .block(block)
        .wrap(Wrap { trim: true });
        f.render_widget(p, area);
        return;
    }

    if idxs.is_empty() {
        let msg = if app.storage.loading {
            format!(
                " {} Discovering GCS and AWS S3 buckets…",
                SPINNER[app.spinner]
            )
        } else {
            " No buckets matched current scope/provider/filter. Press p to switch provider or :scope to widen.".into()
        };
        f.render_widget(
            Paragraph::new(Line::from(msg).dim())
                .block(block)
                .wrap(Wrap { trim: true }),
            area,
        );
        return;
    }

    let header = TableRow::new(vec![
        Cell::from("CLOUD"),
        Cell::from("BUCKET"),
        Cell::from("SCOPE"),
        Cell::from("LOCATION"),
        Cell::from("CLASS"),
        Cell::from("PAP"),
        Cell::from("UBLA"),
        Cell::from("VER"),
        Cell::from("ENCRYPTION"),
        Cell::from("POSTURE"),
    ])
    .style(
        Style::default()
            .fg(theme.accent)
            .add_modifier(Modifier::BOLD),
    );

    let rows: Vec<TableRow> = idxs
        .iter()
        .map(|&i| {
            let ub = &app.storage.buckets[i];
            let b = &ub.bucket;
            let p = &b.posture;
            let pap_style = match p.public_access_prevention {
                PublicAccessPrevention::Enforced => Style::default().fg(theme.ok),
                PublicAccessPrevention::Inherited | PublicAccessPrevention::Disabled => {
                    Style::default().fg(theme.error)
                }
                PublicAccessPrevention::Unknown => Style::default().fg(theme.warn),
            };
            let ubla_cell = match p.uniform_access {
                Some(true) => Cell::from("yes").style(Style::default().fg(theme.ok)),
                Some(false) => Cell::from("no").style(Style::default().fg(theme.warn)),
                None => Cell::from("-").style(Style::default().fg(theme.dim)),
            };
            let ver_cell = match p.versioning_enabled {
                Some(true) => Cell::from("on").style(Style::default().fg(theme.ok)),
                Some(false) => Cell::from("off").style(Style::default().fg(theme.dim)),
                None => Cell::from("?").style(Style::default().fg(theme.dim)),
            };
            let posture_cell = if ub.findings.is_empty() {
                Cell::from("OK").style(Style::default().fg(theme.ok))
            } else {
                let sev = ub.highest_severity().unwrap_or(StorageSeverity::Low);
                Cell::from(format!(
                    "{} ({})",
                    storage_severity_label(sev),
                    ub.findings.len()
                ))
                .style(Style::default().fg(severity_color(sev, theme)).bold())
            };

            TableRow::new(vec![
                Cell::from(ub.provider_badge()).style(
                    Style::default()
                        .fg(provider_color(b.provider, theme))
                        .bold(),
                ),
                Cell::from(b.name.clone()),
                Cell::from(b.account.clone()),
                Cell::from(b.location.clone()),
                Cell::from(b.storage_class.clone()),
                Cell::from(format_pap(p.public_access_prevention)).style(pap_style),
                ubla_cell,
                ver_cell,
                Cell::from(format_encryption(&p.encryption_kind)),
                posture_cell,
            ])
        })
        .collect();

    let widths = [
        Constraint::Length(6),
        Constraint::Min(22),
        Constraint::Length(18),
        Constraint::Length(14),
        Constraint::Length(12),
        Constraint::Length(10),
        Constraint::Length(5),
        Constraint::Length(4),
        Constraint::Length(15),
        Constraint::Length(10),
    ];

    let table = Table::new(rows, widths)
        .header(header)
        .block(block)
        .row_highlight_style(
            Style::default()
                .bg(theme.selection_bg)
                .fg(theme.selection_fg)
                .add_modifier(Modifier::BOLD),
        );

    f.render_stateful_widget(table, area, &mut app.storage.bucket_table);
}

fn render_bucket_inspector(f: &mut Frame, area: Rect, app: &App) {
    let theme = &app.theme;
    let block = Block::bordered()
        .border_style(Style::default().fg(theme.border))
        .title(Line::from(" Bucket Posture Inspector ").bold());

    let Some(ub) = app.storage.selected_bucket(&app.filter_text) else {
        f.render_widget(
            Paragraph::new(Line::from(" Select a bucket to inspect posture and findings.").dim())
                .block(block),
            area,
        );
        return;
    };

    let b = &ub.bucket;
    let p = &b.posture;
    let mut lines = vec![
        Line::from(vec![
            Span::styled(" URI: ", Style::default().fg(theme.dim)),
            Span::styled(ub.uri(), Style::default().fg(theme.accent).bold()),
            Span::styled("  │  Scope: ", Style::default().fg(theme.dim)),
            Span::raw(b.account.clone()),
            Span::styled("  │  Location: ", Style::default().fg(theme.dim)),
            Span::raw(b.location.clone()),
            Span::styled("  │  Created: ", Style::default().fg(theme.dim)),
            Span::raw(if b.created_at.is_empty() {
                "-"
            } else {
                b.created_at.as_str()
            }),
        ]),
        Line::from(vec![
            Span::styled(" Controls: ", Style::default().fg(theme.dim)),
            Span::raw(format!(
                "PAP={}  UBLA/ACL={}  Versioning={}  Encryption={}",
                format_pap(p.public_access_prevention),
                match p.uniform_access {
                    Some(true) => "uniform",
                    Some(false) => "legacy-acl",
                    None => "n/a",
                },
                match p.versioning_enabled {
                    Some(true) => "on",
                    Some(false) => "off",
                    None => "unknown",
                },
                format_encryption(&p.encryption_kind),
            )),
        ]),
    ];

    if ub.findings.is_empty() {
        lines.push(Line::from(Span::styled(
            " ✓ No posture findings detected.",
            Style::default().fg(theme.ok),
        )));
    } else {
        for finding in ub.findings.iter().take(2) {
            lines.push(Line::from(vec![
                Span::styled(
                    format!(" [{}] ", storage_severity_label(finding.severity)),
                    Style::default()
                        .fg(severity_color(finding.severity, theme))
                        .bold(),
                ),
                Span::raw(format!("{}: {}", finding.code, finding.detail)),
            ]));
        }
        if ub.findings.len() > 2 {
            lines.push(
                Line::from(format!(
                    " … +{} more findings (press 3 for Posture tab, h to harden)",
                    ub.findings.len() - 2
                ))
                .dim(),
            );
        }
    }

    lines.push(
        Line::from(" Actions: [Enter] browse objects · [u] upload · [h] harden bucket (dry-run)")
            .dim(),
    );

    f.render_widget(
        Paragraph::new(lines).block(block).wrap(Wrap { trim: true }),
        area,
    );
}

// ---------------------------------------------------------------------------
// Tab 2: Objects (+ bounded 64 KiB binary-safe Preview Drawer)
// ---------------------------------------------------------------------------

fn render_objects_tab(f: &mut Frame, area: Rect, app: &mut App) {
    if app.storage.preview.open {
        let (list_area, preview_area) = if area.width >= 120 {
            let cols = Layout::horizontal([Constraint::Percentage(52), Constraint::Percentage(48)])
                .split(area);
            (cols[0], cols[1])
        } else {
            let rows = Layout::vertical([Constraint::Percentage(48), Constraint::Percentage(52)])
                .split(area);
            (rows[0], rows[1])
        };
        render_objects_table(f, list_area, app);
        render_preview_drawer(f, preview_area, app);
    } else {
        render_objects_table(f, area, app);
    }
}

fn render_objects_table(f: &mut Frame, area: Rect, app: &mut App) {
    let theme = &app.theme;
    let entries = app.storage.filtered_object_entries(&app.filter_text);

    let bucket_title = app
        .storage
        .active_bucket()
        .map(UnifiedBucket::uri)
        .unwrap_or_else(|| "Objects".into());
    let more_badge = if app.storage.next_page_token.is_some() {
        " · more [n]"
    } else {
        ""
    };
    let title = format!(" {bucket_title} ({} items{more_badge}) ", entries.len());
    let block = Block::bordered()
        .border_style(Style::default().fg(theme.border))
        .title(Line::from(title).bold());

    if app.storage.active_bucket().is_none() {
        let p = Paragraph::new(
            Line::from(" Pick a bucket in [1] Buckets and press Enter to explore objects.").dim(),
        )
        .block(block)
        .wrap(Wrap { trim: true });
        f.render_widget(p, area);
        return;
    }

    if let Some(err) = &app.storage.objects_error
        && entries.is_empty()
    {
        let p = Paragraph::new(vec![
            Line::from(Span::styled(
                format!(" Failed to list objects: {err}"),
                Style::default().fg(theme.error),
            )),
            Line::from(" Press r to retry or Backspace to ascend prefix.").dim(),
        ])
        .block(block)
        .wrap(Wrap { trim: true });
        f.render_widget(p, area);
        return;
    }

    if entries.is_empty() {
        let msg = if app.storage.objects_loading {
            format!(" {} Listing prefix…", SPINNER[app.spinner])
        } else {
            " Empty prefix. Press u to upload an object or Backspace to ascend.".into()
        };
        f.render_widget(
            Paragraph::new(Line::from(msg).dim())
                .block(block)
                .wrap(Wrap { trim: true }),
            area,
        );
        return;
    }

    let header = TableRow::new(vec![
        Cell::from("SEL"),
        Cell::from("KIND"),
        Cell::from("NAME"),
        Cell::from("SIZE"),
        Cell::from("CLASS"),
        Cell::from("UPDATED"),
        Cell::from("CONTENT-TYPE"),
    ])
    .style(
        Style::default()
            .fg(theme.accent)
            .add_modifier(Modifier::BOLD),
    );

    let current_prefix = app.storage.prefix.clone();
    let rows: Vec<TableRow> = entries
        .iter()
        .map(|entry| match entry {
            StorageObjectEntry::Prefix(p) => {
                let rel = relative_prefix_label(p, &current_prefix);
                TableRow::new(vec![
                    Cell::from(" "),
                    Cell::from("DIR").style(Style::default().fg(theme.accent).bold()),
                    Cell::from(format!("▸ {rel}")).style(Style::default().fg(theme.accent).bold()),
                    Cell::from("-").style(Style::default().fg(theme.dim)),
                    Cell::from("-").style(Style::default().fg(theme.dim)),
                    Cell::from("-").style(Style::default().fg(theme.dim)),
                    Cell::from("prefix").style(Style::default().fg(theme.dim)),
                ])
            }
            StorageObjectEntry::Object(o) => {
                let rel = relative_object_label(&o.key, &current_prefix);
                let mark = if app.storage.selected_objects.contains(&o.key) {
                    Cell::from("✓").style(Style::default().fg(theme.warn).bold())
                } else {
                    Cell::from(" ")
                };
                let updated = if o.updated.is_empty() {
                    "-"
                } else {
                    o.updated.get(..19).unwrap_or(&o.updated)
                };
                TableRow::new(vec![
                    mark,
                    Cell::from("OBJ").style(Style::default().fg(theme.info)),
                    Cell::from(rel.to_string()),
                    Cell::from(format_bytes(o.size)),
                    Cell::from(o.storage_class.as_deref().unwrap_or("-")),
                    Cell::from(updated.to_string()),
                    Cell::from(if o.content_type.is_empty() {
                        "-"
                    } else {
                        o.content_type.as_str()
                    }),
                ])
            }
        })
        .collect();

    let widths = [
        Constraint::Length(3),
        Constraint::Length(4),
        Constraint::Min(22),
        Constraint::Length(11),
        Constraint::Length(11),
        Constraint::Length(19),
        Constraint::Length(20),
    ];

    let table = Table::new(rows, widths)
        .header(header)
        .block(block)
        .row_highlight_style(
            Style::default()
                .bg(theme.selection_bg)
                .fg(theme.selection_fg)
                .add_modifier(Modifier::BOLD),
        );

    f.render_stateful_widget(table, area, &mut app.storage.objects_table);
}

fn render_preview_drawer(f: &mut Frame, area: Rect, app: &App) {
    let theme = &app.theme;
    let pv = &app.storage.preview;
    let mode_tag = if pv.hex_mode { "HEX" } else { "TEXT" };
    let title = format!(" Preview [{mode_tag}] — {} ", pv.key);
    let block = Block::bordered()
        .border_style(Style::default().fg(theme.accent))
        .title(Line::from(title).bold());

    if pv.loading {
        let p = Paragraph::new(Line::from(format!(
            " {} Loading bounded preview (max {})…",
            SPINNER[app.spinner],
            format_bytes(STORAGE_PREVIEW_MAX_BYTES as u64)
        )))
        .block(block);
        f.render_widget(p, area);
        return;
    }

    if let Some(err) = &pv.error {
        let p = Paragraph::new(vec![
            Line::from(Span::styled(
                format!(" Preview error: {err}"),
                Style::default().fg(theme.error),
            )),
            Line::from(" Press Esc to close or d to stream-download.").dim(),
        ])
        .block(block)
        .wrap(Wrap { trim: true });
        f.render_widget(p, area);
        return;
    }

    let Some(data) = &pv.preview else {
        f.render_widget(
            Paragraph::new(Line::from(" No preview loaded.").dim()).block(block),
            area,
        );
        return;
    };

    let mut lines: Vec<Line> = Vec::new();
    // Metadata banner
    let mut meta_spans = vec![
        Span::styled(" Size: ", Style::default().fg(theme.dim)),
        Span::raw(
            data.total_size
                .map(format_bytes)
                .unwrap_or_else(|| "unknown".into()),
        ),
        Span::styled("  │  Showing: ", Style::default().fg(theme.dim)),
        Span::raw(format_bytes(data.bytes.len() as u64)),
    ];
    if !data.content_type.is_empty() {
        meta_spans.push(Span::styled("  │  Type: ", Style::default().fg(theme.dim)));
        meta_spans.push(Span::raw(data.content_type.clone()));
    }
    if data.is_binary {
        meta_spans.push(Span::raw("  "));
        meta_spans.push(Span::styled(
            " BINARY ",
            Style::default()
                .fg(theme.selection_fg)
                .bg(theme.warn)
                .add_modifier(Modifier::BOLD),
        ));
    }
    if data.truncated {
        meta_spans.push(Span::raw("  "));
        meta_spans.push(Span::styled(
            " TRUNCATED 64 KiB ",
            Style::default()
                .fg(theme.selection_fg)
                .bg(theme.info)
                .add_modifier(Modifier::BOLD),
        ));
    }
    lines.push(Line::from(meta_spans));
    lines.push(
        Line::from(" [J/K] scroll · [x] toggle hex/text · [d] download · [Esc/v] close").dim(),
    );
    lines.push(Line::from("─".repeat(area.width.saturating_sub(2) as usize)).dim());

    if pv.hex_mode {
        if data.is_binary {
            lines.push(Line::from(Span::styled(
                " Binary content detected — showing safe hex dump (download for full file):",
                Style::default().fg(theme.warn),
            )));
        }
        for row in format_hex_dump(&data.bytes, 2048) {
            lines.push(Line::from(format!(" {row}")));
        }
    } else if data.is_binary {
        lines.push(Line::from(Span::styled(
            " Binary payload (press x for hex dump, d to download)",
            Style::default().fg(theme.warn),
        )));
    } else {
        let body = String::from_utf8_lossy(&data.bytes);
        for row in sanitize_preview_text(&body) {
            lines.push(Line::from(format!(" {row}")));
        }
    }

    let p = Paragraph::new(lines)
        .block(block)
        .wrap(Wrap { trim: false })
        .scroll((pv.scroll, 0));
    f.render_widget(p, area);
}

// ---------------------------------------------------------------------------
// Tab 3: Posture Audit
// ---------------------------------------------------------------------------

fn render_posture_tab(f: &mut Frame, area: Rect, app: &mut App) {
    let detail_h = if area.height >= 16 { 6 } else { 0 };
    let (table_area, detail_area) = if detail_h > 0 {
        let parts =
            Layout::vertical([Constraint::Min(6), Constraint::Length(detail_h)]).split(area);
        (parts[0], Some(parts[1]))
    } else {
        (area, None)
    };

    render_posture_table(f, table_area, app);
    if let Some(det) = detail_area {
        render_posture_detail(f, det, app);
    }
}

fn render_posture_table(f: &mut Frame, area: Rect, app: &mut App) {
    let theme = &app.theme;
    let posture_rows = app.storage.filtered_posture_rows(&app.filter_text);

    let title = format!(" Bucket Posture Findings ({}) ", posture_rows.len());
    let block = Block::bordered()
        .border_style(Style::default().fg(theme.border))
        .title(Line::from(title).bold());

    if posture_rows.is_empty() {
        let msg = if app.storage.buckets.is_empty() {
            " No buckets discovered yet."
        } else {
            " ✓ No posture findings match the current filter."
        };
        f.render_widget(
            Paragraph::new(Line::from(msg).style(Style::default().fg(theme.ok))).block(block),
            area,
        );
        return;
    }

    let header = TableRow::new(vec![
        Cell::from("SEV"),
        Cell::from("CLOUD"),
        Cell::from("BUCKET"),
        Cell::from("SCOPE"),
        Cell::from("CODE"),
        Cell::from("FINDING"),
    ])
    .style(
        Style::default()
            .fg(theme.accent)
            .add_modifier(Modifier::BOLD),
    );

    let rows: Vec<TableRow> = posture_rows
        .iter()
        .map(|pr| {
            let ub = &app.storage.buckets[pr.bucket_idx];
            let finding = &ub.findings[pr.finding_idx];
            TableRow::new(vec![
                Cell::from(storage_severity_label(finding.severity)).style(
                    Style::default()
                        .fg(severity_color(finding.severity, theme))
                        .bold(),
                ),
                Cell::from(ub.provider_badge()).style(
                    Style::default()
                        .fg(provider_color(ub.bucket.provider, theme))
                        .bold(),
                ),
                Cell::from(ub.bucket.name.clone()),
                Cell::from(ub.bucket.account.clone()),
                Cell::from(finding.code.clone()),
                Cell::from(finding.detail.clone()),
            ])
        })
        .collect();

    let widths = [
        Constraint::Length(6),
        Constraint::Length(6),
        Constraint::Length(24),
        Constraint::Length(18),
        Constraint::Length(24),
        Constraint::Min(24),
    ];

    let table = Table::new(rows, widths)
        .header(header)
        .block(block)
        .row_highlight_style(
            Style::default()
                .bg(theme.selection_bg)
                .fg(theme.selection_fg)
                .add_modifier(Modifier::BOLD),
        );

    f.render_stateful_widget(table, area, &mut app.storage.posture_table);
}

fn render_posture_detail(f: &mut Frame, area: Rect, app: &App) {
    let theme = &app.theme;
    let block = Block::bordered()
        .border_style(Style::default().fg(theme.border))
        .title(Line::from(" Remediation & Action ").bold());

    let Some(pr) = app.storage.selected_posture_row(&app.filter_text) else {
        f.render_widget(
            Paragraph::new(Line::from(" Select a finding to view remediation.").dim()).block(block),
            area,
        );
        return;
    };

    let ub = &app.storage.buckets[pr.bucket_idx];
    let finding = &ub.findings[pr.finding_idx];
    let lines = vec![
        Line::from(vec![
            Span::styled(
                format!(" [{}] ", storage_severity_label(finding.severity)),
                Style::default()
                    .fg(severity_color(finding.severity, theme))
                    .bold(),
            ),
            Span::styled(ub.uri(), Style::default().fg(theme.accent).bold()),
            Span::raw(format!("  ({})", finding.code)),
        ]),
        Line::from(format!(" Finding:     {}", finding.detail)),
        Line::from(vec![
            Span::styled(" Remediation: ", Style::default().fg(theme.ok).bold()),
            Span::raw(finding.recommendation.clone()),
        ]),
        Line::from(" Press [h] to open guided dry-run Harden modal · [Enter] jump to bucket").dim(),
    ];

    f.render_widget(
        Paragraph::new(lines).block(block).wrap(Wrap { trim: true }),
        area,
    );
}

// ---------------------------------------------------------------------------
// Guided Modals: Upload, Harden, Download
// ---------------------------------------------------------------------------

pub(super) fn render_storage_upload_modal(
    f: &mut Frame,
    area: Rect,
    form: &StorageUploadForm,
    theme: &Palette,
) {
    let rect = popup(area, 72, 15);
    f.render_widget(Clear, rect);

    let title = format!(" Upload Object → {} (dry-run) ", form.bucket.uri());
    let block = Block::bordered()
        .border_style(Style::default().fg(theme.accent))
        .title(Line::from(title).bold());

    let mut lines = vec![
        Line::from(format!(
            " Provider: {}  │  Scope: {}  │  Location: {}",
            form.bucket.provider_badge(),
            form.bucket.bucket.account,
            form.bucket.bucket.location
        ))
        .dim(),
        Line::from(""),
        form_field_line(
            "Object key:    ",
            form.object_key.value(),
            form.active_field == 0,
            theme,
        ),
        form_field_line(
            "Local file:    ",
            form.local_path.value(),
            form.active_field == 1,
            theme,
        ),
        form_field_line(
            "Content-Type:  ",
            form.content_type.value(),
            form.active_field == 2,
            theme,
        ),
        Line::from(""),
        Line::from(" Local file is read asynchronously via tokio::fs (max 64 MiB in TUI).").dim(),
    ];
    if let Some(err) = &form.error {
        lines.push(Line::from(Span::styled(
            format!(" ✗ {err}"),
            Style::default().fg(theme.error),
        )));
    }
    lines.push(Line::from(" [Tab/↑/↓] field  [Enter] preview dry-run diff  [Esc] cancel").dim());

    f.render_widget(
        Paragraph::new(lines)
            .block(block)
            .wrap(Wrap { trim: false }),
        rect,
    );
}

pub(super) fn render_storage_harden_modal(
    f: &mut Frame,
    area: Rect,
    form: &StorageHardenForm,
    theme: &Palette,
) {
    let rect = popup(area, 76, 17);
    f.render_widget(Clear, rect);

    let title = format!(" Harden Bucket → {} (dry-run) ", form.bucket.uri());
    let block = Block::bordered()
        .border_style(Style::default().fg(theme.accent))
        .title(Line::from(title).bold());

    let is_gcp = form.bucket.bucket.provider == CloudProvider::Gcp;
    let pap_label = if is_gcp {
        "Enforce Public Access Prevention (PAP=enforced)"
    } else {
        "Enforce S3 Public Access Block (all 4 flags)"
    };
    let ubla_label = if is_gcp {
        "Enable Uniform Bucket-Level Access (UBLA)"
    } else {
        "Enforce Object Ownership (BucketOwnerEnforced / disable ACLs)"
    };

    let mut lines = vec![
        Line::from(format!(
            " Provider: {}  │  Scope: {}  │  Current PAP: {}",
            form.bucket.provider_badge(),
            form.bucket.bucket.account,
            format_pap(form.bucket.bucket.posture.public_access_prevention)
        ))
        .dim(),
        Line::from(""),
        checkbox_line(pap_label, form.enforce_pap, form.active_field == 0, theme),
        checkbox_line(
            ubla_label,
            form.enable_uniform_access,
            form.active_field == 1,
            theme,
        ),
        checkbox_line(
            "Enable Object Versioning",
            form.enable_versioning,
            form.active_field == 2,
            theme,
        ),
    ];

    if is_gcp {
        lines.push(Line::from(""));
        lines.push(form_field_line(
            "KMS key (opt): ",
            form.kms_key_name.value(),
            form.active_field == 3,
            theme,
        ));
    } else {
        lines.push(Line::from(""));
        lines.push(
            Line::from(" Note: S3 hardening preserves existing SSE-KMS or ensures default SSE-S3.")
                .dim(),
        );
    }

    lines.push(Line::from(""));
    if let Some(err) = &form.error {
        lines.push(Line::from(Span::styled(
            format!(" ✗ {err}"),
            Style::default().fg(theme.error),
        )));
    }
    lines.push(
        Line::from(" [↑/↓/Tab] move  [Space] toggle  [Enter] preview dry-run diff  [Esc] cancel")
            .dim(),
    );

    f.render_widget(
        Paragraph::new(lines)
            .block(block)
            .wrap(Wrap { trim: false }),
        rect,
    );
}

pub(super) fn render_storage_download_modal(
    f: &mut Frame,
    area: Rect,
    form: &StorageDownloadForm,
    theme: &Palette,
) {
    let rect = popup(area, 72, 12);
    f.render_widget(Clear, rect);

    let title = format!(" Download Object — {} ", form.bucket.uri());
    let block = Block::bordered()
        .border_style(Style::default().fg(theme.info))
        .title(Line::from(title).bold());

    let mut lines = vec![
        Line::from(format!(
            " Source: {}/{}  ({})",
            form.bucket.uri(),
            form.object_key,
            format_bytes(form.size_bytes)
        )),
        Line::from(""),
        form_field_line("Destination:   ", form.dest_path.value(), true, theme),
        Line::from(""),
        Line::from(" Streams asynchronously to disk via tokio::fs (read-only on cloud).").dim(),
    ];
    if let Some(err) = &form.error {
        lines.push(Line::from(Span::styled(
            format!(" ✗ {err}"),
            Style::default().fg(theme.error),
        )));
    }
    lines.push(Line::from(" [Enter] start async download  [Esc] cancel").dim());

    f.render_widget(
        Paragraph::new(lines)
            .block(block)
            .wrap(Wrap { trim: false }),
        rect,
    );
}

fn form_field_line<'a>(label: &'a str, value: &'a str, active: bool, theme: &Palette) -> Line<'a> {
    let marker = if active { "▸ " } else { "  " };
    let mut spans = vec![
        Span::styled(
            format!("{marker}{label}"),
            if active {
                Style::default()
                    .fg(theme.accent)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(theme.dim)
            },
        ),
        Span::raw(value.to_string()),
    ];
    if active {
        spans.push(Span::styled("█", Style::default().fg(theme.accent)));
    }
    Line::from(spans)
}

fn checkbox_line<'a>(label: &'a str, checked: bool, active: bool, theme: &Palette) -> Line<'a> {
    let marker = if active { "▸ " } else { "  " };
    let box_str = if checked { "[x] " } else { "[ ] " };
    Line::from(vec![
        Span::styled(
            marker,
            if active {
                Style::default().fg(theme.accent).bold()
            } else {
                Style::default().fg(theme.dim)
            },
        ),
        Span::styled(
            box_str,
            if checked {
                Style::default().fg(theme.ok).bold()
            } else {
                Style::default().fg(theme.dim)
            },
        ),
        Span::styled(
            label,
            if active {
                Style::default().add_modifier(Modifier::BOLD)
            } else {
                Style::default()
            },
        ),
    ])
}

fn provider_color(provider: CloudProvider, theme: &Palette) -> Color {
    match provider {
        CloudProvider::Gcp => theme.info,
        CloudProvider::Aws => theme.warn,
        _ => theme.accent,
    }
}

fn severity_color(sev: StorageSeverity, theme: &Palette) -> Color {
    match sev {
        StorageSeverity::Critical => theme.error,
        StorageSeverity::High => theme.warn,
        StorageSeverity::Medium => theme.info,
        StorageSeverity::Low | StorageSeverity::Info => theme.dim,
    }
}
