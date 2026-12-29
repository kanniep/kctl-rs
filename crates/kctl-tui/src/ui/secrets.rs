//! Multi-scope Secret Manager view (`:secrets`) and secret-specific modals.
//!
//! SECURITY:
//! - Default view rendering is strictly metadata-only (never renders raw payloads).
//! - `render_secret_reveal` displays masked dots + byte length + SHA-256 by default
//!   and only displays plaintext when `state.revealed` is explicitly toggled on.

use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style, Stylize};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Cell, Clear, Paragraph, Row as TableRow, Table, Wrap};

use kctl_gcp::secrets::SecretVersionState;
use kctl_resources::secrets::SecretHygieneSeverity;

use super::popup;
use crate::app::{
    App, SPINNER, SecretDetailState, SecretFormState, SecretRevealState, SecretsTab, format_cmek,
    format_expiry_rotation, highest_severity,
};
use crate::theme::Palette;

/// Render the multi-scope `:secrets` view (sub-tab bar + optional scope tree +
/// active tab table + metadata-only bottom inspector).
pub(super) fn render_secrets(f: &mut Frame, area: Rect, app: &mut App) {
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

    let inspector_h = if main_area.height >= 16 { 7 } else { 0 };
    let (table_area, inspector_area) = if inspector_h > 0 {
        let parts = Layout::vertical([Constraint::Min(6), Constraint::Length(inspector_h)])
            .split(main_area);
        (parts[0], Some(parts[1]))
    } else {
        (main_area, None)
    };

    match app.secrets.tab {
        SecretsTab::Secrets => render_secrets_table(f, table_area, app),
        SecretsTab::Versions => render_versions_table(f, table_area, app),
        SecretsTab::Hygiene => render_hygiene_table(f, table_area, app),
    }

    if let Some(insp) = inspector_area {
        render_metadata_inspector(f, insp, app);
    }
}

fn render_subtab_bar(f: &mut Frame, area: Rect, app: &App) {
    let theme = &app.theme;
    let state = &app.secrets;
    let secret_count = state.filtered_secret_indices().len();
    let version_count = state.filtered_version_indices().len();
    let hygiene_count = state.filtered_hygiene_indices().len();

    let mut spans: Vec<Span> = vec![Span::styled(
        " SECRETS ",
        Style::default()
            .fg(theme.selection_fg)
            .bg(theme.info)
            .add_modifier(Modifier::BOLD),
    )];

    let tabs = [
        (SecretsTab::Secrets, "1", secret_count),
        (SecretsTab::Versions, "2", version_count),
        (SecretsTab::Hygiene, "3", hygiene_count),
    ];
    for (tab, key, count) in tabs {
        spans.push(Span::raw(" "));
        let active = state.tab == tab;
        let style = if active {
            Style::default()
                .fg(theme.selection_fg)
                .bg(theme.selection_bg)
                .add_modifier(Modifier::BOLD)
        } else {
            Style::default().fg(theme.dim)
        };
        spans.push(Span::styled(
            format!(" {key} {} ({count}) ", tab.label()),
            style,
        ));
    }

    spans.push(Span::styled(
        format!("  sort:{} ", state.sort_label()),
        Style::default().fg(theme.dim),
    ));

    if !state.filter.trim().is_empty() {
        spans.push(Span::styled(
            format!(" filter:{} ", state.filter.trim()),
            Style::default()
                .fg(theme.selection_fg)
                .bg(theme.accent)
                .add_modifier(Modifier::BOLD),
        ));
    }

    if !state.warnings.is_empty() {
        spans.push(Span::raw(" "));
        spans.push(Span::styled(
            format!(" ⚠ {} warn ", state.warnings.len()),
            Style::default().fg(theme.warn).add_modifier(Modifier::BOLD),
        ));
    }

    if app.readonly {
        spans.push(Span::raw(" "));
        spans.push(Span::styled(
            " RO ",
            Style::default()
                .fg(theme.selection_fg)
                .bg(theme.warn)
                .add_modifier(Modifier::BOLD),
        ));
    }

    f.render_widget(Paragraph::new(Line::from(spans)), area);
}

fn render_context_line(f: &mut Frame, area: Rect, app: &App) {
    let theme = &app.theme;
    let state = &app.secrets;

    if state.loading {
        let spin = SPINNER[app.spinner % SPINNER.len()];
        let line = Line::from(Span::styled(
            format!(" {spin} discovering Secret Manager metadata across scope…"),
            Style::default().fg(theme.info),
        ));
        f.render_widget(Paragraph::new(line), area);
        return;
    }

    if let Some(err) = &state.error {
        let line = Line::from(Span::styled(
            format!(" error: {err}"),
            Style::default().fg(theme.error),
        ));
        f.render_widget(Paragraph::new(line), area);
        return;
    }

    let line = match state.tab {
        SecretsTab::Secrets => {
            let total = state.items.len();
            let enabled_total: usize = state.items.iter().map(|i| i.enabled_count).sum();
            let high = state
                .hygiene
                .iter()
                .filter(|h| h.finding.severity == SecretHygieneSeverity::High)
                .count();
            let med = state
                .hygiene
                .iter()
                .filter(|h| h.finding.severity == SecretHygieneSeverity::Medium)
                .count();
            Line::from(vec![
                Span::styled(
                    format!(" {total} secrets · {enabled_total} enabled versions · "),
                    Style::default().fg(theme.dim),
                ),
                Span::styled(
                    format!("{high} HIGH"),
                    Style::default()
                        .fg(if high > 0 { theme.error } else { theme.ok })
                        .add_modifier(Modifier::BOLD),
                ),
                Span::styled(" / ", Style::default().fg(theme.dim)),
                Span::styled(
                    format!("{med} MED"),
                    Style::default()
                        .fg(if med > 0 { theme.warn } else { theme.dim })
                        .add_modifier(Modifier::BOLD),
                ),
                Span::styled(
                    " findings  (metadata only — payloads never auto-fetched)",
                    Style::default().fg(theme.dim),
                ),
            ])
        }
        SecretsTab::Versions => {
            if let Some(item) = state.active_secret() {
                let mut spans = vec![
                    Span::styled(" Secret: ", Style::default().fg(theme.dim)),
                    Span::styled(
                        format!("{}/{}", item.secret.project, item.secret.secret_id),
                        Style::default()
                            .fg(theme.accent)
                            .add_modifier(Modifier::BOLD),
                    ),
                    Span::styled(
                        format!(
                            "  ({} enabled / {} total)",
                            item.enabled_count,
                            item.versions.len()
                        ),
                        Style::default().fg(theme.dim),
                    ),
                ];
                if state.loading_versions {
                    let spin = SPINNER[app.spinner % SPINNER.len()];
                    spans.push(Span::styled(
                        format!("  {spin} refreshing…"),
                        Style::default().fg(theme.info),
                    ));
                } else {
                    spans.push(Span::styled(
                        "  [r/Enter] reveal (masked)  [D] disable  [E] enable  [X] destroy",
                        Style::default().fg(theme.dim),
                    ));
                }
                Line::from(spans)
            } else {
                Line::from(Span::styled(
                    " No secret selected — pick a secret in tab 1 (Secrets)",
                    Style::default().fg(theme.dim),
                ))
            }
        }
        SecretsTab::Hygiene => {
            let mut high = 0usize;
            let mut med = 0usize;
            let mut low = 0usize;
            let mut info = 0usize;
            for h in &state.hygiene {
                match h.finding.severity {
                    SecretHygieneSeverity::High => high += 1,
                    SecretHygieneSeverity::Medium => med += 1,
                    SecretHygieneSeverity::Low => low += 1,
                    SecretHygieneSeverity::Info => info += 1,
                }
            }
            Line::from(vec![
                Span::styled(" Hygiene audit: ", Style::default().fg(theme.dim)),
                Span::styled(
                    format!("HIGH:{high} "),
                    Style::default()
                        .fg(if high > 0 { theme.error } else { theme.dim })
                        .add_modifier(Modifier::BOLD),
                ),
                Span::styled(
                    format!("MED:{med} "),
                    Style::default()
                        .fg(if med > 0 { theme.warn } else { theme.dim })
                        .add_modifier(Modifier::BOLD),
                ),
                Span::styled(format!("LOW:{low} "), Style::default().fg(theme.info)),
                Span::styled(format!("INFO:{info}"), Style::default().fg(theme.dim)),
                Span::styled(
                    "  · [Enter/d] inspect secret metadata  [v] jump to versions",
                    Style::default().fg(theme.dim),
                ),
            ])
        }
    };
    f.render_widget(Paragraph::new(line), area);
}

fn render_secrets_table(f: &mut Frame, area: Rect, app: &App) {
    let theme = &app.theme;
    let state = &app.secrets;
    let indices = state.filtered_secret_indices();

    let header = TableRow::new(vec![
        Cell::from("PROJECT"),
        Cell::from("SECRET"),
        Cell::from("REPLICATION"),
        Cell::from("CMEK"),
        Cell::from("VERSIONS"),
        Cell::from("EXPIRY / ROTATION"),
        Cell::from("FINDINGS"),
    ])
    .style(Style::default().fg(theme.info).add_modifier(Modifier::BOLD));

    let rows: Vec<TableRow> = indices
        .iter()
        .enumerate()
        .map(|(pos, &idx)| {
            let item = &state.items[idx];
            let s = &item.secret;
            let cmek = format_cmek(s);
            let cmek_style = if s.cmek_keys.is_empty() {
                Style::default().fg(theme.dim)
            } else {
                Style::default().fg(theme.ok).add_modifier(Modifier::BOLD)
            };
            let ver_text = format!("{}/{}", item.enabled_count, item.versions.len());
            let exp_rot = format_expiry_rotation(s);
            let (finding_text, finding_style) = findings_badge(item, theme);

            let row_style = if pos == state.selected_secret {
                Style::default()
                    .fg(theme.selection_fg)
                    .bg(theme.selection_bg)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default()
            };

            TableRow::new(vec![
                Cell::from(s.project.clone()),
                Cell::from(s.secret_id.clone()),
                Cell::from(s.replication_summary.clone()),
                Cell::from(Span::styled(
                    cmek,
                    if pos == state.selected_secret {
                        row_style
                    } else {
                        cmek_style
                    },
                )),
                Cell::from(ver_text),
                Cell::from(exp_rot),
                Cell::from(Span::styled(
                    finding_text,
                    if pos == state.selected_secret {
                        row_style
                    } else {
                        finding_style
                    },
                )),
            ])
            .style(row_style)
        })
        .collect();

    let title = format!(" Secrets ({}) ", indices.len());
    let block = Block::bordered()
        .border_style(Style::default().fg(theme.border))
        .title(Line::from(title).bold());

    if rows.is_empty() {
        let msg = if state.loading {
            "loading Secret Manager metadata…"
        } else {
            "no secrets match the current scope/filter"
        };
        f.render_widget(Paragraph::new(Line::from(msg).dim()).block(block), area);
        return;
    }

    let widths = [
        Constraint::Length(16),
        Constraint::Min(18),
        Constraint::Length(15),
        Constraint::Length(7),
        Constraint::Length(9),
        Constraint::Length(18),
        Constraint::Length(12),
    ];
    let table = Table::new(rows, widths).header(header).block(block);
    f.render_widget(table, area);
}

fn render_versions_table(f: &mut Frame, area: Rect, app: &App) {
    let theme = &app.theme;
    let state = &app.secrets;

    let Some(item) = state.active_secret() else {
        let block = Block::bordered()
            .border_style(Style::default().fg(theme.border))
            .title(Line::from(" Versions ").bold());
        f.render_widget(
            Paragraph::new(Line::from("select a secret in tab 1 to inspect versions").dim())
                .block(block),
            area,
        );
        return;
    };

    let indices = state.filtered_version_indices();
    let header = TableRow::new(vec![
        Cell::from("VERSION"),
        Cell::from("STATE"),
        Cell::from("CREATED"),
        Cell::from("DESTROYED"),
        Cell::from("REPLICATION"),
        Cell::from("ETAG"),
    ])
    .style(Style::default().fg(theme.info).add_modifier(Modifier::BOLD));

    let rows: Vec<TableRow> = indices
        .iter()
        .enumerate()
        .map(|(pos, &idx)| {
            let v = &item.versions[idx];
            let (state_text, state_color) = version_state_badge(v.state, theme);
            let selected = pos == state.selected_version;
            let row_style = if selected {
                Style::default()
                    .fg(theme.selection_fg)
                    .bg(theme.selection_bg)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default()
            };
            let repl = v
                .replication_status
                .as_deref()
                .map(short_kms_name)
                .unwrap_or("-");

            TableRow::new(vec![
                Cell::from(v.version_id.clone()),
                Cell::from(Span::styled(
                    state_text,
                    if selected {
                        row_style
                    } else {
                        Style::default()
                            .fg(state_color)
                            .add_modifier(Modifier::BOLD)
                    },
                )),
                Cell::from(v.create_time.as_deref().map(short_ts).unwrap_or("-")),
                Cell::from(v.destroy_time.as_deref().map(short_ts).unwrap_or("-")),
                Cell::from(repl),
                Cell::from(v.etag.as_deref().unwrap_or("-")),
            ])
            .style(row_style)
        })
        .collect();

    let title = format!(
        " Versions — {}/{} ({}) ",
        item.secret.project,
        item.secret.secret_id,
        indices.len()
    );
    let block = Block::bordered()
        .border_style(Style::default().fg(theme.border))
        .title(Line::from(title).bold());

    if rows.is_empty() {
        f.render_widget(
            Paragraph::new(Line::from("no versions for this secret").dim()).block(block),
            area,
        );
        return;
    }

    let widths = [
        Constraint::Length(9),
        Constraint::Length(11),
        Constraint::Length(20),
        Constraint::Length(20),
        Constraint::Min(16),
        Constraint::Length(14),
    ];
    let table = Table::new(rows, widths).header(header).block(block);
    f.render_widget(table, area);
}

fn render_hygiene_table(f: &mut Frame, area: Rect, app: &App) {
    let theme = &app.theme;
    let state = &app.secrets;
    let indices = state.filtered_hygiene_indices();

    let header = TableRow::new(vec![
        Cell::from("SEV"),
        Cell::from("PROJECT"),
        Cell::from("SECRET"),
        Cell::from("RULE"),
        Cell::from("FINDING"),
    ])
    .style(Style::default().fg(theme.info).add_modifier(Modifier::BOLD));

    let rows: Vec<TableRow> = indices
        .iter()
        .enumerate()
        .map(|(pos, &idx)| {
            let h = &state.hygiene[idx];
            let (sev_text, sev_color) = severity_badge(h.finding.severity, theme);
            let selected = pos == state.selected_hygiene;
            let row_style = if selected {
                Style::default()
                    .fg(theme.selection_fg)
                    .bg(theme.selection_bg)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default()
            };

            TableRow::new(vec![
                Cell::from(Span::styled(
                    sev_text,
                    if selected {
                        row_style
                    } else {
                        Style::default().fg(sev_color).add_modifier(Modifier::BOLD)
                    },
                )),
                Cell::from(h.project.clone()),
                Cell::from(h.secret_id.clone()),
                Cell::from(h.finding.kind.code()),
                Cell::from(h.finding.title.clone()),
            ])
            .style(row_style)
        })
        .collect();

    let title = format!(" Hygiene Findings ({}) ", indices.len());
    let block = Block::bordered()
        .border_style(Style::default().fg(theme.border))
        .title(Line::from(title).bold());

    if rows.is_empty() {
        f.render_widget(
            Paragraph::new(
                Line::from("no hygiene findings — all discovered secrets passed audit")
                    .style(Style::default().fg(theme.ok)),
            )
            .block(block),
            area,
        );
        return;
    }

    let widths = [
        Constraint::Length(6),
        Constraint::Length(16),
        Constraint::Length(22),
        Constraint::Length(24),
        Constraint::Min(24),
    ];
    let table = Table::new(rows, widths).header(header).block(block);
    f.render_widget(table, area);
}

fn render_metadata_inspector(f: &mut Frame, area: Rect, app: &App) {
    let theme = &app.theme;
    let state = &app.secrets;

    let (title, lines): (String, Vec<Line>) = match state.tab {
        SecretsTab::Secrets => {
            if let Some(item) = state.selected_secret_item() {
                let s = &item.secret;
                let labels = if s.labels.is_empty() {
                    "-".to_string()
                } else {
                    s.labels
                        .iter()
                        .map(|(k, v)| format!("{k}={v}"))
                        .collect::<Vec<_>>()
                        .join(", ")
                };
                let cmek = if s.cmek_keys.is_empty() {
                    "Google-managed".to_string()
                } else {
                    s.cmek_keys.join(", ")
                };
                (
                    format!(" Metadata — {}/{} ", s.project, s.secret_id),
                    vec![
                        Line::from(vec![
                            Span::styled("Resource: ", Style::default().fg(theme.dim)),
                            Span::raw(s.name.clone()),
                        ]),
                        Line::from(vec![
                            Span::styled("Replication: ", Style::default().fg(theme.dim)),
                            Span::raw(s.replication_summary.clone()),
                            Span::styled("   CMEK: ", Style::default().fg(theme.dim)),
                            Span::raw(cmek),
                        ]),
                        Line::from(vec![
                            Span::styled("Expiry: ", Style::default().fg(theme.dim)),
                            Span::raw(s.expire_time.as_deref().unwrap_or("none")),
                            Span::styled("   Rotation: ", Style::default().fg(theme.dim)),
                            Span::raw(s.rotation_period.as_deref().unwrap_or("none")),
                        ]),
                        Line::from(vec![
                            Span::styled("Labels: ", Style::default().fg(theme.dim)),
                            Span::raw(labels),
                        ]),
                        Line::from(Span::styled(
                            "Press [Enter/d] for full metadata YAML · [v/2] Versions · [a] Add version · [u] Update policy",
                            Style::default().fg(theme.dim),
                        )),
                    ],
                )
            } else {
                (
                    " Metadata ".into(),
                    vec![Line::from("No secret selected").dim()],
                )
            }
        }
        SecretsTab::Versions => {
            if let Some((item, ver)) = state.selected_version_record() {
                let (_, color) = version_state_badge(ver.state, theme);
                (
                    format!(
                        " Version Metadata — {}/{}@{} ",
                        item.secret.project, item.secret.secret_id, ver.version_id
                    ),
                    vec![
                        Line::from(vec![
                            Span::styled("Version: ", Style::default().fg(theme.dim)),
                            Span::raw(ver.name.clone()),
                        ]),
                        Line::from(vec![
                            Span::styled("State: ", Style::default().fg(theme.dim)),
                            Span::styled(
                                ver.state.as_str(),
                                Style::default().fg(color).add_modifier(Modifier::BOLD),
                            ),
                            Span::styled("   Created: ", Style::default().fg(theme.dim)),
                            Span::raw(ver.create_time.as_deref().unwrap_or("-").to_string()),
                        ]),
                        Line::from(vec![
                            Span::styled("Destroyed: ", Style::default().fg(theme.dim)),
                            Span::raw(ver.destroy_time.as_deref().unwrap_or("-")),
                            Span::styled("   Replication: ", Style::default().fg(theme.dim)),
                            Span::raw(ver.replication_status.as_deref().unwrap_or("default")),
                        ]),
                        Line::from(Span::styled(
                            "Payload is NEVER auto-fetched. Press [r/Enter] to fetch masked payload · [D] Disable · [E] Enable · [X] Destroy",
                            Style::default().fg(theme.dim),
                        )),
                    ],
                )
            } else {
                (
                    " Version Metadata ".into(),
                    vec![Line::from("No version selected").dim()],
                )
            }
        }
        SecretsTab::Hygiene => {
            if let Some(h) = state.selected_hygiene_row() {
                let (sev_label, sev_color) = severity_badge(h.finding.severity, theme);
                (
                    format!(
                        " Finding — {} ({}/{}) ",
                        h.finding.kind.code(),
                        h.project,
                        h.secret_id
                    ),
                    vec![
                        Line::from(vec![
                            Span::styled(
                                format!("[{sev_label}] "),
                                Style::default().fg(sev_color).add_modifier(Modifier::BOLD),
                            ),
                            Span::styled(
                                h.finding.title.clone(),
                                Style::default().add_modifier(Modifier::BOLD),
                            ),
                        ]),
                        Line::from(vec![
                            Span::styled("Detail: ", Style::default().fg(theme.dim)),
                            Span::raw(h.finding.detail.clone()),
                        ]),
                        Line::from(vec![
                            Span::styled("Recommendation: ", Style::default().fg(theme.ok)),
                            Span::raw(h.finding.recommendation.clone()),
                        ]),
                        Line::from(Span::styled(
                            "Press [Enter/d] for secret metadata YAML · [v] open Versions · [u] update policy",
                            Style::default().fg(theme.dim),
                        )),
                    ],
                )
            } else {
                (
                    " Finding ".into(),
                    vec![Line::from("No hygiene finding selected").dim()],
                )
            }
        }
    };

    let block = Block::bordered()
        .border_style(Style::default().fg(theme.border))
        .title(Line::from(title).bold());
    f.render_widget(
        Paragraph::new(lines)
            .block(block)
            .wrap(Wrap { trim: false }),
        area,
    );
}

/// Render the explicit masked Secret Manager payload reveal modal.
///
/// SECURITY: Displays masked dots + byte length + SHA-256 by default. Plaintext
/// is rendered ONLY when `state.revealed` is true.
pub(super) fn render_secret_reveal(
    f: &mut Frame,
    area: Rect,
    state: &SecretRevealState,
    spinner: usize,
    theme: &Palette,
) {
    let rect = popup(area, 78, 56);
    f.render_widget(Clear, rect);

    let border_color = if state.is_revealed() {
        theme.error
    } else {
        theme.info
    };
    let title = format!(
        " Secret Payload — {}/{}@{} ",
        state.project, state.secret_id, state.version_id
    );
    let block = Block::bordered()
        .border_style(Style::default().fg(border_color))
        .title(Line::from(title).bold());
    let inner = block.inner(rect);
    f.render_widget(block, rect);

    let mut lines: Vec<Line> = Vec::new();
    if state.loading {
        let spin = SPINNER[spinner % SPINNER.len()];
        lines.push(Line::from(Span::styled(
            format!(" {spin} accessing secret version via Secret Manager API…"),
            Style::default().fg(theme.info),
        )));
        lines.push(Line::from(Span::styled(
            " Payload will open MASKED by default (byte length + SHA-256 only).",
            Style::default().fg(theme.dim),
        )));
    } else if let Some(err) = &state.error {
        lines.push(Line::from(Span::styled(
            format!(" Error accessing secret version: {err}"),
            Style::default()
                .fg(theme.error)
                .add_modifier(Modifier::BOLD),
        )));
    } else if let (Some(len), Some(sha256)) = (state.byte_len(), state.sha256_hex()) {
        lines.push(Line::from(vec![
            Span::styled(" Size: ", Style::default().fg(theme.dim)),
            Span::styled(
                format!("{len} bytes"),
                Style::default().add_modifier(Modifier::BOLD),
            ),
            Span::styled("   SHA-256: ", Style::default().fg(theme.dim)),
            Span::styled(sha256, Style::default().fg(theme.info)),
        ]));
        lines.push(Line::from(""));

        if state.is_revealed() {
            lines.push(Line::from(vec![
                Span::styled(
                    " ⚠ PLAINTEXT REVEALED ",
                    Style::default()
                        .fg(theme.selection_fg)
                        .bg(theme.error)
                        .add_modifier(Modifier::BOLD),
                ),
                Span::styled(
                    "  Auto-masks & zeroizes on [Esc], navigation, or view switch",
                    Style::default().fg(theme.warn),
                ),
            ]));
            lines.push(Line::from(""));
            for l in state.revealed_lines() {
                lines.push(Line::from(format!(" {l}")));
            }
        } else {
            lines.push(Line::from(vec![
                Span::styled(
                    " MASKED ",
                    Style::default()
                        .fg(theme.selection_fg)
                        .bg(theme.ok)
                        .add_modifier(Modifier::BOLD),
                ),
                Span::styled(
                    "  Payload hidden by default — press [x] or [v] to reveal plaintext",
                    Style::default().fg(theme.dim),
                ),
            ]));
            lines.push(Line::from(""));
            lines.push(Line::from(Span::styled(
                format!(" {}", state.masked_preview()),
                Style::default()
                    .fg(theme.accent)
                    .add_modifier(Modifier::BOLD),
            )));
        }
    } else {
        lines.push(Line::from(Span::styled(
            " No payload loaded.",
            Style::default().fg(theme.dim),
        )));
    }

    let chunks = Layout::vertical([Constraint::Min(3), Constraint::Length(1)]).split(inner);
    f.render_widget(
        Paragraph::new(lines)
            .wrap(Wrap { trim: false })
            .scroll((state.scroll, 0)),
        chunks[0],
    );
    let footer =
        Line::from(" [x/v] toggle reveal/mask   [j/k] scroll   [Esc] close & zeroize payload")
            .dim();
    f.render_widget(Paragraph::new(footer), chunks[1]);
}

/// Render the metadata-only YAML detail modal for a secret.
pub(super) fn render_secret_detail(
    f: &mut Frame,
    area: Rect,
    state: &SecretDetailState,
    theme: &Palette,
) {
    let rect = popup(area, 82, 74);
    f.render_widget(Clear, rect);

    let block = Block::bordered()
        .border_style(Style::default().fg(theme.accent))
        .title(Line::from(format!(" Secret Metadata (YAML) — {} ", state.title)).bold());
    let inner = block.inner(rect);
    f.render_widget(block, rect);

    let chunks = Layout::vertical([Constraint::Min(3), Constraint::Length(1)]).split(inner);
    let lines: Vec<Line> = state
        .yaml_lines
        .iter()
        .map(|l| {
            if l.starts_with('#') {
                Line::from(Span::styled(l.clone(), Style::default().fg(theme.dim)))
            } else if let Some((k, v)) = l.split_once(':') {
                Line::from(vec![
                    Span::styled(format!("{k}:"), Style::default().fg(theme.info)),
                    Span::raw(v.to_string()),
                ])
            } else {
                Line::from(l.clone())
            }
        })
        .collect();

    f.render_widget(
        Paragraph::new(lines)
            .wrap(Wrap { trim: false })
            .scroll((state.scroll, 0)),
        chunks[0],
    );
    let footer =
        Line::from(" metadata only (payload never fetched)   [j/k] scroll   [Esc] close").dim();
    f.render_widget(Paragraph::new(footer), chunks[1]);
}

/// Render the guided Secret Manager mutation form (AddVersion from file / UpdatePolicy).
pub(super) fn render_secret_form(
    f: &mut Frame,
    area: Rect,
    state: &SecretFormState,
    theme: &Palette,
) {
    let h = (state.fields.len() as u16 * 3 + 9).min(60);
    let rect = popup(area, 76, h.max(30));
    f.render_widget(Clear, rect);

    let block = Block::bordered()
        .border_style(Style::default().fg(theme.accent))
        .title(Line::from(format!(" {} ", state.kind.title())).bold());
    let inner = block.inner(rect);
    f.render_widget(block, rect);

    let mut lines: Vec<Line> = vec![
        Line::from(Span::styled(
            format!(" {}", state.kind.note()),
            Style::default().fg(theme.dim),
        )),
        Line::from(""),
    ];

    for (idx, field) in state.fields.iter().enumerate() {
        let active = idx == state.active;
        let label_style = if active {
            Style::default()
                .fg(theme.accent)
                .add_modifier(Modifier::BOLD)
        } else {
            Style::default().fg(theme.info)
        };
        lines.push(Line::from(Span::styled(
            format!(" {}", field.label),
            label_style,
        )));

        let val = field.input.value();
        let mut row_spans = vec![Span::styled(
            if active { " > " } else { "   " },
            Style::default()
                .fg(if active { theme.accent } else { theme.dim })
                .add_modifier(Modifier::BOLD),
        )];
        if val.is_empty() && !active {
            row_spans.push(Span::styled(
                field.placeholder.to_string(),
                Style::default().fg(theme.dim),
            ));
        } else {
            row_spans.push(Span::raw(val.to_string()));
        }
        if active {
            row_spans.push(Span::styled("█", Style::default().fg(theme.accent)));
        }
        lines.push(Line::from(row_spans));
        lines.push(Line::from(""));
    }

    lines.push(Line::from(" [Tab/↑↓] field   [Enter] preview dry-run diff   [Esc] cancel").dim());

    f.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), inner);
}

fn findings_badge(
    item: &kctl_resources::secrets::SecretInventoryItem,
    theme: &Palette,
) -> (String, Style) {
    let count = item.findings.len();
    match highest_severity(item) {
        None => ("OK".into(), Style::default().fg(theme.ok)),
        Some(SecretHygieneSeverity::High) => (
            format!("{count} HIGH"),
            Style::default()
                .fg(theme.error)
                .add_modifier(Modifier::BOLD),
        ),
        Some(SecretHygieneSeverity::Medium) => (
            format!("{count} MED"),
            Style::default().fg(theme.warn).add_modifier(Modifier::BOLD),
        ),
        Some(SecretHygieneSeverity::Low) => {
            (format!("{count} LOW"), Style::default().fg(theme.info))
        }
        Some(SecretHygieneSeverity::Info) => {
            (format!("{count} INFO"), Style::default().fg(theme.dim))
        }
    }
}

fn severity_badge(sev: SecretHygieneSeverity, theme: &Palette) -> (&'static str, Color) {
    match sev {
        SecretHygieneSeverity::High => ("HIGH", theme.error),
        SecretHygieneSeverity::Medium => ("MED", theme.warn),
        SecretHygieneSeverity::Low => ("LOW", theme.info),
        SecretHygieneSeverity::Info => ("INFO", theme.dim),
    }
}

fn version_state_badge(state: SecretVersionState, theme: &Palette) -> (&'static str, Color) {
    match state {
        SecretVersionState::Enabled => ("ENABLED", theme.ok),
        SecretVersionState::Disabled => ("DISABLED", theme.warn),
        SecretVersionState::Destroyed => ("DESTROYED", theme.error),
        SecretVersionState::Unknown => ("UNKNOWN", theme.dim),
    }
}

fn short_ts(ts: &str) -> &str {
    ts.get(..19).unwrap_or(ts)
}

fn short_kms_name(kms: &str) -> &str {
    kms.rsplit('/').next().unwrap_or(kms)
}
