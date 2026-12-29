//! Action modals: mutation form, dry-run diff, NAT audit, explain.

use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Modifier, Style, Stylize};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Clear, Paragraph, Wrap};

use super::popup;
use crate::app::{
    AgentEntry, FormKind, GcsState, SPINNER, ScopePickerKind, ScopePickerState, XrayKind, XrayState,
};
use crate::theme::Palette;
use kctl_resources::{ChangeDisposition, NatSummary};

pub(super) fn render_scope_picker(
    f: &mut Frame,
    area: Rect,
    state: &ScopePickerState,
    theme: &Palette,
) {
    let rect = popup(area, 76, 80);
    f.render_widget(Clear, rect);
    let block = Block::bordered()
        .border_style(Style::default().fg(theme.border))
        .title(
            Line::from(" Pick Scope — type filter, Up/Down move, Space multi-select, Enter apply, Esc close ")
                .bold(),
        );
    let inner = block.inner(rect);
    f.render_widget(block, rect);

    let chunks = Layout::vertical([Constraint::Length(2), Constraint::Min(3)]).split(inner);
    let filter_line = Line::from(vec![
        Span::styled(
            "Filter: ",
            Style::default()
                .fg(theme.accent)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw(state.filter.clone()),
        Span::styled("█", Style::default().fg(theme.dim)),
    ]);
    f.render_widget(Paragraph::new(filter_line), chunks[0]);

    let vis = state.filtered_indices();
    let mut lines: Vec<Line> = Vec::new();
    for (row_idx, &entry_idx) in vis.iter().enumerate() {
        let entry = &state.entries[entry_idx];
        let checked = if entry.kind == ScopePickerKind::AllAccessible {
            "   "
        } else if state.checked.contains(&entry_idx) {
            "[x]"
        } else {
            "[ ]"
        };
        let color = match entry.kind {
            ScopePickerKind::AllAccessible => theme.accent,
            ScopePickerKind::Folder => theme.info,
            ScopePickerKind::Project => theme.fg,
        };
        let style = if row_idx == state.selected {
            Style::default().fg(color).add_modifier(Modifier::REVERSED)
        } else {
            Style::default().fg(color)
        };
        let text = if entry.detail.is_empty() {
            format!("{checked} {}", entry.label)
        } else {
            format!("{checked} {}  ({})", entry.label, entry.detail)
        };
        lines.push(Line::from(Span::styled(text, style)));
    }
    if state.loading {
        lines.push(Line::from(Span::styled(
            "discovering accessible folders & projects…",
            Style::default().fg(theme.warn),
        )));
    } else if lines.is_empty() {
        lines.push(Line::from(Span::styled(
            "(no matching scopes)",
            Style::default().fg(theme.dim),
        )));
    }
    if let Some(note) = &state.note {
        lines.push(Line::from(Span::styled(
            note.clone(),
            Style::default().fg(theme.warn),
        )));
    }
    let height = chunks[1].height as usize;
    let scroll = if height > 0 && state.selected >= height {
        (state.selected - height + 1) as u16
    } else {
        0
    };
    let p = Paragraph::new(lines)
        .scroll((scroll, 0))
        .wrap(Wrap { trim: false });
    f.render_widget(p, chunks[1]);
}

pub(super) fn render_gcs(f: &mut Frame, area: Rect, state: &GcsState, theme: &Palette) {
    let rect = popup(area, 80, 90);
    f.render_widget(Clear, rect);
    let title = if state.listing.is_none() {
        " Cloud Storage — Enter open, j/k move, Esc close ".to_string()
    } else {
        format!(
            " {}/{} — Enter open, Backspace up, d download, Esc close ",
            state.bucket, state.prefix
        )
    };
    let block = Block::bordered()
        .border_style(Style::default().fg(theme.border))
        .title(Line::from(title).bold());
    let inner = block.inner(rect);
    f.render_widget(block, rect);

    let style_for = |idx: usize, color: ratatui::style::Color| -> Style {
        if idx == state.selected {
            Style::default().fg(color).add_modifier(Modifier::REVERSED)
        } else {
            Style::default().fg(color)
        }
    };
    let mut lines: Vec<Line> = Vec::new();
    let mut idx = 0usize;
    match &state.listing {
        None => {
            for b in &state.buckets {
                lines.push(Line::from(Span::styled(
                    format!("{}  {}  {}", b.name, b.location, b.storage_class),
                    style_for(idx, theme.accent),
                )));
                idx += 1;
            }
        }
        Some(l) => {
            for p in &l.prefixes {
                lines.push(Line::from(Span::styled(
                    format!("[+] {p}"),
                    style_for(idx, theme.info),
                )));
                idx += 1;
            }
            for o in &l.objects {
                lines.push(Line::from(Span::styled(
                    format!("{}  {} B  {}", o.name, o.size, o.updated),
                    style_for(idx, theme.fg),
                )));
                idx += 1;
            }
        }
    }
    if state.loading {
        lines.push(Line::from(Span::styled(
            "loading…",
            Style::default().fg(theme.info),
        )));
    }
    if let Some(note) = &state.note {
        lines.push(Line::from(Span::styled(
            note.clone(),
            Style::default().fg(theme.info),
        )));
    }
    if lines.is_empty() {
        lines.push(Line::from(Span::styled(
            "(empty)",
            Style::default().fg(theme.info),
        )));
    }
    let height = inner.height as usize;
    let scroll = if height > 0 && state.selected >= height {
        (state.selected - height + 1) as u16
    } else {
        0
    };
    let p = Paragraph::new(lines)
        .scroll((scroll, 0))
        .wrap(Wrap { trim: false });
    f.render_widget(p, inner);
}

pub(super) fn render_form(
    f: &mut Frame,
    area: Rect,
    kind: FormKind,
    value: &str,
    hint: &str,
    theme: &Palette,
) {
    let title = match kind {
        FormKind::Window => " Set maintenance window ",
        FormKind::Reschedule => " Reschedule maintenance ",
        FormKind::Deny => " Deny maintenance period ",
        FormKind::Scale => " Scale instances ",
    };
    let rect = popup(area, 70, 22);
    f.render_widget(Clear, rect);
    let lines = vec![
        Line::from(hint.to_string()).dim(),
        Line::from(""),
        Line::from(vec![
            Span::styled(
                "> ",
                Style::default()
                    .fg(theme.accent)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw(value.to_string()),
            Span::styled("█", Style::default().fg(theme.dim)),
        ]),
        Line::from(""),
        Line::from("Enter: preview dry-run diff   Esc: cancel").dim(),
    ];
    let p = Paragraph::new(lines).block(
        Block::bordered()
            .border_style(Style::default().fg(theme.border))
            .title(Line::from(title).bold()),
    );
    f.render_widget(p, rect);
}

#[allow(clippy::too_many_arguments)] // diff modal wiring: plan + confirm + targets + fullscreen + theme
pub(super) fn render_diff(
    f: &mut Frame,
    area: Rect,
    plan: &[kctl_resources::PlannedChange],
    need_typed_confirm: bool,
    destroy_warning: bool,
    confirm_value: &str,
    target_count: usize,
    fullscreen: bool,
    theme: &Palette,
) -> Vec<(Rect, bool)> {
    let rect = if fullscreen {
        area
    } else {
        popup(area, 86, 72)
    };
    f.render_widget(Clear, rect);
    let will_change = plan
        .iter()
        .filter(|p| matches!(p.disposition, ChangeDisposition::WillChange))
        .count();
    let unchanged = plan
        .iter()
        .filter(|p| matches!(p.disposition, ChangeDisposition::Unchanged))
        .count();
    let skipped = plan.len().saturating_sub(will_change + unchanged);
    let mut lines: Vec<Line> = vec![
        Line::from(format!(
            " {target_count} targets — {will_change} will change | {unchanged} unchanged | {skipped} skipped"
        ))
        .bold(),
        Line::from(""),
    ];
    for p in plan.iter().take(18) {
        let (label, color) = match &p.disposition {
            ChangeDisposition::WillChange => ("CHANGE", theme.ok),
            ChangeDisposition::Unchanged => ("SAME  ", theme.dim),
            ChangeDisposition::NotApplicable { .. } => ("SKIP  ", theme.warn),
        };
        if p.fields.is_empty() {
            lines.push(Line::from(vec![
                Span::styled(format!(" {label} "), Style::default().fg(color)),
                Span::raw(p.resource_id.display_key()),
            ]));
        }
        for fld in &p.fields {
            lines.push(Line::from(vec![
                Span::styled(format!(" {label} "), Style::default().fg(color)),
                Span::raw(format!(
                    "{}  {}: {} -> {}",
                    p.resource_id.display_key(),
                    fld.field,
                    fld.before,
                    fld.after
                )),
            ]));
        }
    }
    if plan.len() > 18 {
        lines.push(Line::from(format!(" … {} more", plan.len() - 18)).dim());
    }
    lines.push(Line::from(""));
    let inner = Rect {
        x: rect.x + 1,
        y: rect.y + 1,
        width: rect.width.saturating_sub(2),
        height: rect.height.saturating_sub(2),
    };
    let block = Block::bordered()
        .border_style(Style::default().fg(theme.accent))
        .title(Line::from(" Dry-run diff preview ").bold());
    if need_typed_confirm {
        let prompt = if destroy_warning {
            " ⚠ PERMANENT DESTRUCTION: destroyed secret versions cannot be recovered — type apply to confirm:"
        } else {
            " ⚠ multi-project pro-mode mutation — type apply to confirm:"
        };
        lines.push(Line::from(Span::styled(
            prompt,
            Style::default()
                .fg(theme.error)
                .add_modifier(Modifier::BOLD),
        )));
        lines.push(Line::from(vec![
            Span::raw(" > "),
            Span::raw(confirm_value.to_string()),
            Span::styled("█", Style::default().fg(theme.dim)),
        ]));
        f.render_widget(block, rect);
        f.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), inner);
        return Vec::new();
    }
    // Clickable footer buttons pinned to the last inner row (wrap-proof).
    f.render_widget(block, rect);
    let body = Rect {
        height: inner.height.saturating_sub(1),
        ..inner
    };
    f.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), body);
    let apply = Span::styled(
        " Enter: APPLY ",
        Style::default()
            .fg(theme.selection_fg)
            .bg(theme.ok)
            .add_modifier(Modifier::BOLD),
    );
    let cancel = Span::styled(
        " Esc: cancel ",
        Style::default().fg(theme.selection_fg).bg(theme.dim),
    );
    let w1 = apply.content.chars().count() as u16;
    let w2 = cancel.content.chars().count() as u16;
    let y = inner.bottom().saturating_sub(1);
    f.render_widget(
        Line::from(vec![apply, Span::raw("  "), cancel]),
        Rect {
            x: inner.x,
            y,
            width: inner.width,
            height: 1,
        },
    );
    vec![
        (
            Rect {
                x: inner.x,
                y,
                width: w1,
                height: 1,
            },
            true,
        ),
        (
            Rect {
                x: inner.x + w1 + 2,
                y,
                width: w2,
                height: 1,
            },
            false,
        ),
    ]
}

pub(super) fn render_iam_form(
    f: &mut Frame,
    area: Rect,
    state: &crate::app::IamFormState,
    theme: &Palette,
) {
    let height = (state.fields.len() as u16 * 2 + 7).clamp(12, 34);
    let rect = popup(area, 72, height.min(90));
    f.render_widget(Clear, rect);
    let mut lines: Vec<Line> = Vec::new();
    for (idx, field) in state.fields.iter().enumerate() {
        let active = idx == state.active;
        let label_style = if active {
            Style::default()
                .fg(theme.accent)
                .add_modifier(Modifier::BOLD)
        } else {
            Style::default().fg(theme.dim)
        };
        lines.push(Line::from(vec![
            Span::styled(
                format!("{} {}: ", if active { "▸" } else { " " }, field.label),
                label_style,
            ),
            Span::raw(field.input.value().to_string()),
            if active {
                Span::styled("█", Style::default().fg(theme.dim))
            } else {
                Span::raw("")
            },
        ]));
        if field.input.value().is_empty() && active {
            lines.push(Line::from(format!("    {}", field.placeholder)).dim());
        }
    }
    lines.push(Line::from(""));
    lines
        .push(Line::from("Enter: preview dry-run diff   Tab/Down: next field   Esc: cancel").dim());
    let p = Paragraph::new(lines).wrap(Wrap { trim: false }).block(
        Block::bordered()
            .border_style(Style::default().fg(theme.border))
            .title(Line::from(format!(" {} ", state.kind.title())).bold()),
    );
    f.render_widget(p, rect);
}

pub(super) fn render_iam_diff(
    f: &mut Frame,
    area: Rect,
    state: &crate::app::IamDiffState,
    theme: &Palette,
) {
    let rect = popup(area, 88, 80);
    f.render_widget(Clear, rect);
    let plan = &state.plan;
    let changes = plan.changes();
    let will_change = plan.will_change_count();
    let unchanged = changes
        .iter()
        .filter(|c| matches!(c.disposition, ChangeDisposition::Unchanged))
        .count();
    let skipped = changes.len().saturating_sub(will_change + unchanged);
    let mut lines: Vec<Line> = vec![
        Line::from(format!(
            " {} — {} targets — {} will change | {} no-op | {} skipped",
            plan.title(),
            match plan {
                crate::app::IamPlanKind::Policy(p) => p.targets.len(),
                crate::app::IamPlanKind::Role(_) => changes.len(),
            },
            will_change,
            unchanged,
            skipped
        ))
        .bold(),
        Line::from(""),
    ];
    for w in plan.warnings() {
        lines.push(Line::from(Span::styled(
            format!(" ⚠ {w}"),
            Style::default().fg(theme.warn).add_modifier(Modifier::BOLD),
        )));
    }
    if !plan.warnings().is_empty() {
        lines.push(Line::from(""));
    }
    let mut last_key: Option<String> = None;
    for change in changes {
        let key = change.resource_id.display_key();
        if last_key.as_deref() != Some(key.as_str()) {
            lines.push(Line::from(Span::styled(
                format!(" {key}"),
                Style::default()
                    .fg(theme.accent)
                    .add_modifier(Modifier::BOLD),
            )));
            last_key = Some(key);
        }
        match &change.disposition {
            ChangeDisposition::WillChange => {
                lines.push(Line::from(vec![Span::styled(
                    format!("   + {}: {}", change.action, "change"),
                    Style::default().fg(theme.ok),
                )]));
                for fld in &change.fields {
                    lines.push(Line::from(Span::styled(
                        format!("     - {}: {}", fld.field, fld.before),
                        Style::default().fg(theme.error),
                    )));
                    lines.push(Line::from(Span::styled(
                        format!("     + {}: {}", fld.field, fld.after),
                        Style::default().fg(theme.ok),
                    )));
                }
            }
            ChangeDisposition::Unchanged => {
                lines.push(Line::from(Span::styled(
                    format!("   NoOp {}: {}", change.action, "unchanged"),
                    Style::default().fg(theme.dim),
                )));
                for fld in &change.fields {
                    lines.push(Line::from(Span::styled(
                        format!("     = {}: {}", fld.field, fld.after),
                        Style::default().fg(theme.dim),
                    )));
                }
            }
            ChangeDisposition::NotApplicable { reason } => {
                lines.push(Line::from(Span::styled(
                    format!("   SKIP {}: {reason}", change.action),
                    Style::default().fg(theme.warn),
                )));
            }
        }
    }
    if changes.is_empty() {
        lines.push(Line::from(" (no changes planned)".dim()));
    }
    lines.push(Line::from(""));
    let inner = Rect {
        x: rect.x + 1,
        y: rect.y + 1,
        width: rect.width.saturating_sub(2),
        height: rect.height.saturating_sub(2),
    };
    let block = Block::bordered()
        .border_style(Style::default().fg(theme.accent))
        .title(Line::from(format!(" Dry-run diff — {} ", plan.title())).bold());
    if state.need_typed_confirm {
        lines.push(Line::from(Span::styled(
            " ⚠ broad-scope mutation — type apply to confirm:",
            Style::default()
                .fg(theme.error)
                .add_modifier(Modifier::BOLD),
        )));
        lines.push(Line::from(vec![
            Span::raw(" > "),
            Span::raw(state.confirm.value().to_string()),
            Span::styled("█", Style::default().fg(theme.dim)),
        ]));
        lines.push(Line::from(" Esc: cancel ".dim()));
        f.render_widget(block, rect);
        f.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), inner);
        return;
    }
    lines.push(Line::from(Span::styled(
        " APPLY BANNER — Enter or y to apply · Esc to cancel ",
        Style::default()
            .fg(theme.selection_fg)
            .bg(theme.ok)
            .add_modifier(Modifier::BOLD),
    )));
    f.render_widget(block, rect);
    f.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), inner);
}

pub(super) fn render_iam_result(
    f: &mut Frame,
    area: Rect,
    state: &crate::app::IamResultState,
    theme: &Palette,
) {
    let rect = popup(area, 84, 76);
    f.render_widget(Clear, rect);
    let block = Block::bordered()
        .border_style(Style::default().fg(theme.accent))
        .title(Line::from(format!(" Result — {} ", state.title)).bold());
    let inner = block.inner(rect);
    f.render_widget(block, rect);
    let chunks = Layout::vertical([Constraint::Min(3), Constraint::Length(1)]).split(inner);
    let mut lines: Vec<Line> = vec![
        Line::from(format!(
            " service: {}   dry_run: {}",
            state.report.service, state.report.dry_run
        ))
        .bold(),
    ];
    if !state.report.counts.is_empty() {
        let counts: Vec<String> = state
            .report
            .counts
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect();
        lines.push(Line::from(format!(" counts: {}", counts.join("  "))));
    }
    if let Some(t) = &state.report.timing {
        lines.push(Line::from(format!(" timing: {t:?}")).dim());
    }
    lines.push(Line::from(""));
    for r in &state.report.results {
        let status = r["status"].as_str().unwrap_or("UNKNOWN");
        let ok = status != "ERROR";
        let target = r["target"]
            .as_str()
            .or_else(|| r["resource"].as_str())
            .or_else(|| r["resource_name"].as_str())
            .unwrap_or("");
        let message = r["error"]
            .as_str()
            .or_else(|| r["message"].as_str())
            .unwrap_or("");
        lines.push(Line::from(vec![
            Span::styled(
                format!(" [{status}] "),
                Style::default()
                    .fg(if ok { theme.ok } else { theme.error })
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw(if message.is_empty() {
                target.to_string()
            } else {
                format!("{target} — {message}")
            }),
        ]));
    }
    if state.report.results.is_empty() {
        lines.push(Line::from(" (no result rows)".dim()));
    }
    for w in &state.report.warnings {
        lines.push(Line::from(Span::styled(
            format!(" ⚠ {w}"),
            Style::default().fg(theme.warn),
        )));
    }
    f.render_widget(
        Paragraph::new(lines)
            .wrap(Wrap { trim: false })
            .scroll((state.scroll, 0)),
        chunks[0],
    );
    f.render_widget(
        Paragraph::new(Line::from(" [j/k] scroll  [Esc/Enter] close").dim()),
        chunks[1],
    );
}

pub(super) fn render_nat(f: &mut Frame, area: Rect, s: &NatSummary, theme: &Palette) {
    let rect = popup(area, 82, 66);
    f.render_widget(Clear, rect);
    let mut lines: Vec<Line> = vec![
        Line::from(format!(
            " {} — {} services/jobs | {} total instances (production)",
            s.scope, s.services_and_jobs, s.total_instances
        ))
        .bold(),
        Line::from(""),
        Line::from(format!(
            " AS-IS  ({} ports/inst): {} ports — {}% of 1 NAT IP, {} instances remaining",
            s.as_is.ports_per_instance,
            s.as_is.total_ports,
            s.as_is.nat_ip_capacity_pct,
            s.as_is.remaining_instances_per_nat_ip
        )),
        Line::from(format!(
            " TO-BE  ({} ports/inst): {} ports — {}% of 1 NAT IP, {} instances remaining",
            s.to_be.ports_per_instance,
            s.to_be.total_ports,
            s.to_be.nat_ip_capacity_pct,
            s.to_be.remaining_instances_per_nat_ip
        )),
        Line::from(""),
    ];
    for i in s.items.iter().take(12) {
        lines.push(Line::from(format!(
            " {:<20} {:<8} {:<26} {}",
            i.project, i.kind, i.name, i.instances
        )));
    }
    if s.items.len() > 12 {
        lines.push(Line::from(format!(" … {} more", s.items.len() - 12)).dim());
    }
    lines.push(Line::from(""));
    lines.push(Line::from(" Esc / n: close").dim());
    let p = Paragraph::new(lines)
        .block(
            Block::bordered()
                .border_style(Style::default().fg(theme.border))
                .title(Line::from(" NAT port capacity audit ").bold()),
        )
        .wrap(Wrap { trim: false });
    f.render_widget(p, rect);
}

pub(super) fn render_xray(f: &mut Frame, area: Rect, state: &XrayState, theme: &Palette) {
    let rect = popup(area, 80, 90);
    f.render_widget(Clear, rect);
    let title = format!(" {} — j/k scroll, Esc close ", state.title);
    let block = Block::bordered()
        .border_style(Style::default().fg(theme.border))
        .title(Line::from(title).bold());
    let inner = block.inner(rect);
    f.render_widget(block, rect);
    let lines: Vec<Line> = state
        .nodes
        .iter()
        .map(|n| {
            let (color, bold) = match n.kind {
                XrayKind::Project => (theme.accent, true),
                XrayKind::Type => (theme.info, false),
                XrayKind::Resource => (theme.fg, false),
            };
            let mut style = Style::default().fg(color);
            if bold {
                style = style.add_modifier(Modifier::BOLD);
            }
            Line::from(Span::styled(
                format!("{}{}", "  ".repeat(n.depth), n.text),
                style,
            ))
        })
        .collect();
    let p = Paragraph::new(lines)
        .scroll((state.scroll, 0))
        .wrap(Wrap { trim: false });
    f.render_widget(p, inner);
}

fn push_assistant_lines<'a>(
    lines: &mut Vec<Line<'a>>,
    text: &str,
    streaming: bool,
    theme: &Palette,
) {
    let badge_style = Style::default().fg(theme.info).add_modifier(Modifier::BOLD);
    let mut first = true;
    for raw_line in text.split('\n') {
        let prefix = if first {
            first = false;
            Span::styled(" ai  ", badge_style)
        } else {
            Span::raw("     ")
        };
        let spans = vec![prefix, Span::raw(raw_line.to_string())];
        lines.push(Line::from(spans));
    }
    if streaming && let Some(last) = lines.last_mut() {
        last.spans
            .push(Span::styled("▍", Style::default().fg(theme.info)));
    }
}

pub(super) fn render_agent(
    f: &mut Frame,
    area: Rect,
    state: &crate::app::AgentState,
    spinner: usize,
    theme: &Palette,
) {
    let rect = popup(area, 86, 86);
    f.render_widget(Clear, rect);
    let title = " Agent — Enter ask, Up/Dn scroll, Ctrl-P review, Ctrl-L clear, Esc close ";
    let block = Block::bordered()
        .border_style(Style::default().fg(theme.border))
        .title(Line::from(title).bold());
    let inner = block.inner(rect);
    f.render_widget(block, rect);

    let has_proposals = !state.proposals.is_empty();
    let parts = Layout::vertical([
        Constraint::Min(3),
        Constraint::Length(u16::from(has_proposals)),
        Constraint::Length(3),
    ])
    .split(inner);

    let mut lines: Vec<Line> = Vec::new();
    if state.transcript.is_empty() && state.streaming.is_empty() {
        lines.push(
            Line::from(
                " Ask about your GCP estate across scopes, e.g. \"investigate errors or alerts in this scope\"",
            )
            .dim(),
        );
    }
    for entry in &state.transcript {
        match entry {
            AgentEntry::User(t) => lines.push(Line::from(vec![
                Span::styled(
                    " you ",
                    Style::default()
                        .fg(theme.accent)
                        .add_modifier(Modifier::BOLD),
                ),
                Span::raw(t.clone()),
            ])),
            AgentEntry::Assistant(t) => push_assistant_lines(&mut lines, t, false, theme),
            AgentEntry::ToolCall { name, arguments } => lines.push(Line::from(vec![
                Span::styled(" ->  ", Style::default().fg(theme.warn)),
                Span::raw(format!("{name}({arguments})")),
            ])),
            AgentEntry::ToolResult {
                name,
                output,
                blocked,
            } => {
                let (tag, color) = if *blocked {
                    (" dry ", theme.warn)
                } else {
                    (" ok  ", theme.ok)
                };
                let preview: String = output.chars().take(180).collect();
                lines.push(Line::from(vec![
                    Span::styled(tag, Style::default().fg(color)),
                    Span::raw(format!("{name}: {preview}")),
                ]));
            }
            AgentEntry::Error(t) => lines.push(Line::from(vec![
                Span::styled(" err ", Style::default().fg(theme.error)),
                Span::raw(t.clone()),
            ])),
            AgentEntry::Note(t) => lines.push(Line::from(vec![
                Span::styled(" ctx ", Style::default().fg(theme.dim)),
                Span::styled(
                    t.clone(),
                    Style::default()
                        .fg(theme.dim)
                        .add_modifier(Modifier::ITALIC),
                ),
            ])),
        }
    }
    if !state.streaming.is_empty() {
        push_assistant_lines(&mut lines, &state.streaming, true, theme);
    }

    let pane_w = parts[0].width.max(1) as usize;
    let visual_lines: u16 = lines
        .iter()
        .map(|l| (l.width().max(1).div_ceil(pane_w)) as u16)
        .sum();
    let max_scroll = visual_lines.saturating_sub(parts[0].height);
    let scroll = if state.follow {
        max_scroll
    } else {
        state.scroll.min(max_scroll)
    };

    f.render_widget(
        Paragraph::new(lines)
            .scroll((scroll, 0))
            .wrap(Wrap { trim: false }),
        parts[0],
    );

    if has_proposals {
        let idx = state
            .selected_proposal
            .min(state.proposals.len().saturating_sub(1));
        let prop = &state.proposals[idx];
        let cycle_hint = if state.proposals.len() > 1 {
            "  [Tab] cycle"
        } else {
            ""
        };
        let banner = Line::from(vec![
            Span::styled(
                format!(" staged {}/{} ", idx + 1, state.proposals.len()),
                Style::default().fg(theme.warn).add_modifier(Modifier::BOLD),
            ),
            Span::raw(prop.summary.clone()),
            Span::styled(
                format!(" — [Ctrl-P] review diff{cycle_hint}"),
                Style::default().fg(theme.dim),
            ),
        ]);
        f.render_widget(Paragraph::new(banner), parts[1]);
    }

    let spin = SPINNER[spinner % SPINNER.len()];
    let tok_suffix = if state.usage.total_tokens > 0 {
        if state.usage.cached_tokens > 0 {
            format!(
                " · {} tok ({} cached)",
                state.usage.total_tokens, state.usage.cached_tokens
            )
        } else {
            format!(" · {} tok", state.usage.total_tokens)
        }
    } else {
        String::new()
    };
    let status = if state.running {
        format!(" {spin} thinking… (Ctrl-C cancel){tok_suffix}")
    } else {
        format!(" ready{tok_suffix}")
    };
    let input_line = Line::from(vec![
        Span::styled(" > ", Style::default().fg(theme.accent)),
        Span::raw(state.input.value().to_string()),
        Span::styled(status, Style::default().fg(theme.dim)),
    ]);
    let input_block = Block::bordered().border_style(Style::default().fg(theme.border));
    f.render_widget(Paragraph::new(input_line).block(input_block), parts[2]);
}

pub(super) fn render_explain(
    f: &mut Frame,
    area: Rect,
    state: &crate::app::ExplainState,
    theme: &Palette,
) {
    let rect = popup(area, 86, 82);
    f.render_widget(Clear, rect);
    let title = format!(
        " Explain: {} — [r] refresh  [A] AI  [j/k] scroll  [Esc] close ",
        state.title
    );
    let block = Block::bordered()
        .border_style(Style::default().fg(theme.border))
        .title(Line::from(title).bold());
    let inner = block.inner(rect);
    f.render_widget(block, rect);
    let parts = Layout::vertical([Constraint::Length(1), Constraint::Min(3)]).split(inner);
    let (crit, warn, info) =
        state
            .findings
            .iter()
            .fold((0, 0, 0), |(c, w, i), fnd| match fnd.severity {
                kctl_resources::explain::Severity::Critical => (c + 1, w, i),
                kctl_resources::explain::Severity::High
                | kctl_resources::explain::Severity::Medium
                | kctl_resources::explain::Severity::Warning => (c, w + 1, i),
                kctl_resources::explain::Severity::Info => (c, w, i + 1),
            });
    let status = if state.loading {
        format!(" {} gathering logs + alerts…", SPINNER[0])
    } else {
        format!(
            " {} findings — {} critical / {} warning / {} info",
            state.findings.len(),
            crit,
            warn,
            info
        )
    };
    f.render_widget(Paragraph::new(Line::from(status).dim()), parts[0]);
    let mut lines: Vec<Line> = Vec::new();
    if state.findings.is_empty() {
        lines.push(Line::from("no findings — resource looks healthy").dim());
    }
    for fnd in &state.findings {
        let (label, color) = match fnd.severity {
            kctl_resources::explain::Severity::Critical => ("CRITICAL", theme.error),
            kctl_resources::explain::Severity::High => ("HIGH", theme.error),
            kctl_resources::explain::Severity::Medium => ("MEDIUM", theme.warn),
            kctl_resources::explain::Severity::Warning => ("WARNING", theme.warn),
            kctl_resources::explain::Severity::Info => ("INFO", theme.info),
        };
        lines.push(Line::from(vec![
            Span::styled(
                format!(" {label:8} "),
                Style::default().fg(color).add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                fnd.title.clone(),
                Style::default().add_modifier(Modifier::BOLD),
            ),
        ]));
        lines.push(Line::from(format!("          {}", fnd.detail)).dim());
        lines.push(Line::from(Span::styled(
            format!("          → {}", fnd.recommendation),
            Style::default().fg(theme.ok),
        )));
        lines.push(Line::from(""));
    }
    if let Some(ai) = &state.ai {
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            " AI narration",
            Style::default().fg(theme.info).add_modifier(Modifier::BOLD),
        )));
        if let Some(err) = &ai.error {
            lines.push(Line::from(format!("   {err}")).dim());
        } else if ai.text.is_empty() && ai.loading {
            lines.push(Line::from(format!("   {} thinking…", SPINNER[0])).dim());
        } else {
            for l in ai.text.lines() {
                lines.push(Line::from(format!("   {l}")));
            }
            if ai.loading {
                lines.push(Line::from(format!("   {} …", SPINNER[0])).dim());
            }
        }
    }
    let p = Paragraph::new(lines)
        .scroll((state.scroll, 0))
        .wrap(Wrap { trim: true });
    f.render_widget(p, parts[1]);
}

pub(super) fn render_column_picker(
    f: &mut Frame,
    area: Rect,
    state: &crate::app::ColumnPickerState,
    theme: &Palette,
) {
    let rect = popup(area, 56, 75);
    f.render_widget(Clear, rect);
    let block = Block::bordered()
        .border_style(Style::default().fg(theme.accent))
        .title(
            Line::from(format!(
                " Columns — {} [Space toggle · a all · r defaults · Enter save · Esc] ",
                state.view.label()
            ))
            .bold(),
        );
    let inner = block.inner(rect);
    f.render_widget(block, rect);
    if inner.height == 0 {
        return;
    }
    let h = usize::from(inner.height);
    let offset = if state.items.len() <= h {
        0
    } else {
        state
            .cursor
            .saturating_sub(h / 2)
            .min(state.items.len() - h)
    };
    let end = (offset + h).min(state.items.len());
    let lines: Vec<Line> = state.items[offset..end]
        .iter()
        .enumerate()
        .map(|(i, (key, title, on, is_default))| {
            let idx = offset + i;
            let mark = if *on { "[x]" } else { "[ ]" };
            let tag = if *is_default { "" } else { " (extra)" };
            let text = format!(" {mark} {:<16} {:<14}{tag}", title, key);
            let style = if idx == state.cursor {
                Style::default()
                    .fg(theme.accent)
                    .add_modifier(Modifier::BOLD | Modifier::REVERSED)
            } else if *on {
                Style::default()
            } else {
                Style::default().fg(theme.dim)
            };
            Line::from(Span::styled(text, style))
        })
        .collect();
    f.render_widget(Paragraph::new(lines), inner);
}
