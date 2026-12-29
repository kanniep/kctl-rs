//! IAM view: scope target tree + tabs table + inspector, and dossier overlay.

use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Modifier, Style, Stylize};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Clear, Paragraph, Wrap};

use super::popup;
use crate::app::{App, Focus, IamDossierState, IamState, IamTab};
use crate::theme::Palette;

fn principal_kind_label(kind: &kctl_resources::iam::PrincipalKind) -> String {
    use kctl_resources::iam::PrincipalKind;
    match kind {
        PrincipalKind::User => "user".into(),
        PrincipalKind::Group => "group".into(),
        PrincipalKind::ServiceAccount => "serviceAccount".into(),
        PrincipalKind::Domain => "domain".into(),
        PrincipalKind::AllUsers => "allUsers".into(),
        PrincipalKind::AllAuthenticatedUsers => "allAuthenticatedUsers".into(),
        PrincipalKind::WorkloadIdentityPool => "workloadIdentity".into(),
        PrincipalKind::Other(s) => s.clone(),
    }
}

fn risk_label(risk: kctl_resources::iam::RiskLevel) -> &'static str {
    use kctl_resources::iam::RiskLevel;
    match risk {
        RiskLevel::Low => "Low",
        RiskLevel::Medium => "Medium",
        RiskLevel::High => "High",
        RiskLevel::Critical => "Critical",
    }
}

fn severity_label(sev: kctl_resources::explain::Severity) -> &'static str {
    use kctl_resources::explain::Severity;
    match sev {
        Severity::Critical => "CRITICAL",
        Severity::High => "HIGH",
        Severity::Medium => "MEDIUM",
        Severity::Warning => "WARN",
        Severity::Info => "INFO",
    }
}

fn truncate(s: &str, max: usize) -> String {
    if max == 0 {
        return String::new();
    }
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(max.saturating_sub(1)).collect();
        out.push('…');
        out
    }
}

pub(crate) fn render_iam(f: &mut Frame, area: Rect, app: &mut App) {
    let state = &app.iam;
    let theme = &app.theme;
    let rows = Layout::vertical([
        Constraint::Length(1),
        Constraint::Length(1),
        Constraint::Min(4),
    ])
    .split(area);

    // Tab + mode pill bar.
    let mut pills: Vec<Span> = vec![Span::styled(
        " IAM ",
        Style::default()
            .fg(theme.selection_fg)
            .bg(theme.info)
            .add_modifier(Modifier::BOLD),
    )];
    for tab in IamTab::ALL {
        let count = match tab {
            IamTab::Principals => state.principals.len(),
            IamTab::Bindings => state.bindings.len(),
            IamTab::Roles => state.roles.len(),
        };
        let label = format!(" {} {} ", tab.index() + 1, tab.label());
        let _ = count;
        let style = if tab == state.tab {
            Style::default()
                .fg(theme.selection_fg)
                .bg(theme.selection_bg)
                .add_modifier(Modifier::BOLD)
        } else {
            Style::default().fg(theme.dim)
        };
        pills.push(Span::raw("│"));
        pills.push(Span::styled(label, style));
    }
    pills.push(Span::raw("│"));
    let mode = match state.expansion {
        kctl_resources::iam::TargetExpansionMode::Direct => "Direct",
        kctl_resources::iam::TargetExpansionMode::ExpandProjects => "ExpandProjects",
    };
    pills.push(Span::styled(
        format!(" mode: {mode} (m) "),
        Style::default().fg(theme.accent),
    ));
    pills.push(Span::styled(
        format!(" checked: {} ", state.checked.len()),
        Style::default().fg(theme.info),
    ));
    f.render_widget(Paragraph::new(Line::from(pills)), rows[0]);

    // Concrete targets line.
    let targets = state.concrete_targets(app.spec.as_ref(), app.tree.as_ref());
    let target_text = if targets.is_empty() {
        " Targets: (none — pick a scope or check tree nodes)".to_string()
    } else {
        let shown: Vec<String> = targets.iter().take(4).map(|t| t.display()).collect();
        let more = targets.len().saturating_sub(shown.len());
        if more > 0 {
            format!(
                " Targets ({}): {} +{} more",
                targets.len(),
                shown.join(", "),
                more
            )
        } else {
            format!(" Targets ({}): {}", targets.len(), shown.join(", "))
        }
    };
    f.render_widget(
        Paragraph::new(Line::from(target_text).style(Style::default().fg(theme.dim))),
        rows[1],
    );

    let cols = Layout::horizontal([Constraint::Percentage(32), Constraint::Min(36)]).split(rows[2]);
    render_scope_tree(f, cols[0], state, app.focus == Focus::Tree, theme);

    let right = Layout::vertical([Constraint::Min(5), Constraint::Length(9)]).split(cols[1]);
    render_iam_table(f, right[0], state, app.focus != Focus::Tree, theme);
    render_iam_inspector(f, right[1], state, theme);
}

fn render_scope_tree(f: &mut Frame, area: Rect, state: &IamState, focused: bool, theme: &Palette) {
    let border = if focused { theme.accent } else { theme.border };
    let block = Block::bordered()
        .border_style(Style::default().fg(border))
        .title(Line::from(" Scope Tree — Space toggle ").bold());
    let inner = block.inner(area);
    f.render_widget(block, area);
    let mut lines: Vec<Line> = Vec::new();
    if state.scope_nodes.is_empty() {
        lines.push(Line::from("(no scope tree loaded)".dim()));
    }
    for (idx, node) in state.scope_nodes.iter().enumerate() {
        let glyph = state.check_state(idx).glyph();
        let indent = "  ".repeat(node.depth);
        let text = format!(
            "{indent}{glyph} {}  [{}]",
            node.label,
            node.target.display()
        );
        let style = if idx == state.tree_sel && focused {
            Style::default()
                .fg(theme.selection_fg)
                .bg(theme.selection_bg)
                .add_modifier(Modifier::BOLD)
        } else if idx == state.tree_sel {
            Style::default()
                .fg(theme.accent)
                .add_modifier(Modifier::BOLD)
        } else {
            Style::default().fg(theme.fg)
        };
        lines.push(Line::from(Span::styled(text, style)));
    }
    f.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), inner);
}

fn render_iam_table(f: &mut Frame, area: Rect, state: &IamState, focused: bool, theme: &Palette) {
    let border = if focused { theme.accent } else { theme.border };
    let title = match state.tab {
        IamTab::Principals => " Principals ",
        IamTab::Bindings => " Bindings ",
        IamTab::Roles => " Roles ",
    };
    let block = Block::bordered()
        .border_style(Style::default().fg(border))
        .title(Line::from(title).bold());
    let inner = block.inner(area);
    f.render_widget(block, area);
    let w = usize::from(inner.width).max(10);
    let mut lines: Vec<Line> = Vec::new();
    match state.tab {
        IamTab::Principals => {
            lines.push(Line::from(Span::styled(
                format!(
                    " {:<28} {:<10} {:<8} {:<7} {:<7} {}",
                    "Member", "Kind", "Roles", "Direct", "Proj", "Risk"
                ),
                Style::default().fg(theme.dim).add_modifier(Modifier::BOLD),
            )));
            for (idx, p) in state.principals.iter().enumerate() {
                let text = format!(
                    " {:<28} {:<10} {:<8} {:<7} {:<7} {}",
                    truncate(&p.member, 28),
                    principal_kind_label(&p.kind),
                    p.roles.len(),
                    p.direct_scopes.len(),
                    p.effective_projects.len(),
                    risk_label(p.highest_risk)
                );
                let base = match p.highest_risk {
                    kctl_resources::iam::RiskLevel::Critical
                    | kctl_resources::iam::RiskLevel::High => Style::default().fg(theme.error),
                    kctl_resources::iam::RiskLevel::Medium => Style::default().fg(theme.warn),
                    kctl_resources::iam::RiskLevel::Low => Style::default().fg(theme.fg),
                };
                let style = if idx == state.selected && focused {
                    base.fg(theme.selection_fg)
                        .bg(theme.selection_bg)
                        .add_modifier(Modifier::BOLD)
                } else {
                    base
                };
                lines.push(Line::from(Span::styled(text, style)));
            }
            if state.principals.is_empty() {
                lines.push(Line::from("(no principals — press R to load)".dim()));
            }
        }
        IamTab::Bindings => {
            lines.push(Line::from(Span::styled(
                format!(
                    " {:<22} {:<26} {:<28} {:<10} {}",
                    "Scope", "Role", "Member", "Origin", "Cond"
                ),
                Style::default().fg(theme.dim).add_modifier(Modifier::BOLD),
            )));
            for (idx, b) in state.bindings.iter().enumerate() {
                let origin = match &b.origin {
                    kctl_resources::iam::BindingOrigin::Direct => "direct".to_string(),
                    kctl_resources::iam::BindingOrigin::Inherited { from } => {
                        format!("inherited:{}", from.display())
                    }
                };
                let cond = if b.is_conditional { "yes" } else { "no" };
                let text = format!(
                    " {:<22} {:<26} {:<28} {:<10} {}",
                    truncate(&b.scope.display(), 22),
                    truncate(&b.role, 26),
                    truncate(&b.member, 28),
                    truncate(&origin, 10),
                    cond
                );
                let style = if idx == state.selected && focused {
                    Style::default()
                        .fg(theme.selection_fg)
                        .bg(theme.selection_bg)
                        .add_modifier(Modifier::BOLD)
                } else if b.is_public || b.is_deleted_principal {
                    Style::default().fg(theme.error)
                } else if b.is_conditional {
                    Style::default().fg(theme.warn)
                } else {
                    Style::default().fg(theme.fg)
                };
                lines.push(Line::from(Span::styled(text, style)));
            }
            if state.bindings.is_empty() {
                lines.push(Line::from("(no bindings — press R to load)".dim()));
            }
        }
        IamTab::Roles => {
            lines.push(Line::from(Span::styled(
                format!(
                    " {:<34} {:<22} {:<8} {:<8} {:<6} {}",
                    "Name", "Title", "Stage", "Perms", "Bound", "Custom"
                ),
                Style::default().fg(theme.dim).add_modifier(Modifier::BOLD),
            )));
            for (idx, r) in state.roles.iter().enumerate() {
                let text = format!(
                    " {:<34} {:<22} {:<8} {:<8} {:<6} {}",
                    truncate(&r.name, 34),
                    truncate(&r.title, 22),
                    if r.stage.is_empty() {
                        "-"
                    } else {
                        r.stage.as_str()
                    },
                    r.included_permissions.len(),
                    r.bound_principal_count,
                    if r.is_custom { "yes" } else { "no" }
                );
                let style = if idx == state.selected && focused {
                    Style::default()
                        .fg(theme.selection_fg)
                        .bg(theme.selection_bg)
                        .add_modifier(Modifier::BOLD)
                } else if r.deleted {
                    Style::default().fg(theme.dim)
                } else {
                    Style::default().fg(theme.fg)
                };
                lines.push(Line::from(Span::styled(text, style)));
            }
            if state.roles.is_empty() {
                lines.push(Line::from("(no roles — press R to load)".dim()));
            }
        }
    }
    let _ = w;
    f.render_widget(Paragraph::new(lines), inner);
}

fn render_iam_inspector(f: &mut Frame, area: Rect, state: &IamState, theme: &Palette) {
    let block = Block::bordered()
        .border_style(Style::default().fg(theme.border))
        .title(Line::from(" Inspector ").bold());
    let inner = block.inner(area);
    f.render_widget(block, area);
    let mut lines: Vec<Line> = Vec::new();
    match state.tab {
        IamTab::Principals => {
            if let Some(p) = state.selected_principal() {
                lines.push(Line::from(vec![
                    Span::styled("Member: ", Style::default().fg(theme.dim)),
                    Span::raw(p.member.clone()),
                ]));
                lines.push(Line::from(vec![
                    Span::styled("Kind: ", Style::default().fg(theme.dim)),
                    Span::raw(format!(
                        "{}  deleted={}  risk={}",
                        principal_kind_label(&p.kind),
                        p.is_deleted,
                        risk_label(p.highest_risk)
                    )),
                ]));
                lines.push(Line::from(vec![
                    Span::styled("Roles: ", Style::default().fg(theme.dim)),
                    Span::raw(p.roles.join(", ")),
                ]));
                if !p.risk_flags.is_empty() {
                    lines.push(Line::from(vec![
                        Span::styled("Flags: ", Style::default().fg(theme.warn)),
                        Span::raw(p.risk_flags.join(", ")),
                    ]));
                }
                lines.push(Line::from(" Enter: open access dossier".dim()));
            } else {
                lines.push(Line::from("(nothing selected)".dim()));
            }
        }
        IamTab::Bindings => {
            if let Some(b) = state.selected_binding() {
                lines.push(Line::from(format!("Resource: {}", b.resource_name)));
                lines.push(Line::from(format!(
                    "Scope: {}  Role: {}",
                    b.scope.display(),
                    b.role
                )));
                lines.push(Line::from(format!("Member: {}", b.member)));
                let origin = match &b.origin {
                    kctl_resources::iam::BindingOrigin::Direct => "direct".to_string(),
                    kctl_resources::iam::BindingOrigin::Inherited { from } => {
                        format!("inherited from {}", from.display())
                    }
                };
                lines.push(Line::from(format!("Origin: {origin}")));
                if let Some(c) = &b.condition {
                    lines.push(Line::from(Span::styled(
                        format!("Condition: {} — {}", c.title, c.expression),
                        Style::default().fg(theme.warn),
                    )));
                }
            } else {
                lines.push(Line::from("(nothing selected)".dim()));
            }
        }
        IamTab::Roles => {
            if let Some(r) = state.selected_role() {
                lines.push(Line::from(format!("Name: {}", r.name)));
                lines.push(Line::from(format!("Title: {}", r.title)));
                lines.push(Line::from(format!(
                    "Parent: {}  stage: {}  custom={} deleted={}",
                    r.parent.display(),
                    if r.stage.is_empty() {
                        "-"
                    } else {
                        r.stage.as_str()
                    },
                    r.is_custom,
                    r.deleted
                )));
                lines.push(Line::from(format!(
                    "Permissions ({}): {}",
                    r.included_permissions.len(),
                    r.included_permissions.join(", ")
                )));
                if let Some(etag) = &r.etag {
                    lines.push(Line::from(format!("Etag: {etag}")));
                }
            } else {
                lines.push(Line::from("(nothing selected)".dim()));
            }
        }
    }
    f.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), inner);
}

pub(super) fn render_iam_dossier(
    f: &mut Frame,
    area: Rect,
    state: &IamDossierState,
    theme: &Palette,
) {
    let rect = popup(area, 90, 88);
    f.render_widget(Clear, rect);
    let block = Block::bordered()
        .border_style(Style::default().fg(theme.accent))
        .title(Line::from(format!(" Principal Access Dossier — {} ", state.member)).bold());
    let inner = block.inner(rect);
    f.render_widget(block, rect);
    let chunks = Layout::vertical([
        Constraint::Length(2),
        Constraint::Min(3),
        Constraint::Length(1),
    ])
    .split(inner);

    let mut tabs: Vec<Span> = Vec::new();
    for (idx, label) in IamDossierState::SECTIONS.iter().enumerate() {
        if idx > 0 {
            tabs.push(Span::raw("  "));
        }
        let style = if idx == state.section {
            Style::default()
                .fg(theme.selection_fg)
                .bg(theme.selection_bg)
                .add_modifier(Modifier::BOLD)
        } else {
            Style::default().fg(theme.dim)
        };
        tabs.push(Span::styled(format!(" {} {} ", idx + 1, label), style));
    }
    f.render_widget(
        Paragraph::new(vec![
            Line::from(tabs),
            Line::from(format!(
                " section: {}  |  loading={}",
                state.section_label(),
                state.loading
            ))
            .dim(),
        ]),
        chunks[0],
    );

    let mut lines: Vec<Line> = Vec::new();
    if let Some(err) = &state.error {
        lines.push(Line::from(Span::styled(
            format!("Error: {err}"),
            Style::default().fg(theme.error),
        )));
    } else if state.loading || state.dossier.is_none() {
        lines.push(Line::from("Loading principal dossier…".dim()));
    } else if let Some(d) = &state.dossier {
        match state.section {
            0 => {
                lines.push(Line::from(format!(
                    "Direct bindings: {}   Inherited bindings: {}   Hierarchy nodes: {}",
                    d.direct_bindings.len(),
                    d.inherited_bindings.len(),
                    d.hierarchy_nodes.len()
                )));
                lines.push(Line::from(""));
                for node in &d.hierarchy_nodes {
                    let mut spans = vec![
                        Span::raw(format!("{}  ", node.display)),
                        Span::styled(
                            format!("[{}]", node.scope.display()),
                            Style::default().fg(theme.dim),
                        ),
                    ];
                    if !node.direct_bindings.is_empty() {
                        spans.push(Span::raw("  "));
                        spans.push(Span::styled(
                            format!("[DIRECT x{}]", node.direct_bindings.len()),
                            Style::default().fg(theme.ok).add_modifier(Modifier::BOLD),
                        ));
                    }
                    if !node.inherited_bindings.is_empty() {
                        spans.push(Span::raw("  "));
                        spans.push(Span::styled(
                            format!("[INHERITED x{}]", node.inherited_bindings.len()),
                            Style::default().fg(theme.info),
                        ));
                    }
                    lines.push(Line::from(spans));
                    for l in &node.lines {
                        lines.push(
                            Line::from(format!("    {l}")).style(Style::default().fg(theme.dim)),
                        );
                    }
                }
                for b in &d.direct_bindings {
                    lines.push(Line::from(vec![
                        Span::styled(" DIRECT ", Style::default().fg(theme.ok)),
                        Span::raw(format!("{} @ {} ({})", b.role, b.scope.display(), b.member)),
                    ]));
                }
                for b in &d.inherited_bindings {
                    let from = match &b.origin {
                        kctl_resources::iam::BindingOrigin::Inherited { from } => from.display(),
                        kctl_resources::iam::BindingOrigin::Direct => "direct".to_string(),
                    };
                    lines.push(Line::from(vec![
                        Span::styled(" INHERITED ", Style::default().fg(theme.info)),
                        Span::raw(format!(
                            "{} @ {} (from {})",
                            b.role,
                            b.scope.display(),
                            from
                        )),
                    ]));
                }
            }
            1 => {
                if d.effective_permissions.is_empty() {
                    lines.push(Line::from("No effective permissions resolved.".dim()));
                }
                for entry in &d.effective_permissions {
                    lines.push(Line::from(vec![
                        Span::styled(entry.permission.clone(), Style::default().fg(theme.accent)),
                        Span::raw(format!("  roles: {}", entry.roles.join(", "))),
                    ]));
                    if !entry.scopes.is_empty() {
                        lines.push(
                            Line::from(format!(
                                "    scopes: {}",
                                entry
                                    .scopes
                                    .iter()
                                    .map(|s| s.display())
                                    .collect::<Vec<_>>()
                                    .join(", ")
                            ))
                            .dim(),
                        );
                    }
                }
            }
            2 => {
                if let Some(sa) = &d.service_account_info {
                    lines.push(Line::from(format!(
                        "Service account: {} <{}>",
                        sa.display_name, sa.email
                    )));
                    lines.push(Line::from(format!(
                        "Project: {}  disabled: {}",
                        sa.project_id, sa.disabled
                    )));
                    lines.push(Line::from(format!(
                        "Keys: {} (user-managed: {})  oldest key age: {}d  oldest user-managed age: {}d",
                        sa.keys.len(),
                        sa.user_managed_keys.len(),
                        sa.oldest_key_age_days
                            .map(|d| d.to_string())
                            .unwrap_or_else(|| "-".into()),
                        sa.oldest_user_managed_key_age_days
                            .map(|d| d.to_string())
                            .unwrap_or_else(|| "-".into())
                    )));
                    for k in &sa.keys {
                        lines.push(Line::from(format!(
                            "  key {}  type={}  alg={}  origin={}  disabled={}",
                            k.name, k.key_type, k.key_algorithm, k.key_origin, k.disabled
                        )));
                    }
                } else {
                    lines.push(Line::from(
                        "Not a service account principal (no key audit data).".dim(),
                    ));
                }
                lines.push(Line::from(""));
                lines.push(Line::from(Span::styled(
                    "Binding audit",
                    Style::default()
                        .fg(theme.accent)
                        .add_modifier(Modifier::BOLD),
                )));
                lines.push(Line::from(format!(
                    "  direct: {}  inherited: {}",
                    d.direct_bindings.len(),
                    d.inherited_bindings.len()
                )));
                for b in d.direct_bindings.iter().chain(d.inherited_bindings.iter()) {
                    lines.push(Line::from(format!(
                        "  {} @ {}  conditional={}",
                        b.role,
                        b.scope.display(),
                        b.is_conditional
                    )));
                }
            }
            _ => {
                if d.findings.is_empty() {
                    lines.push(Line::from("No findings.".dim()));
                }
                for finding in &d.findings {
                    let color = match finding.severity {
                        kctl_resources::explain::Severity::Critical => theme.error,
                        kctl_resources::explain::Severity::High => theme.error,
                        kctl_resources::explain::Severity::Medium => theme.warn,
                        kctl_resources::explain::Severity::Warning => theme.warn,
                        kctl_resources::explain::Severity::Info => theme.info,
                    };
                    lines.push(Line::from(vec![
                        Span::styled(
                            format!("[{}] ", severity_label(finding.severity)),
                            Style::default().fg(color).add_modifier(Modifier::BOLD),
                        ),
                        Span::styled(
                            format!("{} ({})", finding.title, finding.code),
                            Style::default().fg(theme.fg).add_modifier(Modifier::BOLD),
                        ),
                    ]));
                    if !finding.detail.is_empty() {
                        lines.push(Line::from(format!("  {}", finding.detail)));
                    }
                    if !finding.recommendation.is_empty() {
                        lines.push(
                            Line::from(format!("  → {}", finding.recommendation))
                                .style(Style::default().fg(theme.ok)),
                        );
                    }
                }
            }
        }
    }
    f.render_widget(
        Paragraph::new(lines)
            .wrap(Wrap { trim: false })
            .scroll((state.scroll, 0)),
        chunks[1],
    );
    f.render_widget(
        Paragraph::new(
            Line::from(" [Tab] sections  [j/k] scroll  [1-4] section  [Esc] close").dim(),
        ),
        chunks[2],
    );
}
