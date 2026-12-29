//! IAM view state: tabs, scope target tree, guided mutation forms,
//! dossier overlay, and dry-run/result modal state. Pure state; no I/O.

use std::collections::HashSet;

use tui_input::Input;

use kctl_core::scope::{NodeKind, ScopeSpec, ScopeTree};
use kctl_gcp::iam::{IamCondition, IamScopeTarget, RoleParent};
use kctl_resources::iam::{
    IamMutationPlan, IamPolicyMutation, IamRoleMutation, IamRoleMutationPlan,
};
use kctl_resources::{ApplyOptions, BatchMutationReport, ChangeDisposition, PlannedChange};

/// Active tab in the IAM view.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum IamTab {
    #[default]
    Principals,
    Bindings,
    Roles,
}

impl IamTab {
    pub const ALL: [IamTab; 3] = [IamTab::Principals, IamTab::Bindings, IamTab::Roles];

    pub fn label(self) -> &'static str {
        match self {
            Self::Principals => "Principals",
            Self::Bindings => "Bindings",
            Self::Roles => "Roles",
        }
    }

    pub fn index(self) -> usize {
        match self {
            Self::Principals => 0,
            Self::Bindings => 1,
            Self::Roles => 2,
        }
    }

    pub fn next(self) -> Self {
        match self {
            Self::Principals => Self::Bindings,
            Self::Bindings => Self::Roles,
            Self::Roles => Self::Principals,
        }
    }

    pub fn prev(self) -> Self {
        match self {
            Self::Principals => Self::Roles,
            Self::Bindings => Self::Principals,
            Self::Roles => Self::Bindings,
        }
    }

    pub fn from_index(idx: usize) -> Self {
        match idx {
            0 => Self::Principals,
            1 => Self::Bindings,
            _ => Self::Roles,
        }
    }
}

/// Tri-state checkbox for a scope-tree node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckState {
    Unchecked,
    Partial,
    Checked,
}

impl CheckState {
    pub fn glyph(self) -> &'static str {
        match self {
            Self::Unchecked => "[ ]",
            Self::Partial => "[-]",
            Self::Checked => "[x]",
        }
    }
}

/// One flattened preorder node of the IAM scope target tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IamScopeNode {
    pub target: IamScopeTarget,
    pub label: String,
    pub depth: usize,
    pub parent: Option<usize>,
    pub children: Vec<usize>,
}

impl IamScopeNode {
    pub fn is_leaf(&self) -> bool {
        self.children.is_empty()
    }
}

/// Per-view IAM state held by `App`.
#[derive(Debug, Default)]
pub struct IamState {
    pub generation: u64,
    pub bindings: Vec<kctl_resources::iam::IamBindingRecord>,
    pub principals: Vec<kctl_resources::iam::PrincipalSummary>,
    pub roles: Vec<kctl_resources::iam::IamRoleRecord>,
    pub tab: IamTab,
    pub selected: usize,
    pub expansion: kctl_resources::iam::TargetExpansionMode,
    /// Checked scope tree targets (expanded to descendants on toggle).
    pub checked: HashSet<IamScopeTarget>,
    pub scope_nodes: Vec<IamScopeNode>,
    pub tree_sel: usize,
    pub loading_bindings: bool,
    pub loading_roles: bool,
    pub error: Option<String>,
}

impl IamState {
    pub fn reset(&mut self) {
        *self = Self::default();
    }

    pub fn rebuild_scope_tree(&mut self, tree: &ScopeTree) {
        self.scope_nodes.clear();
        fn walk(
            node: &kctl_core::scope::HierarchyNode,
            depth: usize,
            parent: Option<usize>,
            out: &mut Vec<IamScopeNode>,
        ) -> usize {
            let target = match node.kind {
                NodeKind::Org => IamScopeTarget::organization(node.id.clone()),
                NodeKind::Folder => IamScopeTarget::folder(node.id.clone()),
                NodeKind::Project => IamScopeTarget::project(node.id.clone()),
            };
            let idx = out.len();
            out.push(IamScopeNode {
                target,
                label: node.display_name.clone(),
                depth,
                parent,
                children: Vec::new(),
            });
            let children: Vec<usize> = node
                .children
                .iter()
                .map(|c| walk(c, depth + 1, Some(idx), out))
                .collect();
            out[idx].children = children;
            idx
        }
        for root in &tree.roots {
            walk(root, 0, None, &mut self.scope_nodes);
        }
        // If the hierarchy has no roots but has projects, expose them as top-level.
        if self.scope_nodes.is_empty() {
            for (i, p) in tree.projects.iter().enumerate() {
                self.scope_nodes.push(IamScopeNode {
                    target: IamScopeTarget::project(p.project_id.clone()),
                    label: if p.display_name.is_empty() {
                        p.project_id.clone()
                    } else {
                        p.display_name.clone()
                    },
                    depth: 0,
                    parent: None,
                    children: Vec::new(),
                });
                let _ = i;
            }
        }
        if self.tree_sel >= self.scope_nodes.len() {
            self.tree_sel = self.scope_nodes.len().saturating_sub(1);
        }
    }

    fn descendants(&self, idx: usize) -> Vec<usize> {
        let mut out = Vec::new();
        let mut stack = vec![idx];
        while let Some(i) = stack.pop() {
            out.push(i);
            if let Some(node) = self.scope_nodes.get(i) {
                stack.extend(node.children.iter().copied());
            }
        }
        out
    }

    /// Tri-state checkbox state for node `idx`.
    pub fn check_state(&self, idx: usize) -> CheckState {
        let Some(node) = self.scope_nodes.get(idx) else {
            return CheckState::Unchecked;
        };
        if node.is_leaf() {
            return if self.checked.contains(&node.target) {
                CheckState::Checked
            } else {
                CheckState::Unchecked
            };
        }
        let desc: Vec<&IamScopeNode> = self
            .descendants(idx)
            .into_iter()
            .filter_map(|i| self.scope_nodes.get(i))
            .collect();
        let leaves: Vec<&IamScopeNode> = desc.iter().copied().filter(|n| n.is_leaf()).collect();
        let all_checked =
            !leaves.is_empty() && leaves.iter().all(|n| self.checked.contains(&n.target));
        if all_checked {
            return CheckState::Checked;
        }
        let any = desc.iter().any(|n| self.checked.contains(&n.target));
        if any {
            CheckState::Partial
        } else {
            CheckState::Unchecked
        }
    }

    /// Toggle node and all descendants: unchecked/partial -> all checked; checked -> all cleared.
    pub fn toggle_node(&mut self, idx: usize) {
        let state = self.check_state(idx);
        let targets: Vec<IamScopeTarget> = self
            .descendants(idx)
            .into_iter()
            .filter_map(|i| self.scope_nodes.get(i).map(|n| n.target.clone()))
            .collect();
        if state == CheckState::Checked {
            for t in targets {
                self.checked.remove(&t);
            }
        } else {
            for t in targets {
                self.checked.insert(t);
            }
        }
    }

    fn projects_under(&self, idx: usize) -> Vec<IamScopeTarget> {
        self.descendants(idx)
            .into_iter()
            .filter_map(|i| self.scope_nodes.get(i))
            .filter(|n| matches!(n.target, IamScopeTarget::Project(_)))
            .map(|n| n.target.clone())
            .collect()
    }

    fn find_node(&self, target: &IamScopeTarget) -> Option<usize> {
        self.scope_nodes.iter().position(|n| &n.target == target)
    }

    /// Resolve concrete IAM targets from checked nodes + expansion mode, falling
    /// back to the active scope spec when nothing is checked.
    pub fn concrete_targets(
        &self,
        spec: Option<&ScopeSpec>,
        tree: Option<&ScopeTree>,
    ) -> Vec<IamScopeTarget> {
        let mut base: Vec<IamScopeTarget> = if !self.checked.is_empty() {
            self.checked.iter().cloned().collect()
        } else if let Some(spec) = spec {
            explicit_targets(spec)
        } else {
            Vec::new()
        };
        if base.is_empty() {
            for n in &self.scope_nodes {
                if matches!(n.target, IamScopeTarget::Project(_)) {
                    base.push(n.target.clone());
                }
            }
            if base.is_empty()
                && let Some(tree) = tree
            {
                for p in &tree.projects {
                    base.push(IamScopeTarget::project(p.project_id.clone()));
                }
            }
        }
        match self.expansion {
            kctl_resources::iam::TargetExpansionMode::Direct => {
                base.sort();
                base.dedup();
                base
            }
            kctl_resources::iam::TargetExpansionMode::ExpandProjects => {
                let mut out = Vec::new();
                for target in &base {
                    match target {
                        IamScopeTarget::Project(_) => out.push(target.clone()),
                        _ => {
                            if let Some(idx) = self.find_node(target) {
                                let projects = self.projects_under(idx);
                                if projects.is_empty() {
                                    out.push(target.clone());
                                } else {
                                    out.extend(projects);
                                }
                            } else {
                                out.push(target.clone());
                            }
                        }
                    }
                }
                out.sort();
                out.dedup();
                out
            }
        }
    }

    pub fn toggle_expansion(&mut self) {
        self.expansion = match self.expansion {
            kctl_resources::iam::TargetExpansionMode::Direct => {
                kctl_resources::iam::TargetExpansionMode::ExpandProjects
            }
            kctl_resources::iam::TargetExpansionMode::ExpandProjects => {
                kctl_resources::iam::TargetExpansionMode::Direct
            }
        };
    }

    pub fn list_len(&self) -> usize {
        match self.tab {
            IamTab::Principals => self.principals.len(),
            IamTab::Bindings => self.bindings.len(),
            IamTab::Roles => self.roles.len(),
        }
    }

    pub fn clamp_selection(&mut self) {
        let n = self.list_len();
        if n == 0 {
            self.selected = 0;
        } else if self.selected >= n {
            self.selected = n - 1;
        }
    }

    pub fn move_selection(&mut self, delta: i32) {
        let n = self.list_len();
        if n == 0 {
            self.selected = 0;
            return;
        }
        let next = (self.selected as i64 + i64::from(delta)).clamp(0, n as i64 - 1);
        self.selected = next as usize;
    }

    pub fn move_tree(&mut self, delta: i32) {
        let n = self.scope_nodes.len();
        if n == 0 {
            self.tree_sel = 0;
            return;
        }
        let next = (self.tree_sel as i64 + i64::from(delta)).clamp(0, n as i64 - 1);
        self.tree_sel = next as usize;
    }

    pub fn selected_principal(&self) -> Option<&kctl_resources::iam::PrincipalSummary> {
        self.principals.get(self.selected)
    }

    pub fn selected_binding(&self) -> Option<&kctl_resources::iam::IamBindingRecord> {
        self.bindings.get(self.selected)
    }

    pub fn selected_role(&self) -> Option<&kctl_resources::iam::IamRoleRecord> {
        self.roles.get(self.selected)
    }

    pub fn selected_node(&self) -> Option<&IamScopeNode> {
        self.scope_nodes.get(self.tree_sel)
    }
}

/// Explicit org/folder/project targets from a scope spec.
pub fn explicit_targets(spec: &ScopeSpec) -> Vec<IamScopeTarget> {
    let mut out = Vec::new();
    if let Some(org) = &spec.org {
        out.push(IamScopeTarget::organization(org.clone()));
    }
    for folder in &spec.folders {
        out.push(IamScopeTarget::folder(folder.clone()));
    }
    for project in &spec.projects {
        out.push(IamScopeTarget::project(project.clone()));
    }
    out.sort();
    out.dedup();
    out
}

/// Planned mutation either policy (bindings) or role (custom role definitions).
#[derive(Debug, Clone)]
pub enum IamPlanKind {
    Policy(IamMutationPlan),
    Role(IamRoleMutationPlan),
}

impl IamPlanKind {
    pub fn changes(&self) -> &[PlannedChange] {
        match self {
            Self::Policy(p) => &p.changes,
            Self::Role(p) => &p.changes,
        }
    }

    pub fn warnings(&self) -> &[String] {
        match self {
            Self::Policy(p) => &p.warnings,
            Self::Role(p) => &p.warnings,
        }
    }

    pub fn title(&self) -> String {
        match self {
            Self::Policy(p) => {
                let verb = match p.mutation {
                    IamPolicyMutation::Grant { .. } => "Grant",
                    IamPolicyMutation::Revoke { .. } => "Revoke",
                    IamPolicyMutation::SyncRoles { .. } => "Sync roles",
                };
                format!("{verb} policy mutation")
            }
            Self::Role(p) => {
                let verb = match p.mutation {
                    IamRoleMutation::CreateRole { .. } => "Create role",
                    IamRoleMutation::UpdateRolePermissions { .. } => "Update role permissions",
                    IamRoleMutation::DeleteRole { .. } => "Delete role",
                    IamRoleMutation::UndeleteRole { .. } => "Undelete role",
                };
                format!("{verb} mutation")
            }
        }
    }

    pub fn will_change_count(&self) -> usize {
        self.changes()
            .iter()
            .filter(|c| c.disposition == ChangeDisposition::WillChange)
            .count()
    }

    /// Broad-scope policy changes (org/folder or multi-target) and multi-role
    /// mutations require typing `apply` to confirm.
    pub fn need_typed_confirm(&self) -> bool {
        match self {
            Self::Policy(p) => {
                p.targets.len() > 1
                    || p.targets
                        .iter()
                        .any(|t| !matches!(t, IamScopeTarget::Project(_)))
            }
            Self::Role(p) => match &p.mutation {
                IamRoleMutation::CreateRole { parent, .. } => {
                    matches!(parent, RoleParent::Organization(_))
                }
                IamRoleMutation::UpdateRolePermissions { role_names, .. }
                | IamRoleMutation::DeleteRole { role_names }
                | IamRoleMutation::UndeleteRole { role_names } => role_names.len() > 1,
            },
        }
    }
}

/// Guided IAM mutation form kinds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IamFormKind {
    Grant,
    Revoke,
    SyncRoles,
    UpdateRole,
    CreateRole,
    DeleteRole,
}

impl IamFormKind {
    pub fn title(self) -> &'static str {
        match self {
            Self::Grant => "IAM Grant",
            Self::Revoke => "IAM Revoke",
            Self::SyncRoles => "IAM Sync Roles",
            Self::UpdateRole => "Update Role Permissions",
            Self::CreateRole => "Create Custom Role",
            Self::DeleteRole => "Delete Custom Role",
        }
    }

    pub fn fields(self) -> &'static [(&'static str, &'static str)] {
        match self {
            Self::Grant => &[
                ("Members", "user:alice@example.com, group:..."),
                ("Roles", "roles/viewer, roles/iam.securityReviewer"),
                ("Condition Title", "(optional) e.g. temp-access"),
                ("Expires In Hours", "(optional) e.g. 24"),
                ("Condition Expression", "(optional unless title set)"),
            ],
            Self::Revoke => &[
                ("Members", "user:alice@example.com, group:..."),
                ("Roles", "roles/viewer, roles/iam.securityReviewer"),
                ("Condition Title", "(optional; blank = all conditions)"),
            ],
            Self::SyncRoles => &[
                ("Member", "user:alice@example.com"),
                ("Desired Roles", "roles/viewer, roles/iam.securityReviewer"),
                ("Condition Title", "(optional) e.g. temp-access"),
                ("Expires In Hours", "(optional) e.g. 24"),
                ("Condition Expression", "(optional unless title set)"),
            ],
            Self::UpdateRole => &[
                ("Role Names", "projects/demo-alpha/roles/customRole"),
                ("Add Permissions", "storage.buckets.get, ..."),
                ("Remove Permissions", "storage.buckets.delete, ..."),
                ("Set Permissions", "(optional; replaces all)"),
                ("Title", "(optional)"),
                ("Description", "(optional)"),
                ("Stage", "(optional: ALPHA|BETA|GA)"),
                ("Validate Testable On", "(optional project id)"),
            ],
            Self::CreateRole => &[
                ("Parent", "organizations/111111 or projects/demo-alpha"),
                ("Role ID", "customRole"),
                ("Title", "Custom role title"),
                ("Description", "(optional)"),
                ("Stage", "(optional: ALPHA|BETA|GA)"),
                ("Permissions", "storage.buckets.get, ..."),
            ],
            Self::DeleteRole => &[("Role Names", "projects/demo-alpha/roles/customRole")],
        }
    }
}

/// One editable field in a guided IAM form.
#[derive(Debug, Clone)]
pub struct IamFormField {
    pub label: &'static str,
    pub placeholder: &'static str,
    pub input: Input,
}

/// State for an open IAM form modal.
#[derive(Debug, Clone)]
pub struct IamFormState {
    pub kind: IamFormKind,
    pub fields: Vec<IamFormField>,
    pub active: usize,
}

impl IamFormState {
    pub fn new(kind: IamFormKind) -> Self {
        let fields = kind
            .fields()
            .iter()
            .map(|(label, placeholder)| IamFormField {
                label,
                placeholder,
                input: Input::default(),
            })
            .collect();
        Self {
            kind,
            fields,
            active: 0,
        }
    }

    pub fn values(&self) -> Vec<String> {
        self.fields
            .iter()
            .map(|f| f.input.value().trim().to_string())
            .collect()
    }

    pub fn next_field(&mut self) {
        if !self.fields.is_empty() {
            self.active = (self.active + 1) % self.fields.len();
        }
    }

    pub fn prev_field(&mut self) {
        if !self.fields.is_empty() {
            self.active = (self.active + self.fields.len() - 1) % self.fields.len();
        }
    }
}

/// State for the principal access dossier overlay.
#[derive(Debug, Clone)]
pub struct IamDossierState {
    pub generation: u64,
    pub member: String,
    pub scope: Option<ScopeSpec>,
    pub loading: bool,
    pub error: Option<String>,
    pub dossier: Option<kctl_resources::iam::PrincipalAccessDossier>,
    pub section: usize,
    pub scroll: u16,
}

impl IamDossierState {
    pub const SECTIONS: [&'static str; 4] = [
        "Hierarchy",
        "Effective Permissions",
        "Keys & Audit",
        "Findings",
    ];

    pub fn new(generation: u64, member: String, scope: Option<ScopeSpec>) -> Self {
        Self {
            generation,
            member,
            scope,
            loading: true,
            error: None,
            dossier: None,
            section: 0,
            scroll: 0,
        }
    }

    pub fn next_section(&mut self) {
        self.section = (self.section + 1) % Self::SECTIONS.len();
        self.scroll = 0;
    }

    pub fn prev_section(&mut self) {
        self.section = (self.section + Self::SECTIONS.len() - 1) % Self::SECTIONS.len();
        self.scroll = 0;
    }

    pub fn section_label(&self) -> &'static str {
        Self::SECTIONS
            .get(self.section)
            .copied()
            .unwrap_or(Self::SECTIONS[0])
    }
}

/// State for the IAM dry-run diff modal (policy or role plan).
#[derive(Debug)]
pub struct IamDiffState {
    pub plan: IamPlanKind,
    pub need_typed_confirm: bool,
    pub confirm: Input,
}

/// State for the IAM apply result summary modal.
#[derive(Debug, Clone)]
pub struct IamResultState {
    pub title: String,
    pub report: BatchMutationReport,
    pub scroll: u16,
}

impl IamResultState {
    pub fn failed_results(&self) -> Vec<&serde_json::Value> {
        self.report
            .results
            .iter()
            .filter(|r| r["status"].as_str() == Some("ERROR"))
            .collect()
    }
}

/// Split a comma/newline separated list into trimmed non-empty items.
pub fn split_list(raw: &str) -> Vec<String> {
    raw.split([',', '\n'])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

/// Build an optional condition from form fields (title, expires-in-hours, expression).
pub fn parse_condition(
    title: &str,
    hours: &str,
    expression: &str,
) -> Result<Option<IamCondition>, String> {
    let title = title.trim();
    let hours = hours.trim();
    let expression = expression.trim();
    if title.is_empty() && expression.is_empty() && hours.is_empty() {
        return Ok(None);
    }
    let title = if title.is_empty() {
        "condition".to_string()
    } else {
        title.to_string()
    };
    if !hours.is_empty() {
        let h: u64 = hours
            .parse()
            .map_err(|_| format!("expires-in-hours must be an integer, got {hours:?}"))?;
        if h == 0 {
            return Err("expires-in-hours must be > 0".into());
        }
        return Ok(Some(IamCondition::temporary_for_hours(&title, h)));
    }
    if expression.is_empty() {
        return Err("condition title set but expression is empty".into());
    }
    Ok(Some(IamCondition {
        title,
        description: None,
        expression: expression.to_string(),
    }))
}

/// Parse a role parent from `organizations/<id>` or `projects/<id>`.
pub fn parse_role_parent(raw: &str) -> Result<RoleParent, String> {
    let raw = raw.trim().trim_matches('/');
    if let Some(id) = raw.strip_prefix("organizations/") {
        if id.is_empty() {
            return Err("missing organization id in parent".into());
        }
        return Ok(RoleParent::organization(id));
    }
    if let Some(id) = raw.strip_prefix("projects/") {
        if id.is_empty() {
            return Err("missing project id in parent".into());
        }
        return Ok(RoleParent::project(id));
    }
    Err(format!(
        "parent must be organizations/<id> or projects/<id>, got {raw:?}"
    ))
}

fn opt_nonempty(s: &str) -> Option<String> {
    let t = s.trim();
    if t.is_empty() {
        None
    } else {
        Some(t.to_string())
    }
}

/// Build a role mutation from a guided form's values.
pub fn build_role_mutation(
    kind: IamFormKind,
    values: &[String],
) -> Result<IamRoleMutation, String> {
    let v = |i: usize| values.get(i).map(String::as_str).unwrap_or("");
    match kind {
        IamFormKind::UpdateRole => {
            let role_names = split_list(v(0));
            if role_names.is_empty() {
                return Err("at least one role name is required".into());
            }
            let add_permissions = split_list(v(1));
            let remove_permissions = split_list(v(2));
            let set_permissions = if v(3).trim().is_empty() {
                None
            } else {
                Some(split_list(v(3)))
            };
            Ok(IamRoleMutation::UpdateRolePermissions {
                role_names,
                add_permissions,
                remove_permissions,
                set_permissions,
                title: opt_nonempty(v(4)),
                description: opt_nonempty(v(5)),
                stage: opt_nonempty(v(6)),
                validate_testable_on: opt_nonempty(v(7)),
            })
        }
        IamFormKind::CreateRole => {
            let parent = parse_role_parent(v(0))?;
            let role_id = v(1).trim().to_string();
            if role_id.is_empty() {
                return Err("role id is required".into());
            }
            let title = v(2).trim().to_string();
            if title.is_empty() {
                return Err("role title is required".into());
            }
            let permissions = split_list(v(5));
            if permissions.is_empty() {
                return Err("at least one permission is required".into());
            }
            Ok(IamRoleMutation::CreateRole {
                parent,
                role_id,
                title,
                description: opt_nonempty(v(3)),
                stage: opt_nonempty(v(4)),
                permissions,
            })
        }
        IamFormKind::DeleteRole => {
            let role_names = split_list(v(0));
            if role_names.is_empty() {
                return Err("at least one role name is required".into());
            }
            Ok(IamRoleMutation::DeleteRole { role_names })
        }
        _ => Err("not a role form".into()),
    }
}

/// Build a policy mutation from a guided form's values.
pub fn build_policy_mutation(
    kind: IamFormKind,
    values: &[String],
) -> Result<IamPolicyMutation, String> {
    let v = |i: usize| values.get(i).map(String::as_str).unwrap_or("");
    match kind {
        IamFormKind::Grant => {
            let members = split_list(v(0));
            let roles = split_list(v(1));
            if members.is_empty() || roles.is_empty() {
                return Err("members and roles are required".into());
            }
            let condition = parse_condition(v(2), v(3), v(4))?;
            Ok(IamPolicyMutation::Grant {
                members,
                roles,
                condition,
            })
        }
        IamFormKind::Revoke => {
            let members = split_list(v(0));
            let roles = split_list(v(1));
            if members.is_empty() || roles.is_empty() {
                return Err("members and roles are required".into());
            }
            let condition_title = opt_nonempty(v(2));
            Ok(IamPolicyMutation::Revoke {
                members,
                roles,
                all_conditions: condition_title.is_none(),
                condition_title,
            })
        }
        IamFormKind::SyncRoles => {
            let member = v(0).trim().to_string();
            if member.is_empty() {
                return Err("member is required".into());
            }
            let desired_roles = split_list(v(1));
            let condition = parse_condition(v(2), v(3), v(4))?;
            Ok(IamPolicyMutation::SyncRoles {
                member,
                desired_roles,
                condition,
            })
        }
        _ => Err("not a policy form".into()),
    }
}

/// Default apply options used for confirmed IAM mutations (dry_run false).
pub fn confirmed_apply_options() -> ApplyOptions {
    ApplyOptions {
        dry_run: false,
        ..ApplyOptions::default()
    }
}
