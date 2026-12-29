//! kctl gcp iam: multi-scope IAM bindings, principal dossiers, custom roles and service accounts.
//!
//! Safe by default: every mutation plans first, renders a dry-run diff and only
//! dispatches REST writes when --apply (alias --yes) is passed. When stdout and
//! stdin are a TTY and output is human-readable, a single confirmation prompt is
//! shown; non-TTY invocations never prompt.

use std::io::{self, IsTerminal, Write};
use std::sync::Arc;

use anyhow::{Result, anyhow, bail};
use clap::{Args, Subcommand, ValueEnum};
use comfy_table::{Cell, Color, Table};
use owo_colors::OwoColorize;
use serde::Serialize;
use serde_json::{Value, json};
use tokio::sync::mpsc;

use kctl_core::config::{active_profile, load_config, resolve_quota_project};
use kctl_core::scope::ScopeArgs;
use kctl_gcp::iam::{IamCondition, RoleParent, get_role_at};
use kctl_gcp::{GcpClient, ScopeResolver, TokenProvider};
use kctl_resources::iam::{BindingOrigin, ServiceAccountSummary};
use kctl_resources::{
    ApplyOptions, BatchMutationReport, ChangeDisposition, DiscoveryEvent, Finding, IamAdapter,
    IamBindingRecord, IamFilter, IamPolicyMutation, IamRoleMutation, IamRoleRecord, PlannedChange,
    PrincipalAccessDossier, RoleDiff, Severity, TargetExpansionMode, build_principal_summaries,
    resolve_iam_targets,
};

#[derive(Subcommand)]
pub enum IamCommand {
    /// List IAM bindings across the scope (read-only).
    List(ListArgs),
    /// Show a principal's effective access dossier (read-only).
    WhoHas(WhoHasArgs),
    /// Grant roles to members (dry-run unless --apply).
    Grant(GrantArgs),
    /// Revoke roles from members (dry-run unless --apply).
    Revoke(RevokeArgs),
    /// Set the exact role set for a member (dry-run unless --apply).
    SyncRoles(SyncRolesArgs),
    /// Custom and predefined IAM role operations.
    Roles {
        #[command(subcommand)]
        cmd: RolesCommand,
    },
    /// Service account inventory and key age hygiene.
    Sa {
        #[command(subcommand)]
        cmd: SaCommand,
    },
}

#[derive(Subcommand)]
pub enum RolesCommand {
    /// List roles for org/project parents (default: predefined roles).
    List(RolesListArgs),
    /// Describe one role via the IAM API.
    Describe(RoleDescribeArgs),
    /// Diff included permissions between two roles.
    Diff(RoleDiffArgs),
    /// Create a custom role (dry-run unless --apply).
    Create(RoleCreateArgs),
    /// Update permissions/metadata on custom role(s) (dry-run unless --apply).
    Update(RoleUpdateArgs),
    /// Delete custom role(s) (dry-run unless --apply).
    Delete(RoleDeleteArgs),
    /// Undelete custom role(s) (dry-run unless --apply).
    Undelete(RoleUndeleteArgs),
}

#[derive(Subcommand)]
pub enum SaCommand {
    /// List service accounts across the scope and flag stale user-managed keys.
    List(SaListArgs),
}

#[derive(Args, Clone, Debug, Default)]
pub struct FilterArgs {
    /// Filter bindings by member (substring match).
    #[arg(long)]
    pub principal: Option<String>,
    /// Filter bindings by role (substring match).
    #[arg(long)]
    pub role: Option<String>,
    /// Filter bindings by permission (role permission match).
    #[arg(long)]
    pub permission: Option<String>,
    /// Only primitive roles (owner/editor/viewer).
    #[arg(long)]
    pub only_primitive: bool,
    /// Only public bindings (allUsers/allAuthenticatedUsers).
    #[arg(long)]
    pub only_public: bool,
    /// Only conditional bindings.
    #[arg(long)]
    pub only_conditional: bool,
    /// Only deleted principals.
    #[arg(long)]
    pub only_deleted: bool,
    /// Exclude Google-managed roles.
    #[arg(long)]
    pub exclude_google_managed: bool,
}

impl FilterArgs {
    fn to_filter(&self) -> IamFilter {
        IamFilter {
            principal: self.principal.clone(),
            role: self.role.clone(),
            permission: self.permission.clone(),
            only_primitive: self.only_primitive,
            only_public: self.only_public,
            only_conditional: self.only_conditional,
            only_deleted: self.only_deleted,
            exclude_google_managed: self.exclude_google_managed,
        }
    }
}

#[derive(Args, Clone, Copy, Debug, Default)]
pub struct ApplyArgs {
    /// Execute writes (alias: --yes). Without this flag mutations stay dry-run.
    #[arg(long, visible_alias = "yes")]
    pub apply: bool,
    /// Emit machine-readable JSON on stdout (warnings go to stderr).
    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Clone, Debug, Default)]
pub struct ConditionArgs {
    /// Condition title.
    #[arg(long)]
    pub condition_title: Option<String>,
    /// Condition description.
    #[arg(long)]
    pub condition_description: Option<String>,
    /// CEL condition expression.
    #[arg(long)]
    pub condition_expression: Option<String>,
    /// Temporary condition expiring at this RFC3339 timestamp.
    #[arg(long, value_name = "RFC3339")]
    pub condition_until: Option<String>,
    /// Temporary condition expiring this many hours from now.
    #[arg(long, value_name = "HOURS")]
    pub condition_hours: Option<u64>,
}

impl ConditionArgs {
    fn build(&self) -> Result<Option<IamCondition>> {
        if let Some(hours) = self.condition_hours {
            let title = self.condition_title.as_deref().unwrap_or("temporary");
            return Ok(Some(IamCondition::temporary_for_hours(title, hours)));
        }
        if let Some(until) = &self.condition_until {
            let title = self.condition_title.as_deref().unwrap_or("temporary");
            return Ok(Some(IamCondition::temporary_until(title, until)));
        }
        if self.condition_title.is_some()
            || self.condition_description.is_some()
            || self.condition_expression.is_some()
        {
            let title = self
                .condition_title
                .clone()
                .ok_or_else(|| anyhow!("--condition-title is required with condition flags"))?;
            let expression = self.condition_expression.clone().ok_or_else(|| {
                anyhow!("--condition-expression is required with condition flags")
            })?;
            return Ok(Some(IamCondition {
                title,
                description: self.condition_description.clone(),
                expression,
            }));
        }
        Ok(None)
    }
}

#[derive(Args, Clone, Debug, Default)]
pub struct RoleParentArgs {
    /// Organization id(s) (repeatable or comma-separated).
    #[arg(long, value_delimiter = ',')]
    pub org: Vec<String>,
    /// Project id(s) (repeatable or comma-separated).
    #[arg(long, value_delimiter = ',')]
    pub project: Vec<String>,
}

impl RoleParentArgs {
    fn to_parents(&self) -> Vec<RoleParent> {
        let mut parents = Vec::new();
        for org in &self.org {
            parents.push(RoleParent::Organization(org.clone()));
        }
        for project in &self.project {
            parents.push(RoleParent::Project(project.clone()));
        }
        parents
    }

    fn single_parent(&self) -> Result<RoleParent> {
        match (self.org.as_slice(), self.project.as_slice()) {
            ([org], []) => Ok(RoleParent::Organization(org.clone())),
            ([], [project]) => Ok(RoleParent::Project(project.clone())),
            ([], []) => bail!("specify --org or --project for the custom role parent"),
            _ => bail!("specify exactly one --org or --project parent"),
        }
    }
}

#[derive(Args, Clone, Debug)]
pub struct ListArgs {
    #[command(flatten)]
    pub scope: ScopeArgs,
    #[command(flatten)]
    pub filter: FilterArgs,
    /// Emit JSON on stdout.
    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Clone, Debug)]
pub struct WhoHasArgs {
    #[command(flatten)]
    pub scope: ScopeArgs,
    /// Principal member (e.g. user:alice@example.com, serviceAccount:sa@demo-alpha.iam.gserviceaccount.com).
    #[arg(long, visible_alias = "principal")]
    pub member: String,
    /// Expand role permissions into effective permissions.
    #[arg(long)]
    pub expand_permissions: bool,
    /// Include service account keys in the dossier.
    #[arg(long)]
    pub include_sa_keys: bool,
    /// Emit JSON on stdout.
    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Clone, Debug)]
pub struct GrantArgs {
    #[command(flatten)]
    pub scope: ScopeArgs,
    /// Member(s) to grant (repeatable or comma-separated).
    #[arg(
        long,
        visible_alias = "principal",
        required = true,
        value_delimiter = ','
    )]
    pub member: Vec<String>,
    /// Role(s) to grant (repeatable or comma-separated).
    #[arg(long, required = true, value_delimiter = ',')]
    pub role: Vec<String>,
    #[command(flatten)]
    pub condition: ConditionArgs,
    /// Expand org/folder scope into leaf project targets.
    #[arg(long)]
    pub expand_projects: bool,
    #[command(flatten)]
    pub apply: ApplyArgs,
}

#[derive(Args, Clone, Debug)]
pub struct RevokeArgs {
    #[command(flatten)]
    pub scope: ScopeArgs,
    /// Member(s) to revoke (repeatable or comma-separated).
    #[arg(
        long,
        visible_alias = "principal",
        required = true,
        value_delimiter = ','
    )]
    pub member: Vec<String>,
    /// Role(s) to revoke (repeatable or comma-separated).
    #[arg(long, required = true, value_delimiter = ',')]
    pub role: Vec<String>,
    /// Only revoke bindings with this condition title.
    #[arg(long)]
    pub condition_title: Option<String>,
    /// Revoke all conditional bindings for the member/role pair.
    #[arg(long)]
    pub all_conditions: bool,
    /// Expand org/folder scope into leaf project targets.
    #[arg(long)]
    pub expand_projects: bool,
    #[command(flatten)]
    pub apply: ApplyArgs,
}

#[derive(Args, Clone, Debug)]
pub struct SyncRolesArgs {
    #[command(flatten)]
    pub scope: ScopeArgs,
    /// Member whose role set will be reconciled.
    #[arg(long, visible_alias = "principal", required = true)]
    pub member: String,
    /// Desired role set (repeatable or comma-separated).
    #[arg(
        long = "role",
        visible_alias = "desired-role",
        required = true,
        value_delimiter = ','
    )]
    pub desired_roles: Vec<String>,
    #[command(flatten)]
    pub condition: ConditionArgs,
    /// Expand org/folder scope into leaf project targets.
    #[arg(long)]
    pub expand_projects: bool,
    #[command(flatten)]
    pub apply: ApplyArgs,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum RoleView {
    Basic,
    Full,
}

#[derive(Args, Clone, Debug)]
pub struct RolesListArgs {
    #[command(flatten)]
    pub parent: RoleParentArgs,
    /// Also include predefined Google-managed roles.
    #[arg(long)]
    pub include_predefined: bool,
    /// Include deleted custom roles.
    #[arg(long)]
    pub show_deleted: bool,
    /// View mode (accepted for compatibility; the adapter always fetches full roles).
    #[arg(long, value_enum, default_value = "full")]
    pub view: RoleView,
    /// Emit JSON on stdout.
    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Clone, Debug)]
pub struct RoleDescribeArgs {
    /// Full role name (e.g. roles/viewer or organizations/111111/roles/demoAdmin).
    pub role: String,
    /// Emit JSON on stdout.
    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Clone, Debug)]
pub struct RoleDiffArgs {
    /// Left role name.
    pub left: String,
    /// Right role name.
    pub right: String,
    /// Emit JSON on stdout.
    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Clone, Debug)]
pub struct RoleCreateArgs {
    #[command(flatten)]
    pub parent: RoleParentArgs,
    /// Custom role id (without the parent prefix).
    #[arg(long)]
    pub role_id: String,
    /// Role title.
    #[arg(long)]
    pub title: String,
    /// Role description.
    #[arg(long)]
    pub description: Option<String>,
    /// Role launch stage (e.g. GA, BETA, ALPHA).
    #[arg(long)]
    pub stage: Option<String>,
    /// Included permission(s) (repeatable or comma-separated).
    #[arg(long = "permission", value_delimiter = ',')]
    pub permissions: Vec<String>,
    #[command(flatten)]
    pub apply: ApplyArgs,
}

#[derive(Args, Clone, Debug)]
pub struct RoleUpdateArgs {
    /// Custom role name(s) (repeatable or comma-separated).
    #[arg(long = "role", required = true, value_delimiter = ',')]
    pub role_names: Vec<String>,
    /// Permission(s) to add (repeatable or comma-separated).
    #[arg(long = "add-permission", value_delimiter = ',')]
    pub add_permissions: Vec<String>,
    /// Permission(s) to remove (repeatable or comma-separated).
    #[arg(long = "remove-permission", value_delimiter = ',')]
    pub remove_permissions: Vec<String>,
    /// Replace included permissions with this exact set (repeatable or comma-separated).
    #[arg(long = "set-permission", value_delimiter = ',')]
    pub set_permissions: Vec<String>,
    /// New role title.
    #[arg(long)]
    pub title: Option<String>,
    /// New role description.
    #[arg(long)]
    pub description: Option<String>,
    /// New role launch stage.
    #[arg(long)]
    pub stage: Option<String>,
    /// Validate testable permissions against this permission.
    #[arg(long)]
    pub validate_testable_on: Option<String>,
    #[command(flatten)]
    pub apply: ApplyArgs,
}

#[derive(Args, Clone, Debug)]
pub struct RoleDeleteArgs {
    /// Custom role name(s) (repeatable or comma-separated).
    #[arg(long = "role", required = true, value_delimiter = ',')]
    pub role_names: Vec<String>,
    #[command(flatten)]
    pub apply: ApplyArgs,
}

#[derive(Args, Clone, Debug)]
pub struct RoleUndeleteArgs {
    /// Custom role name(s) (repeatable or comma-separated).
    #[arg(long = "role", required = true, value_delimiter = ',')]
    pub role_names: Vec<String>,
    #[command(flatten)]
    pub apply: ApplyArgs,
}

#[derive(Args, Clone, Debug)]
pub struct SaListArgs {
    #[command(flatten)]
    pub scope: ScopeArgs,
    /// Fetch and include service account keys.
    #[arg(long)]
    pub include_keys: bool,
    /// Flag user-managed keys older than this many days.
    #[arg(long, default_value_t = 90)]
    pub stale_key_days: u64,
    /// Emit JSON on stdout.
    #[arg(long)]
    pub json: bool,
}

fn is_mutation(cmd: &IamCommand) -> bool {
    match cmd {
        IamCommand::Grant(_) | IamCommand::Revoke(_) | IamCommand::SyncRoles(_) => true,
        IamCommand::Roles { cmd } => matches!(
            cmd,
            RolesCommand::Create(_)
                | RolesCommand::Update(_)
                | RolesCommand::Delete(_)
                | RolesCommand::Undelete(_)
        ),
        IamCommand::List(_) | IamCommand::WhoHas(_) | IamCommand::Sa { .. } => false,
    }
}

pub async fn run(cmd: IamCommand, quota_flag: Option<&str>, readonly: bool) -> Result<()> {
    if readonly && is_mutation(&cmd) {
        bail!("read-only mode: mutation commands are disabled (--readonly / defaults.readonly)");
    }

    let cfg = load_config().await?;
    let profile = active_profile(&cfg).await?;
    let quota = resolve_quota_project(quota_flag, &cfg, profile.as_ref());
    let tokens = Arc::new(TokenProvider::new());
    let client = Arc::new(GcpClient::new(tokens, quota).await?);
    let adapter = IamAdapter::with_default_endpoints(Arc::clone(&client));

    match cmd {
        IamCommand::List(args) => run_list(&adapter, args).await,
        IamCommand::WhoHas(args) => run_who_has(&adapter, args).await,
        IamCommand::Grant(args) => {
            let mutation = IamPolicyMutation::Grant {
                members: args.member,
                roles: args.role,
                condition: args.condition.build()?,
            };
            let mode = expansion_mode(args.expand_projects);
            run_policy_mutation(&client, &adapter, args.scope, args.apply, mode, mutation).await
        }
        IamCommand::Revoke(args) => {
            let mutation = IamPolicyMutation::Revoke {
                members: args.member,
                roles: args.role,
                condition_title: args.condition_title,
                all_conditions: args.all_conditions,
            };
            let mode = expansion_mode(args.expand_projects);
            run_policy_mutation(&client, &adapter, args.scope, args.apply, mode, mutation).await
        }
        IamCommand::SyncRoles(args) => {
            let mutation = IamPolicyMutation::SyncRoles {
                member: args.member,
                desired_roles: args.desired_roles,
                condition: args.condition.build()?,
            };
            let mode = expansion_mode(args.expand_projects);
            run_policy_mutation(&client, &adapter, args.scope, args.apply, mode, mutation).await
        }
        IamCommand::Roles { cmd } => match cmd {
            RolesCommand::List(args) => run_roles_list(&adapter, args).await,
            RolesCommand::Describe(args) => {
                let role =
                    get_role_at(client.as_ref(), &adapter.endpoints().iam, &args.role).await?;
                if args.json {
                    println!("{}", serde_json::to_string_pretty(&role)?);
                } else {
                    println!("{}", role.name.bold());
                    println!("title: {}", role.title);
                    if !role.description.is_empty() {
                        println!("description: {}", role.description);
                    }
                    if let Some(stage) = &role.stage {
                        println!("stage: {stage}");
                    }
                    if role.deleted {
                        println!("{}", "deleted: true".yellow());
                    }
                    println!("permissions ({}):", role.included_permissions.len());
                    for perm in &role.included_permissions {
                        println!("  {perm}");
                    }
                }
                Ok(())
            }
            RolesCommand::Diff(args) => run_roles_diff(&adapter, args).await,
            RolesCommand::Create(args) => {
                let parent = args.parent.single_parent()?;
                let mutation = IamRoleMutation::CreateRole {
                    parent,
                    role_id: args.role_id,
                    title: args.title,
                    description: args.description,
                    stage: args.stage,
                    permissions: args.permissions,
                };
                run_role_mutation(&adapter, args.apply, mutation).await
            }
            RolesCommand::Update(args) => {
                let set_permissions = if args.set_permissions.is_empty() {
                    None
                } else {
                    Some(args.set_permissions)
                };
                let mutation = IamRoleMutation::UpdateRolePermissions {
                    role_names: args.role_names,
                    add_permissions: args.add_permissions,
                    remove_permissions: args.remove_permissions,
                    set_permissions,
                    title: args.title,
                    description: args.description,
                    stage: args.stage,
                    validate_testable_on: args.validate_testable_on,
                };
                run_role_mutation(&adapter, args.apply, mutation).await
            }
            RolesCommand::Delete(args) => {
                let mutation = IamRoleMutation::DeleteRole {
                    role_names: args.role_names,
                };
                run_role_mutation(&adapter, args.apply, mutation).await
            }
            RolesCommand::Undelete(args) => {
                let mutation = IamRoleMutation::UndeleteRole {
                    role_names: args.role_names,
                };
                run_role_mutation(&adapter, args.apply, mutation).await
            }
        },
        IamCommand::Sa { cmd } => match cmd {
            SaCommand::List(args) => run_sa_list(&adapter, args).await,
        },
    }
}

fn expansion_mode(expand_projects: bool) -> TargetExpansionMode {
    if expand_projects {
        TargetExpansionMode::ExpandProjects
    } else {
        TargetExpansionMode::Direct
    }
}

fn spawn_event_printer(json: bool) -> (mpsc::Sender<DiscoveryEvent>, tokio::task::JoinHandle<()>) {
    let (tx, mut rx) = mpsc::channel::<DiscoveryEvent>(256);
    let handle = tokio::spawn(async move {
        while let Some(ev) = rx.recv().await {
            match ev {
                DiscoveryEvent::Warning { scope, message } => {
                    eprintln!("{}", format!("[warning] {scope}: {message}").yellow());
                }
                DiscoveryEvent::ScopeResolved { projects, warnings } if !json => {
                    eprintln!(
                        "{}",
                        format!("[info] resolved {projects} project(s), {warnings} warning(s)")
                            .dimmed()
                    );
                }
                DiscoveryEvent::CaiPreFilter {
                    asset_types,
                    matched_projects,
                } if !json => {
                    eprintln!(
                        "{}",
                        format!(
                            "[info] CAI pre-filter: {} asset type(s), {matched_projects} project(s)",
                            asset_types.len()
                        )
                        .dimmed()
                    );
                }
                DiscoveryEvent::Chunk { project, items } if !json => {
                    eprintln!("{}", format!("[info] {project}: {items} item(s)").dimmed());
                }
                DiscoveryEvent::Done { total } if !json => {
                    eprintln!("{}", format!("[info] done: {total} item(s)").dimmed());
                }
                _ => {}
            }
        }
    });
    (tx, handle)
}

async fn finish_events(tx: mpsc::Sender<DiscoveryEvent>, handle: tokio::task::JoinHandle<()>) {
    drop(tx);
    let _ = handle.await;
}

async fn run_list(adapter: &IamAdapter, args: ListArgs) -> Result<()> {
    let spec = args.scope.to_spec().await?;
    let filter = args.filter.to_filter();
    let (tx, handle) = spawn_event_printer(args.json);
    let bindings = adapter.discover_bindings(&spec, &filter, Some(&tx)).await?;
    finish_events(tx, handle).await;
    let principals = build_principal_summaries(&bindings);

    if args.json {
        let out = json!({
            "bindings": bindings,
            "principals": principals,
            "counts": {
                "bindings": bindings.len(),
                "principals": principals.len(),
            }
        });
        println!("{}", serde_json::to_string_pretty(&out)?);
    } else {
        render_bindings_table(&bindings);
        eprintln!(
            "{}",
            format!(
                "{} binding(s), {} principal(s)",
                bindings.len(),
                principals.len()
            )
            .dimmed()
        );
    }
    Ok(())
}

async fn run_who_has(adapter: &IamAdapter, args: WhoHasArgs) -> Result<()> {
    let spec = args.scope.to_spec().await?;
    let (tx, handle) = spawn_event_printer(args.json);
    let bindings = adapter
        .discover_bindings(&spec, &IamFilter::default(), Some(&tx))
        .await?;
    finish_events(tx, handle).await;

    let dossier = adapter
        .build_principal_dossier(
            &args.member,
            &spec,
            &bindings,
            args.expand_permissions,
            args.include_sa_keys,
        )
        .await?;

    if args.json {
        println!("{}", serde_json::to_string_pretty(&dossier)?);
    } else {
        render_dossier(&dossier);
    }
    Ok(())
}

fn render_dossier(dossier: &PrincipalAccessDossier) {
    println!("{}", dossier.member.bold());
    println!("kind: {}", enum_str(&dossier.kind));
    println!(
        "direct bindings: {}, inherited bindings: {}",
        dossier.direct_bindings.len(),
        dossier.inherited_bindings.len()
    );
    if !dossier.direct_bindings.is_empty() {
        println!(
            "
{}",
            "Direct bindings".bold()
        );
        render_bindings_table(&dossier.direct_bindings);
    }
    if !dossier.inherited_bindings.is_empty() {
        println!(
            "
{}",
            "Inherited bindings".bold()
        );
        render_bindings_table(&dossier.inherited_bindings);
    }
    if !dossier.effective_permissions.is_empty() {
        println!(
            "
{} ({})",
            "Effective permissions".bold(),
            dossier.effective_permissions.len()
        );
        for perm in &dossier.effective_permissions {
            println!("  {}  [roles: {}]", perm.permission, perm.roles.join(", "));
        }
    }
    if let Some(sa) = &dossier.service_account_info {
        println!(
            "
{}",
            "Service account".bold()
        );
        println!("  email: {}", sa.email);
        println!("  project: {}", sa.project_id);
        if !sa.display_name.is_empty() {
            println!("  display name: {}", sa.display_name);
        }
        if sa.disabled {
            println!("  {}", "disabled: true".yellow());
        }
        println!(
            "  keys: {} total, {} user-managed",
            sa.keys.len(),
            sa.user_managed_keys.len()
        );
    }
    if !dossier.findings.is_empty() {
        println!(
            "
{}",
            "Findings".bold()
        );
        for finding in &dossier.findings {
            print_finding(finding);
        }
    }
}

fn print_finding(finding: &Finding) {
    let sev = enum_str(&finding.severity);
    let colored = match finding.severity {
        Severity::Critical => sev.red().bold().to_string(),
        Severity::High => sev.red().to_string(),
        Severity::Medium | Severity::Warning => sev.yellow().to_string(),
        Severity::Info => sev.cyan().to_string(),
    };
    println!("{colored} [{}] {}", finding.code, finding.title);
    if !finding.detail.is_empty() {
        println!("  {}", finding.detail);
    }
    if !finding.recommendation.is_empty() {
        println!("  recommendation: {}", finding.recommendation);
    }
}

fn render_bindings_table(bindings: &[IamBindingRecord]) {
    let mut table = Table::new();
    table.set_header(vec![
        "Member",
        "Role",
        "Scope",
        "Origin",
        "Condition",
        "Flags",
    ]);
    for b in bindings {
        let origin = match &b.origin {
            BindingOrigin::Direct => "direct".to_string(),
            BindingOrigin::Inherited { from } => {
                format!("inherited from {}", from.display())
            }
        };
        let condition = b
            .condition
            .as_ref()
            .map(|c| format!("{}: {}", c.title, c.expression))
            .unwrap_or_else(|| "-".to_string());
        let mut flags = Vec::new();
        if b.is_primitive_role {
            flags.push("primitive".to_string());
        }
        if b.is_public {
            flags.push("PUBLIC".to_string());
        }
        if b.is_deleted_principal {
            flags.push("deleted".to_string());
        }
        if b.is_conditional {
            flags.push("conditional".to_string());
        }
        let flags_text = if flags.is_empty() {
            "-".to_string()
        } else {
            flags.join(", ")
        };
        let member_cell = if b.is_public {
            Cell::new(&b.member).fg(Color::Red)
        } else if b.is_deleted_principal {
            Cell::new(&b.member).fg(Color::DarkGrey)
        } else {
            Cell::new(&b.member)
        };
        table.add_row(vec![
            member_cell,
            Cell::new(&b.role),
            Cell::new(b.scope.display()),
            Cell::new(origin),
            Cell::new(condition),
            Cell::new(flags_text),
        ]);
    }
    println!("{table}");
}

async fn run_policy_mutation(
    client: &Arc<GcpClient>,
    adapter: &IamAdapter,
    scope: ScopeArgs,
    apply: ApplyArgs,
    mode: TargetExpansionMode,
    mutation: IamPolicyMutation,
) -> Result<()> {
    let spec = scope.to_spec().await?;
    let (tx, handle) = spawn_event_printer(apply.json);
    let resolver = ScopeResolver::new(client.as_ref());
    let targets = resolve_iam_targets(&resolver, &spec, mode, Some(&tx)).await?;
    let plan = adapter.plan_policy_mutations(&targets, &mutation).await?;
    finish_events(tx, handle).await;

    emit_warnings(&plan.warnings);
    let dry_run = !apply.apply;
    let proceed = confirm_apply(apply.apply, apply.json)?;
    if !proceed {
        return Ok(());
    }

    if apply.json {
        if dry_run {
            println!("{}", serde_json::to_string_pretty(&plan)?);
        }
    } else {
        render_plan(&plan.changes, dry_run);
    }

    if dry_run {
        return Ok(());
    }

    let opts = ApplyOptions {
        dry_run: false,
        ..Default::default()
    };
    let (tx, handle) = spawn_event_printer(apply.json);
    let report = adapter
        .apply_policy_mutations(&plan, &opts, Some(&tx))
        .await?;
    finish_events(tx, handle).await;

    output_report(&report, apply.json)?;
    fail_if_any_failed(&report)
}

async fn run_role_mutation(
    adapter: &IamAdapter,
    apply: ApplyArgs,
    mutation: IamRoleMutation,
) -> Result<()> {
    let plan = adapter.plan_role_mutations(&mutation).await?;
    emit_warnings(&plan.warnings);
    let dry_run = !apply.apply;
    let proceed = confirm_apply(apply.apply, apply.json)?;
    if !proceed {
        return Ok(());
    }

    if apply.json {
        if dry_run {
            println!("{}", serde_json::to_string_pretty(&plan)?);
        }
    } else {
        render_plan(&plan.changes, dry_run);
    }

    if dry_run {
        return Ok(());
    }

    let opts = ApplyOptions {
        dry_run: false,
        ..Default::default()
    };
    let (tx, handle) = spawn_event_printer(apply.json);
    let report = adapter
        .apply_role_mutations(&plan, &opts, Some(&tx))
        .await?;
    finish_events(tx, handle).await;

    output_report(&report, apply.json)?;
    fail_if_any_failed(&report)
}

async fn run_roles_list(adapter: &IamAdapter, args: RolesListArgs) -> Result<()> {
    let mut parents = args.parent.to_parents();
    if parents.is_empty() {
        parents.push(RoleParent::Predefined);
    }
    if args.view == RoleView::Basic {
        eprintln!(
            "{}",
            "[note] the IAM adapter always fetches full role definitions; --view basic affects display only"
                .dimmed()
        );
    }
    let roles = adapter
        .list_roles(&parents, args.include_predefined, args.show_deleted)
        .await?;

    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({ "roles": roles }))?
        );
    } else {
        render_roles_table(&roles, args.view);
        eprintln!("{}", format!("{} role(s)", roles.len()).dimmed());
    }
    Ok(())
}

fn render_roles_table(roles: &[IamRoleRecord], view: RoleView) {
    let mut table = Table::new();
    let mut header = vec!["Name", "Title", "Stage", "Custom", "Deleted"];
    if view == RoleView::Full {
        header.push("Permissions");
    } else {
        header.push("Permission count");
    }
    table.set_header(header);
    for role in roles {
        let mut row = vec![
            Cell::new(&role.name),
            Cell::new(&role.title),
            Cell::new(&role.stage),
            Cell::new(if role.is_custom { "yes" } else { "no" }),
            Cell::new(if role.deleted { "yes" } else { "no" }),
        ];
        if view == RoleView::Full {
            row.push(Cell::new(role.included_permissions.join(", ")));
        } else {
            row.push(Cell::new(role.included_permissions.len().to_string()));
        }
        table.add_row(row);
    }
    println!("{table}");
}

async fn run_roles_diff(adapter: &IamAdapter, args: RoleDiffArgs) -> Result<()> {
    let diff: RoleDiff = adapter.diff_roles(&args.left, &args.right).await?;
    if args.json {
        println!("{}", serde_json::to_string_pretty(&diff)?);
    } else {
        println!("{} vs {}", diff.left.bold(), diff.right.bold());
        println!("common permissions: {}", diff.common_count);
        println!("{} ({}):", "Added".green(), diff.added_permissions.len());
        for p in &diff.added_permissions {
            println!("  + {p}");
        }
        println!("{} ({}):", "Removed".red(), diff.removed_permissions.len());
        for p in &diff.removed_permissions {
            println!("  - {p}");
        }
    }
    Ok(())
}

async fn run_sa_list(adapter: &IamAdapter, args: SaListArgs) -> Result<()> {
    let spec = args.scope.to_spec().await?;
    let (tx, handle) = spawn_event_printer(args.json);
    let accounts = adapter
        .list_service_accounts_in_scope(&spec, args.include_keys, Some(&tx))
        .await?;
    finish_events(tx, handle).await;

    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({ "service_accounts": accounts }))?
        );
    } else {
        render_sa_table(&accounts, args.stale_key_days);
        eprintln!(
            "{}",
            format!("{} service account(s)", accounts.len()).dimmed()
        );
    }
    Ok(())
}

fn is_stale_sa(sa: &ServiceAccountSummary, stale_days: u64) -> bool {
    sa.oldest_user_managed_key_age_days
        .map(|days| days > stale_days)
        .unwrap_or(false)
}

fn render_sa_table(accounts: &[ServiceAccountSummary], stale_days: u64) {
    let mut table = Table::new();
    table.set_header(vec![
        "Email",
        "Project",
        "Display name",
        "Disabled",
        "Keys",
        "User keys",
        "Oldest key (d)",
        "Oldest user key (d)",
        "Stale",
    ]);
    for sa in accounts {
        let stale = is_stale_sa(sa, stale_days);
        let stale_cell = if stale {
            Cell::new(format!("STALE >{stale_days}d")).fg(Color::Yellow)
        } else {
            Cell::new("-")
        };
        table.add_row(vec![
            Cell::new(&sa.email),
            Cell::new(&sa.project_id),
            Cell::new(&sa.display_name),
            Cell::new(if sa.disabled { "yes" } else { "no" }),
            Cell::new(sa.keys.len().to_string()),
            Cell::new(sa.user_managed_keys.len().to_string()),
            Cell::new(
                sa.oldest_key_age_days
                    .map(|d| d.to_string())
                    .unwrap_or_else(|| "-".to_string()),
            ),
            Cell::new(
                sa.oldest_user_managed_key_age_days
                    .map(|d| d.to_string())
                    .unwrap_or_else(|| "-".to_string()),
            ),
            stale_cell,
        ]);
    }
    println!("{table}");
}

fn confirm_apply(apply: bool, json: bool) -> Result<bool> {
    if !apply {
        eprintln!(
            "{}",
            "[dry-run] no changes applied; pass --apply (or --yes) to execute".yellow()
        );
        return Ok(true);
    }
    if !json && io::stdin().is_terminal() && io::stdout().is_terminal() {
        eprint!("Apply these changes? [y/N]: ");
        let _ = io::stderr().flush();
        let mut line = String::new();
        io::stdin().read_line(&mut line)?;
        if !matches!(line.trim().to_ascii_lowercase().as_str(), "y" | "yes") {
            println!("aborted; no changes applied");
            return Ok(false);
        }
    }
    Ok(true)
}

fn emit_warnings(warnings: &[String]) {
    for warning in warnings {
        eprintln!("{}", format!("[warning] {warning}").yellow());
    }
}

fn render_plan(changes: &[PlannedChange], dry_run: bool) {
    let title = if dry_run { "DRY-RUN plan" } else { "plan" };
    let will_change = changes
        .iter()
        .filter(|c| matches!(c.disposition, ChangeDisposition::WillChange))
        .count();
    println!(
        "{}",
        format!(
            "{title}: {will_change} change(s), {} target row(s)",
            changes.len()
        )
        .bold()
    );
    let mut table = Table::new();
    table.set_header(vec![
        "Disposition",
        "Resource",
        "Action",
        "Field",
        "Before",
        "After",
    ]);
    for change in changes {
        let (disposition, color) = match &change.disposition {
            ChangeDisposition::WillChange => ("will change".to_string(), Color::Yellow),
            ChangeDisposition::Unchanged => ("unchanged".to_string(), Color::DarkGrey),
            ChangeDisposition::NotApplicable { reason } => (format!("n/a: {reason}"), Color::Red),
        };
        let resource = change.resource_id.display_key();
        if change.fields.is_empty() {
            table.add_row(vec![
                Cell::new(disposition).fg(color),
                Cell::new(resource),
                Cell::new(&change.action),
                Cell::new("-"),
                Cell::new(""),
                Cell::new(""),
            ]);
        } else {
            for field in &change.fields {
                table.add_row(vec![
                    Cell::new(&disposition).fg(color),
                    Cell::new(&resource),
                    Cell::new(&change.action),
                    Cell::new(&field.field),
                    Cell::new(&field.before),
                    Cell::new(&field.after),
                ]);
            }
        }
    }
    println!("{table}");
}

fn render_report(report: &BatchMutationReport) {
    let mut table = Table::new();
    table.set_header(vec!["Resource", "Status", "Detail"]);
    for result in &report.results {
        let resource = result
            .get("resource")
            .and_then(Value::as_str)
            .unwrap_or("-");
        let status = result.get("status").and_then(Value::as_str).unwrap_or("-");
        let detail = result
            .get("error")
            .and_then(Value::as_str)
            .or_else(|| result.get("action").and_then(Value::as_str))
            .unwrap_or("");
        let color = match status {
            "applied" | "ok" | "success" => Color::Green,
            "failed" | "error" => Color::Red,
            _ => Color::Yellow,
        };
        table.add_row(vec![
            Cell::new(resource),
            Cell::new(status).fg(color),
            Cell::new(detail),
        ]);
    }
    println!("{table}");
    let counts = report
        .counts
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join(", ");
    let label = if report.dry_run { "dry-run" } else { "apply" };
    println!("{}", format!("{label} {}: {counts}", report.service).bold());
    emit_warnings(&report.warnings);
}

fn output_report(report: &BatchMutationReport, json: bool) -> Result<()> {
    if json {
        println!("{}", serde_json::to_string_pretty(report)?);
    } else {
        render_report(report);
    }
    Ok(())
}

fn fail_if_any_failed(report: &BatchMutationReport) -> Result<()> {
    let failed = report.counts.get("failed").copied().unwrap_or(0);
    if failed > 0 {
        bail!("{failed} mutation(s) failed");
    }
    Ok(())
}

fn enum_str<T: Serialize>(value: &T) -> String {
    serde_json::to_string(value)
        .unwrap_or_default()
        .trim_matches('"')
        .to_string()
}

#[cfg(test)]
mod tests {
    use clap::Parser;

    use super::*;

    #[derive(Parser)]
    struct TestCli {
        #[command(subcommand)]
        cmd: IamCommand,
    }

    fn parse(args: &[&str]) -> IamCommand {
        TestCli::try_parse_from(std::iter::once("iam").chain(args.iter().copied()))
            .unwrap()
            .cmd
    }

    #[test]
    fn parses_list_flags() {
        let cmd = parse(&[
            "list",
            "-p",
            "demo-alpha",
            "--role",
            "roles/owner",
            "--permission",
            "storage.objects.get",
            "--only-primitive",
            "--only-public",
            "--only-conditional",
            "--only-deleted",
            "--exclude-google-managed",
            "--json",
        ]);
        let IamCommand::List(args) = cmd else {
            panic!("expected list");
        };
        assert_eq!(args.scope.project, vec!["demo-alpha"]);
        assert!(args.json);
        assert_eq!(args.filter.role.as_deref(), Some("roles/owner"));
        assert_eq!(
            args.filter.permission.as_deref(),
            Some("storage.objects.get")
        );
        assert!(args.filter.only_primitive);
        assert!(args.filter.only_public);
        assert!(args.filter.only_conditional);
        assert!(args.filter.only_deleted);
        assert!(args.filter.exclude_google_managed);
    }

    #[test]
    fn parses_who_has_flags() {
        let cmd = parse(&[
            "who-has",
            "-p",
            "demo-alpha",
            "--member",
            "user:alice@example.com",
            "--expand-permissions",
            "--include-sa-keys",
            "--json",
        ]);
        let IamCommand::WhoHas(args) = cmd else {
            panic!("expected who-has");
        };
        assert_eq!(args.member, "user:alice@example.com");
        assert!(args.expand_permissions);
        assert!(args.include_sa_keys);
        assert!(args.json);
    }

    #[test]
    fn parses_grant_with_condition_and_yes_alias() {
        let cmd = parse(&[
            "grant",
            "-p",
            "demo-alpha",
            "--member",
            "user:alice@example.com,user:bob@example.com",
            "--role",
            "roles/viewer",
            "--condition-title",
            "temp",
            "--condition-hours",
            "2",
            "--apply",
        ]);
        let IamCommand::Grant(args) = cmd else {
            panic!("expected grant");
        };
        assert_eq!(args.member.len(), 2);
        assert_eq!(args.role, vec!["roles/viewer"]);
        assert!(args.apply.apply);
        let cond = args.condition.build().unwrap().unwrap();
        assert_eq!(cond.title, "temp");

        let cmd = parse(&[
            "grant",
            "-p",
            "demo-alpha",
            "--member",
            "user:alice@example.com",
            "--role",
            "roles/viewer",
            "--yes",
        ]);
        let IamCommand::Grant(args) = cmd else {
            panic!("expected grant");
        };
        assert!(args.apply.apply);
    }

    #[test]
    fn parses_revoke_flags() {
        let cmd = parse(&[
            "revoke",
            "-p",
            "demo-alpha",
            "--member",
            "allUsers",
            "--role",
            "roles/owner",
            "--condition-title",
            "temp",
            "--all-conditions",
            "--json",
        ]);
        let IamCommand::Revoke(args) = cmd else {
            panic!("expected revoke");
        };
        assert_eq!(args.member, vec!["allUsers"]);
        assert_eq!(args.role, vec!["roles/owner"]);
        assert_eq!(args.condition_title.as_deref(), Some("temp"));
        assert!(args.all_conditions);
        assert!(args.apply.json);
    }

    #[test]
    fn parses_sync_roles_flags() {
        let cmd = parse(&[
            "sync-roles",
            "-p",
            "demo-alpha",
            "--member",
            "user:alice@example.com",
            "--role",
            "roles/viewer,roles/editor",
            "--expand-projects",
        ]);
        let IamCommand::SyncRoles(args) = cmd else {
            panic!("expected sync-roles");
        };
        assert_eq!(args.member, "user:alice@example.com");
        assert_eq!(args.desired_roles, vec!["roles/viewer", "roles/editor"]);
        assert!(args.expand_projects);
    }

    #[test]
    fn parses_roles_list_and_describe() {
        let cmd = parse(&[
            "roles",
            "list",
            "--org",
            "111111",
            "--project",
            "demo-alpha",
            "--view",
            "basic",
            "--include-predefined",
            "--show-deleted",
            "--json",
        ]);
        let IamCommand::Roles {
            cmd: RolesCommand::List(args),
        } = cmd
        else {
            panic!("expected roles list");
        };
        assert_eq!(args.parent.org, vec!["111111"]);
        assert_eq!(args.parent.project, vec!["demo-alpha"]);
        assert_eq!(args.view, RoleView::Basic);
        assert!(args.include_predefined);
        assert!(args.show_deleted);
        assert!(args.json);

        let cmd = parse(&["roles", "describe", "roles/viewer", "--json"]);
        let IamCommand::Roles {
            cmd: RolesCommand::Describe(args),
        } = cmd
        else {
            panic!("expected roles describe");
        };
        assert_eq!(args.role, "roles/viewer");
        assert!(args.json);
    }

    #[test]
    fn parses_roles_diff() {
        let cmd = parse(&["roles", "diff", "roles/viewer", "roles/editor", "--json"]);
        let IamCommand::Roles {
            cmd: RolesCommand::Diff(args),
        } = cmd
        else {
            panic!("expected roles diff");
        };
        assert_eq!(args.left, "roles/viewer");
        assert_eq!(args.right, "roles/editor");
        assert!(args.json);
    }

    #[test]
    fn parses_roles_create_update_delete_undelete() {
        let cmd = parse(&[
            "roles",
            "create",
            "--org",
            "111111",
            "--role-id",
            "demoAdmin",
            "--title",
            "Demo Admin",
            "--description",
            "desc",
            "--stage",
            "GA",
            "--permission",
            "storage.objects.get,storage.objects.list",
            "--apply",
        ]);
        let IamCommand::Roles {
            cmd: RolesCommand::Create(args),
        } = cmd
        else {
            panic!("expected roles create");
        };
        assert_eq!(args.parent.org, vec!["111111"]);
        assert_eq!(args.role_id, "demoAdmin");
        assert_eq!(args.permissions.len(), 2);
        assert!(args.apply.apply);

        let cmd = parse(&[
            "roles",
            "update",
            "--role",
            "organizations/111111/roles/demoAdmin",
            "--add-permission",
            "storage.objects.get",
            "--remove-permission",
            "storage.objects.list",
            "--set-permission",
            "storage.buckets.get",
            "--title",
            "T",
            "--description",
            "D",
            "--stage",
            "GA",
            "--validate-testable-on",
            "storage.objects.get",
            "--json",
        ]);
        let IamCommand::Roles {
            cmd: RolesCommand::Update(args),
        } = cmd
        else {
            panic!("expected roles update");
        };
        assert_eq!(
            args.role_names,
            vec!["organizations/111111/roles/demoAdmin"]
        );
        assert_eq!(args.add_permissions, vec!["storage.objects.get"]);
        assert_eq!(args.remove_permissions, vec!["storage.objects.list"]);
        assert_eq!(args.set_permissions, vec!["storage.buckets.get"]);
        assert_eq!(
            args.validate_testable_on.as_deref(),
            Some("storage.objects.get")
        );
        assert!(args.apply.json);

        let cmd = parse(&[
            "roles",
            "delete",
            "--role",
            "organizations/111111/roles/demoAdmin",
            "--yes",
        ]);
        let IamCommand::Roles {
            cmd: RolesCommand::Delete(args),
        } = cmd
        else {
            panic!("expected roles delete");
        };
        assert_eq!(args.role_names.len(), 1);
        assert!(args.apply.apply);

        let cmd = parse(&[
            "roles",
            "undelete",
            "--role",
            "organizations/111111/roles/demoAdmin",
        ]);
        let IamCommand::Roles {
            cmd: RolesCommand::Undelete(args),
        } = cmd
        else {
            panic!("expected roles undelete");
        };
        assert_eq!(args.role_names.len(), 1);
        assert!(!args.apply.apply);
    }

    #[test]
    fn parses_sa_list_flags() {
        let cmd = parse(&[
            "sa",
            "list",
            "-p",
            "demo-alpha",
            "--include-keys",
            "--stale-key-days",
            "30",
            "--json",
        ]);
        let IamCommand::Sa {
            cmd: SaCommand::List(args),
        } = cmd
        else {
            panic!("expected sa list");
        };
        assert_eq!(args.scope.project, vec!["demo-alpha"]);
        assert!(args.include_keys);
        assert_eq!(args.stale_key_days, 30);
        assert!(args.json);
    }
}
