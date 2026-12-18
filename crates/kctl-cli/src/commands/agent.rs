//! `kctl gcp agent`: headless multi-scope operations & investigation agent.
//!
//! Read-only & dry-run safe by default (invariant #3): read tools execute live
//! across Org/Folder/Project scopes; mutating tools only compute typed
//! `MutationPlan` dry-run diffs and emit staged proposals without writing.

use std::io::Write;
use std::sync::Arc;

use clap::Args;
use owo_colors::OwoColorize;

use kctl_core::config::{active_profile, default_mode_map, load_config, resolve_quota_project};
use kctl_core::scope::{ScopeArgs, ScopeSpec};
use kctl_gcp::{GcpClient, ScopeResolver, TokenProvider};

#[derive(Args)]
pub struct AgentArgs {
    /// Operational question or investigation prompt for the agent.
    pub prompt: String,
    #[command(flatten)]
    pub scope: ScopeArgs,
    /// Override the configured LLM model for this invocation.
    #[arg(long)]
    pub model: Option<String>,
    /// Override the maximum number of tool-calling turns.
    #[arg(long)]
    pub max_turns: Option<usize>,
    /// Override reasoning depth (minimal | low | medium | high).
    #[arg(long)]
    pub reasoning_effort: Option<String>,
    /// Override the LLM wire backend (openai | responses | anthropic).
    #[arg(long)]
    pub backend: Option<String>,
    /// Emit machine-readable JSON on stdout (progress/warnings suppressed from stdout).
    #[arg(long)]
    pub json: bool,
}

fn has_explicit_scope(s: &ScopeArgs) -> bool {
    s.org.is_some() || !s.folder.is_empty() || !s.project.is_empty() || s.projects_file.is_some()
}

pub async fn run_agent_cmd(args: AgentArgs, quota_flag: Option<&str>) -> anyhow::Result<()> {
    let prompt = args.prompt.trim().to_string();
    if prompt.is_empty() {
        anyhow::bail!("agent prompt must not be empty");
    }

    let cfg = load_config().await?;
    let profile = active_profile(&cfg).await?;
    let quota = resolve_quota_project(quota_flag, &cfg, profile.as_ref());
    let mode_map = profile
        .as_ref()
        .map(|p| p.mode_map())
        .unwrap_or_else(default_mode_map);

    let mut ai_cfg = cfg.defaults.ai.clone();
    if let Some(m) = &args.model
        && !m.trim().is_empty()
    {
        ai_cfg.model = m.trim().to_string();
    }
    if let Some(t) = args.max_turns {
        ai_cfg.max_turns = t.max(1);
    }
    if let Some(r) = &args.reasoning_effort
        && !r.trim().is_empty()
    {
        ai_cfg.reasoning_effort = Some(r.trim().to_string());
    }
    if let Some(b) = &args.backend
        && !b.trim().is_empty()
    {
        ai_cfg.backend = Some(b.trim().to_string());
    }

    let tokens = Arc::new(TokenProvider::new());
    let gcp = Arc::new(GcpClient::new(tokens.clone(), quota.clone()).await?);
    let ai = kctl_ai::Client::build(&ai_cfg, Some(tokens), gcp.quota_project()).await?;

    let maybe_spec = if has_explicit_scope(&args.scope) {
        Some(args.scope.to_spec().await?)
    } else if let Some(org_id) = profile.as_ref().and_then(|p| p.org_id.as_deref()) {
        Some(
            ScopeSpec::new(
                Some(org_id),
                &[],
                &[],
                None,
                args.scope.env_mode.as_deref(),
                !args.scope.no_recursive,
            )
            .await?,
        )
    } else {
        None
    };

    let mut warnings: Vec<String> = Vec::new();
    let mut ctx = kctl_ai::AgentContext {
        project_mode_map: mode_map.clone(),
        default_project: quota,
        ..Default::default()
    };

    if let Some(spec) = maybe_spec {
        let label = spec.label();
        let tree = ScopeResolver::new(&gcp).resolve(&spec, &mode_map).await?;
        for w in &tree.warnings {
            let line = format!("warning [{}]: {}", w.scope, w.message);
            if !args.json {
                eprintln!("{}", line.yellow());
            }
            warnings.push(line);
        }
        ctx = ctx.with_scope(label, tree);
    }

    let sys_prompt = kctl_ai::build_system_prompt(&ctx);
    let messages = vec![
        kctl_ai::Message::system(sys_prompt),
        kctl_ai::Message::user(prompt),
    ];
    let tools = kctl_ai::gcp_tools();
    let exec = kctl_ai::GcpTools::with_context(gcp, ctx.clone());
    let opts = kctl_ai::AgentOptions {
        max_turns: ai_cfg.max_turns.max(1),
        context_window: ai_cfg.context_window,
        mask_keep_turns: ai_cfg.mask_keep_turns,
        compaction: ai_cfg.compaction,
        ..Default::default()
    };

    let json_mode = args.json;
    let mut streamed_turn = false;
    let report = kctl_ai::run_agent(&ai, messages, &tools, &exec, opts, |progress| {
        if json_mode {
            return;
        }
        match progress {
            kctl_ai::AgentProgress::AssistantDelta(delta) => {
                streamed_turn = true;
                print!("{delta}");
                let _ = std::io::stdout().flush();
            }
            kctl_ai::AgentProgress::Assistant(text) => {
                if streamed_turn {
                    println!();
                    streamed_turn = false;
                } else if !text.is_empty() {
                    println!("{text}");
                }
            }
            kctl_ai::AgentProgress::ToolCall { name, arguments } => {
                eprintln!("  {} {}({})", "->".yellow(), name.bold(), arguments);
            }
            kctl_ai::AgentProgress::ToolResult { name, blocked, .. } => {
                if blocked {
                    eprintln!("  {} {name} (dry-run proposal staged)", "dry".yellow());
                } else {
                    eprintln!("  {} {name}", "ok ".green());
                }
            }
            kctl_ai::AgentProgress::ContextManaged { masked, compacted } => {
                eprintln!(
                    "  {} context managed ({masked} older output(s) masked, compacted={compacted})",
                    "ctx".cyan()
                );
            }
        }
    })
    .await?;

    let proposals = exec.take_proposals();

    if args.json {
        let proposal_json: Vec<serde_json::Value> = proposals
            .iter()
            .map(|p| {
                serde_json::json!({
                    "tool": p.tool,
                    "summary": p.summary,
                    "plan": p.plan,
                })
            })
            .collect();
        let out = serde_json::json!({
            "scope": ctx.scope_label,
            "model": ai.model(),
            "backend": ai.backend().as_str(),
            "turns": report.turns,
            "usage": report.usage,
            "final_text": report.final_text,
            "actions": report.actions,
            "proposals": proposal_json,
            "warnings": warnings,
        });
        println!("{}", serde_json::to_string_pretty(&out)?);
        return Ok(());
    }

    if !proposals.is_empty() {
        eprintln!();
        eprintln!(
            "{} {} dry-run proposal(s) staged (no live writes performed):",
            "Dry-run:".yellow().bold(),
            proposals.len()
        );
        for p in &proposals {
            eprintln!("  • {} ({} resource(s))", p.summary, p.plan.len());
        }
    }

    Ok(())
}
