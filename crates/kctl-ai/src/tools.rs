//! GCP tool registry + executor for the agent.
//!
//! Read tools call the same kctl-gcp / kctl-resources functions the TUI uses.
//! Mutating tools are dry-run only in this increment: they return a plan preview
//! and are marked blocked (never execute). A future --apply path will gate real
//! writes behind confirmation. All tool output is redacted before it returns to
//! the model, and every GCP call flows through the audited GcpClient.

use std::sync::Arc;

use kctl_gcp::{GcpClient, RequestOpts};
use kctl_resources::adapter::ResourceAdapter;
use kctl_resources::cloudrun::{CloudRunAdapter, RunEndpoints, RunMutation, parse_run_service};
use kctl_resources::investigate::{InvestigateBases, investigate};
use kctl_resources::observability::{Range, default_bases, target_from_run};
use serde_json::{Value, json};

use crate::agent::{ToolExecutor, ToolOutcome};
use crate::types::{ToolCall, ToolDef};

/// Executor bound to an audited GCP client.
pub struct GcpTools {
    client: Arc<GcpClient>,
}

impl GcpTools {
    /// Bind to a shared client.
    pub fn new(client: Arc<GcpClient>) -> Self {
        Self { client }
    }

    async fn fetch_run_service(
        &self,
        project: &str,
        location: &str,
        service: &str,
    ) -> Result<Value, String> {
        let url = format!(
            "{}/projects/{}/locations/{}/services/{}",
            RunEndpoints::default().run,
            project,
            location,
            service
        );
        let opts = RequestOpts {
            params: vec![],
            body: None,
            quota: false,
            timeout: None,
        };
        self.client
            .request(reqwest::Method::GET, &url, opts)
            .await
            .map_err(|e| e.to_string())
    }

    async fn list_alerts(&self, args: &Value) -> Result<Value, String> {
        let project = req_str(args, "project")?;
        let (mon, _) = default_bases();
        let alerts =
            kctl_gcp::monitoring::list_alerts(&self.client, &mon, &project, Some("OPEN"), 50)
                .await
                .map_err(|e| e.to_string())?;
        Ok(json!({ "alerts": alerts }))
    }

    async fn list_traces(&self, args: &Value) -> Result<Value, String> {
        let project = req_str(args, "project")?;
        let hours = opt_i64(args, "hours").unwrap_or(1);
        let min_ms = opt_i64(args, "min_latency_ms");
        let bases = InvestigateBases::default();
        let now = jiff::Timestamp::now();
        let start =
            jiff::Timestamp::from_second(now.as_second() - range_from_hours(hours).seconds())
                .map_err(|e| e.to_string())?;
        let filter = min_ms
            .map(|ms| format!("latency:{ms}ms"))
            .unwrap_or_default();
        let traces = kctl_gcp::trace::list_traces(
            &self.client,
            &bases.trace,
            &project,
            &filter,
            &start.to_string(),
            &now.to_string(),
            20,
        )
        .await
        .map_err(|e| e.to_string())?;
        Ok(json!({ "traces": traces }))
    }

    async fn investigate_service(&self, args: &Value) -> Result<Value, String> {
        let project = req_str(args, "project")?;
        let location = req_str(args, "location")?;
        let service = req_str(args, "service")?;
        let hours = opt_i64(args, "hours").unwrap_or(1);
        let raw = self
            .fetch_run_service(&project, &location, &service)
            .await?;
        let resource = parse_run_service(&project, &raw);
        let target = target_from_run(&resource);
        let bases = InvestigateBases::default();
        let now = jiff::Timestamp::now();
        let inv = investigate(
            &self.client,
            &bases,
            &target,
            range_from_hours(hours),
            now,
            Some(&service),
            None,
        )
        .await
        .map_err(|e| e.to_string())?;
        Ok(json!({ "investigation": inv }))
    }

    async fn scale_service(&self, args: &Value) -> Result<Value, String> {
        let project = req_str(args, "project")?;
        let location = req_str(args, "location")?;
        let service = req_str(args, "service")?;
        let min = opt_i64(args, "min");
        let max = opt_i64(args, "max");
        if min.is_none() && max.is_none() {
            return Err("provide min and/or max".into());
        }
        let raw = self
            .fetch_run_service(&project, &location, &service)
            .await?;
        let resource = parse_run_service(&project, &raw);
        let mutation = RunMutation::Scale { min, max };
        let plan = CloudRunAdapter::new()
            .plan_mutation(&[resource], &mutation)
            .map_err(|e| e.to_string())?;
        Ok(json!({
            "dry_run": true,
            "note": "preview only; not executed (requires --apply)",
            "plan": plan,
        }))
    }
}

impl ToolExecutor for GcpTools {
    async fn execute(&mut self, call: &ToolCall) -> ToolOutcome {
        let args = &call.arguments;
        let res = match call.name.as_str() {
            "list_alerts" => self.list_alerts(args).await,
            "list_traces" => self.list_traces(args).await,
            "investigate_service" => self.investigate_service(args).await,
            "scale_service" => self.scale_service(args).await,
            other => Err(format!("unknown tool: {other}")),
        };
        match res {
            Ok(mut v) => {
                kctl_core::redact::redact_value(&mut v);
                let out = v.to_string();
                if call.name == "scale_service" {
                    ToolOutcome::blocked(out)
                } else {
                    ToolOutcome::ok(out)
                }
            }
            Err(e) => ToolOutcome::ok(json!({ "error": e }).to_string()),
        }
    }
}

fn req_str(args: &Value, key: &str) -> Result<String, String> {
    args[key]
        .as_str()
        .map(str::to_string)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| format!("missing required argument: {key}"))
}

fn opt_i64(args: &Value, key: &str) -> Option<i64> {
    args[key].as_i64()
}

fn range_from_hours(hours: i64) -> Range {
    match hours {
        h if h <= 1 => Range::H1,
        h if h <= 6 => Range::H6,
        h if h <= 24 => Range::D1,
        h if h <= 168 => Range::D7,
        _ => Range::D30,
    }
}

/// The agent tool registry (read tools + dry-run mutating tool).
pub fn gcp_tools() -> Vec<ToolDef> {
    let obj = |props: Value, required: Value| {
        json!({
            "type": "object", "properties": props, "required": required,
        })
    };
    let s = json!({"type": "string"});
    let i = json!({"type": "integer"});
    vec![
        ToolDef {
            name: "list_alerts".into(),
            description: "List open Cloud Monitoring alert policies for a project.".into(),
            parameters: obj(json!({"project": s.clone()}), json!(["project"])),
            mutating: false,
        },
        ToolDef {
            name: "list_traces".into(),
            description: "List recent Cloud Traces for a project, optionally only slow ones."
                .into(),
            parameters: obj(
                json!({"project": s.clone(), "min_latency_ms": i.clone(), "hours": i.clone()}),
                json!(["project"]),
            ),
            mutating: false,
        },
        ToolDef {
            name: "investigate_service".into(),
            description: "Investigate a Cloud Run service: alerts, error groups, and slow traces."
                .into(),
            parameters: obj(
                json!({"project": s.clone(), "location": s.clone(), "service": s.clone(), "hours": i.clone()}),
                json!(["project", "location", "service"]),
            ),
            mutating: false,
        },
        ToolDef {
            name: "scale_service".into(),
            description: "Preview scaling a Cloud Run service (dry-run only; never executes)."
                .into(),
            parameters: obj(
                json!({"project": s.clone(), "location": s.clone(), "service": s.clone(), "min": i.clone(), "max": i.clone()}),
                json!(["project", "location", "service"]),
            ),
            mutating: true,
        },
    ]
}
