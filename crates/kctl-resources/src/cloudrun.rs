//! Cloud Run engine: Services & Jobs across org/folder/project scopes.
//!
//! Two-stage multi-scope discovery (CAI pre-filter -> live v2 hydration),
//! etag-safe fetch-modify-patch mutations with v2 LRO polling, and fleet-wide
//! NAT port capacity auditing. Behavior-parity reference: Python kctl
//! commands/audit.py (NAT math) + docs/plan/03 section 3 (Run actions).

use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;

use futures::future::join_all;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::{Semaphore, mpsc};

use kctl_core::scope::ScopeTree;
use kctl_gcp::cai::cai_base;
use kctl_gcp::lro::{OperationEvent, PollOptions, poll_aip_operation, run_api_base};
use kctl_gcp::{GcpApiError, GcpClient, RequestOpts};

use crate::adapter::{DiscoveryBatch, DiscoveryEvent, ResourceAdapter, ResourceSummary};
use crate::cai::{CaiAdapter, CaiFilter};
use crate::plan::{
    ApplyOptions, BatchMutationReport, ChangeDisposition, FieldDiff, PlannedChange, ResourceId,
    TimingStats,
};

// ---- resource model -------------------------------------------------------------------

/// Cloud Run resource family.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RunKind {
    Service,
    Job,
}

impl RunKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::Service => "Service",
            Self::Job => "Job",
        }
    }
    /// Collection segment in the v2 REST path.
    pub fn collection(self) -> &'static str {
        match self {
            Self::Service => "services",
            Self::Job => "jobs",
        }
    }
}

/// Normalized Cloud Run Service/Job summary (live v2 state).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunResource {
    pub project: String,
    pub location: String,
    pub name: String,
    pub full_name: String,
    pub kind: RunKind,
    pub uri: Option<String>,
    pub min_instances: Option<i64>,
    pub max_instances: Option<i64>,
    pub cpu: Option<String>,
    pub memory: Option<String>,
    pub concurrency: Option<i64>,
    pub ingress: Option<String>,
    pub vpc_egress: Option<String>,
    pub vpc_connector: Option<String>,
    pub vpc_subnet: Option<String>,
    pub latest_ready_revision: Option<String>,
    pub reconciling: bool,
    pub terminal_condition: Option<String>,
    pub labels: BTreeMap<String, String>,
    pub etag: Option<String>,
    pub raw: Value,
}

impl ResourceSummary for RunResource {
    fn resource_id(&self) -> ResourceId {
        ResourceId {
            service: "run".into(),
            project: self.project.clone(),
            location: self.location.clone(),
            name: self.name.clone(),
            full_name: self.full_name.clone(),
        }
    }
}

impl RunResource {
    pub fn op_key(&self) -> String {
        format!("{}/{}/{}", self.project, self.location, self.name)
    }
    pub fn min_display(&self) -> String {
        match self.kind {
            RunKind::Job => "1 (job)".into(),
            RunKind::Service => self
                .min_instances
                .map(|v| v.to_string())
                .unwrap_or_else(|| "-".into()),
        }
    }
    pub fn max_display(&self) -> String {
        self.max_instances
            .map(|v| v.to_string())
            .unwrap_or_else(|| "-".into())
    }
    pub fn status_display(&self) -> String {
        if self.reconciling {
            "RECONCILING".into()
        } else {
            self.terminal_condition
                .clone()
                .unwrap_or_else(|| "READY".into())
        }
    }
    pub fn haystack(&self) -> String {
        format!(
            "{} {} {} {} {} {} {}",
            self.name,
            self.full_name,
            self.project,
            self.location,
            self.uri.clone().unwrap_or_default(),
            self.ingress.clone().unwrap_or_default(),
            self.labels
                .iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect::<Vec<_>>()
                .join(" ")
        )
        .to_lowercase()
    }
}

/// Client-side discovery filters (all optional, combined with AND).
#[derive(Debug, Clone, Default)]
pub struct RunFilter {
    pub kind: Option<RunKind>,
    pub names: Vec<String>,
    pub location: Option<String>,
    pub text: Option<String>,
    /// Keep only resources whose min instances exceed N (scale-down audits).
    pub only_min_gt: Option<i64>,
    pub limit: Option<usize>,
}

/// Supported Cloud Run mutations (docs/plan/03 section 3).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "kebab-case")]
pub enum RunMutation {
    Scale {
        min: Option<i64>,
        max: Option<i64>,
    },
    SetIngress {
        ingress: String,
    },
    SetEgress {
        egress: String,
    },
    SetLabels {
        set: BTreeMap<String, String>,
        remove: Vec<String>,
    },
}

// ---- parsing --------------------------------------------------------------------------

fn str_field(v: &Value, key: &str) -> Option<String> {
    v.get(key)
        .and_then(Value::as_str)
        .map(str::to_string)
        .filter(|s| !s.is_empty())
}

fn int_field(v: &Value, key: &str) -> Option<i64> {
    match v.get(key) {
        Some(Value::Number(n)) => n.as_i64(),
        Some(Value::String(s)) => s.trim().parse().ok(),
        _ => None,
    }
}

fn labels_map(v: &Value) -> BTreeMap<String, String> {
    v.get("labels")
        .and_then(Value::as_object)
        .map(|m| {
            m.iter()
                .filter_map(|(k, val)| val.as_str().map(|s| (k.clone(), s.to_string())))
                .collect()
        })
        .unwrap_or_default()
}

/// Split projects/{p}/locations/{l}/{collection}/{name} into parts.
fn split_run_name(full: &str) -> (String, String, String) {
    let rest = full.strip_prefix("projects/").unwrap_or(full);
    let mut it = rest.split('/');
    let project = it.next().unwrap_or("").to_string();
    let _ = it.next(); // "locations"
    let location = it.next().unwrap_or("").to_string();
    let _ = it.next(); // collection
    let name = it.next().unwrap_or("").to_string();
    (project, location, name)
}

fn parse_common(project: &str, raw: &Value, kind: RunKind) -> RunResource {
    let full = str_field(raw, "name").unwrap_or_default();
    let (p, location, name) = split_run_name(&full);
    let project = if p.is_empty() { project.to_string() } else { p };
    let terminal_condition = raw.get("terminalCondition").map(|c| {
        format!(
            "{}={}",
            c.get("type").and_then(Value::as_str).unwrap_or("Ready"),
            c.get("state").and_then(Value::as_str).unwrap_or("UNKNOWN")
        )
    });
    RunResource {
        project,
        location,
        name,
        full_name: full,
        kind,
        uri: str_field(raw, "uri"),
        min_instances: None,
        max_instances: None,
        cpu: None,
        memory: None,
        concurrency: None,
        ingress: None,
        vpc_egress: None,
        vpc_connector: None,
        vpc_subnet: None,
        latest_ready_revision: str_field(raw, "latestReadyRevision"),
        reconciling: raw
            .get("reconciling")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        terminal_condition,
        labels: labels_map(raw),
        etag: str_field(raw, "etag"),
        raw: raw.clone(),
    }
}

/// Normalize a live v2 Service JSON into a RunResource.
pub fn parse_run_service(project: &str, raw: &Value) -> RunResource {
    let mut r = parse_common(project, raw, RunKind::Service);
    let template = raw.get("template").cloned().unwrap_or(Value::Null);
    let scaling = template.get("scaling").cloned().unwrap_or(Value::Null);
    r.min_instances = int_field(&scaling, "minInstanceCount");
    r.max_instances = int_field(&scaling, "maxInstanceCount");
    r.concurrency = int_field(&template, "maxInstanceRequestConcurrency");
    r.ingress = str_field(raw, "ingress");
    if let Some(container) = template
        .get("containers")
        .and_then(Value::as_array)
        .and_then(|a| a.first())
    {
        let limits = container
            .get("resources")
            .and_then(|res| res.get("limits"))
            .cloned()
            .unwrap_or(Value::Null);
        r.cpu = str_field(&limits, "cpu");
        r.memory = str_field(&limits, "memory");
    }
    if let Some(vpc) = template.get("vpcAccess") {
        r.vpc_egress = str_field(vpc, "egress");
        r.vpc_connector = str_field(vpc, "connector");
        r.vpc_subnet = vpc
            .get("networkInterfaces")
            .and_then(Value::as_array)
            .and_then(|a| a.first())
            .and_then(|ni| str_field(ni, "subnetwork"));
    }
    r
}

/// Normalize a live v2 Job JSON into a RunResource (no scaling/ingress).
pub fn parse_run_job(project: &str, raw: &Value) -> RunResource {
    parse_common(project, raw, RunKind::Job)
}

/// Min instances for NAT auditing — exact parity with Python kctl audit.py:
/// Jobs count as baseline 1; Services read the Knative minScale annotation
/// first, then fall back to v2 template.scaling.minInstanceCount; default 0.
pub fn cai_min_instances(asset: &Value) -> i64 {
    let asset_type = asset.get("assetType").and_then(Value::as_str).unwrap_or("");
    if asset_type.rsplit('/').next() == Some("Job") {
        return 1;
    }
    let resource = asset
        .get("versionedResources")
        .and_then(Value::as_array)
        .and_then(|a| a.first())
        .and_then(|v| v.get("resource"))
        .cloned()
        .unwrap_or(Value::Null);
    let ann = resource
        .get("spec")
        .and_then(|s| s.get("template"))
        .and_then(|t| t.get("metadata"))
        .and_then(|m| m.get("annotations"))
        .and_then(|a| a.get("autoscaling.knative.dev/minScale"))
        .cloned();
    let raw = ann.or_else(|| {
        resource
            .get("template")
            .and_then(|t| t.get("scaling"))
            .and_then(|s| s.get("minInstanceCount"))
            .cloned()
    });
    match raw {
        Some(Value::Number(n)) => n.as_i64().unwrap_or(0),
        Some(Value::String(s)) => s.trim().parse().unwrap_or(0),
        _ => 0,
    }
}

/// Canonical ingress enum from CLI shorthand or full enum name.
pub fn parse_ingress(raw: &str) -> Result<String, String> {
    match raw.trim().to_uppercase().replace('-', "_").as_str() {
        "ALL" | "INGRESS_TRAFFIC_ALL" => Ok("INGRESS_TRAFFIC_ALL".into()),
        "INTERNAL" | "INTERNAL_ONLY" | "INGRESS_TRAFFIC_INTERNAL_ONLY" => {
            Ok("INGRESS_TRAFFIC_INTERNAL_ONLY".into())
        }
        "INTERNAL_LB" | "INTERNAL_LOAD_BALANCER" | "INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER" => {
            Ok("INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER".into())
        }
        other => Err(format!(
            "invalid ingress {other:?} (all | internal | internal-lb)"
        )),
    }
}

/// Canonical VPC egress enum from CLI shorthand or full enum name.
pub fn parse_egress(raw: &str) -> Result<String, String> {
    match raw.trim().to_uppercase().replace('-', "_").as_str() {
        "ALL" | "ALL_TRAFFIC" => Ok("ALL_TRAFFIC".into()),
        "PRIVATE" | "PRIVATE_RANGES_ONLY" => Ok("PRIVATE_RANGES_ONLY".into()),
        other => Err(format!("invalid egress {other:?} (all | private)")),
    }
}

/// Parse k=v,k2=v2 label assignments.
pub fn parse_labels(raw: &str) -> Result<BTreeMap<String, String>, String> {
    let mut out = BTreeMap::new();
    for part in raw.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        let (k, v) = part
            .split_once('=')
            .ok_or_else(|| format!("invalid label {part:?}: expected key=value"))?;
        let k = k.trim();
        if k.is_empty() {
            return Err(format!("invalid label {part:?}: empty key"));
        }
        out.insert(k.to_string(), v.trim().to_string());
    }
    Ok(out)
}

/// Reject mutations the API cannot express.
pub fn validate_mutation(m: &RunMutation) -> Result<(), String> {
    match m {
        RunMutation::Scale { min, max } => {
            if min.is_none() && max.is_none() {
                return Err("provide --min and/or --max".into());
            }
            if min.is_some_and(|v| v < 0) || max.is_some_and(|v| v < 0) {
                return Err("instance counts must be >= 0".into());
            }
            if let (Some(lo), Some(hi)) = (min, max) {
                if lo > hi {
                    return Err(format!("min ({lo}) cannot exceed max ({hi})"));
                }
            }
            Ok(())
        }
        RunMutation::SetIngress { ingress } => parse_ingress(ingress).map(|_| ()),
        RunMutation::SetEgress { egress } => parse_egress(egress).map(|_| ()),
        RunMutation::SetLabels { set, remove } => {
            if set.is_empty() && remove.is_empty() {
                return Err("nothing to set or remove (use --labels k=v and/or --remove k)".into());
            }
            Ok(())
        }
    }
}

// ---- endpoints ------------------------------------------------------------------------

/// API bases (env-overridable; injectable for tests).
#[derive(Debug, Clone)]
pub struct RunEndpoints {
    pub run: String,
    pub cai: String,
}

impl Default for RunEndpoints {
    fn default() -> Self {
        Self {
            run: run_api_base(),
            cai: cai_base(),
        }
    }
}

impl RunEndpoints {
    fn resource_url(&self, r: &RunResource) -> String {
        format!(
            "{}/projects/{}/locations/{}/{}",
            self.run,
            r.project,
            r.location,
            r.kind.collection()
        ) + &format!("/{}", r.name)
    }
}

// ---- discovery (two-stage multi-scope) --------------------------------------------------

fn matches_name_filter(r: &RunResource, filters: &HashSet<String>) -> bool {
    if filters.is_empty() {
        return true;
    }
    [
        r.name.clone(),
        format!("{}/{}", r.project, r.name),
        format!("{}/{}/{}", r.project, r.location, r.name),
        r.full_name.clone(),
    ]
    .iter()
    .any(|c| filters.contains(c))
}

async fn list_project_resources(
    client: &GcpClient,
    ep: &RunEndpoints,
    project: &str,
) -> (Vec<RunResource>, Vec<String>) {
    let mut items = Vec::new();
    let mut warnings = Vec::new();
    for (kind, key) in [(RunKind::Service, "services"), (RunKind::Job, "jobs")] {
        let url = format!(
            "{}/projects/{}/locations/-/{}",
            ep.run,
            project,
            kind.collection()
        );
        match client.list_all(&url, key, vec![], 500, false).await {
            Ok(raws) => {
                for raw in &raws {
                    items.push(match kind {
                        RunKind::Service => parse_run_service(project, raw),
                        RunKind::Job => parse_run_job(project, raw),
                    });
                }
            }
            Err(e) if e.is_api_disabled() => {}
            Err(e) => warnings.push(format!(
                "{project} (run {}): {}",
                kind.collection(),
                e.message
            )),
        }
    }
    (items, warnings)
}

async fn emit(events: Option<&mpsc::Sender<DiscoveryEvent>>, ev: DiscoveryEvent) {
    if let Some(tx) = events {
        let _ = tx.send(ev).await;
    }
}

/// Two-stage discovery: CAI pre-filter pinpoints projects hosting Cloud Run
/// Services/Jobs, then live v2 wildcard lists hydrate real-time state for those
/// projects only. Full CAI failure falls back to CRM-resolved project fan-out.
pub async fn discover(
    client: &GcpClient,
    ep: &RunEndpoints,
    scope: &ScopeTree,
    filter: &RunFilter,
    events: Option<&mpsc::Sender<DiscoveryEvent>>,
) -> Result<DiscoveryBatch<RunResource>, GcpApiError> {
    let asset_types = vec![
        "run.googleapis.com/Service".to_string(),
        "run.googleapis.com/Job".to_string(),
    ];
    let (projects, mut items, warnings) = crate::adapter::two_stage_discover(
        client,
        &ep.cai,
        scope,
        asset_types,
        events,
        |p| async move { list_project_resources(client, ep, &p).await },
    )
    .await;

    let name_filters: HashSet<String> = filter
        .names
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    let location = filter
        .location
        .as_ref()
        .map(|r| r.trim().to_lowercase())
        .filter(|r| !r.is_empty());
    let text = filter
        .text
        .as_ref()
        .map(|t| t.trim().to_lowercase())
        .filter(|t| !t.is_empty());
    items.retain(|r| {
        filter.kind.map(|k| r.kind == k).unwrap_or(true)
            && matches_name_filter(r, &name_filters)
            && location
                .as_ref()
                .map(|loc| r.location.to_lowercase() == *loc)
                .unwrap_or(true)
            && text
                .as_ref()
                .map(|t| r.haystack().contains(t))
                .unwrap_or(true)
            && filter
                .only_min_gt
                .map(|n| r.min_instances.unwrap_or(0) > n)
                .unwrap_or(true)
    });
    items.sort_by(|a, b| {
        (&a.project, &a.location, a.kind.label(), &a.name).cmp(&(
            &b.project,
            &b.location,
            b.kind.label(),
            &b.name,
        ))
    });
    if let Some(limit) = filter.limit {
        items.truncate(limit);
    }
    emit(events, DiscoveryEvent::Done { total: items.len() }).await;
    Ok(DiscoveryBatch {
        items,
        projects,
        warnings,
    })
}

// ---- mutation planning (dry-run) ---------------------------------------------------------

fn not_applicable(r: &RunResource, action: &str, reason: &str) -> PlannedChange {
    PlannedChange {
        resource_id: r.resource_id(),
        action: action.into(),
        disposition: ChangeDisposition::NotApplicable {
            reason: reason.into(),
        },
        fields: vec![],
    }
}

/// Merged label set for a SetLabels mutation (removals become null in the PATCH).
pub fn merged_labels(
    r: &RunResource,
    set: &BTreeMap<String, String>,
    remove: &[String],
) -> BTreeMap<String, Option<String>> {
    let mut out: BTreeMap<String, Option<String>> = r
        .labels
        .iter()
        .map(|(k, v)| (k.clone(), Some(v.clone())))
        .collect();
    for (k, v) in set {
        out.insert(k.clone(), Some(v.clone()));
    }
    for k in remove {
        if r.labels.contains_key(k) || set.contains_key(k) {
            out.insert(k.clone(), None);
        }
    }
    out
}

/// Pure dry-run planning: field-level diffs, no network.
pub fn plan(targets: &[RunResource], m: &RunMutation) -> Result<Vec<PlannedChange>, GcpApiError> {
    validate_mutation(m).map_err(GcpApiError::transport)?;
    let mut out = Vec::new();
    for r in targets {
        let (action, fields): (&str, Vec<FieldDiff>) = match m {
            RunMutation::Scale { min, max } => {
                if r.kind == RunKind::Job {
                    out.push(not_applicable(r, "scale", "scaling is Service-only"));
                    continue;
                }
                let mut fields = Vec::new();
                if let Some(lo) = min {
                    if r.min_instances != Some(*lo) {
                        fields.push(FieldDiff {
                            field: "min_instances".into(),
                            before: r
                                .min_instances
                                .map(|v| v.to_string())
                                .unwrap_or_else(|| "-".into()),
                            after: lo.to_string(),
                        });
                    }
                }
                if let Some(hi) = max {
                    if r.max_instances != Some(*hi) {
                        fields.push(FieldDiff {
                            field: "max_instances".into(),
                            before: r
                                .max_instances
                                .map(|v| v.to_string())
                                .unwrap_or_else(|| "-".into()),
                            after: hi.to_string(),
                        });
                    }
                }
                ("scale", fields)
            }
            RunMutation::SetIngress { ingress } => {
                if r.kind == RunKind::Job {
                    out.push(not_applicable(r, "set-ingress", "ingress is Service-only"));
                    continue;
                }
                let canonical = parse_ingress(ingress).map_err(GcpApiError::transport)?;
                let fields = if r.ingress.as_deref() == Some(canonical.as_str()) {
                    vec![]
                } else {
                    vec![FieldDiff {
                        field: "ingress".into(),
                        before: r.ingress.clone().unwrap_or_else(|| "-".into()),
                        after: canonical,
                    }]
                };
                ("set-ingress", fields)
            }
            RunMutation::SetEgress { egress } => {
                if r.kind == RunKind::Job {
                    out.push(not_applicable(
                        r,
                        "set-egress",
                        "vpc egress is Service-only",
                    ));
                    continue;
                }
                let canonical = parse_egress(egress).map_err(GcpApiError::transport)?;
                let fields = if r.vpc_egress.as_deref() == Some(canonical.as_str()) {
                    vec![]
                } else {
                    vec![FieldDiff {
                        field: "vpc_egress".into(),
                        before: r.vpc_egress.clone().unwrap_or_else(|| "-".into()),
                        after: canonical,
                    }]
                };
                ("set-egress", fields)
            }
            RunMutation::SetLabels { set, remove } => {
                let merged = merged_labels(r, set, remove);
                let mut fields = Vec::new();
                for (k, v) in &merged {
                    let before = r.labels.get(k).cloned();
                    match (before, v) {
                        (Some(b), Some(a)) if &b == a => {}
                        (Some(b), None) => fields.push(FieldDiff {
                            field: format!("labels.{k}"),
                            before: b,
                            after: "(removed)".into(),
                        }),
                        (before, Some(a)) => fields.push(FieldDiff {
                            field: format!("labels.{k}"),
                            before: before.unwrap_or_else(|| "-".into()),
                            after: a.clone(),
                        }),
                        (None, None) => {}
                    }
                }
                ("set-labels", fields)
            }
        };
        let disposition = if fields.is_empty() {
            ChangeDisposition::Unchanged
        } else {
            ChangeDisposition::WillChange
        };
        out.push(PlannedChange {
            resource_id: r.resource_id(),
            action: action.into(),
            disposition,
            fields,
        });
    }
    Ok(out)
}

/// Exact REST request for one mutation (method, url, query params, body).
pub fn mutation_request(
    ep: &RunEndpoints,
    r: &RunResource,
    m: &RunMutation,
) -> (reqwest::Method, String, Vec<(String, String)>, Value) {
    let url = ep.resource_url(r);
    let etag = r.etag.clone();
    let with_etag = |mut body: Value| -> Value {
        if let Some(e) = &etag {
            body["etag"] = json!(e);
        }
        body
    };
    match m {
        RunMutation::Scale { min, max } => {
            let mut masks = Vec::new();
            let mut scaling = serde_json::Map::new();
            if let Some(lo) = min {
                masks.push("template.scaling.minInstanceCount");
                scaling.insert("minInstanceCount".into(), json!(lo));
            }
            if let Some(hi) = max {
                masks.push("template.scaling.maxInstanceCount");
                scaling.insert("maxInstanceCount".into(), json!(hi));
            }
            let body = with_etag(json!({"template": {"scaling": Value::Object(scaling)}}));
            (
                reqwest::Method::PATCH,
                url,
                vec![("updateMask".into(), masks.join(","))],
                body,
            )
        }
        RunMutation::SetIngress { ingress } => {
            let canonical = parse_ingress(ingress).unwrap_or_else(|_| ingress.clone());
            (
                reqwest::Method::PATCH,
                url,
                vec![("updateMask".into(), "ingress".into())],
                with_etag(json!({"ingress": canonical})),
            )
        }
        RunMutation::SetEgress { egress } => {
            let canonical = parse_egress(egress).unwrap_or_else(|_| egress.clone());
            (
                reqwest::Method::PATCH,
                url,
                vec![("updateMask".into(), "template.vpcAccess.egress".into())],
                with_etag(json!({"template": {"vpcAccess": {"egress": canonical}}})),
            )
        }
        RunMutation::SetLabels { set, remove } => {
            let merged = merged_labels(r, set, remove);
            let labels: serde_json::Map<String, Value> = merged
                .into_iter()
                .map(|(k, v)| (k, v.map(Value::from).unwrap_or(Value::Null)))
                .collect();
            (
                reqwest::Method::PATCH,
                url,
                vec![("updateMask".into(), "labels".into())],
                with_etag(json!({"labels": Value::Object(labels)})),
            )
        }
    }
}

// ---- apply (etag-safe, LRO-tracked) --------------------------------------------------------

fn is_etag_conflict(e: &GcpApiError) -> bool {
    e.status == 409 || e.status == 412 || e.reason.as_deref() == Some("ABORTED")
}

async fn patch_once(
    client: &GcpClient,
    ep: &RunEndpoints,
    r: &RunResource,
    m: &RunMutation,
) -> Result<Value, GcpApiError> {
    let (method, url, params, body) = mutation_request(ep, r, m);
    client
        .request(
            method,
            &url,
            RequestOpts {
                params,
                body: Some(body),
                ..Default::default()
            },
        )
        .await
}

async fn refresh_resource(
    client: &GcpClient,
    ep: &RunEndpoints,
    r: &RunResource,
) -> Result<RunResource, GcpApiError> {
    let fresh = client
        .request(
            reqwest::Method::GET,
            &ep.resource_url(r),
            RequestOpts::default(),
        )
        .await?;
    Ok(match r.kind {
        RunKind::Service => parse_run_service(&r.project, &fresh),
        RunKind::Job => parse_run_job(&r.project, &fresh),
    })
}

/// Concurrent etag-safe apply with Cloud Run v2 LRO polling + timing/counts.
pub async fn apply(
    client: &GcpClient,
    ep: &RunEndpoints,
    targets: &[RunResource],
    mutation: &RunMutation,
    opts: ApplyOptions,
    ops_tx: mpsc::Sender<OperationEvent>,
) -> Result<BatchMutationReport, GcpApiError> {
    validate_mutation(mutation).map_err(GcpApiError::transport)?;
    let sem = Arc::new(Semaphore::new(opts.concurrency.max(1)));
    let overall = tokio::time::Instant::now();
    let poll = PollOptions {
        interval: opts.poll_interval,
        timeout: opts.timeout,
    };

    let futs = targets.iter().map(|t| {
        let sem = sem.clone();
        let ops = ops_tx.clone();
        let t = t.clone();
        let m = mutation.clone();
        async move {
            let op_key = t.op_key();
            let mut result = json!({
                "service": "run", "project": t.project,
                "location": t.location, "name": t.name, "kind": t.kind.label(),
            });
            // Network-free dispositions from the dry-run plan.
            let planned = plan(std::slice::from_ref(&t), &m)
                .ok()
                .and_then(|mut p| p.pop());
            let skip: Option<&str> = match planned.as_ref().map(|p| &p.disposition) {
                Some(ChangeDisposition::Unchanged) => Some("UNCHANGED"),
                Some(ChangeDisposition::NotApplicable { .. }) => Some("NOT_APPLICABLE"),
                _ => None,
            };
            if let Some(status) = skip {
                result["status"] = json!(status);
                result["duration_seconds"] = json!(0.0);
                let _ = ops
                    .send(OperationEvent::Completed {
                        op_key,
                        outcome: status.into(),
                        elapsed_ms: 0,
                    })
                    .await;
                return result;
            }

            let _permit = sem.acquire().await.expect("semaphore closed");
            let started = tokio::time::Instant::now();
            let mut current = t.clone();
            let resp = match patch_once(client, ep, &current, &m).await {
                Err(e) if is_etag_conflict(&e) => {
                    // etag concurrency conflict: re-fetch and retry once with fresh etag.
                    match refresh_resource(client, ep, &current).await {
                        Ok(fresh) => {
                            current = fresh;
                            result["etag_retry"] = json!(true);
                            patch_once(client, ep, &current, &m).await
                        }
                        Err(e2) => Err(e2),
                    }
                }
                other => other,
            };
            match resp {
                Err(e) => {
                    let elapsed_ms = started.elapsed().as_millis() as u64;
                    let _ = ops
                        .send(OperationEvent::Failed {
                            op_key,
                            error: e.to_string(),
                            elapsed_ms,
                        })
                        .await;
                    result["status"] = json!("ERROR");
                    result["error"] = json!(e.to_string());
                }
                Ok(resp) => {
                    let op_name = resp
                        .get("name")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    result["operation"] = json!(op_name);
                    let mut status = "SUBMITTED".to_string();
                    if opts.wait && !op_name.is_empty() {
                        match poll_aip_operation(
                            client,
                            &ep.run,
                            &op_name,
                            &op_key,
                            poll,
                            Some(&ops),
                        )
                        .await
                        {
                            Err(e) => {
                                result["status"] = json!("ERROR");
                                result["error"] = json!(e.to_string());
                            }
                            Ok(_) => {
                                status = match &m {
                                    RunMutation::Scale { .. } => "SCALED",
                                    RunMutation::SetIngress { .. }
                                    | RunMutation::SetEgress { .. } => "UPDATED",
                                    RunMutation::SetLabels { .. } => "LABELED",
                                }
                                .to_string();
                            }
                        }
                    }
                    if result.get("status").is_none() {
                        result["status"] = json!(status);
                    }
                    match &m {
                        RunMutation::Scale { min, max } => {
                            result["previous_min"] = json!(t.min_instances);
                            result["previous_max"] = json!(t.max_instances);
                            if let Some(lo) = min {
                                result["target_min"] = json!(lo);
                            }
                            if let Some(hi) = max {
                                result["target_max"] = json!(hi);
                            }
                        }
                        RunMutation::SetIngress { ingress } => {
                            result["previous_ingress"] = json!(t.ingress);
                            result["target_ingress"] =
                                json!(parse_ingress(ingress).unwrap_or_else(|_| ingress.clone()));
                        }
                        RunMutation::SetEgress { egress } => {
                            result["previous_egress"] = json!(t.vpc_egress);
                            result["target_egress"] =
                                json!(parse_egress(egress).unwrap_or_else(|_| egress.clone()));
                        }
                        RunMutation::SetLabels { set, remove } => {
                            result["labels_set"] = json!(set);
                            result["labels_removed"] = json!(remove);
                        }
                    }
                }
            }
            result["duration_seconds"] = json!(started.elapsed().as_secs_f64());
            result
        }
    });
    let results = join_all(futs).await;

    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut durations: Vec<f64> = Vec::new();
    for r in &results {
        let status = r.get("status").and_then(Value::as_str).unwrap_or("ERROR");
        *counts.entry(status.to_lowercase()).or_insert(0) += 1;
        if matches!(status, "SCALED" | "UPDATED" | "LABELED") {
            if let Some(d) = r.get("duration_seconds").and_then(Value::as_f64) {
                durations.push(d);
            }
        }
    }
    counts.insert("total".into(), results.len());
    let timing = TimingStats {
        total_wall_seconds: overall.elapsed().as_secs_f64(),
        completed_count: durations.len(),
        min_seconds: durations.iter().cloned().reduce(f64::min),
        avg_seconds: if durations.is_empty() {
            None
        } else {
            Some(durations.iter().sum::<f64>() / durations.len() as f64)
        },
        max_seconds: durations.iter().cloned().reduce(f64::max),
    };
    Ok(BatchMutationReport {
        service: "run".into(),
        dry_run: false,
        counts,
        results,
        warnings: vec![],
        timing: Some(timing),
    })
}

// ---- NAT port capacity audit (Python audit.py parity) ---------------------------------------

pub const PORTS_PER_INSTANCE_AS_IS: i64 = 64;
pub const PORTS_PER_INSTANCE_TO_BE: i64 = 256;
pub const MAX_PORTS_PER_NAT_IP: i64 = 64512;

/// One audited Service/Job row.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NatItem {
    pub project: String,
    pub name: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub instances: i64,
}

/// One port-demand band (as-is 64/instance or to-be 256/instance).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NatBand {
    pub ports_per_instance: i64,
    pub total_ports: i64,
    pub nat_ip_capacity_pct: f64,
    pub remaining_instances_per_nat_ip: i64,
}

/// Fleet NAT capacity summary (exact math parity with Python kctl audit.py).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NatSummary {
    pub scope: String,
    pub services_and_jobs: usize,
    pub total_instances: i64,
    pub as_is: NatBand,
    pub to_be: NatBand,
    pub items: Vec<NatItem>,
}

/// Project-ID suffixes mapped to pro mode (profile-driven, zero org branding).
pub fn pro_suffixes(mode_map: &BTreeMap<String, String>) -> HashSet<String> {
    mode_map
        .iter()
        .filter(|(_, mode)| mode.as_str() == "pro")
        .map(|(suffix, _)| suffix.clone())
        .collect()
}

fn band(total: i64, ports_per: i64) -> NatBand {
    let total_ports = total * ports_per;
    // Python round(x, 2) is half-to-even; Rust fixed formatting matches.
    let pct: f64 = format!(
        "{:.2}",
        total_ports as f64 / MAX_PORTS_PER_NAT_IP as f64 * 100.0
    )
    .parse()
    .unwrap_or(0.0);
    NatBand {
        ports_per_instance: ports_per,
        total_ports,
        nat_ip_capacity_pct: pct,
        // Python // floors toward negative infinity (over-capacity goes negative).
        remaining_instances_per_nat_ip: (MAX_PORTS_PER_NAT_IP - total_ports).div_euclid(ports_per),
    }
}

/// Compute the summary from raw CAI assets (readMask=*), optionally pro-only.
pub fn nat_summary_from_assets(
    scope_label: &str,
    assets: &[Value],
    mode_map: &BTreeMap<String, String>,
    pro_only: bool,
) -> NatSummary {
    let suffixes = pro_suffixes(mode_map);
    let mut items: Vec<NatItem> = Vec::new();
    for asset in assets {
        let name = asset.get("name").and_then(Value::as_str).unwrap_or("");
        let project = name
            .split("projects/")
            .nth(1)
            .and_then(|rest| rest.split('/').next())
            .unwrap_or("unknown")
            .to_string();
        if pro_only && !suffixes.iter().any(|s| project.ends_with(&format!("-{s}"))) {
            continue;
        }
        let kind = asset
            .get("assetType")
            .and_then(Value::as_str)
            .unwrap_or("")
            .rsplit('/')
            .next()
            .unwrap_or("")
            .to_string();
        let display = asset
            .get("displayName")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| name.rsplit('/').next().unwrap_or("").to_string());
        items.push(NatItem {
            project,
            name: display,
            kind,
            instances: cai_min_instances(asset),
        });
    }
    items.sort_by(|a, b| (&a.project, &a.kind, &a.name).cmp(&(&b.project, &b.kind, &b.name)));
    let total: i64 = items.iter().map(|i| i.instances).sum();
    NatSummary {
        scope: scope_label.to_string(),
        services_and_jobs: items.len(),
        total_instances: total,
        as_is: band(total, PORTS_PER_INSTANCE_AS_IS),
        to_be: band(total, PORTS_PER_INSTANCE_TO_BE),
        items,
    }
}

/// NAT summary from live RunResources (TUI path: min from v2 scaling, Job=1).
pub fn nat_summary_from_run(
    scope_label: &str,
    resources: &[RunResource],
    mode_map: &BTreeMap<String, String>,
    pro_only: bool,
) -> NatSummary {
    let suffixes = pro_suffixes(mode_map);
    let mut items: Vec<NatItem> = Vec::new();
    for r in resources {
        if pro_only
            && !suffixes
                .iter()
                .any(|s| r.project.ends_with(&format!("-{s}")))
        {
            continue;
        }
        let instances = match r.kind {
            RunKind::Job => 1,
            RunKind::Service => r.min_instances.unwrap_or(0),
        };
        items.push(NatItem {
            project: r.project.clone(),
            name: r.name.clone(),
            kind: r.kind.label().to_string(),
            instances,
        });
    }
    items.sort_by(|a, b| (&a.project, &a.kind, &a.name).cmp(&(&b.project, &b.kind, &b.name)));
    let total: i64 = items.iter().map(|i| i.instances).sum();
    NatSummary {
        scope: scope_label.to_string(),
        services_and_jobs: items.len(),
        total_instances: total,
        as_is: band(total, PORTS_PER_INSTANCE_AS_IS),
        to_be: band(total, PORTS_PER_INSTANCE_TO_BE),
        items,
    }
}

/// Multi-scope NAT audit: CAI search across all scope roots (readMask=*),
/// cross-root dedup via CaiAdapter, then pro-filtered port math.
pub async fn nat_audit(
    client: &GcpClient,
    ep: &RunEndpoints,
    scope: &ScopeTree,
    mode_map: &BTreeMap<String, String>,
    pro_only: bool,
) -> Result<NatSummary, GcpApiError> {
    let cai = CaiAdapter {
        cai_base: Some(ep.cai.clone()),
    };
    let cf = CaiFilter {
        asset_types: vec![
            "run.googleapis.com/Service".into(),
            "run.googleapis.com/Job".into(),
        ],
        ..Default::default()
    };
    let batch = cai.discover(client, scope, &cf, None).await?;
    let assets: Vec<Value> = batch.items.iter().map(|a| a.raw.clone()).collect();
    Ok(nat_summary_from_assets(
        &scope_label(scope),
        &assets,
        mode_map,
        pro_only,
    ))
}

fn scope_label(scope: &ScopeTree) -> String {
    scope
        .cai_roots
        .iter()
        .map(|r| match r {
            kctl_core::scope::CaiScope::Organization(id) => format!("org/{id}"),
            kctl_core::scope::CaiScope::Folder(id) => format!("folder/{id}"),
            kctl_core::scope::CaiScope::Project(id) => format!("proj/{id}"),
        })
        .collect::<Vec<_>>()
        .join(",")
}

// ---- adapter ---------------------------------------------------------------------------------

/// Cloud Run adapter (Services & Jobs) implementing the shared ResourceAdapter contract.
#[derive(Debug, Clone, Default)]
pub struct CloudRunAdapter {
    /// Endpoint overrides (tests/emulators); None = standard env-based bases.
    pub endpoints: Option<RunEndpoints>,
}

impl CloudRunAdapter {
    pub fn new() -> Self {
        Self::default()
    }
    fn ep(&self) -> RunEndpoints {
        self.endpoints.clone().unwrap_or_default()
    }
}

impl ResourceAdapter for CloudRunAdapter {
    type Item = RunResource;
    type Filter = RunFilter;
    type Mutation = RunMutation;

    fn kind(&self) -> &'static str {
        "run"
    }
    fn aliases(&self) -> &[&'static str] {
        &["run", "cloudrun"]
    }
    fn cai_asset_types(&self) -> &[&'static str] {
        &["run.googleapis.com/Service", "run.googleapis.com/Job"]
    }

    async fn discover(
        &self,
        client: &GcpClient,
        scope: &ScopeTree,
        filter: &Self::Filter,
        events: Option<&mpsc::Sender<DiscoveryEvent>>,
    ) -> Result<DiscoveryBatch<Self::Item>, GcpApiError> {
        discover(client, &self.ep(), scope, filter, events).await
    }

    async fn inspect_raw(
        &self,
        client: &GcpClient,
        item: &Self::Item,
    ) -> Result<Value, GcpApiError> {
        client
            .request(
                reqwest::Method::GET,
                &self.ep().resource_url(item),
                RequestOpts::default(),
            )
            .await
    }

    fn plan_mutation(
        &self,
        targets: &[Self::Item],
        mutation: &Self::Mutation,
    ) -> Result<Vec<PlannedChange>, GcpApiError> {
        plan(targets, mutation)
    }

    async fn apply_mutation(
        &self,
        client: &GcpClient,
        targets: &[Self::Item],
        mutation: &Self::Mutation,
        opts: ApplyOptions,
        ops_tx: mpsc::Sender<OperationEvent>,
    ) -> Result<BatchMutationReport, GcpApiError> {
        apply(client, &self.ep(), targets, mutation, opts, ops_tx).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn service_raw(min: i64, max: i64) -> Value {
        json!({
            "name": "projects/app-pro/locations/asia-southeast1/services/api",
            "uri": "https://api-xyz.a.run.app",
            "ingress": "INGRESS_TRAFFIC_ALL",
            "etag": "etag-1",
            "reconciling": false,
            "terminalCondition": {"type": "Ready", "state": "True"},
            "latestReadyRevision": "api-00001",
            "labels": {"env": "pro", "team": "platform"},
            "template": {
                "scaling": {"minInstanceCount": min, "maxInstanceCount": max},
                "maxInstanceRequestConcurrency": 80,
                "containers": [{"resources": {"limits": {"cpu": "1", "memory": "512Mi"}}}],
                "vpcAccess": {"connector": "projects/app-pro/locations/asia-southeast1/connectors/c1", "egress": "PRIVATE_RANGES_ONLY"}
            }
        })
    }

    fn job_raw() -> Value {
        json!({
            "name": "projects/app-pro/locations/asia-southeast1/jobs/nightly",
            "etag": "job-etag",
            "labels": {"env": "pro"},
            "template": {"parallelism": 1, "taskCount": 1}
        })
    }

    #[test]
    fn parses_service_and_job() {
        let r = parse_run_service("app-pro", &service_raw(2, 10));
        assert_eq!(r.project, "app-pro");
        assert_eq!(r.location, "asia-southeast1");
        assert_eq!(r.name, "api");
        assert_eq!(r.kind, RunKind::Service);
        assert_eq!(r.min_instances, Some(2));
        assert_eq!(r.max_instances, Some(10));
        assert_eq!(r.concurrency, Some(80));
        assert_eq!(r.cpu.as_deref(), Some("1"));
        assert_eq!(r.memory.as_deref(), Some("512Mi"));
        assert_eq!(r.ingress.as_deref(), Some("INGRESS_TRAFFIC_ALL"));
        assert_eq!(r.vpc_egress.as_deref(), Some("PRIVATE_RANGES_ONLY"));
        assert!(r.vpc_connector.is_some());
        assert_eq!(r.etag.as_deref(), Some("etag-1"));
        assert_eq!(r.terminal_condition.as_deref(), Some("Ready=True"));
        assert_eq!(r.labels.get("env").map(String::as_str), Some("pro"));
        let j = parse_run_job("app-pro", &job_raw());
        assert_eq!(j.kind, RunKind::Job);
        assert_eq!(j.name, "nightly");
        assert!(j.min_instances.is_none());
        assert_eq!(j.min_display(), "1 (job)");
    }

    #[test]
    fn cai_min_instances_parity() {
        // Knative annotation wins (v1-style CAI payload).
        let ann = json!({
            "assetType": "run.googleapis.com/Service",
            "versionedResources": [{"resource": {"spec": {"template": {"metadata": {"annotations": {"autoscaling.knative.dev/minScale": "3"}}}}}}]
        });
        assert_eq!(cai_min_instances(&ann), 3);
        // v2 fallback when annotation absent.
        let v2 = json!({
            "assetType": "run.googleapis.com/Service",
            "versionedResources": [{"resource": {"template": {"scaling": {"minInstanceCount": 5}}}}]
        });
        assert_eq!(cai_min_instances(&v2), 5);
        // Annotation present but unparseable -> 0 (Python int() failure path).
        let bad = json!({
            "assetType": "run.googleapis.com/Service",
            "versionedResources": [{"resource": {"spec": {"template": {"metadata": {"annotations": {"autoscaling.knative.dev/minScale": "abc"}}}}}}]
        });
        assert_eq!(cai_min_instances(&bad), 0);
        // Jobs baseline 1 regardless of payload.
        assert_eq!(
            cai_min_instances(&json!({"assetType": "run.googleapis.com/Job"})),
            1
        );
        // Missing everything -> 0.
        assert_eq!(
            cai_min_instances(&json!({"assetType": "run.googleapis.com/Service"})),
            0
        );
    }

    #[test]
    fn ingress_egress_label_parsing() {
        assert_eq!(parse_ingress("all").unwrap(), "INGRESS_TRAFFIC_ALL");
        assert_eq!(
            parse_ingress("internal").unwrap(),
            "INGRESS_TRAFFIC_INTERNAL_ONLY"
        );
        assert_eq!(
            parse_ingress("internal-lb").unwrap(),
            "INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER"
        );
        assert_eq!(
            parse_ingress("INGRESS_TRAFFIC_ALL").unwrap(),
            "INGRESS_TRAFFIC_ALL"
        );
        assert!(parse_ingress("bogus").is_err());
        assert_eq!(parse_egress("all").unwrap(), "ALL_TRAFFIC");
        assert_eq!(parse_egress("private").unwrap(), "PRIVATE_RANGES_ONLY");
        assert!(parse_egress("bogus").is_err());
        let labels = parse_labels("env=pro, team=platform ").unwrap();
        assert_eq!(labels.get("env").map(String::as_str), Some("pro"));
        assert_eq!(labels.get("team").map(String::as_str), Some("platform"));
        assert!(parse_labels("noequals").is_err());
        assert!(parse_labels("=v").is_err());
    }

    #[test]
    fn mutation_validation() {
        assert!(
            validate_mutation(&RunMutation::Scale {
                min: None,
                max: None
            })
            .is_err()
        );
        assert!(
            validate_mutation(&RunMutation::Scale {
                min: Some(-1),
                max: None
            })
            .is_err()
        );
        assert!(
            validate_mutation(&RunMutation::Scale {
                min: Some(10),
                max: Some(5)
            })
            .is_err()
        );
        assert!(
            validate_mutation(&RunMutation::Scale {
                min: Some(0),
                max: Some(10)
            })
            .is_ok()
        );
        assert!(
            validate_mutation(&RunMutation::SetLabels {
                set: BTreeMap::new(),
                remove: vec![]
            })
            .is_err()
        );
        assert!(
            validate_mutation(&RunMutation::SetIngress {
                ingress: "bogus".into()
            })
            .is_err()
        );
    }

    #[test]
    fn plan_dispositions() {
        let svc = parse_run_service("app-pro", &service_raw(2, 10));
        let job = parse_run_job("app-pro", &job_raw());
        // scale changes both fields
        let p = plan(
            std::slice::from_ref(&svc),
            &RunMutation::Scale {
                min: Some(0),
                max: Some(20),
            },
        )
        .unwrap();
        assert!(matches!(p[0].disposition, ChangeDisposition::WillChange));
        assert_eq!(p[0].fields.len(), 2);
        // scale already matching -> Unchanged
        let p = plan(
            std::slice::from_ref(&svc),
            &RunMutation::Scale {
                min: Some(2),
                max: Some(10),
            },
        )
        .unwrap();
        assert!(matches!(p[0].disposition, ChangeDisposition::Unchanged));
        // partial: only min differs
        let p = plan(
            std::slice::from_ref(&svc),
            &RunMutation::Scale {
                min: Some(0),
                max: None,
            },
        )
        .unwrap();
        assert_eq!(p[0].fields.len(), 1);
        assert_eq!(p[0].fields[0].field, "min_instances");
        // jobs not applicable for scale/ingress/egress
        for m in [
            RunMutation::Scale {
                min: Some(0),
                max: None,
            },
            RunMutation::SetIngress {
                ingress: "internal".into(),
            },
            RunMutation::SetEgress {
                egress: "all".into(),
            },
        ] {
            let p = plan(std::slice::from_ref(&job), &m).unwrap();
            assert!(matches!(
                p[0].disposition,
                ChangeDisposition::NotApplicable { .. }
            ));
        }
        // ingress unchanged
        let p = plan(
            std::slice::from_ref(&svc),
            &RunMutation::SetIngress {
                ingress: "all".into(),
            },
        )
        .unwrap();
        assert!(matches!(p[0].disposition, ChangeDisposition::Unchanged));
        // labels: add + change + remove
        let mut set = BTreeMap::new();
        set.insert("env".to_string(), "pro".to_string()); // unchanged
        set.insert("team".to_string(), "sre".to_string()); // changed
        set.insert("new".to_string(), "x".to_string()); // added
        let p = plan(
            std::slice::from_ref(&svc),
            &RunMutation::SetLabels {
                set,
                remove: vec!["gone".into()],
            },
        )
        .unwrap();
        // "gone" not present -> no diff for it; team changed + new added = 2 fields
        assert_eq!(p[0].fields.len(), 2);
    }

    #[test]
    fn mutation_request_payloads() {
        let ep = RunEndpoints {
            run: "https://run.example/v2".into(),
            cai: "https://cai.example/v1".into(),
        };
        let svc = parse_run_service("app-pro", &service_raw(2, 10));
        let (method, url, params, body) = mutation_request(
            &ep,
            &svc,
            &RunMutation::Scale {
                min: Some(0),
                max: Some(20),
            },
        );
        assert_eq!(method, reqwest::Method::PATCH);
        assert_eq!(
            url,
            "https://run.example/v2/projects/app-pro/locations/asia-southeast1/services/api"
        );
        assert_eq!(params[0].0, "updateMask");
        assert_eq!(
            params[0].1,
            "template.scaling.minInstanceCount,template.scaling.maxInstanceCount"
        );
        assert_eq!(body["template"]["scaling"]["minInstanceCount"], json!(0));
        assert_eq!(body["template"]["scaling"]["maxInstanceCount"], json!(20));
        assert_eq!(body["etag"], json!("etag-1"));
        // min-only mask
        let (_, _, params, body) = mutation_request(
            &ep,
            &svc,
            &RunMutation::Scale {
                min: Some(0),
                max: None,
            },
        );
        assert_eq!(params[0].1, "template.scaling.minInstanceCount");
        assert!(
            body["template"]["scaling"]
                .get("maxInstanceCount")
                .is_none()
        );
        // ingress
        let (_, _, params, body) = mutation_request(
            &ep,
            &svc,
            &RunMutation::SetIngress {
                ingress: "internal".into(),
            },
        );
        assert_eq!(params[0].1, "ingress");
        assert_eq!(body["ingress"], json!("INGRESS_TRAFFIC_INTERNAL_ONLY"));
        // egress
        let (_, _, params, body) = mutation_request(
            &ep,
            &svc,
            &RunMutation::SetEgress {
                egress: "all".into(),
            },
        );
        assert_eq!(params[0].1, "template.vpcAccess.egress");
        assert_eq!(
            body["template"]["vpcAccess"]["egress"],
            json!("ALL_TRAFFIC")
        );
        // labels merge + removal null
        let mut set = BTreeMap::new();
        set.insert("team".to_string(), "sre".to_string());
        let (_, _, params, body) = mutation_request(
            &ep,
            &svc,
            &RunMutation::SetLabels {
                set,
                remove: vec!["env".into()],
            },
        );
        assert_eq!(params[0].1, "labels");
        assert_eq!(body["labels"]["team"], json!("sre"));
        assert_eq!(body["labels"]["env"], Value::Null);
        // job labels url uses jobs collection
        let job = parse_run_job("app-pro", &job_raw());
        let mut set = BTreeMap::new();
        set.insert("x".to_string(), "y".to_string());
        let (_, url, _, _) = mutation_request(
            &ep,
            &job,
            &RunMutation::SetLabels {
                set,
                remove: vec![],
            },
        );
        assert!(url.ends_with("/jobs/nightly"));
    }

    #[test]
    fn nat_math_parity() {
        // Python: total=100 -> as_is 6400 ports 9.92% remaining 908; to_be 25600 39.68% remaining 152.
        let b = band(100, PORTS_PER_INSTANCE_AS_IS);
        assert_eq!(b.total_ports, 6400);
        assert_eq!(b.nat_ip_capacity_pct, 9.92);
        assert_eq!(b.remaining_instances_per_nat_ip, 908);
        let b = band(100, PORTS_PER_INSTANCE_TO_BE);
        assert_eq!(b.total_ports, 25600);
        assert_eq!(b.nat_ip_capacity_pct, 39.68);
        assert_eq!(b.remaining_instances_per_nat_ip, 152);
        // Over capacity: remaining floors negative (Python // semantics).
        let b = band(2000, PORTS_PER_INSTANCE_TO_BE);
        assert_eq!(b.total_ports, 512000);
        assert_eq!(b.remaining_instances_per_nat_ip, (64512 - 512000) / 256); // -1748 (floor)
        assert_eq!(b.remaining_instances_per_nat_ip, -1748);
        // Exact capacity boundary.
        let b = band(1008, PORTS_PER_INSTANCE_AS_IS); // 1008*64 = 64512
        assert_eq!(b.total_ports, 64512);
        assert_eq!(b.nat_ip_capacity_pct, 100.0);
        assert_eq!(b.remaining_instances_per_nat_ip, 0);
    }

    #[test]
    fn nat_summary_pro_filter_and_items() {
        let mut mode_map = BTreeMap::new();
        mode_map.insert("pro".to_string(), "pro".to_string());
        mode_map.insert("alpha".to_string(), "alpha".to_string());
        let assets = vec![
            json!({"name": "//run.googleapis.com/projects/app-pro/locations/l/services/api", "assetType": "run.googleapis.com/Service", "displayName": "api",
                   "versionedResources": [{"resource": {"spec": {"template": {"metadata": {"annotations": {"autoscaling.knative.dev/minScale": "3"}}}}}}]}),
            json!({"name": "//run.googleapis.com/projects/app-pro/locations/l/jobs/nightly", "assetType": "run.googleapis.com/Job"}),
            json!({"name": "//run.googleapis.com/projects/dev-alpha/locations/l/services/web", "assetType": "run.googleapis.com/Service",
                   "versionedResources": [{"resource": {"template": {"scaling": {"minInstanceCount": 9}}}}]}),
        ];
        let s = nat_summary_from_assets("folder/100", &assets, &mode_map, true);
        assert_eq!(s.services_and_jobs, 2); // dev-alpha filtered out
        assert_eq!(s.total_instances, 4); // 3 + job baseline 1
        assert_eq!(s.as_is.total_ports, 256);
        assert_eq!(s.to_be.total_ports, 1024);
        assert_eq!(s.items[0].kind, "Job"); // sorted by (project, kind, name): Job < Service
        let all = nat_summary_from_assets("folder/100", &assets, &mode_map, false);
        assert_eq!(all.services_and_jobs, 3);
        assert_eq!(all.total_instances, 13);
    }
}

#[cfg(test)]
mod proptests {
    use super::*;
    use proptest::prelude::*;
    use serde_json::{Value, json};

    fn arb_service_json() -> impl Strategy<Value = Value> {
        (
            any::<String>(),
            proptest::option::of(0i64..1000),
            proptest::option::of(0i64..1000),
        )
            .prop_map(|(name, min, max)| {
                json!({
                    "name": format!("projects/p/locations/us-central1/services/{name}"),
                    "template": {"scaling": {"minInstanceCount": min, "maxInstanceCount": max}}
                })
            })
    }

    fn arb_mutation() -> impl Strategy<Value = RunMutation> {
        prop_oneof![
            (
                proptest::option::of(0i64..50),
                proptest::option::of(50i64..100)
            )
                .prop_map(|(min, max)| RunMutation::Scale { min, max }),
            Just(RunMutation::SetIngress {
                ingress: "all".into()
            }),
            Just(RunMutation::SetEgress {
                egress: "all".into()
            }),
        ]
    }

    proptest! {
        #[test]
        fn parse_service_never_panics(name in any::<String>()) {
            let _ = parse_run_service("p", &json!({"name": name}));
        }

        #[test]
        fn parse_project_from_name(
            p in "[a-z][a-z0-9-]{0,20}",
            loc in "[a-z0-9-]{1,20}",
            n in "[a-z][a-z0-9-]{0,20}",
        ) {
            let full = format!("projects/{p}/locations/{loc}/services/{n}");
            let r = parse_run_service("ignored-fallback", &json!({"name": full}));
            prop_assert_eq!(r.project, p);
            prop_assert_eq!(r.location, loc);
            prop_assert_eq!(r.name, n);
        }

        #[test]
        fn plan_total_and_length(j in arb_service_json(), m in arb_mutation()) {
            let r = parse_run_service("p", &j);
            if let Ok(changes) = plan(&[r], &m) {
                prop_assert_eq!(changes.len(), 1);
            }
        }

        #[test]
        fn plan_deterministic(j in arb_service_json(), m in arb_mutation()) {
            let a = plan(&[parse_run_service("p", &j)], &m);
            let b = plan(&[parse_run_service("p", &j)], &m);
            prop_assert_eq!(format!("{a:?}"), format!("{b:?}"));
        }

        #[test]
        fn scale_job_not_applicable(name in any::<String>()) {
            let r = parse_run_job("p", &json!({"name": name}));
            let changes =
                plan(&[r], &RunMutation::Scale { min: Some(0), max: Some(10) }).unwrap();
            prop_assert_eq!(changes.len(), 1);
            prop_assert!(
                matches!(changes[0].disposition, ChangeDisposition::NotApplicable { .. }),
                "job scale must be NotApplicable"
            );
        }
    }
}
