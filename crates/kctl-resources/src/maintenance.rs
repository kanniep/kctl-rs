//! Fleet maintenance engine: Cloud SQL, Memorystore Redis, AlloyDB.
//!
//! Two-stage multi-scope discovery (CAI pre-filter -> live service hydration),
//! dry-run mutation planning, and concurrent apply with unified LRO polling.
//! Behavior-parity reference: Python kctl maintenance/{discovery,operations,lro}.py.

use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;

use futures::future::join_all;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::{Semaphore, mpsc};

use kctl_core::scope::ScopeTree;
use kctl_gcp::cai::cai_base;
use kctl_gcp::lro::{
    OperationEvent, PollOptions, alloydb_api_base, poll_aip_operation, poll_sql_operation_at,
    redis_api_base, sql_api_base,
};
use kctl_gcp::{GcpApiError, GcpClient};

use crate::adapter::{DiscoveryBatch, DiscoveryEvent, ResourceAdapter, ResourceSummary};
use crate::cai::{CaiAdapter, CaiFilter};
use crate::plan::{
    ApplyOptions, BatchMutationReport, ChangeDisposition, FieldDiff, PlannedChange, ResourceId,
    TimingStats,
};

pub const DAY_NAMES: [&str; 7] = [
    "MONDAY",
    "TUESDAY",
    "WEDNESDAY",
    "THURSDAY",
    "FRIDAY",
    "SATURDAY",
    "SUNDAY",
];

/// Service family (JSON labels match Python kctl: sql | memorystore | alloydb).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ServiceKind {
    Sql,
    #[serde(rename = "memorystore")]
    Redis,
    AlloyDb,
}

impl ServiceKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::Sql => "sql",
            Self::Redis => "memorystore",
            Self::AlloyDb => "alloydb",
        }
    }

    pub fn cai_asset_types(self) -> &'static [&'static str] {
        match self {
            Self::Sql => &["sqladmin.googleapis.com/Instance"],
            Self::Redis => &["redis.googleapis.com/Instance"],
            Self::AlloyDb => &["alloydb.googleapis.com/Cluster"],
        }
    }
}

/// Normalized maintenance state of one instance/cluster.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MaResource {
    pub service: ServiceKind,
    pub project: String,
    pub location: String,
    pub name: String,
    pub full_name: String,
    pub window_day: Option<String>,
    pub window_hour: Option<u8>,
    pub update_track: Option<String>,
    pub current_version: Option<String>,
    pub available_versions: Vec<String>,
    pub latest_version: Option<String>,
    pub scheduled_start: Option<String>,
    pub state: Option<String>,
    pub status: String,
    pub database_version: Option<String>,
    pub tier: Option<String>,
    pub memory_size_gb: Option<f64>,
    #[serde(skip)]
    pub raw: Value,
}

impl MaResource {
    pub fn has_window(&self) -> bool {
        self.window_day.is_some() && self.window_hour.is_some()
    }

    pub fn window_display(&self) -> String {
        match (&self.window_day, self.window_hour) {
            (Some(day), Some(hour)) => {
                let base = format!("{} {hour:02}:00 UTC", &day[..3.min(day.len())]);
                match &self.update_track {
                    Some(track) => format!("{base} ({track})"),
                    None => base,
                }
            }
            _ => "unset".into(),
        }
    }

    pub fn op_key(&self) -> String {
        format!("{}/{}", self.project, self.name)
    }
}

impl ResourceSummary for MaResource {
    fn resource_id(&self) -> ResourceId {
        ResourceId {
            service: self.service.label().into(),
            project: self.project.clone(),
            location: self.location.clone(),
            name: self.name.clone(),
            full_name: self.full_name.clone(),
        }
    }
}

/// Discovery filter (instance names/keys, region, update/window flags).
#[derive(Debug, Clone, Default)]
pub struct MaFilter {
    pub instances: Vec<String>,
    pub region: Option<String>,
    pub only_updates: bool,
    pub only_unset: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RescheduleKind {
    Immediate,
    NextAvailableWindow,
    SpecificTime,
}

impl RescheduleKind {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_lowercase().replace('_', "-").as_str() {
            "immediate" => Ok(Self::Immediate),
            "next-window" | "next-available-window" => Ok(Self::NextAvailableWindow),
            "specific-time" => Ok(Self::SpecificTime),
            other => Err(format!(
                "invalid reschedule type {other:?}: immediate | next-window | specific-time"
            )),
        }
    }

    pub fn api_str(self) -> &'static str {
        match self {
            Self::Immediate => "IMMEDIATE",
            Self::NextAvailableWindow => "NEXT_AVAILABLE_WINDOW",
            Self::SpecificTime => "SPECIFIC_TIME",
        }
    }
}

/// A maintenance mutation (planned dry-run first, then applied).
#[derive(Debug, Clone)]
pub enum MaMutation {
    SetWindow {
        day: u8,
        day_name: String,
        hour: u8,
        track: Option<String>,
    },
    ApplyLatest,
    Reschedule {
        kind: RescheduleKind,
        time: Option<String>,
    },
    /// Empty periods = clear. label is the human-readable target.
    DenyPeriod {
        periods: Vec<Value>,
        label: String,
    },
}

impl MaMutation {
    pub fn action_name(&self) -> &'static str {
        match self {
            Self::SetWindow { .. } => "set_maintenance_window",
            Self::ApplyLatest => "apply_maintenance",
            Self::Reschedule { .. } => "reschedule_maintenance",
            Self::DenyPeriod { .. } => "set_deny_period",
        }
    }
}

// ---- input parsing (pure, unit-testable) -------------------------------------------

pub fn parse_day(raw: &str) -> Result<(u8, &'static str), String> {
    let key = raw.trim().to_lowercase();
    let idx = match key.as_str() {
        "1" | "mon" | "monday" => 0,
        "2" | "tue" | "tues" | "tuesday" => 1,
        "3" | "wed" | "weds" | "wednesday" => 2,
        "4" | "thu" | "thur" | "thurs" | "thursday" => 3,
        "5" | "fri" | "friday" => 4,
        "6" | "sat" | "saturday" => 5,
        "7" | "sun" | "sunday" => 6,
        _ => {
            return Err(format!(
                "invalid day {raw:?}: use MON..SUN, monday..sunday, or 1..7 (1=Monday, 7=Sunday)"
            ));
        }
    };
    Ok((idx as u8 + 1, DAY_NAMES[idx]))
}

pub fn parse_hour(hour: i64) -> Result<u8, String> {
    if !(0..=23).contains(&hour) {
        return Err(format!("invalid hour {hour}: must be 0..23 (UTC)"));
    }
    Ok(hour as u8)
}

pub fn parse_track(track: Option<&str>) -> Result<Option<String>, String> {
    match track {
        None => Ok(None),
        Some(t) => {
            let norm = t.trim().to_lowercase();
            if ["canary", "stable", "week5"].contains(&norm.as_str()) {
                Ok(Some(norm))
            } else {
                Err(format!(
                    "invalid update track {t:?}: canary | stable | week5"
                ))
            }
        }
    }
}

/// Build a SetWindow mutation (track is Cloud SQL-only).
pub fn set_window_mutation(
    service: ServiceKind,
    day: &str,
    hour: i64,
    track: Option<&str>,
) -> Result<MaMutation, String> {
    let (day_num, day_name) = parse_day(day)?;
    let hour = parse_hour(hour)?;
    let track = parse_track(track)?;
    if track.is_some() && service != ServiceKind::Sql {
        return Err("--track is only supported for Cloud SQL".into());
    }
    Ok(MaMutation::SetWindow {
        day: day_num,
        day_name: day_name.to_string(),
        hour,
        track,
    })
}

/// Build a Reschedule mutation; specific-time requires a valid RFC3339 timestamp.
pub fn reschedule_mutation(kind_raw: &str, time: Option<&str>) -> Result<MaMutation, String> {
    let kind = RescheduleKind::parse(kind_raw)?;
    let time = match (kind, time) {
        (RescheduleKind::SpecificTime, Some(t)) => {
            let ts: jiff::Timestamp = t
                .parse()
                .map_err(|e| format!("invalid RFC3339 --time {t:?}: {e}"))?;
            Some(ts.to_string())
        }
        (RescheduleKind::SpecificTime, None) => {
            return Err("--time (RFC3339 UTC timestamp) is required for specific-time".into());
        }
        (_, Some(_)) => return Err("--time is only valid with --type specific-time".into()),
        (_, None) => None,
    };
    Ok(MaMutation::Reschedule { kind, time })
}

/// Build a DenyPeriod mutation (AlloyDB). clear=true empties the periods.
pub fn deny_period_mutation(
    start: Option<&str>,
    end: Option<&str>,
    time: &str,
    clear: bool,
) -> Result<MaMutation, String> {
    if clear {
        return Ok(MaMutation::DenyPeriod {
            periods: vec![],
            label: "(cleared)".into(),
        });
    }
    let (Some(start), Some(end)) = (start, end) else {
        return Err("provide both --start and --end (YYYY-MM-DD), or --clear".into());
    };
    let sd: jiff::civil::Date = start
        .parse()
        .map_err(|e| format!("invalid --start {start:?}: {e}"))?;
    let ed: jiff::civil::Date = end
        .parse()
        .map_err(|e| format!("invalid --end {end:?}: {e}"))?;
    if ed < sd {
        return Err("--end must be on or after --start".into());
    }
    let (hours, minutes) = parse_hm(time)?;
    let date_json = |d: jiff::civil::Date| json!({"year": d.year() as i64, "month": d.month() as i64, "day": d.day() as i64});
    let periods = vec![json!({
        "startDate": date_json(sd),
        "endDate": date_json(ed),
        "time": {"hours": hours, "minutes": minutes}
    })];
    Ok(MaMutation::DenyPeriod {
        periods,
        label: format!("{start} .. {end} ({hours:02}:{minutes:02} UTC)"),
    })
}

fn parse_hm(raw: &str) -> Result<(i64, i64), String> {
    let (h, m) = raw
        .trim()
        .split_once(':')
        .ok_or_else(|| format!("invalid time {raw:?}: expected HH:MM (UTC)"))?;
    let hours: i64 = h.parse().map_err(|_| format!("invalid hour in {raw:?}"))?;
    let minutes: i64 = m
        .parse()
        .map_err(|_| format!("invalid minute in {raw:?}"))?;
    if !(0..=23).contains(&hours) || !(0..=59).contains(&minutes) {
        return Err(format!("invalid time {raw:?}: HH 0..23, MM 0..59"));
    }
    Ok((hours, minutes))
}

// ---- resource parsing ---------------------------------------------------------------

fn compute_status(
    has_window: bool,
    available: &[String],
    scheduled: Option<&str>,
    service: ServiceKind,
) -> String {
    if !available.is_empty() {
        "UPDATE_AVAILABLE".into()
    } else if scheduled.is_some() {
        "SCHEDULED".into()
    } else if !has_window {
        "NO_WINDOW".into()
    } else if service == ServiceKind::AlloyDb {
        "WINDOW_SET".into()
    } else {
        "UP_TO_DATE".into()
    }
}

fn str_field(v: &Value, key: &str) -> Option<String> {
    v.get(key)
        .and_then(Value::as_str)
        .map(str::to_string)
        .filter(|s| !s.is_empty())
}

fn versions(v: &Value) -> Vec<String> {
    v.get("availableMaintenanceVersions")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default()
}

pub fn parse_sql_instance(project: &str, raw: &Value) -> MaResource {
    let name = str_field(raw, "name").unwrap_or_default();
    let location = str_field(raw, "region").unwrap_or_default();
    let settings = raw.get("settings").cloned().unwrap_or(Value::Null);
    let mw = settings
        .get("maintenanceWindow")
        .cloned()
        .unwrap_or(Value::Null);
    let day_num = mw
        .get("day")
        .and_then(Value::as_i64)
        .filter(|d| (1..=7).contains(d));
    let window_day = day_num.map(|d| DAY_NAMES[(d - 1) as usize].to_string());
    let window_hour = match (day_num, mw.get("hour").and_then(Value::as_i64)) {
        (Some(_), Some(h)) if (0..=23).contains(&h) => Some(h as u8),
        _ => None,
    };
    let update_track = str_field(&mw, "updateTrack");
    let avail = versions(raw);
    let latest = avail.last().cloned();
    let scheduled = raw
        .get("scheduledMaintenance")
        .and_then(|s| s.get("startTime"))
        .and_then(Value::as_str)
        .map(str::to_string);
    let has_window = window_day.is_some() && window_hour.is_some();
    let status = compute_status(has_window, &avail, scheduled.as_deref(), ServiceKind::Sql);
    let settings_tier = str_field(&settings, "tier");
    let db_version = str_field(raw, "databaseVersion");
    MaResource {
        service: ServiceKind::Sql,
        project: project.into(),
        location,
        name: name.clone(),
        full_name: format!("projects/{project}/instances/{name}"),
        window_day,
        window_hour,
        update_track,
        current_version: str_field(raw, "maintenanceVersion"),
        available_versions: avail,
        latest_version: latest,
        scheduled_start: scheduled,
        state: str_field(raw, "state"),
        status,
        database_version: db_version,
        tier: settings_tier,
        memory_size_gb: None,
        raw: raw.clone(),
    }
}

fn extract_location_name(full_name: &str, segment: &str) -> (String, String) {
    let parts: Vec<&str> = full_name.split('/').collect();
    let mut location = String::new();
    let mut name = parts.last().copied().unwrap_or(full_name).to_string();
    for (i, part) in parts.iter().enumerate() {
        if *part == "locations" && i + 1 < parts.len() {
            location = parts[i + 1].to_string();
        }
        if *part == segment && i + 1 < parts.len() {
            name = parts[i + 1].to_string();
        }
    }
    (location, name)
}

fn first_window(policy: &Value, key: &str) -> (Option<String>, Option<u8>) {
    let win = policy
        .get(key)
        .and_then(Value::as_array)
        .and_then(|a| a.first())
        .cloned()
        .unwrap_or(Value::Null);
    let day = win
        .get("day")
        .and_then(Value::as_str)
        .map(|d| d.to_uppercase())
        .filter(|d| d != "DAY_OF_WEEK_UNSPECIFIED" && !d.is_empty());
    let hour = match (
        &day,
        win.get("startTime")
            .and_then(|t| t.get("hours"))
            .and_then(Value::as_i64),
    ) {
        (Some(_), Some(h)) => Some(h as u8),
        _ => None,
    };
    (day, hour)
}

pub fn parse_redis_instance(project: &str, raw: &Value) -> MaResource {
    let full_name = str_field(raw, "name").unwrap_or_default();
    let (location, name) = extract_location_name(&full_name, "instances");
    let policy = raw.get("maintenancePolicy").cloned().unwrap_or(Value::Null);
    let (window_day, window_hour) = first_window(&policy, "weeklyMaintenanceWindow");
    let avail = versions(raw);
    let latest = avail.last().cloned();
    let scheduled = raw
        .get("maintenanceSchedule")
        .and_then(|s| s.get("startTime"))
        .and_then(Value::as_str)
        .map(str::to_string);
    let has_window = window_day.is_some() && window_hour.is_some();
    let status = compute_status(has_window, &avail, scheduled.as_deref(), ServiceKind::Redis);
    MaResource {
        service: ServiceKind::Redis,
        project: project.into(),
        location: location.clone(),
        name: name.clone(),
        full_name: if full_name.is_empty() {
            format!("projects/{project}/locations/{location}/instances/{name}")
        } else {
            full_name
        },
        window_day,
        window_hour,
        update_track: None,
        current_version: str_field(raw, "maintenanceVersion"),
        available_versions: avail,
        latest_version: latest,
        scheduled_start: scheduled,
        state: str_field(raw, "state"),
        status,
        database_version: str_field(raw, "redisVersion"),
        tier: str_field(raw, "tier"),
        memory_size_gb: raw.get("memorySizeGb").and_then(Value::as_f64),
        raw: raw.clone(),
    }
}

pub fn parse_alloydb_cluster(
    project: &str,
    raw: &Value,
    instance_versions: &[String],
) -> MaResource {
    let full_name = str_field(raw, "name").unwrap_or_default();
    let (location, name) = extract_location_name(&full_name, "clusters");
    let policy = raw
        .get("maintenanceUpdatePolicy")
        .cloned()
        .unwrap_or(Value::Null);
    let (window_day, window_hour) = first_window(&policy, "maintenanceWindows");
    let mut vers: Vec<String> = instance_versions.to_vec();
    vers.sort();
    vers.dedup();
    let current = if vers.is_empty() {
        None
    } else {
        Some(vers.join(", "))
    };
    let scheduled = raw
        .get("maintenanceSchedule")
        .and_then(|s| s.get("startTime"))
        .and_then(Value::as_str)
        .map(str::to_string);
    let has_window = window_day.is_some() && window_hour.is_some();
    let status = compute_status(has_window, &[], scheduled.as_deref(), ServiceKind::AlloyDb);
    MaResource {
        service: ServiceKind::AlloyDb,
        project: project.into(),
        location: location.clone(),
        name: name.clone(),
        full_name: if full_name.is_empty() {
            format!("projects/{project}/locations/{location}/clusters/{name}")
        } else {
            full_name
        },
        window_day,
        window_hour,
        update_track: None,
        current_version: current,
        available_versions: vec![],
        latest_version: Some("LATEST".into()),
        scheduled_start: scheduled,
        state: str_field(raw, "state"),
        status,
        database_version: str_field(raw, "databaseVersion"),
        tier: None,
        memory_size_gb: None,
        raw: raw.clone(),
    }
}

// ---- endpoints ----------------------------------------------------------------------

/// Service API bases (env-overridable; injectable for tests).
#[derive(Debug, Clone)]
pub struct MaEndpoints {
    pub sql: String,
    pub redis: String,
    pub alloydb: String,
    pub cai: String,
}

impl Default for MaEndpoints {
    fn default() -> Self {
        Self {
            sql: sql_api_base(),
            redis: redis_api_base(),
            alloydb: alloydb_api_base(),
            cai: cai_base(),
        }
    }
}

impl MaEndpoints {
    fn base(&self, service: ServiceKind) -> &str {
        match service {
            ServiceKind::Sql => &self.sql,
            ServiceKind::Redis => &self.redis,
            ServiceKind::AlloyDb => &self.alloydb,
        }
    }
}

// ---- discovery (two-stage multi-scope) ----------------------------------------------

fn matches_instance_filter(r: &MaResource, filters: &HashSet<String>) -> bool {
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
    ep: &MaEndpoints,
    service: ServiceKind,
    project: &str,
) -> (Vec<MaResource>, Vec<String>) {
    let base = ep.base(service);
    let mut warnings = Vec::new();
    let result: Result<Vec<MaResource>, GcpApiError> = match service {
        ServiceKind::Sql => client
            .list_all(
                &format!("{base}/projects/{project}/instances"),
                "items",
                vec![("maxResults".into(), "500".into())],
                500,
                false,
            )
            .await
            .map(|items| {
                items
                    .iter()
                    .map(|i| parse_sql_instance(project, i))
                    .collect()
            }),
        ServiceKind::Redis => client
            .list_all(
                &format!("{base}/projects/{project}/locations/-/instances"),
                "instances",
                vec![],
                500,
                false,
            )
            .await
            .map(|items| {
                items
                    .iter()
                    .map(|i| parse_redis_instance(project, i))
                    .collect()
            }),
        ServiceKind::AlloyDb => {
            match client
                .list_all(
                    &format!("{base}/projects/{project}/locations/-/clusters"),
                    "clusters",
                    vec![],
                    500,
                    false,
                )
                .await
            {
                Err(e) => Err(e),
                Ok(clusters) => {
                    let mut versions: BTreeMap<String, Vec<String>> = BTreeMap::new();
                    if !clusters.is_empty() {
                        // Best-effort instance version enrichment; never blocks discovery.
                        if let Ok(insts) = client
                            .list_all(
                                &format!(
                                    "{base}/projects/{project}/locations/-/clusters/-/instances"
                                ),
                                "instances",
                                vec![],
                                500,
                                false,
                            )
                            .await
                        {
                            for inst in insts {
                                let iname = inst.get("name").and_then(Value::as_str).unwrap_or("");
                                let ver = inst
                                    .get("maintenanceVersionName")
                                    .and_then(Value::as_str)
                                    .unwrap_or("")
                                    .trim();
                                if let Some((cluster, _)) = iname.split_once("/instances/") {
                                    if !ver.is_empty() {
                                        versions
                                            .entry(cluster.to_string())
                                            .or_default()
                                            .push(ver.to_string());
                                    }
                                }
                            }
                        }
                    }
                    Ok(clusters
                        .iter()
                        .map(|c| {
                            let full = c.get("name").and_then(Value::as_str).unwrap_or("");
                            parse_alloydb_cluster(
                                project,
                                c,
                                versions.get(full).map(Vec::as_slice).unwrap_or(&[]),
                            )
                        })
                        .collect())
                }
            }
        }
    };
    match result {
        Ok(items) => (items, warnings),
        Err(e) if e.is_api_disabled() => (vec![], warnings),
        Err(e) => {
            warnings.push(format!("{project} ({}): {}", service.label(), e.message));
            (vec![], warnings)
        }
    }
}

async fn emit(events: Option<&mpsc::Sender<DiscoveryEvent>>, ev: DiscoveryEvent) {
    if let Some(tx) = events {
        let _ = tx.send(ev).await;
    }
}

/// Two-stage discovery: CAI pre-filter pinpoints projects hosting the service,
/// then live service APIs hydrate real-time maintenance state for those projects
/// only. Full CAI failure falls back to CRM-resolved project fan-out.
pub async fn discover(
    client: &GcpClient,
    ep: &MaEndpoints,
    service: ServiceKind,
    scope: &ScopeTree,
    filter: &MaFilter,
    events: Option<&mpsc::Sender<DiscoveryEvent>>,
) -> Result<DiscoveryBatch<MaResource>, GcpApiError> {
    use kctl_core::scope::CaiScope;
    let mut warnings: Vec<String> = Vec::new();
    let scope_projects = || {
        scope
            .projects
            .iter()
            .map(|p| p.project_id.clone())
            .collect::<Vec<_>>()
    };

    let all_project_roots = !scope.cai_roots.is_empty()
        && scope
            .cai_roots
            .iter()
            .all(|r| matches!(r, CaiScope::Project(_)));
    let mut projects: Vec<String> = if all_project_roots || scope.cai_roots.is_empty() {
        scope_projects()
    } else {
        let cai = CaiAdapter {
            cai_base: Some(ep.cai.clone()),
        };
        let cf = CaiFilter {
            asset_types: service
                .cai_asset_types()
                .iter()
                .map(|s| s.to_string())
                .collect(),
            ..Default::default()
        };
        match cai.discover(client, scope, &cf, None).await {
            Ok(batch) => {
                if batch.warnings.len() >= scope.cai_roots.len() {
                    warnings.push(format!(
                        "CAI pre-filter unavailable ({} root(s) denied/disabled) — falling back to project fan-out",
                        batch.warnings.len()
                    ));
                    scope_projects()
                } else {
                    warnings.extend(batch.warnings);
                    batch
                        .projects
                        .into_iter()
                        .filter(|p| p != "unknown")
                        .collect()
                }
            }
            Err(e) => {
                warnings.push(format!(
                    "CAI pre-filter: {e} — falling back to project fan-out"
                ));
                scope_projects()
            }
        }
    };
    projects.sort();
    projects.dedup();
    emit(
        events,
        DiscoveryEvent::CaiPreFilter {
            asset_types: service
                .cai_asset_types()
                .iter()
                .map(|s| s.to_string())
                .collect(),
            matched_projects: projects.len(),
        },
    )
    .await;

    let sem = Arc::new(Semaphore::new(8));
    let futs: Vec<_> = projects
        .iter()
        .map(|p| {
            let sem = sem.clone();
            let p = p.clone();
            async move {
                let _permit = sem.acquire().await.expect("semaphore closed");
                let (items, warns) = list_project_resources(client, ep, service, &p).await;
                emit(
                    events,
                    DiscoveryEvent::Chunk {
                        project: p.clone(),
                        items: items.len(),
                    },
                )
                .await;
                (items, warns)
            }
        })
        .collect();
    let mut items: Vec<MaResource> = Vec::new();
    for (mut res, warns) in join_all(futs).await {
        items.append(&mut res);
        warnings.extend(warns);
    }

    let inst_filters: HashSet<String> = filter
        .instances
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    let region = filter
        .region
        .as_ref()
        .map(|r| r.trim().to_lowercase())
        .filter(|r| !r.is_empty());
    items.retain(|r| {
        matches_instance_filter(r, &inst_filters)
            && region
                .as_ref()
                .map(|reg| r.location.to_lowercase() == *reg)
                .unwrap_or(true)
    });
    if filter.only_updates {
        items.retain(|r| !r.available_versions.is_empty());
    }
    if filter.only_unset {
        items.retain(|r| !r.has_window());
    }
    items.sort_by(|a, b| {
        (&a.project, &a.location, &a.name).cmp(&(&b.project, &b.location, &b.name))
    });
    emit(events, DiscoveryEvent::Done { total: items.len() }).await;
    Ok(DiscoveryBatch {
        items,
        projects,
        warnings,
    })
}

// ---- mutation planning (dry-run) -----------------------------------------------------

fn format_window(day_name: &str, hour: u8, track: Option<&str>) -> String {
    let base = format!("{} {hour:02}:00 UTC", &day_name[..3.min(day_name.len())]);
    match track {
        Some(t) => format!("{base} ({t})"),
        None => base,
    }
}

/// Reject service/mutation combinations the APIs do not support.
pub fn validate_mutation(service: ServiceKind, m: &MaMutation) -> Result<(), String> {
    match (service, m) {
        (ServiceKind::AlloyDb, MaMutation::Reschedule { .. }) => Err(
            "reschedule is supported for Cloud SQL and Memorystore Redis; use deny-period for AlloyDB".into(),
        ),
        (ServiceKind::Sql | ServiceKind::Redis, MaMutation::DenyPeriod { .. }) => {
            Err("deny-period is only supported for AlloyDB".into())
        }
        (ServiceKind::Redis | ServiceKind::AlloyDb, MaMutation::SetWindow { track: Some(_), .. }) => {
            Err("--track is only supported for Cloud SQL".into())
        }
        _ => Ok(()),
    }
}

/// Pure dry-run planning: no writes, no network.
pub fn plan(
    service: ServiceKind,
    targets: &[MaResource],
    mutation: &MaMutation,
) -> Vec<PlannedChange> {
    targets
        .iter()
        .map(|t| {
            let mut fields = Vec::new();
            let disposition = match mutation {
                MaMutation::SetWindow {
                    day_name,
                    hour,
                    track,
                    ..
                } => {
                    let effective_track = if service == ServiceKind::Sql {
                        track.clone().or_else(|| t.update_track.clone())
                    } else {
                        None
                    };
                    let after = format_window(day_name, *hour, effective_track.as_deref());
                    let same = t.window_day.as_deref() == Some(day_name.as_str())
                        && t.window_hour == Some(*hour)
                        && (service != ServiceKind::Sql
                            || track.is_none()
                            || t.update_track.as_deref() == track.as_deref());
                    if same {
                        ChangeDisposition::Unchanged
                    } else {
                        fields.push(FieldDiff {
                            field: "window".into(),
                            before: t.window_display(),
                            after,
                        });
                        ChangeDisposition::WillChange
                    }
                }
                MaMutation::ApplyLatest => {
                    let target = if service == ServiceKind::AlloyDb {
                        Some("LATEST".to_string())
                    } else {
                        t.latest_version.clone()
                    };
                    match target {
                        None => ChangeDisposition::NotApplicable {
                            reason: "no available maintenance version (up to date)".into(),
                        },
                        Some(v) => {
                            fields.push(FieldDiff {
                                field: "maintenanceVersion".into(),
                                before: t.current_version.clone().unwrap_or_else(|| "-".into()),
                                after: v,
                            });
                            ChangeDisposition::WillChange
                        }
                    }
                }
                MaMutation::Reschedule { kind, time } => match &t.scheduled_start {
                    None => ChangeDisposition::NotApplicable {
                        reason: "no scheduled maintenance".into(),
                    },
                    Some(s) => {
                        let after = match time {
                            Some(tm) => format!("{} ({tm})", kind.api_str()),
                            None => kind.api_str().to_string(),
                        };
                        fields.push(FieldDiff {
                            field: "scheduledMaintenance".into(),
                            before: s.clone(),
                            after,
                        });
                        ChangeDisposition::WillChange
                    }
                },
                MaMutation::DenyPeriod { label, .. } => {
                    fields.push(FieldDiff {
                        field: "denyMaintenancePeriods".into(),
                        before: "-".into(),
                        after: label.clone(),
                    });
                    ChangeDisposition::WillChange
                }
            };
            PlannedChange {
                resource_id: t.resource_id(),
                action: mutation.action_name().into(),
                disposition,
                fields,
            }
        })
        .collect()
}

// ---- mutation execution ---------------------------------------------------------------

fn mutation_request(
    ep: &MaEndpoints,
    t: &MaResource,
    m: &MaMutation,
) -> (reqwest::Method, String, Vec<(String, String)>, Value) {
    use reqwest::Method;
    let base = ep.base(t.service);
    let sql_url = format!("{base}/projects/{}/instances/{}", t.project, t.name);
    let redis_url = format!(
        "{base}/projects/{}/locations/{}/instances/{}",
        t.project, t.location, t.name
    );
    let alloy_url = format!(
        "{base}/projects/{}/locations/{}/clusters/{}",
        t.project, t.location, t.name
    );
    let start_time = |hour: u8| json!({"hours": hour, "minutes": 0, "seconds": 0, "nanos": 0});
    match (t.service, m) {
        (
            ServiceKind::Sql,
            MaMutation::SetWindow {
                day, hour, track, ..
            },
        ) => {
            let mut mw = json!({"day": day, "hour": hour});
            if let Some(tr) = track {
                mw["updateTrack"] = json!(tr);
            }
            (
                Method::PATCH,
                sql_url,
                vec![],
                json!({"settings": {"maintenanceWindow": mw}}),
            )
        }
        (ServiceKind::Sql, MaMutation::ApplyLatest) => (
            Method::PATCH,
            sql_url,
            vec![],
            json!({"maintenanceVersion": t.latest_version.clone().unwrap_or_default()}),
        ),
        (ServiceKind::Sql, MaMutation::Reschedule { kind, time }) => {
            let mut inner = json!({"rescheduleType": kind.api_str()});
            if let Some(tm) = time {
                inner["scheduleTime"] = json!(tm);
            }
            (
                Method::POST,
                format!("{sql_url}/rescheduleMaintenance"),
                vec![],
                json!({"reschedule": inner}),
            )
        }
        (ServiceKind::Redis, MaMutation::SetWindow { day_name, hour, .. }) => (
            Method::PATCH,
            redis_url,
            vec![("updateMask".into(), "maintenancePolicy".into())],
            json!({"maintenancePolicy": {"weeklyMaintenanceWindow": [{"day": day_name, "startTime": start_time(*hour)}]}}),
        ),
        (ServiceKind::Redis, MaMutation::ApplyLatest) => (
            Method::PATCH,
            redis_url,
            vec![("updateMask".into(), "maintenanceVersion".into())],
            json!({"maintenanceVersion": t.latest_version.clone().unwrap_or_default()}),
        ),
        (ServiceKind::Redis, MaMutation::Reschedule { kind, time }) => {
            let mut inner = json!({"rescheduleType": kind.api_str()});
            if let Some(tm) = time {
                inner["scheduleTime"] = json!(tm);
            }
            (
                Method::POST,
                format!("{redis_url}:rescheduleMaintenance"),
                vec![],
                inner,
            )
        }
        (ServiceKind::AlloyDb, MaMutation::SetWindow { day_name, hour, .. }) => (
            Method::PATCH,
            alloy_url,
            vec![("updateMask".into(), "maintenanceUpdatePolicy".into())],
            json!({"maintenanceUpdatePolicy": {"maintenanceWindows": [{"day": day_name, "startTime": start_time(*hour)}]}}),
        ),
        (ServiceKind::AlloyDb, MaMutation::ApplyLatest) => (
            Method::PATCH,
            alloy_url,
            vec![(
                "updateMask".into(),
                "maintenanceVersionSelectionPolicy".into(),
            )],
            json!({"maintenanceVersionSelectionPolicy": "MAINTENANCE_VERSION_SELECTION_POLICY_LATEST"}),
        ),
        (ServiceKind::AlloyDb, MaMutation::DenyPeriod { periods, .. }) => (
            Method::PATCH,
            alloy_url,
            vec![(
                "updateMask".into(),
                "maintenanceUpdatePolicy.denyMaintenancePeriods".into(),
            )],
            json!({"maintenanceUpdatePolicy": {"denyMaintenancePeriods": periods}}),
        ),
        (svc, m) => unreachable!(
            "unsupported mutation {} for {}",
            m.action_name(),
            svc.label()
        ),
    }
}

async fn alloydb_cluster_version(
    client: &GcpClient,
    ep: &MaEndpoints,
    t: &MaResource,
) -> Option<String> {
    let insts = client
        .list_all(
            &format!(
                "{}/projects/{}/locations/{}/clusters/{}/instances",
                ep.alloydb, t.project, t.location, t.name
            ),
            "instances",
            vec![],
            200,
            false,
        )
        .await
        .ok()?;
    let mut vers: Vec<String> = insts
        .iter()
        .filter_map(|i| i.get("maintenanceVersionName").and_then(Value::as_str))
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    vers.sort();
    vers.dedup();
    if vers.is_empty() {
        None
    } else {
        Some(vers.join(", "))
    }
}

/// Execute a planned mutation concurrently with LRO tracking (always real writes;
/// dry-run is the plan stage). Emits OperationEvent per resource lifecycle.
pub async fn apply(
    client: &GcpClient,
    ep: &MaEndpoints,
    service: ServiceKind,
    targets: &[MaResource],
    mutation: &MaMutation,
    opts: ApplyOptions,
    ops_tx: mpsc::Sender<OperationEvent>,
) -> Result<BatchMutationReport, GcpApiError> {
    validate_mutation(service, mutation).map_err(GcpApiError::transport)?;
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
                "service": service.label(), "project": t.project,
                "location": t.location, "name": t.name,
            });
            // Network-free dispositions (parity with Python UNCHANGED/UP_TO_DATE/NO_SCHEDULED_MA).
            let skip: Option<&str> = match &m {
                MaMutation::SetWindow {
                    day_name,
                    hour,
                    track,
                    ..
                } => {
                    let same = t.window_day.as_deref() == Some(day_name.as_str())
                        && t.window_hour == Some(*hour)
                        && (service != ServiceKind::Sql
                            || track.is_none()
                            || t.update_track.as_deref() == track.as_deref());
                    if same { Some("UNCHANGED") } else { None }
                }
                MaMutation::ApplyLatest
                    if service != ServiceKind::AlloyDb && t.latest_version.is_none() =>
                {
                    Some("UP_TO_DATE")
                }
                MaMutation::Reschedule { .. } if t.scheduled_start.is_none() => {
                    Some("NO_SCHEDULED_MA")
                }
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
            let (method, url, params, body) = mutation_request(ep, &t, &m);
            let opts_req = kctl_gcp::RequestOpts {
                params,
                body: Some(body),
                ..Default::default()
            };
            match client.request(method, &url, opts_req).await {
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
                        let poll_res = match service {
                            ServiceKind::Sql => {
                                poll_sql_operation_at(
                                    client,
                                    &ep.sql,
                                    &t.project,
                                    &op_name,
                                    &op_key,
                                    poll,
                                    Some(&ops),
                                )
                                .await
                            }
                            _ => {
                                poll_aip_operation(
                                    client,
                                    ep.base(service),
                                    &op_name,
                                    &op_key,
                                    poll,
                                    Some(&ops),
                                )
                                .await
                            }
                        };
                        match poll_res {
                            Err(e) => {
                                result["status"] = json!("ERROR");
                                result["error"] = json!(e.to_string());
                            }
                            Ok(_) => {
                                status = match &m {
                                    MaMutation::SetWindow { .. }
                                    | MaMutation::DenyPeriod { .. } => "UPDATED",
                                    MaMutation::ApplyLatest => "APPLIED",
                                    MaMutation::Reschedule { .. } => "RESCHEDULED",
                                }
                                .to_string();
                            }
                        }
                    }
                    if service == ServiceKind::AlloyDb
                        && matches!(m, MaMutation::ApplyLatest)
                        && opts.wait
                        && result.get("status").and_then(Value::as_str) != Some("ERROR")
                    {
                        if let Some(v) = alloydb_cluster_version(client, ep, &t).await {
                            result["to_version"] = json!(v);
                            if t.current_version.as_deref() == Some(v.as_str()) {
                                status = "UP_TO_DATE".into();
                            }
                        }
                    }
                    if result.get("status").is_none() {
                        result["status"] = json!(status);
                    }
                    match &m {
                        MaMutation::SetWindow {
                            day_name,
                            hour,
                            track,
                            ..
                        } => {
                            result["previous_window"] = json!(t.window_display());
                            let eff = if service == ServiceKind::Sql {
                                track.clone().or_else(|| t.update_track.clone())
                            } else {
                                None
                            };
                            result["target_window"] =
                                json!(format_window(day_name, *hour, eff.as_deref()));
                        }
                        MaMutation::ApplyLatest => {
                            result["from_version"] = json!(t.current_version);
                            if result.get("to_version").is_none() {
                                result["to_version"] = json!(if service == ServiceKind::AlloyDb {
                                    Some("LATEST".to_string())
                                } else {
                                    t.latest_version.clone()
                                });
                            }
                        }
                        MaMutation::Reschedule { kind, time } => {
                            result["previous_schedule"] = json!(t.scheduled_start);
                            result["reschedule_type"] = json!(kind.api_str());
                            if let Some(tm) = time {
                                result["target_time"] = json!(tm);
                            }
                        }
                        MaMutation::DenyPeriod { label, .. } => {
                            result["target_period"] = json!(label);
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
        if matches!(status, "APPLIED" | "UPDATED" | "RESCHEDULED") {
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
        service: service.label().into(),
        dry_run: false,
        counts,
        results,
        warnings: vec![],
        timing: Some(timing),
    })
}

// ---- adapter --------------------------------------------------------------------------

/// Unified maintenance adapter parameterized by service (Cloud SQL / Memorystore
/// Redis / AlloyDB share one engine: discovery, planning, LRO-tracked apply).
#[derive(Debug, Clone)]
pub struct MaintenanceAdapter {
    pub service: ServiceKind,
    /// Endpoint overrides (tests/emulators); None = standard env-based bases.
    pub endpoints: Option<MaEndpoints>,
}

impl MaintenanceAdapter {
    pub fn new(service: ServiceKind) -> Self {
        Self {
            service,
            endpoints: None,
        }
    }
    pub fn sql() -> Self {
        Self::new(ServiceKind::Sql)
    }
    pub fn redis() -> Self {
        Self::new(ServiceKind::Redis)
    }
    pub fn alloydb() -> Self {
        Self::new(ServiceKind::AlloyDb)
    }
    fn ep(&self) -> MaEndpoints {
        self.endpoints.clone().unwrap_or_default()
    }
}

impl ResourceAdapter for MaintenanceAdapter {
    type Item = MaResource;
    type Filter = MaFilter;
    type Mutation = MaMutation;

    fn kind(&self) -> &'static str {
        self.service.label()
    }
    fn aliases(&self) -> &[&'static str] {
        match self.service {
            ServiceKind::Sql => &["sql", "cloudsql"],
            ServiceKind::Redis => &["redis", "memorystore"],
            ServiceKind::AlloyDb => &["alloydb"],
        }
    }
    fn cai_asset_types(&self) -> &[&'static str] {
        self.service.cai_asset_types()
    }

    async fn discover(
        &self,
        client: &GcpClient,
        scope: &ScopeTree,
        filter: &MaFilter,
        events: Option<&mpsc::Sender<DiscoveryEvent>>,
    ) -> Result<DiscoveryBatch<MaResource>, GcpApiError> {
        discover(client, &self.ep(), self.service, scope, filter, events).await
    }

    async fn inspect_raw(
        &self,
        _client: &GcpClient,
        item: &MaResource,
    ) -> Result<Value, GcpApiError> {
        Ok(item.raw.clone())
    }

    fn plan_mutation(
        &self,
        targets: &[MaResource],
        mutation: &MaMutation,
    ) -> Result<Vec<PlannedChange>, GcpApiError> {
        validate_mutation(self.service, mutation).map_err(GcpApiError::transport)?;
        Ok(plan(self.service, targets, mutation))
    }

    async fn apply_mutation(
        &self,
        client: &GcpClient,
        targets: &[MaResource],
        mutation: &MaMutation,
        opts: ApplyOptions,
        ops_tx: mpsc::Sender<OperationEvent>,
    ) -> Result<BatchMutationReport, GcpApiError> {
        apply(
            client,
            &self.ep(),
            self.service,
            targets,
            mutation,
            opts,
            ops_tx,
        )
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn day_hour_track_parsing() {
        assert_eq!(parse_day("SUN").unwrap(), (7, "SUNDAY"));
        assert_eq!(parse_day("monday").unwrap(), (1, "MONDAY"));
        assert_eq!(parse_day("7").unwrap(), (7, "SUNDAY"));
        assert_eq!(parse_day("tues").unwrap(), (2, "TUESDAY"));
        assert!(parse_day("funday").is_err());
        assert!(parse_day("8").is_err());
        assert_eq!(parse_hour(0).unwrap(), 0);
        assert_eq!(parse_hour(23).unwrap(), 23);
        assert!(parse_hour(24).is_err());
        assert_eq!(
            parse_track(Some("STABLE")).unwrap().as_deref(),
            Some("stable")
        );
        assert!(parse_track(Some("fast")).is_err());
        assert!(set_window_mutation(ServiceKind::Redis, "SUN", 2, Some("stable")).is_err());
        assert!(set_window_mutation(ServiceKind::Sql, "SUN", 2, Some("week5")).is_ok());
    }

    #[test]
    fn reschedule_parsing() {
        assert!(matches!(
            reschedule_mutation("immediate", None).unwrap(),
            MaMutation::Reschedule {
                kind: RescheduleKind::Immediate,
                time: None
            }
        ));
        assert!(reschedule_mutation("next-window", None).is_ok());
        assert!(reschedule_mutation("specific-time", None).is_err());
        assert!(reschedule_mutation("specific-time", Some("not-a-time")).is_err());
        let m = reschedule_mutation("specific-time", Some("2026-12-20T02:00:00Z")).unwrap();
        let MaMutation::Reschedule { time: Some(t), .. } = m else {
            panic!()
        };
        assert!(t.starts_with("2026-12-20T02:00:00"));
        assert!(reschedule_mutation("immediate", Some("2026-12-20T02:00:00Z")).is_err());
    }

    #[test]
    fn deny_period_building() {
        let m = deny_period_mutation(None, None, "00:00", true).unwrap();
        let MaMutation::DenyPeriod { periods, label } = m else {
            panic!()
        };
        assert!(periods.is_empty());
        assert_eq!(label, "(cleared)");
        assert!(deny_period_mutation(Some("2026-12-20"), None, "00:00", false).is_err());
        assert!(
            deny_period_mutation(Some("2026-12-20"), Some("2026-12-19"), "00:00", false).is_err()
        );
        assert!(
            deny_period_mutation(Some("2026-12-20"), Some("2026-12-25"), "25:00", false).is_err()
        );
        let m =
            deny_period_mutation(Some("2026-12-20"), Some("2026-12-25"), "02:30", false).unwrap();
        let MaMutation::DenyPeriod { periods, label } = m else {
            panic!()
        };
        assert_eq!(periods.len(), 1);
        assert_eq!(periods[0]["startDate"]["year"], 2026);
        assert_eq!(periods[0]["endDate"]["day"], 25);
        assert_eq!(periods[0]["time"]["hours"], 2);
        assert_eq!(periods[0]["time"]["minutes"], 30);
        assert!(label.contains("2026-12-20 .. 2026-12-25"));
    }

    fn sql_raw() -> Value {
        json!({
            "name": "ledger", "region": "asia-southeast1", "state": "RUNNABLE",
            "databaseVersion": "POSTGRES_16",
            "maintenanceVersion": "PG_16_1",
            "availableMaintenanceVersions": ["PG_16_1", "PG_16_2"],
            "scheduledMaintenance": {"startTime": "2026-12-20T02:00:00Z"},
            "settings": {"tier": "db-custom-2-8192", "maintenanceWindow": {"day": 1, "hour": 1, "updateTrack": "canary"}}
        })
    }

    #[test]
    fn sql_parsing_and_status() {
        let r = parse_sql_instance("app-pro", &sql_raw());
        assert_eq!(r.window_display(), "MON 01:00 UTC (canary)");
        assert_eq!(r.status, "UPDATE_AVAILABLE");
        assert_eq!(r.latest_version.as_deref(), Some("PG_16_2"));
        assert_eq!(r.database_version.as_deref(), Some("POSTGRES_16"));
        assert_eq!(r.full_name, "projects/app-pro/instances/ledger");
        let mut raw = sql_raw();
        raw["availableMaintenanceVersions"] = json!([]);
        let r = parse_sql_instance("app-pro", &raw);
        assert_eq!(r.status, "SCHEDULED");
        raw["scheduledMaintenance"] = json!({});
        let r = parse_sql_instance("app-pro", &raw);
        assert_eq!(r.status, "UP_TO_DATE");
        raw["settings"]["maintenanceWindow"] = json!({});
        let r = parse_sql_instance("app-pro", &raw);
        assert_eq!(r.status, "NO_WINDOW");
        assert_eq!(r.window_display(), "unset");
    }

    #[test]
    fn redis_parsing() {
        let r = parse_redis_instance(
            "app-pro",
            &json!({
                "name": "projects/app-pro/locations/asia-southeast1/instances/cache",
                "state": "READY", "redisVersion": "REDIS_7_0", "tier": "STANDARD_HA", "memorySizeGb": 5,
                "maintenanceVersion": "R7_1", "availableMaintenanceVersions": ["R7_2"],
                "maintenancePolicy": {"weeklyMaintenanceWindow": [{"day": "SATURDAY", "startTime": {"hours": 20}}]},
                "maintenanceSchedule": {"startTime": "2026-12-19T20:00:00Z"}
            }),
        );
        assert_eq!(r.location, "asia-southeast1");
        assert_eq!(r.name, "cache");
        assert_eq!(r.window_display(), "SAT 20:00 UTC");
        assert_eq!(r.status, "UPDATE_AVAILABLE");
        assert_eq!(r.memory_size_gb, Some(5.0));
    }

    #[test]
    fn alloydb_parsing() {
        let r = parse_alloydb_cluster(
            "app-pro",
            &json!({
                "name": "projects/app-pro/locations/asia-southeast1/clusters/analytics",
                "state": "READY",
                "maintenanceUpdatePolicy": {"maintenanceWindows": [{"day": "MONDAY", "startTime": {"hours": 3}}]}
            }),
            &["v2".into(), "v1".into(), "v1".into()],
        );
        assert_eq!(r.name, "analytics");
        assert_eq!(r.current_version.as_deref(), Some("v1, v2"));
        assert_eq!(r.latest_version.as_deref(), Some("LATEST"));
        assert_eq!(r.status, "WINDOW_SET");
    }

    #[test]
    fn plan_dispositions() {
        let r = parse_sql_instance("app-pro", &sql_raw());
        // same window+track -> Unchanged
        let m = set_window_mutation(ServiceKind::Sql, "MON", 1, Some("canary")).unwrap();
        let p = plan(ServiceKind::Sql, std::slice::from_ref(&r), &m);
        assert!(matches!(p[0].disposition, ChangeDisposition::Unchanged));
        // different window -> WillChange with before/after
        let m = set_window_mutation(ServiceKind::Sql, "SUN", 2, Some("stable")).unwrap();
        let p = plan(ServiceKind::Sql, std::slice::from_ref(&r), &m);
        assert!(matches!(p[0].disposition, ChangeDisposition::WillChange));
        assert_eq!(p[0].fields[0].before, "MON 01:00 UTC (canary)");
        assert_eq!(p[0].fields[0].after, "SUN 02:00 UTC (stable)");
        // apply latest
        let p = plan(
            ServiceKind::Sql,
            std::slice::from_ref(&r),
            &MaMutation::ApplyLatest,
        );
        assert_eq!(p[0].fields[0].after, "PG_16_2");
        // up-to-date -> NotApplicable
        let mut raw = sql_raw();
        raw["availableMaintenanceVersions"] = json!([]);
        let current = parse_sql_instance("app-pro", &raw);
        let p = plan(ServiceKind::Sql, &[current], &MaMutation::ApplyLatest);
        assert!(matches!(
            p[0].disposition,
            ChangeDisposition::NotApplicable { .. }
        ));
        // reschedule without schedule -> NotApplicable
        let mut raw = sql_raw();
        raw["scheduledMaintenance"] = json!({});
        let nosched = parse_sql_instance("app-pro", &raw);
        let m = reschedule_mutation("immediate", None).unwrap();
        let p = plan(ServiceKind::Sql, &[nosched], &m);
        assert!(matches!(
            p[0].disposition,
            ChangeDisposition::NotApplicable { .. }
        ));
        // deny period label
        let m =
            deny_period_mutation(Some("2026-12-20"), Some("2026-12-25"), "00:00", false).unwrap();
        let p = plan(ServiceKind::AlloyDb, &[r], &m);
        assert!(p[0].fields[0].after.contains("2026-12-20 .. 2026-12-25"));
    }

    #[test]
    fn mutation_validation() {
        let m = reschedule_mutation("immediate", None).unwrap();
        assert!(validate_mutation(ServiceKind::AlloyDb, &m).is_err());
        assert!(validate_mutation(ServiceKind::Sql, &m).is_ok());
        let d = deny_period_mutation(None, None, "00:00", true).unwrap();
        assert!(validate_mutation(ServiceKind::Sql, &d).is_err());
        assert!(validate_mutation(ServiceKind::AlloyDb, &d).is_ok());
    }
}
