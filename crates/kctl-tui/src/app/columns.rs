//! Declarative column engine: per-view column catalogs, default subsets,
//! pure cell extraction, and `:layout` parsing. Pure (no ratatui) so it is
//! unit-testable and the renderer stays a thin driver.

use serde_json::Value;

use super::{Row, ViewKind, short_type};

/// Column width (converted to a ratatui Constraint by the renderer).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Width {
    Fixed(u16),
    Min(u16),
}

/// One table column: stable key, header title, width, compact visibility,
/// and whether it is enabled in the default layout.
#[derive(Debug, Clone, Copy)]
pub struct Column {
    pub key: &'static str,
    pub title: &'static str,
    pub width: Width,
    pub secondary: bool,
    pub default_on: bool,
}

const fn col(key: &'static str, title: &'static str, width: Width, secondary: bool) -> Column {
    Column {
        key,
        title,
        width,
        secondary,
        default_on: true,
    }
}

const fn extra(key: &'static str, title: &'static str, width: Width) -> Column {
    Column {
        key,
        title,
        width,
        secondary: true,
        default_on: false,
    }
}

const RUN_ALL_COLUMNS: &[Column] = &[
    col("sel", "SEL", Width::Fixed(4), false),
    col("project", "PROJECT", Width::Fixed(18), true),
    col("location", "LOCATION", Width::Fixed(17), true),
    col("kind", "KIND", Width::Fixed(8), true),
    col("name", "NAME", Width::Min(12), false),
    col("min", "MIN", Width::Fixed(7), false),
    col("max", "MAX", Width::Fixed(7), false),
    col("ingress", "INGRESS", Width::Fixed(30), true),
    col("status", "STATUS", Width::Fixed(12), false),
    extra("cpu", "CPU", Width::Fixed(9)),
    extra("memory", "MEMORY", Width::Fixed(10)),
    extra("concurrency", "CONC", Width::Fixed(6)),
    extra("uri", "URI", Width::Fixed(32)),
    extra("vpc_egress", "VPC EGRESS", Width::Fixed(18)),
    extra("vpc_connector", "VPC CONN", Width::Fixed(22)),
    extra("revision", "REVISION", Width::Fixed(24)),
    extra("labels", "LABELS", Width::Fixed(24)),
];

const SQL_ALL_COLUMNS: &[Column] = &[
    col("sel", "SEL", Width::Fixed(4), false),
    col("project", "PROJECT", Width::Fixed(18), true),
    col("location", "LOCATION", Width::Fixed(17), true),
    col("name", "NAME", Width::Min(14), false),
    col("version", "VERSION", Width::Fixed(14), false),
    col("window", "WINDOW", Width::Fixed(20), true),
    col("status", "STATUS", Width::Fixed(17), false),
    extra("db_version", "DB ENGINE", Width::Fixed(16)),
    extra("tier", "TIER", Width::Fixed(20)),
    extra("ha", "HA", Width::Fixed(10)),
    extra("disk", "DISK", Width::Fixed(14)),
    extra("ip", "IP", Width::Fixed(16)),
    extra("backup", "BACKUP", Width::Fixed(8)),
    extra("latest", "LATEST", Width::Fixed(14)),
    extra("scheduled", "SCHEDULED", Width::Fixed(20)),
    extra("state", "STATE", Width::Fixed(12)),
];

const REDIS_ALL_COLUMNS: &[Column] = &[
    col("sel", "SEL", Width::Fixed(4), false),
    col("project", "PROJECT", Width::Fixed(18), true),
    col("location", "LOCATION", Width::Fixed(17), true),
    col("name", "NAME", Width::Min(14), false),
    col("version", "VERSION", Width::Fixed(14), false),
    col("window", "WINDOW", Width::Fixed(20), true),
    col("status", "STATUS", Width::Fixed(17), false),
    extra("tier", "TIER", Width::Fixed(14)),
    extra("memory", "MEM GB", Width::Fixed(8)),
    extra("host", "HOST", Width::Fixed(18)),
    extra("latest", "LATEST", Width::Fixed(14)),
    extra("scheduled", "SCHEDULED", Width::Fixed(20)),
    extra("state", "STATE", Width::Fixed(12)),
];

const ALLOYDB_ALL_COLUMNS: &[Column] = &[
    col("sel", "SEL", Width::Fixed(4), false),
    col("project", "PROJECT", Width::Fixed(18), true),
    col("location", "LOCATION", Width::Fixed(17), true),
    col("name", "NAME", Width::Min(14), false),
    col("version", "VERSION", Width::Fixed(14), false),
    col("window", "WINDOW", Width::Fixed(20), true),
    col("status", "STATUS", Width::Fixed(17), false),
    extra("db_version", "DB ENGINE", Width::Fixed(16)),
    extra("network", "NETWORK", Width::Fixed(22)),
    extra("track", "TRACK", Width::Fixed(10)),
    extra("latest", "LATEST", Width::Fixed(14)),
    extra("scheduled", "SCHEDULED", Width::Fixed(20)),
    extra("state", "STATE", Width::Fixed(12)),
];

const CAI_ALL_COLUMNS: &[Column] = &[
    col("sel", "SEL", Width::Fixed(4), false),
    col("project", "PROJECT", Width::Fixed(20), true),
    col("type", "TYPE", Width::Fixed(24), false),
    col("location", "LOCATION", Width::Fixed(18), true),
    col("name", "NAME", Width::Min(16), false),
    col("state", "STATE", Width::Fixed(10), false),
    extra("display_name", "DISPLAY NAME", Width::Fixed(24)),
    extra("parent", "PARENT", Width::Fixed(24)),
    extra("labels", "LABELS", Width::Fixed(24)),
];

const IAM_ALL_COLUMNS: &[Column] = &[
    col("sel", "SEL", Width::Fixed(4), false),
    col("member", "MEMBER", Width::Min(22), false),
    col("role", "ROLE", Width::Fixed(24), false),
    col("scope", "SCOPE", Width::Fixed(22), true),
    col("origin", "ORIGIN", Width::Fixed(12), false),
    col("condition", "CONDITION", Width::Fixed(16), true),
    extra("kind", "KIND", Width::Fixed(12)),
    extra("risk", "RISK", Width::Fixed(9)),
    extra("flags", "FLAGS", Width::Fixed(18)),
];

const SECRETS_ALL_COLUMNS: &[Column] = &[
    col("project", "PROJECT", Width::Fixed(18), false),
    col("secret_id", "SECRET", Width::Min(20), false),
    col("replication", "REPLICATION", Width::Fixed(15), true),
    col("cmek", "CMEK", Width::Fixed(8), false),
    col("versions", "VERSIONS", Width::Fixed(10), false),
    col(
        "expiry_rotation",
        "EXPIRY / ROTATION",
        Width::Fixed(18),
        true,
    ),
    col("findings", "FINDINGS", Width::Fixed(12), false),
    extra("labels", "LABELS", Width::Fixed(22)),
    extra("etag", "ETAG", Width::Fixed(16)),
];

const STORAGE_ALL_COLUMNS: &[Column] = &[
    col("provider", "PROVIDER", Width::Fixed(8), true),
    col("name", "BUCKET", Width::Min(24), true),
    col("scope", "SCOPE", Width::Fixed(20), true),
    col("location", "LOCATION", Width::Fixed(14), true),
    col("class", "CLASS", Width::Fixed(12), true),
    col("pap", "PAP", Width::Fixed(10), true),
    col("ubla", "UBLA", Width::Fixed(6), true),
    col("versioning", "VER", Width::Fixed(5), true),
    col("encryption", "ENCRYPTION", Width::Fixed(14), true),
    col("findings", "FINDINGS", Width::Fixed(10), true),
];

/// Full catalog of selectable columns for a view.
pub fn all_columns(view: ViewKind) -> Vec<Column> {
    match view {
        ViewKind::Run => RUN_ALL_COLUMNS.to_vec(),
        ViewKind::Sql => SQL_ALL_COLUMNS.to_vec(),
        ViewKind::Redis => REDIS_ALL_COLUMNS.to_vec(),
        ViewKind::AlloyDb => ALLOYDB_ALL_COLUMNS.to_vec(),
        ViewKind::Cai => CAI_ALL_COLUMNS.to_vec(),
        ViewKind::Iam => IAM_ALL_COLUMNS.to_vec(),
        ViewKind::Secrets => SECRETS_ALL_COLUMNS.to_vec(),
        ViewKind::Storage => STORAGE_ALL_COLUMNS.to_vec(),
    }
}

/// Default ordered columns for a view (subset of `all_columns`).
pub fn default_columns(view: ViewKind) -> Vec<Column> {
    all_columns(view)
        .into_iter()
        .filter(|c| c.default_on)
        .collect()
}

fn fmt_labels(map: &std::collections::BTreeMap<String, String>) -> String {
    if map.is_empty() {
        return "-".into();
    }
    map.iter()
        .take(3)
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join(",")
}

fn raw_str<'a>(raw: &'a Value, path: &[&str]) -> Option<&'a str> {
    let mut cur = raw;
    for seg in path {
        cur = cur.get(*seg)?;
    }
    cur.as_str()
}

fn sql_ip(raw: &Value) -> String {
    raw.get("ipAddresses")
        .and_then(Value::as_array)
        .and_then(|arr| {
            arr.iter()
                .find(|ip| ip.get("type").and_then(Value::as_str) == Some("PRIVATE"))
                .or_else(|| arr.first())
        })
        .and_then(|ip| ip.get("ipAddress"))
        .and_then(Value::as_str)
        .unwrap_or("-")
        .to_string()
}

fn sql_disk(raw: &Value) -> String {
    let size = raw
        .get("settings")
        .and_then(|s| s.get("dataDiskSizeGb"))
        .and_then(|v| {
            v.as_str()
                .map(str::to_string)
                .or_else(|| v.as_u64().map(|n| n.to_string()))
        });
    let kind = raw_str(raw, &["settings", "dataDiskType"]).map(|t| t.trim_start_matches("PD_"));
    match (size, kind) {
        (Some(sz), Some(k)) => format!("{sz}GB {k}"),
        (Some(sz), None) => format!("{sz}GB"),
        _ => "-".into(),
    }
}

/// Pure cell text for a column key (the `sel` marker is drawn by the renderer).
pub fn cell_value(row: &Row, key: &str) -> String {
    match key {
        "project" => row.project().to_string(),
        "location" => row.location().to_string(),
        "name" => row.name().to_string(),
        "state" => row.state().to_string(),
        "kind" => row
            .run()
            .map(|r| r.kind.label().to_string())
            .unwrap_or_else(|| "-".into()),
        "min" => row
            .run()
            .map(|r| r.min_display())
            .unwrap_or_else(|| "-".into()),
        "max" => row
            .run()
            .map(|r| r.max_display())
            .unwrap_or_else(|| "-".into()),
        "ingress" => row
            .run()
            .and_then(|r| r.ingress.clone())
            .unwrap_or_else(|| "-".into()),
        "status" => row
            .run()
            .map(|r| r.status_display())
            .or_else(|| row.ma().map(|m| m.status.clone()))
            .unwrap_or_else(|| "-".into()),
        "cpu" => row
            .run()
            .and_then(kctl_resources::cloudrun::RunResource::cpu_display)
            .unwrap_or_else(|| "-".into()),
        "memory" => row
            .run()
            .and_then(kctl_resources::cloudrun::RunResource::memory_display)
            .or_else(|| {
                row.ma()
                    .and_then(|m| m.memory_size_gb.map(|g| format!("{g:.0}G")))
            })
            .unwrap_or_else(|| "-".into()),
        "concurrency" => row
            .run()
            .and_then(|r| r.concurrency.map(|c| c.to_string()))
            .unwrap_or_else(|| "-".into()),
        "uri" => row
            .run()
            .and_then(|r| r.uri.clone())
            .unwrap_or_else(|| "-".into()),
        "vpc_egress" => row
            .run()
            .and_then(|r| r.vpc_egress.clone())
            .unwrap_or_else(|| "-".into()),
        "vpc_connector" => row
            .run()
            .and_then(|r| r.vpc_connector.clone())
            .map(|c| c.rsplit('/').next().unwrap_or(&c).to_string())
            .unwrap_or_else(|| "-".into()),
        "revision" => row
            .run()
            .and_then(|r| r.latest_ready_revision.clone())
            .map(|r| r.rsplit('/').next().unwrap_or(&r).to_string())
            .unwrap_or_else(|| "-".into()),
        "version" => row
            .ma()
            .and_then(|m| m.current_version.clone())
            .unwrap_or_else(|| "-".into()),
        "window" => row
            .ma()
            .map(|m| m.window_display())
            .unwrap_or_else(|| "-".into()),
        "db_version" => row
            .ma()
            .and_then(|m| m.database_version.clone())
            .unwrap_or_else(|| "-".into()),
        "tier" => row
            .ma()
            .and_then(|m| m.tier.clone())
            .unwrap_or_else(|| "-".into()),
        "ha" => row
            .ma()
            .and_then(|m| raw_str(&m.raw, &["settings", "availabilityType"]))
            .map(|s| s.to_string())
            .unwrap_or_else(|| "-".into()),
        "disk" => row
            .ma()
            .map(|m| sql_disk(&m.raw))
            .unwrap_or_else(|| "-".into()),
        "ip" => row
            .ma()
            .map(|m| sql_ip(&m.raw))
            .unwrap_or_else(|| "-".into()),
        "backup" => row
            .ma()
            .and_then(|m| {
                m.raw
                    .get("settings")
                    .and_then(|s| s.get("backupConfiguration"))
                    .and_then(|b| b.get("enabled"))
                    .and_then(Value::as_bool)
            })
            .map(|on| if on { "on" } else { "off" }.to_string())
            .unwrap_or_else(|| "-".into()),
        "host" => row
            .ma()
            .and_then(|m| raw_str(&m.raw, &["host"]))
            .map(str::to_string)
            .unwrap_or_else(|| "-".into()),
        "network" => row
            .ma()
            .and_then(|m| {
                raw_str(&m.raw, &["networkConfig", "network"])
                    .or_else(|| raw_str(&m.raw, &["network"]))
            })
            .map(|n| n.rsplit('/').next().unwrap_or(n).to_string())
            .unwrap_or_else(|| "-".into()),
        "track" => row
            .ma()
            .and_then(|m| m.update_track.clone())
            .unwrap_or_else(|| "-".into()),
        "latest" => row
            .ma()
            .and_then(|m| m.latest_version.clone())
            .unwrap_or_else(|| "-".into()),
        "scheduled" => row
            .ma()
            .and_then(|m| m.scheduled_start.clone())
            .unwrap_or_else(|| "-".into()),
        "type" => match row {
            Row::Cai(a) => short_type(&a.asset_type).to_string(),
            _ => "-".into(),
        },
        "display_name" => match row {
            Row::Cai(a) if !a.display_name.is_empty() => a.display_name.clone(),
            _ => "-".into(),
        },
        "parent" => match row {
            Row::Cai(a) => raw_str(&a.raw, &["parentFullResourceName"])
                .map(|p| p.rsplit('/').next().unwrap_or(p).to_string())
                .unwrap_or_else(|| "-".into()),
            _ => "-".into(),
        },
        "labels" => match row {
            Row::Run(r) => fmt_labels(&r.labels),
            Row::Cai(a) => fmt_labels(&a.labels),
            _ => "-".into(),
        },
        _ => "-".into(),
    }
}

/// Parse a `:layout` argument into an ordered list of valid column keys.
/// `default` (or empty) restores the view's default columns. Keys may be
/// comma- or whitespace-separated; any key in `all_columns(view)` is valid.
pub fn parse_layout(input: &str, view: ViewKind) -> Result<Vec<String>, String> {
    let defaults = default_columns(view);
    let input = input.trim();
    if input.is_empty() || input.eq_ignore_ascii_case("default") {
        return Ok(defaults.iter().map(|c| c.key.to_string()).collect());
    }
    let catalog = all_columns(view);
    let valid: Vec<&str> = catalog.iter().map(|c| c.key).collect();
    let mut keys: Vec<String> = Vec::new();
    for tok in input
        .split(|c: char| c == ',' || c.is_whitespace())
        .filter(|s| !s.is_empty())
    {
        let k = tok.to_ascii_lowercase();
        if !valid.contains(&k.as_str()) {
            return Err(format!(
                "unknown column {tok:?} for {} (valid: {})",
                view.label(),
                valid.join(", ")
            ));
        }
        if !keys.contains(&k) {
            keys.push(k);
        }
    }
    if keys.is_empty() {
        return Err("empty layout — try :layout default".into());
    }
    Ok(keys)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_columns_match_views() {
        let run: Vec<&str> = default_columns(ViewKind::Run)
            .iter()
            .map(|c| c.key)
            .collect();
        assert_eq!(
            run,
            vec![
                "sel", "project", "location", "kind", "name", "min", "max", "ingress", "status"
            ]
        );
        let sql: Vec<&str> = default_columns(ViewKind::Sql)
            .iter()
            .map(|c| c.key)
            .collect();
        assert_eq!(
            sql,
            vec![
                "sel", "project", "location", "name", "version", "window", "status"
            ]
        );
        let cai: Vec<&str> = default_columns(ViewKind::Cai)
            .iter()
            .map(|c| c.key)
            .collect();
        assert_eq!(
            cai,
            vec!["sel", "project", "type", "location", "name", "state"]
        );
        // Catalog includes extra selectable columns beyond the defaults.
        assert!(all_columns(ViewKind::Run).len() > default_columns(ViewKind::Run).len());
        assert!(all_columns(ViewKind::Sql).len() > default_columns(ViewKind::Sql).len());
        assert!(all_columns(ViewKind::Redis).len() > default_columns(ViewKind::Redis).len());
        assert!(all_columns(ViewKind::AlloyDb).len() > default_columns(ViewKind::AlloyDb).len());
        assert!(all_columns(ViewKind::Cai).len() > default_columns(ViewKind::Cai).len());
    }

    #[test]
    fn parse_layout_reorders_hides_and_accepts_extras() {
        let keys = parse_layout("name,cpu,memory,status", ViewKind::Run).unwrap();
        assert_eq!(keys, vec!["name", "cpu", "memory", "status"]);
        let sql = parse_layout("name,db_version,tier,ha,disk,ip", ViewKind::Sql).unwrap();
        assert_eq!(sql, vec!["name", "db_version", "tier", "ha", "disk", "ip"]);
        // case-insensitive + comma/space mixed + dedup
        let keys = parse_layout("NAME, min name max", ViewKind::Run).unwrap();
        assert_eq!(keys, vec!["name", "min", "max"]);
    }

    #[test]
    fn parse_layout_default_and_errors() {
        assert_eq!(parse_layout("default", ViewKind::Run).unwrap().len(), 9);
        assert_eq!(parse_layout("", ViewKind::Run).unwrap().len(), 9);
        assert!(parse_layout("name,bogus", ViewKind::Run).is_err());
        assert!(parse_layout("min", ViewKind::Sql).is_err()); // run-only key
    }

    #[test]
    fn parse_layout_never_panics() {
        for view in [
            ViewKind::Run,
            ViewKind::Sql,
            ViewKind::Redis,
            ViewKind::AlloyDb,
            ViewKind::Cai,
        ] {
            for s in [
                "",
                "default",
                "sel",
                "a,b,c",
                " , , ",
                "NAME",
                "x".repeat(100).as_str(),
            ] {
                let _ = parse_layout(s, view);
            }
        }
    }

    #[test]
    fn cell_value_extracts_all_views_and_extra_columns() {
        use kctl_resources::cai::CaiAsset;
        use kctl_resources::cloudrun::parse_run_service;
        use kctl_resources::maintenance::{
            parse_alloydb_cluster, parse_redis_instance, parse_sql_instance,
        };
        use serde_json::json;
        use std::collections::BTreeMap;

        let run_row = Row::Run(parse_run_service(
            "demo-prod",
            &json!({
                "name": "projects/demo-prod/locations/us-central1/services/api",
                "uri": "https://api.example.run.app",
                "ingress": "INGRESS_TRAFFIC_ALL",
                "latestReadyRevision": "projects/demo-prod/locations/us-central1/services/api/revisions/api-00001",
                "labels": { "env": "prod" },
                "template": {
                    "maxInstanceRequestConcurrency": 40,
                    "scaling": { "minInstanceCount": 1, "maxInstanceCount": 5 },
                    "vpcAccess": { "connector": "projects/demo-prod/locations/us-central1/connectors/vpc-conn", "egress": "ALL_TRAFFIC" },
                    "containers": [{ "resources": { "limits": { "cpu": "1", "memory": "512Mi" } } }]
                }
            }),
        ));
        let sql_row = Row::Ma(parse_sql_instance(
            "demo-prod",
            &json!({
                "name": "db-1",
                "region": "us-central1",
                "databaseVersion": "POSTGRES_16",
                "maintenanceVersion": "POSTGRES_16_4",
                "state": "RUNNABLE",
                "ipAddresses": [{ "type": "PRIVATE", "ipAddress": "10.0.0.2" }],
                "settings": {
                    "tier": "db-custom-2-8192",
                    "availabilityType": "REGIONAL",
                    "dataDiskSizeGb": "100",
                    "dataDiskType": "PD_SSD",
                    "backupConfiguration": { "enabled": true }
                }
            }),
        ));
        let redis_row = Row::Ma(parse_redis_instance(
            "demo-prod",
            &json!({
                "name": "projects/demo-prod/locations/us-central1/instances/r-1",
                "state": "READY",
                "tier": "BASIC",
                "memorySizeGb": 4,
                "host": "10.0.1.5"
            }),
        ));
        let alloy_row = Row::Ma(parse_alloydb_cluster(
            "demo-prod",
            &json!({
                "name": "projects/demo-prod/locations/us-central1/clusters/a-1",
                "state": "READY",
                "databaseVersion": "POSTGRES_15",
                "networkConfig": { "network": "projects/demo-prod/global/networks/vpc-a" }
            }),
            &[],
        ));
        let cai_row = Row::Cai(CaiAsset {
            asset_type: "storage.googleapis.com/Bucket".into(),
            project: "demo-prod".into(),
            location: "us".into(),
            name: "b-1".into(),
            display_name: "Bucket One".into(),
            full_name: "//storage.googleapis.com/b-1".into(),
            state: "ACTIVE".into(),
            labels: BTreeMap::from([("env".into(), "prod".into())]),
            raw: json!({ "parentFullResourceName": "//cloudresourcemanager.googleapis.com/projects/demo-prod" }),
        });

        for (view, row) in [
            (ViewKind::Run, &run_row),
            (ViewKind::Sql, &sql_row),
            (ViewKind::Redis, &redis_row),
            (ViewKind::AlloyDb, &alloy_row),
            (ViewKind::Cai, &cai_row),
        ] {
            for c in all_columns(view) {
                let _ = cell_value(row, c.key);
            }
            assert_eq!(cell_value(row, "nonexistent_key"), "-");
        }

        assert_eq!(cell_value(&run_row, "vpc_connector"), "vpc-conn");
        assert_eq!(cell_value(&run_row, "revision"), "api-00001");
        assert_eq!(cell_value(&sql_row, "ip"), "10.0.0.2");
        assert_eq!(cell_value(&sql_row, "disk"), "100GB SSD");
        assert_eq!(cell_value(&sql_row, "backup"), "on");
        assert_eq!(cell_value(&redis_row, "host"), "10.0.1.5");
        assert_eq!(cell_value(&redis_row, "memory"), "4G");
        assert_eq!(cell_value(&alloy_row, "network"), "vpc-a");
        assert_eq!(cell_value(&cai_row, "display_name"), "Bucket One");
        assert_eq!(cell_value(&cai_row, "parent"), "demo-prod");
        assert_eq!(cell_value(&cai_row, "labels"), "env=prod");
    }
}
