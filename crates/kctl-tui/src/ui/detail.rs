//! Full-screen human-readable resource detail page (`Enter` on a table row).
//! Surfaces rich, GCP Console–grade structured sections extracted from the
//! full resource payload (Overview, Containers/Env/Volumes/Probes, Traffic,
//! Scaling, Networking/Security, Conditions, Backups, Flags, Labels,
//! Annotations), with `J`/`Tab` to toggle raw JSON.

use std::collections::BTreeMap;

use kctl_resources::cloudrun::{RunKind, normalize_cpu, normalize_memory};
use ratatui::Frame;
use ratatui::layout::Rect;
use ratatui::style::{Color, Modifier, Style, Stylize};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Paragraph, Wrap};
use serde_json::Value;

use crate::app::{App, DetailState, Row, short_type};
use crate::theme::Palette;

fn section(title: &str, theme: &Palette) -> Line<'static> {
    Line::from(vec![
        Span::styled(
            format!(" ━ {title} "),
            Style::default()
                .fg(theme.accent)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━",
            Style::default().fg(theme.dim),
        ),
    ])
}

fn subsection(title: &str, theme: &Palette) -> Line<'static> {
    Line::from(vec![Span::styled(
        format!("   ▸ {title}"),
        Style::default().fg(theme.info).add_modifier(Modifier::BOLD),
    )])
}

fn kv(label: &str, value: impl Into<String>, theme: &Palette) -> Line<'static> {
    let val = value.into();
    let v = if val.is_empty() { "-".to_string() } else { val };
    Line::from(vec![
        Span::styled(format!("   {label:<22} "), Style::default().fg(theme.dim)),
        Span::raw(v),
    ])
}

fn kv_indent(label: &str, value: impl Into<String>, theme: &Palette) -> Line<'static> {
    let val = value.into();
    let v = if val.is_empty() { "-".to_string() } else { val };
    Line::from(vec![
        Span::styled(format!("     {label:<20} "), Style::default().fg(theme.dim)),
        Span::raw(v),
    ])
}

fn kv_colored(
    label: &str,
    value: impl Into<String>,
    color: Color,
    theme: &Palette,
) -> Line<'static> {
    let val = value.into();
    let v = if val.is_empty() { "-".to_string() } else { val };
    Line::from(vec![
        Span::styled(format!("   {label:<22} "), Style::default().fg(theme.dim)),
        Span::styled(v, Style::default().fg(color).add_modifier(Modifier::BOLD)),
    ])
}

fn raw_val<'a>(raw: &'a Value, path: &[&str]) -> Option<&'a Value> {
    let mut cur = raw;
    for seg in path {
        cur = cur.get(*seg)?;
    }
    Some(cur)
}

fn raw_str<'a>(raw: &'a Value, path: &[&str]) -> Option<&'a str> {
    raw_val(raw, path)?.as_str()
}

fn raw_bool(raw: &Value, path: &[&str]) -> Option<bool> {
    raw_val(raw, path)?.as_bool()
}

fn raw_scalar(raw: &Value, path: &[&str]) -> Option<String> {
    let v = raw_val(raw, path)?;
    match v {
        Value::String(s) if !s.is_empty() => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

fn yes_no(b: Option<bool>) -> &'static str {
    match b {
        Some(true) => "enabled",
        Some(false) => "disabled",
        None => "-",
    }
}

fn short_tail(s: &str) -> &str {
    s.rsplit('/').next().unwrap_or(s)
}

fn looks_sensitive_env(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    [
        "SECRET",
        "TOKEN",
        "PASSWORD",
        "PASSWD",
        "API_KEY",
        "APIKEY",
        "PRIVATE_KEY",
        "CREDENTIAL",
        "AUTH_KEY",
        "ACCESS_KEY",
    ]
    .iter()
    .any(|needle| upper.contains(needle))
}

fn status_color(status: &str, theme: &Palette) -> Color {
    match status {
        "READY" | "UP_TO_DATE" | "RUNNABLE" | "ACTIVE" | "CONDITION_SUCCEEDED" | "SUCCEEDED" => {
            theme.ok
        }
        "UPDATE_AVAILABLE" | "RECONCILING" | "PENDING" | "CONDITION_RECONCILING" => theme.warn,
        "NO_WINDOW" | "FAILED" | "SUSPENDED" | "CONDITION_FAILED" => theme.error,
        "SCHEDULED" => theme.info,
        _ => theme.fg,
    }
}

fn push_map_section(
    lines: &mut Vec<Line<'static>>,
    title: &str,
    map: &BTreeMap<String, String>,
    theme: &Palette,
) {
    lines.push(Line::from(""));
    lines.push(section(title, theme));
    if map.is_empty() {
        lines.push(Line::from("   (none)").dim());
    } else {
        for (k, v) in map {
            lines.push(kv(k, v.clone(), theme));
        }
    }
}

fn push_json_map_section(
    lines: &mut Vec<Line<'static>>,
    title: &str,
    obj: Option<&serde_json::Map<String, Value>>,
    theme: &Palette,
) {
    let Some(obj) = obj.filter(|m| !m.is_empty()) else {
        return;
    };
    let mut sorted = BTreeMap::new();
    for (k, v) in obj {
        let val = match v {
            Value::String(s) => s.clone(),
            other => other.to_string(),
        };
        sorted.insert(k.clone(), val);
    }
    push_map_section(lines, title, &sorted, theme);
}

fn format_probe(probe: &Value) -> String {
    let target = if let Some(http) = probe.get("httpGet") {
        let path = http.get("path").and_then(Value::as_str).unwrap_or("/");
        let port = http
            .get("port")
            .and_then(Value::as_u64)
            .map(|p| format!(":{p}"))
            .unwrap_or_default();
        format!("HTTP {path}{port}")
    } else if let Some(tcp) = probe.get("tcpSocket") {
        let port = tcp
            .get("port")
            .and_then(Value::as_u64)
            .map(|p| p.to_string())
            .unwrap_or_else(|| "?".into());
        format!("TCP :{port}")
    } else if let Some(grpc) = probe.get("grpc") {
        let svc = grpc.get("service").and_then(Value::as_str).unwrap_or("");
        let port = grpc
            .get("port")
            .and_then(Value::as_u64)
            .map(|p| format!(":{p}"))
            .unwrap_or_default();
        format!("gRPC {svc}{port}")
    } else {
        "configured".to_string()
    };
    let mut timing = Vec::new();
    if let Some(d) = probe.get("initialDelaySeconds").and_then(Value::as_u64) {
        timing.push(format!("delay={d}s"));
    }
    if let Some(p) = probe.get("periodSeconds").and_then(Value::as_u64) {
        timing.push(format!("period={p}s"));
    }
    if let Some(t) = probe.get("timeoutSeconds").and_then(Value::as_u64) {
        timing.push(format!("timeout={t}s"));
    }
    if let Some(f) = probe.get("failureThreshold").and_then(Value::as_u64) {
        timing.push(format!("fail={f}"));
    }
    if timing.is_empty() {
        target
    } else {
        format!("{target} ({})", timing.join(", "))
    }
}

fn push_run_containers(lines: &mut Vec<Line<'static>>, template: &Value, theme: &Palette) {
    let Some(containers) = template.get("containers").and_then(Value::as_array) else {
        return;
    };
    if containers.is_empty() {
        return;
    }
    lines.push(Line::from(""));
    lines.push(section(
        &format!("Containers ({})", containers.len()),
        theme,
    ));
    for (idx, c) in containers.iter().enumerate() {
        let cname = c
            .get("name")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or("default");
        lines.push(subsection(&format!("#{idx} {cname}"), theme));
        if let Some(img) = c.get("image").and_then(Value::as_str) {
            lines.push(kv_indent("Image", img, theme));
        }
        if let Some(cmd) = c.get("command").and_then(Value::as_array)
            && !cmd.is_empty()
        {
            let parts: Vec<&str> = cmd.iter().filter_map(Value::as_str).collect();
            lines.push(kv_indent("Command", parts.join(" "), theme));
        }
        if let Some(args) = c.get("args").and_then(Value::as_array)
            && !args.is_empty()
        {
            let parts: Vec<&str> = args.iter().filter_map(Value::as_str).collect();
            lines.push(kv_indent("Args", parts.join(" "), theme));
        }
        if let Some(wd) = c.get("workingDir").and_then(Value::as_str) {
            lines.push(kv_indent("Working Dir", wd, theme));
        }
        if let Some(ports) = c.get("ports").and_then(Value::as_array)
            && !ports.is_empty()
        {
            let formatted: Vec<String> = ports
                .iter()
                .map(|p| {
                    let pname = p.get("name").and_then(Value::as_str).unwrap_or("http1");
                    let num = p
                        .get("containerPort")
                        .and_then(Value::as_u64)
                        .map(|n| n.to_string())
                        .unwrap_or_else(|| "?".into());
                    format!("{pname}:{num}")
                })
                .collect();
            lines.push(kv_indent("Ports", formatted.join(", "), theme));
        }
        if let Some(res) = c.get("resources") {
            let cpu = raw_str(res, &["limits", "cpu"])
                .map(normalize_cpu)
                .unwrap_or_else(|| "-".into());
            let mem = raw_str(res, &["limits", "memory"])
                .map(normalize_memory)
                .unwrap_or_else(|| "-".into());
            let cpu_idle = match raw_bool(res, &["cpuIdle"]) {
                Some(true) => "throttled when idle",
                Some(false) => "always allocated",
                None => "-",
            };
            let boost = yes_no(raw_bool(res, &["startupCpuBoost"]));
            lines.push(kv_indent(
                "Resources",
                format!("{cpu} · {mem} · CPU idle: {cpu_idle} · Startup boost: {boost}"),
                theme,
            ));
        }
        if let Some(sp) = c.get("startupProbe") {
            lines.push(kv_indent("Startup Probe", format_probe(sp), theme));
        }
        if let Some(lp) = c.get("livenessProbe") {
            lines.push(kv_indent("Liveness Probe", format_probe(lp), theme));
        }
        if let Some(mounts) = c.get("volumeMounts").and_then(Value::as_array)
            && !mounts.is_empty()
        {
            let formatted: Vec<String> = mounts
                .iter()
                .map(|m| {
                    let name = m.get("name").and_then(Value::as_str).unwrap_or("?");
                    let mp = m.get("mountPath").and_then(Value::as_str).unwrap_or("?");
                    format!("{mp} ← {name}")
                })
                .collect();
            lines.push(kv_indent("Volume Mounts", formatted.join(", "), theme));
        }
        if let Some(envs) = c.get("env").and_then(Value::as_array)
            && !envs.is_empty()
        {
            lines.push(kv_indent(
                "Env Vars",
                format!("{} configured:", envs.len()),
                theme,
            ));
            for env in envs {
                let k = env.get("name").and_then(Value::as_str).unwrap_or("?");
                let v = if let Some(sv) = raw_val(env, &["valueSource", "secretKeyRef"]) {
                    let sec = sv.get("secret").and_then(Value::as_str).unwrap_or("?");
                    let ver = sv
                        .get("version")
                        .and_then(Value::as_str)
                        .unwrap_or("latest");
                    format!("secret:{}:{ver}", short_tail(sec))
                } else if let Some(val) = env.get("value").and_then(Value::as_str) {
                    if looks_sensitive_env(k) {
                        "*** (redacted)".to_string()
                    } else {
                        val.to_string()
                    }
                } else {
                    "-".to_string()
                };
                lines.push(Line::from(vec![
                    Span::styled(format!("       {k} = "), Style::default().fg(theme.dim)),
                    Span::raw(v),
                ]));
            }
        }
    }
}

fn push_run_volumes(lines: &mut Vec<Line<'static>>, template: &Value, theme: &Palette) {
    let Some(vols) = template.get("volumes").and_then(Value::as_array) else {
        return;
    };
    if vols.is_empty() {
        return;
    }
    lines.push(Line::from(""));
    lines.push(section(&format!("Volumes ({})", vols.len()), theme));
    for v in vols {
        let name = v.get("name").and_then(Value::as_str).unwrap_or("?");
        let desc = if let Some(sql) =
            raw_val(v, &["cloudSqlInstance", "instances"]).and_then(Value::as_array)
        {
            let insts: Vec<&str> = sql.iter().filter_map(Value::as_str).collect();
            format!("Cloud SQL: {}", insts.join(", "))
        } else if let Some(sec) = v.get("secret") {
            let sname = sec.get("secret").and_then(Value::as_str).unwrap_or("?");
            format!("Secret: {}", short_tail(sname))
        } else if let Some(gcs) = v.get("gcs") {
            let bucket = gcs.get("bucket").and_then(Value::as_str).unwrap_or("?");
            let ro = if gcs.get("readOnly").and_then(Value::as_bool) == Some(true) {
                " (ro)"
            } else {
                ""
            };
            format!("GCS: gs://{bucket}{ro}")
        } else if let Some(nfs) = v.get("nfs") {
            let srv = nfs.get("server").and_then(Value::as_str).unwrap_or("?");
            let path = nfs.get("path").and_then(Value::as_str).unwrap_or("/");
            format!("NFS: {srv}:{path}")
        } else if let Some(ed) = v.get("emptyDir") {
            let med = ed.get("medium").and_then(Value::as_str).unwrap_or("MEMORY");
            let lim = ed
                .get("sizeLimit")
                .and_then(Value::as_str)
                .unwrap_or("default");
            format!("EmptyDir ({med}, limit={lim})")
        } else {
            "custom".to_string()
        };
        lines.push(kv(name, desc, theme));
    }
}

fn build_run_lines(
    r: &kctl_resources::cloudrun::RunResource,
    theme: &Palette,
) -> Vec<Line<'static>> {
    let status = r.status_display();
    let template = match r.kind {
        RunKind::Service => r.raw.get("template").cloned().unwrap_or(Value::Null),
        RunKind::Job => raw_val(&r.raw, &["template", "template"])
            .cloned()
            .unwrap_or(Value::Null),
    };

    let mut lines = vec![
        section("Overview", theme),
        kv("Name", r.name.clone(), theme),
        kv("Full Name", r.full_name.clone(), theme),
        kv("Kind", r.kind.label(), theme),
        kv("Project", r.project.clone(), theme),
        kv("Region", r.location.clone(), theme),
        kv_colored("Status", &status, status_color(&status, theme), theme),
        kv(
            "Launch Stage",
            raw_str(&r.raw, &["launchStage"]).unwrap_or("-"),
            theme,
        ),
        kv(
            "Generation",
            format!(
                "{} (observed: {})",
                raw_scalar(&r.raw, &["generation"]).unwrap_or_else(|| "-".into()),
                raw_scalar(&r.raw, &["observedGeneration"]).unwrap_or_else(|| "-".into())
            ),
            theme,
        ),
        kv("URI", r.uri.as_deref().unwrap_or("-"), theme),
    ];
    if let Some(urls) = r.raw.get("urls").and_then(Value::as_array)
        && urls.len() > 1
    {
        let all: Vec<&str> = urls.iter().filter_map(Value::as_str).collect();
        lines.push(kv("All URLs", all.join(", "), theme));
    }
    lines.push(kv(
        "Creator",
        raw_str(&r.raw, &["creator"]).unwrap_or("-"),
        theme,
    ));
    lines.push(kv(
        "Last Modifier",
        raw_str(&r.raw, &["lastModifier"]).unwrap_or("-"),
        theme,
    ));
    lines.push(kv(
        "Created",
        raw_str(&r.raw, &["createTime"]).unwrap_or("-"),
        theme,
    ));
    lines.push(kv(
        "Updated",
        raw_str(&r.raw, &["updateTime"]).unwrap_or("-"),
        theme,
    ));
    lines.push(kv(
        "Deletion Protection",
        yes_no(raw_bool(&r.raw, &["deletionProtection"])),
        theme,
    ));
    lines.push(kv("ETag", r.etag.as_deref().unwrap_or("-"), theme));

    // Containers & Volumes
    push_run_containers(&mut lines, &template, theme);
    push_run_volumes(&mut lines, &template, theme);

    // Scaling / Execution / Traffic
    lines.push(Line::from(""));
    match r.kind {
        RunKind::Service => {
            lines.push(section("Scaling, Runtime & Traffic", theme));
            lines.push(kv(
                "CPU / Memory",
                format!(
                    "{} / {}",
                    r.cpu_display().unwrap_or_else(|| "-".into()),
                    r.memory_display().unwrap_or_else(|| "-".into())
                ),
                theme,
            ));
            lines.push(kv(
                "Instances (min / max)",
                format!("{} / {}", r.min_display(), r.max_display()),
                theme,
            ));
            lines.push(kv(
                "Concurrency",
                r.concurrency
                    .map(|c| c.to_string())
                    .unwrap_or_else(|| "-".into()),
                theme,
            ));
            lines.push(kv(
                "Request Timeout",
                raw_str(&template, &["timeout"]).unwrap_or("-"),
                theme,
            ));
            lines.push(kv(
                "Execution Env",
                raw_str(&template, &["executionEnvironment"]).unwrap_or("-"),
                theme,
            ));
            lines.push(kv(
                "Session Affinity",
                yes_no(raw_bool(&template, &["sessionAffinity"])),
                theme,
            ));
            lines.push(kv(
                "Latest Ready Rev",
                r.latest_ready_revision
                    .as_deref()
                    .map(short_tail)
                    .unwrap_or("-"),
                theme,
            ));
            lines.push(kv(
                "Latest Created Rev",
                raw_str(&r.raw, &["latestCreatedRevision"])
                    .map(short_tail)
                    .unwrap_or("-"),
                theme,
            ));
            if let Some(traffic) = r
                .raw
                .get("trafficStatuses")
                .or_else(|| r.raw.get("traffic"))
                .and_then(Value::as_array)
                && !traffic.is_empty()
            {
                for (i, t) in traffic.iter().enumerate() {
                    let pct = t.get("percent").and_then(Value::as_u64).unwrap_or(0);
                    let rev = t
                        .get("revision")
                        .and_then(Value::as_str)
                        .map(short_tail)
                        .or_else(|| t.get("type").and_then(Value::as_str))
                        .unwrap_or("LATEST");
                    let tag = t
                        .get("tag")
                        .and_then(Value::as_str)
                        .map(|s| format!(" [tag:{s}]"))
                        .unwrap_or_default();
                    let label = if i == 0 { "Traffic Split" } else { "" };
                    lines.push(kv(label, format!("{pct}% → {rev}{tag}"), theme));
                }
            }
        }
        RunKind::Job => {
            let exec_tpl = r.raw.get("template").cloned().unwrap_or(Value::Null);
            lines.push(section("Job Execution", theme));
            lines.push(kv(
                "CPU / Memory",
                format!(
                    "{} / {}",
                    r.cpu_display().unwrap_or_else(|| "-".into()),
                    r.memory_display().unwrap_or_else(|| "-".into())
                ),
                theme,
            ));
            lines.push(kv(
                "Task Count",
                raw_scalar(&exec_tpl, &["taskCount"]).unwrap_or_else(|| "-".into()),
                theme,
            ));
            lines.push(kv(
                "Parallelism",
                raw_scalar(&exec_tpl, &["parallelism"]).unwrap_or_else(|| "-".into()),
                theme,
            ));
            lines.push(kv(
                "Max Retries",
                raw_scalar(&template, &["maxRetries"]).unwrap_or_else(|| "-".into()),
                theme,
            ));
            lines.push(kv(
                "Task Timeout",
                raw_str(&template, &["timeout"]).unwrap_or("-"),
                theme,
            ));
            lines.push(kv(
                "Execution Env",
                raw_str(&template, &["executionEnvironment"]).unwrap_or("-"),
                theme,
            ));
            lines.push(kv(
                "Execution Count",
                raw_scalar(&r.raw, &["executionCount"]).unwrap_or_else(|| "0".into()),
                theme,
            ));
            if let Some(le) = r.raw.get("latestCreatedExecution") {
                let ename = le
                    .get("name")
                    .and_then(Value::as_str)
                    .map(short_tail)
                    .unwrap_or("-");
                let cstat = le
                    .get("completionStatus")
                    .and_then(Value::as_str)
                    .unwrap_or("-");
                let ctime = le
                    .get("completionTime")
                    .or_else(|| le.get("createTime"))
                    .and_then(Value::as_str)
                    .unwrap_or("-");
                lines.push(kv(
                    "Latest Execution",
                    format!("{ename} ({cstat} @ {ctime})"),
                    theme,
                ));
            }
        }
    }

    // Networking & Security
    lines.push(Line::from(""));
    lines.push(section("Networking & Security", theme));
    lines.push(kv("Ingress", r.ingress.as_deref().unwrap_or("-"), theme));
    lines.push(kv(
        "Service Account",
        raw_str(&template, &["serviceAccount"]).unwrap_or("-"),
        theme,
    ));
    lines.push(kv(
        "Invoker IAM Check",
        match raw_bool(&r.raw, &["invokerIamDisabled"]) {
            Some(true) => "disabled (public / unauthenticated allowed)",
            Some(false) => "enforced",
            None => "-",
        },
        theme,
    ));
    lines.push(kv(
        "VPC Egress",
        r.vpc_egress.as_deref().unwrap_or("-"),
        theme,
    ));
    lines.push(kv(
        "VPC Connector",
        r.vpc_connector.as_deref().unwrap_or("-"),
        theme,
    ));
    lines.push(kv(
        "VPC Subnet",
        r.vpc_subnet.as_deref().unwrap_or("-"),
        theme,
    ));
    if let Some(ni) = raw_val(&template, &["vpcAccess", "networkInterfaces"])
        .and_then(Value::as_array)
        .and_then(|a| a.first())
    {
        if let Some(net) = ni.get("network").and_then(Value::as_str) {
            lines.push(kv("Direct VPC Network", net, theme));
        }
        if let Some(tags) = ni.get("tags").and_then(Value::as_array)
            && !tags.is_empty()
        {
            let joined: Vec<&str> = tags.iter().filter_map(Value::as_str).collect();
            lines.push(kv("Direct VPC Tags", joined.join(", "), theme));
        }
    }
    if let Some(cmek) = raw_str(&template, &["encryptionKey"]) {
        lines.push(kv("CMEK Key", cmek, theme));
    }
    if let Some(binauth) = raw_val(&r.raw, &["binaryAuthorization"]) {
        let mode = if binauth.get("useDefault").and_then(Value::as_bool) == Some(true) {
            "default policy"
        } else {
            binauth
                .get("policy")
                .and_then(Value::as_str)
                .unwrap_or("configured")
        };
        lines.push(kv("Binary Auth", mode, theme));
    }
    if let Some(auds) = r.raw.get("customAudiences").and_then(Value::as_array)
        && !auds.is_empty()
    {
        let joined: Vec<&str> = auds.iter().filter_map(Value::as_str).collect();
        lines.push(kv("Custom Audiences", joined.join(", "), theme));
    }

    // Conditions
    if let Some(conds) = r.raw.get("conditions").and_then(Value::as_array)
        && !conds.is_empty()
    {
        lines.push(Line::from(""));
        lines.push(section(&format!("Conditions ({})", conds.len()), theme));
        for c in conds {
            let ctype = c.get("type").and_then(Value::as_str).unwrap_or("?");
            let state = c.get("state").and_then(Value::as_str).unwrap_or("?");
            let msg = c
                .get("message")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(|m| format!(" — {m}"))
                .unwrap_or_default();
            let ts = c
                .get("lastTransitionTime")
                .and_then(Value::as_str)
                .map(|t| format!(" ({t})"))
                .unwrap_or_default();
            lines.push(kv_colored(
                ctype,
                format!("{state}{msg}{ts}"),
                status_color(state, theme),
                theme,
            ));
        }
    }

    push_map_section(&mut lines, "Labels", &r.labels, theme);
    push_json_map_section(
        &mut lines,
        "Annotations",
        r.raw.get("annotations").and_then(Value::as_object),
        theme,
    );
    lines
}

fn build_ma_lines(
    m: &kctl_resources::maintenance::MaResource,
    theme: &Palette,
) -> Vec<Line<'static>> {
    let mut lines = vec![
        section("Overview", theme),
        kv("Service", m.service.label(), theme),
        kv("Name", m.name.clone(), theme),
        kv("Project", m.project.clone(), theme),
        kv("Region", m.location.clone(), theme),
        kv_colored(
            "State",
            m.state.as_deref().unwrap_or("-"),
            status_color(m.state.as_deref().unwrap_or(""), theme),
            theme,
        ),
        kv_colored(
            "Maintenance Status",
            &m.status,
            status_color(&m.status, theme),
            theme,
        ),
        kv(
            "Database Engine",
            m.database_version.as_deref().unwrap_or("-"),
            theme,
        ),
        kv("Tier", m.tier.as_deref().unwrap_or("-"), theme),
    ];
    if let Some(mem) = m.memory_size_gb {
        lines.push(kv("Memory", format!("{mem:.1} GB"), theme));
    }

    lines.push(Line::from(""));
    lines.push(section("Maintenance", theme));
    lines.push(kv("Window", m.window_display(), theme));
    lines.push(kv(
        "Update Track",
        m.update_track.as_deref().unwrap_or("-"),
        theme,
    ));
    lines.push(kv(
        "Current Version",
        m.current_version.as_deref().unwrap_or("-"),
        theme,
    ));
    lines.push(kv(
        "Latest Version",
        m.latest_version.as_deref().unwrap_or("-"),
        theme,
    ));
    lines.push(kv(
        "Scheduled Start",
        m.scheduled_start.as_deref().unwrap_or("-"),
        theme,
    ));
    if !m.available_versions.is_empty() {
        lines.push(kv(
            "Available Versions",
            m.available_versions.join(", "),
            theme,
        ));
    }

    match m.service {
        kctl_resources::maintenance::ServiceKind::Sql => {
            lines.push(Line::from(""));
            lines.push(section("Instance & Storage", theme));
            lines.push(kv(
                "Edition",
                raw_str(&m.raw, &["settings", "edition"]).unwrap_or("-"),
                theme,
            ));
            lines.push(kv(
                "Primary Zone",
                raw_str(&m.raw, &["gceZone"]).unwrap_or("-"),
                theme,
            ));
            if let Some(sz) = raw_str(&m.raw, &["secondaryGceZone"]) {
                lines.push(kv("Secondary Zone", sz, theme));
            }
            lines.push(kv(
                "Created",
                raw_str(&m.raw, &["createTime"]).unwrap_or("-"),
                theme,
            ));
            lines.push(kv(
                "Availability Type",
                raw_str(&m.raw, &["settings", "availabilityType"]).unwrap_or("-"),
                theme,
            ));
            lines.push(kv(
                "Activation Policy",
                raw_str(&m.raw, &["settings", "activationPolicy"]).unwrap_or("-"),
                theme,
            ));
            lines.push(kv(
                "Pricing Plan",
                raw_str(&m.raw, &["settings", "pricingPlan"]).unwrap_or("-"),
                theme,
            ));
            let disk_size = raw_scalar(&m.raw, &["settings", "dataDiskSizeGb"])
                .map(|s| format!("{s} GB"))
                .unwrap_or_else(|| "-".into());
            lines.push(kv("Disk Size", disk_size, theme));
            lines.push(kv(
                "Disk Type",
                raw_str(&m.raw, &["settings", "dataDiskType"]).unwrap_or("-"),
                theme,
            ));
            let resize_limit = raw_scalar(&m.raw, &["settings", "storageAutoResizeLimit"])
                .filter(|s| s != "0")
                .map(|s| format!(" (limit {s} GB)"))
                .unwrap_or_default();
            lines.push(kv(
                "Storage Auto-Resize",
                format!(
                    "{}{resize_limit}",
                    yes_no(raw_bool(&m.raw, &["settings", "storageAutoResize"]))
                ),
                theme,
            ));
            lines.push(kv(
                "Deletion Protection",
                yes_no(raw_bool(&m.raw, &["settings", "deletionProtectionEnabled"])),
                theme,
            ));
            lines.push(kv(
                "Query Insights",
                yes_no(raw_bool(
                    &m.raw,
                    &["settings", "insightsConfig", "queryInsightsEnabled"],
                )),
                theme,
            ));

            lines.push(Line::from(""));
            lines.push(section("Backups & Recovery", theme));
            lines.push(kv(
                "Automated Backups",
                yes_no(raw_bool(
                    &m.raw,
                    &["settings", "backupConfiguration", "enabled"],
                )),
                theme,
            ));
            lines.push(kv(
                "Backup Start Time",
                raw_str(&m.raw, &["settings", "backupConfiguration", "startTime"]).unwrap_or("-"),
                theme,
            ));
            lines.push(kv(
                "Backup Location",
                raw_str(&m.raw, &["settings", "backupConfiguration", "location"]).unwrap_or("-"),
                theme,
            ));
            lines.push(kv(
                "Point-in-Time Recov",
                yes_no(raw_bool(
                    &m.raw,
                    &[
                        "settings",
                        "backupConfiguration",
                        "pointInTimeRecoveryEnabled",
                    ],
                )),
                theme,
            ));
            lines.push(kv(
                "Retained Backups",
                raw_scalar(
                    &m.raw,
                    &[
                        "settings",
                        "backupConfiguration",
                        "backupRetentionSettings",
                        "retainedBackups",
                    ],
                )
                .unwrap_or_else(|| "-".into()),
                theme,
            ));
            lines.push(kv(
                "Tx Log Retention",
                raw_scalar(
                    &m.raw,
                    &[
                        "settings",
                        "backupConfiguration",
                        "transactionLogRetentionDays",
                    ],
                )
                .map(|d| format!("{d} days"))
                .unwrap_or_else(|| "-".into()),
                theme,
            ));

            lines.push(Line::from(""));
            lines.push(section("Networking & Security", theme));
            lines.push(kv(
                "Connection Name",
                raw_str(&m.raw, &["connectionName"]).unwrap_or("-"),
                theme,
            ));
            if let Some(ips) = m.raw.get("ipAddresses").and_then(Value::as_array) {
                for ip in ips {
                    let addr = ip.get("ipAddress").and_then(Value::as_str).unwrap_or("-");
                    let kind = ip.get("type").and_then(Value::as_str).unwrap_or("IP");
                    lines.push(kv(&format!("IP ({kind})"), addr, theme));
                }
            }
            lines.push(kv(
                "Public IPv4",
                yes_no(raw_bool(
                    &m.raw,
                    &["settings", "ipConfiguration", "ipv4Enabled"],
                )),
                theme,
            ));
            lines.push(kv(
                "Private Network",
                raw_str(&m.raw, &["settings", "ipConfiguration", "privateNetwork"])
                    .map(short_tail)
                    .unwrap_or("-"),
                theme,
            ));
            if let Some(range) =
                raw_str(&m.raw, &["settings", "ipConfiguration", "allocatedIpRange"])
            {
                lines.push(kv("Allocated IP Range", range, theme));
            }
            lines.push(kv(
                "SSL / TLS Mode",
                raw_str(&m.raw, &["settings", "ipConfiguration", "sslMode"])
                    .or_else(|| {
                        raw_bool(&m.raw, &["settings", "ipConfiguration", "requireSsl"])
                            .map(|b| if b { "requireSsl" } else { "optional" })
                    })
                    .unwrap_or("-"),
                theme,
            ));
            if let Some(psc) = raw_bool(
                &m.raw,
                &["settings", "ipConfiguration", "pscConfig", "pscEnabled"],
            ) {
                lines.push(kv("Private Service Conn", yes_no(Some(psc)), theme));
            }
            if let Some(cmek) = raw_str(&m.raw, &["diskEncryptionConfiguration", "kmsKeyName"]) {
                lines.push(kv("CMEK Key", cmek, theme));
            }
            if let Some(auth_nets) = raw_val(
                &m.raw,
                &["settings", "ipConfiguration", "authorizedNetworks"],
            )
            .and_then(Value::as_array)
                && !auth_nets.is_empty()
            {
                for (i, n) in auth_nets.iter().enumerate() {
                    let nname = n.get("name").and_then(Value::as_str).unwrap_or("unnamed");
                    let cidr = n.get("value").and_then(Value::as_str).unwrap_or("?");
                    let label = if i == 0 { "Authorized Networks" } else { "" };
                    lines.push(kv(label, format!("{cidr} ({nname})"), theme));
                }
            }

            if let Some(flags) =
                raw_val(&m.raw, &["settings", "databaseFlags"]).and_then(Value::as_array)
                && !flags.is_empty()
            {
                let mut sorted = BTreeMap::new();
                for fl in flags {
                    let k = fl.get("name").and_then(Value::as_str).unwrap_or("?");
                    let v = fl.get("value").and_then(Value::as_str).unwrap_or("");
                    sorted.insert(k.to_string(), v.to_string());
                }
                push_map_section(&mut lines, "Database Flags", &sorted, theme);
            }
            push_json_map_section(
                &mut lines,
                "Labels",
                raw_val(&m.raw, &["settings", "userLabels"]).and_then(Value::as_object),
                theme,
            );
        }
        kctl_resources::maintenance::ServiceKind::Redis => {
            lines.push(Line::from(""));
            lines.push(section("Capacity & Persistence", theme));
            lines.push(kv(
                "Full Name",
                raw_str(&m.raw, &["name"]).unwrap_or("-"),
                theme,
            ));
            if let Some(msg) = raw_str(&m.raw, &["statusMessage"]) {
                lines.push(kv("Status Message", msg, theme));
            }
            lines.push(kv(
                "Created",
                raw_str(&m.raw, &["createTime"]).unwrap_or("-"),
                theme,
            ));
            if let Some(alt) = raw_str(&m.raw, &["alternativeLocationId"]) {
                lines.push(kv("Alt Location", alt, theme));
            }
            lines.push(kv(
                "Replica Count",
                raw_scalar(&m.raw, &["replicaCount"]).unwrap_or_else(|| "0".into()),
                theme,
            ));
            lines.push(kv(
                "Read Replicas Mode",
                raw_str(&m.raw, &["readReplicasMode"]).unwrap_or("-"),
                theme,
            ));
            lines.push(kv(
                "Persistence Mode",
                raw_str(&m.raw, &["persistenceConfig", "persistenceMode"]).unwrap_or("-"),
                theme,
            ));
            if let Some(rdb) = raw_str(&m.raw, &["persistenceConfig", "rdbSnapshotPeriod"]) {
                lines.push(kv("RDB Snapshot Period", rdb, theme));
            }
            if let Some(nodes) = m.raw.get("nodes").and_then(Value::as_array)
                && !nodes.is_empty()
            {
                let list: Vec<String> = nodes
                    .iter()
                    .map(|n| {
                        let id = n.get("id").and_then(Value::as_str).unwrap_or("?");
                        let z = n.get("zone").and_then(Value::as_str).unwrap_or("?");
                        format!("{id} ({z})")
                    })
                    .collect();
                lines.push(kv("Nodes", list.join(", "), theme));
            }

            lines.push(Line::from(""));
            lines.push(section("Networking & Security", theme));
            let host = raw_str(&m.raw, &["host"]).unwrap_or("-");
            let port = raw_scalar(&m.raw, &["port"]).unwrap_or_else(|| "-".into());
            lines.push(kv("Primary Endpoint", format!("{host}:{port}"), theme));
            if let Some(rh) = raw_str(&m.raw, &["readEndpoint"]) {
                let rp = raw_scalar(&m.raw, &["readEndpointPort"]).unwrap_or_else(|| port.clone());
                lines.push(kv("Read Endpoint", format!("{rh}:{rp}"), theme));
            }
            lines.push(kv(
                "Authorized Network",
                raw_str(&m.raw, &["authorizedNetwork"])
                    .map(short_tail)
                    .unwrap_or("-"),
                theme,
            ));
            lines.push(kv(
                "Connect Mode",
                raw_str(&m.raw, &["connectMode"]).unwrap_or("-"),
                theme,
            ));
            lines.push(kv(
                "Reserved IP Range",
                raw_str(&m.raw, &["reservedIpRange"]).unwrap_or("-"),
                theme,
            ));
            lines.push(kv(
                "Transit Encryption",
                raw_str(&m.raw, &["transitEncryptionMode"]).unwrap_or("-"),
                theme,
            ));
            lines.push(kv(
                "Auth Enabled",
                yes_no(raw_bool(&m.raw, &["authEnabled"])),
                theme,
            ));
            if let Some(cmek) = raw_str(&m.raw, &["customerManagedKey"]) {
                lines.push(kv("CMEK Key", cmek, theme));
            }

            push_json_map_section(
                &mut lines,
                "Redis Configs",
                m.raw.get("redisConfigs").and_then(Value::as_object),
                theme,
            );
            push_json_map_section(
                &mut lines,
                "Labels",
                m.raw.get("labels").and_then(Value::as_object),
                theme,
            );
        }
        kctl_resources::maintenance::ServiceKind::AlloyDb => {
            lines.push(Line::from(""));
            lines.push(section("Cluster & Architecture", theme));
            lines.push(kv(
                "Full Name",
                raw_str(&m.raw, &["name"]).unwrap_or("-"),
                theme,
            ));
            lines.push(kv(
                "Cluster Type",
                raw_str(&m.raw, &["clusterType"]).unwrap_or("-"),
                theme,
            ));
            lines.push(kv(
                "Subscription Type",
                raw_str(&m.raw, &["subscriptionType"]).unwrap_or("-"),
                theme,
            ));
            lines.push(kv(
                "Created",
                raw_str(&m.raw, &["createTime"]).unwrap_or("-"),
                theme,
            ));
            lines.push(kv(
                "Updated",
                raw_str(&m.raw, &["updateTime"]).unwrap_or("-"),
                theme,
            ));
            if let Some(uid) = raw_str(&m.raw, &["uid"]) {
                lines.push(kv("UID", uid, theme));
            }

            lines.push(Line::from(""));
            lines.push(section("Networking, Backup & Security", theme));
            lines.push(kv(
                "Network",
                raw_str(&m.raw, &["networkConfig", "network"])
                    .or_else(|| raw_str(&m.raw, &["network"]))
                    .map(short_tail)
                    .unwrap_or("-"),
                theme,
            ));
            if let Some(range) = raw_str(&m.raw, &["networkConfig", "allocatedIpRange"]) {
                lines.push(kv("Allocated IP Range", range, theme));
            }
            lines.push(kv(
                "PSC Enabled",
                yes_no(raw_bool(&m.raw, &["pscConfig", "pscEnabled"])),
                theme,
            ));
            lines.push(kv(
                "Automated Backup",
                yes_no(raw_bool(&m.raw, &["automatedBackupPolicy", "enabled"])),
                theme,
            ));
            if let Some(loc) = raw_str(&m.raw, &["automatedBackupPolicy", "location"]) {
                lines.push(kv("Backup Location", loc, theme));
            }
            lines.push(kv(
                "Continuous Backup",
                yes_no(raw_bool(&m.raw, &["continuousBackupConfig", "enabled"])),
                theme,
            ));
            if let Some(days) =
                raw_scalar(&m.raw, &["continuousBackupConfig", "recoveryWindowDays"])
            {
                lines.push(kv("Recovery Window", format!("{days} days"), theme));
            }
            if let Some(cmek) = raw_str(&m.raw, &["encryptionConfig", "kmsKeyName"]) {
                lines.push(kv("CMEK Key", cmek, theme));
            }
            if let Some(enc_type) = raw_str(&m.raw, &["encryptionInfo", "encryptionType"]) {
                lines.push(kv("Encryption Type", enc_type, theme));
            }

            push_json_map_section(
                &mut lines,
                "Labels",
                m.raw.get("labels").and_then(Value::as_object),
                theme,
            );
            push_json_map_section(
                &mut lines,
                "Annotations",
                m.raw.get("annotations").and_then(Value::as_object),
                theme,
            );
        }
    }
    lines
}

fn build_cai_lines(a: &kctl_resources::cai::CaiAsset, theme: &Palette) -> Vec<Line<'static>> {
    let mut lines = vec![
        section("Overview", theme),
        kv("Name", a.name.clone(), theme),
        kv(
            "Display Name",
            if a.display_name.is_empty() {
                "-"
            } else {
                &a.display_name
            },
            theme,
        ),
        kv("Asset Type", short_type(&a.asset_type), theme),
        kv("Full Type", a.asset_type.clone(), theme),
        kv("Project", a.project.clone(), theme),
        kv("Location", a.location.clone(), theme),
        kv_colored("State", &a.state, status_color(&a.state, theme), theme),
    ];
    if let Some(desc) = raw_str(&a.raw, &["description"]).filter(|s| !s.is_empty()) {
        lines.push(kv("Description", desc, theme));
    }
    if let Some(ct) = raw_str(&a.raw, &["createTime"]) {
        lines.push(kv("Created", ct, theme));
    }
    if let Some(ut) = raw_str(&a.raw, &["updateTime"]) {
        lines.push(kv("Updated", ut, theme));
    }
    lines.push(Line::from(""));
    lines.push(section("Hierarchy", theme));
    lines.push(kv("Full Resource Name", a.full_name.clone(), theme));
    lines.push(kv(
        "Parent",
        raw_str(&a.raw, &["parentFullResourceName"]).unwrap_or("-"),
        theme,
    ));
    if let Some(org) = raw_str(&a.raw, &["organization"]) {
        lines.push(kv("Organization", org, theme));
    }
    if let Some(folders) = a.raw.get("folders").and_then(Value::as_array)
        && !folders.is_empty()
    {
        let joined: Vec<&str> = folders.iter().filter_map(Value::as_str).collect();
        lines.push(kv("Folders", joined.join(" → "), theme));
    }
    if let Some(tags) = a.raw.get("networkTags").and_then(Value::as_array)
        && !tags.is_empty()
    {
        let joined: Vec<&str> = tags.iter().filter_map(Value::as_str).collect();
        lines.push(kv("Network Tags", joined.join(", "), theme));
    }
    push_json_map_section(
        &mut lines,
        "Additional Attributes",
        a.raw.get("additionalAttributes").and_then(Value::as_object),
        theme,
    );
    if let Some(vrs) = a.raw.get("versionedResources").and_then(Value::as_array)
        && !vrs.is_empty()
    {
        for (idx, vr) in vrs.iter().enumerate() {
            let ver = vr
                .get("version")
                .and_then(Value::as_str)
                .unwrap_or("unknown");
            lines.push(Line::from(""));
            lines.push(section(&format!("Resource Spec ({ver} #{idx})"), theme));
            if let Some(res) = vr.get("resource") {
                push_json_tree(&mut lines, res, 0, theme);
            }
        }
    }
    push_map_section(&mut lines, "Labels", &a.labels, theme);
    lines
}

fn push_json_tree(lines: &mut Vec<Line<'static>>, val: &Value, depth: usize, theme: &Palette) {
    const MAX_DEPTH: usize = 5;
    let indent = "   ".to_string() + &"  ".repeat(depth);
    match val {
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            for k in keys {
                let v = &map[k];
                match v {
                    Value::Null => {}
                    Value::String(s) => {
                        let shown = if looks_sensitive_env(k) {
                            "*** (redacted)"
                        } else {
                            s.as_str()
                        };
                        lines.push(Line::from(vec![
                            Span::styled(format!("{indent}{k}: "), Style::default().fg(theme.dim)),
                            Span::raw(shown.to_string()),
                        ]));
                    }
                    Value::Number(n) => {
                        lines.push(Line::from(vec![
                            Span::styled(format!("{indent}{k}: "), Style::default().fg(theme.dim)),
                            Span::raw(n.to_string()),
                        ]));
                    }
                    Value::Bool(b) => {
                        lines.push(Line::from(vec![
                            Span::styled(format!("{indent}{k}: "), Style::default().fg(theme.dim)),
                            Span::raw(b.to_string()),
                        ]));
                    }
                    Value::Array(arr) if arr.is_empty() => {}
                    Value::Object(o) if o.is_empty() => {}
                    _ if depth >= MAX_DEPTH => {
                        lines.push(Line::from(vec![
                            Span::styled(format!("{indent}{k}: "), Style::default().fg(theme.dim)),
                            Span::raw(v.to_string()),
                        ]));
                    }
                    _ => {
                        lines.push(Line::from(Span::styled(
                            format!("{indent}{k}:"),
                            Style::default().fg(theme.info),
                        )));
                        push_json_tree(lines, v, depth + 1, theme);
                    }
                }
            }
        }
        Value::Array(arr) => {
            for (i, item) in arr.iter().enumerate() {
                match item {
                    Value::String(s) => {
                        lines.push(Line::from(format!("{indent}- {s}")));
                    }
                    Value::Number(n) => {
                        lines.push(Line::from(format!("{indent}- {n}")));
                    }
                    Value::Bool(b) => {
                        lines.push(Line::from(format!("{indent}- {b}")));
                    }
                    _ if depth >= MAX_DEPTH => {
                        lines.push(Line::from(format!("{indent}- {item}")));
                    }
                    _ => {
                        lines.push(Line::from(Span::styled(
                            format!("{indent}[{i}]"),
                            Style::default().fg(theme.dim),
                        )));
                        push_json_tree(lines, item, depth + 1, theme);
                    }
                }
            }
        }
        other => {
            lines.push(Line::from(format!("{indent}{other}")));
        }
    }
}

fn build_body_lines(detail: &DetailState, theme: &Palette) -> Vec<Line<'static>> {
    if detail.raw_json {
        let mut raw = detail.row.raw().clone();
        kctl_core::redact::redact_value(&mut raw);
        let text = serde_json::to_string_pretty(&raw).unwrap_or_default();
        text.lines().map(|l| Line::from(l.to_string())).collect()
    } else {
        match &detail.row {
            Row::Run(r) => build_run_lines(r, theme),
            Row::Ma(m) => build_ma_lines(m, theme),
            Row::Cai(a) => build_cai_lines(a, theme),
        }
    }
}

/// Return 0-based line indices in the current detail view matching `detail.search`
/// (case-insensitive). Used by `keys.rs` for live search jumping and `n`/`N`.
pub(crate) fn detail_match_lines(detail: &DetailState, theme: &Palette) -> Vec<u16> {
    let q = detail.search.trim().to_ascii_lowercase();
    if q.is_empty() {
        return Vec::new();
    }
    build_body_lines(detail, theme)
        .iter()
        .enumerate()
        .filter_map(|(i, line)| {
            if line.to_string().to_ascii_lowercase().contains(&q) {
                u16::try_from(i).ok()
            } else {
                None
            }
        })
        .collect()
}

fn highlight_line(
    line: Line<'static>,
    needle_lower: &str,
    active: bool,
    theme: &Palette,
) -> Line<'static> {
    let hl_style = if active {
        Style::default()
            .bg(theme.accent)
            .fg(Color::Black)
            .add_modifier(Modifier::BOLD)
    } else {
        Style::default()
            .bg(theme.warn)
            .fg(Color::Black)
            .add_modifier(Modifier::BOLD)
    };
    let mut out_spans = Vec::with_capacity(line.spans.len() + 2);
    for span in line.spans {
        let text = span.content.as_ref();
        let lower = text.to_ascii_lowercase();
        if !lower.contains(needle_lower) {
            out_spans.push(span);
            continue;
        }
        let base = span.style;
        let mut start = 0;
        while let Some(pos) = lower[start..].find(needle_lower) {
            let abs = start + pos;
            if abs > start {
                out_spans.push(Span::styled(text[start..abs].to_string(), base));
            }
            let end = (abs + needle_lower.len()).min(text.len());
            out_spans.push(Span::styled(text[abs..end].to_string(), hl_style));
            start = end;
        }
        if start < text.len() {
            out_spans.push(Span::styled(text[start..].to_string(), base));
        }
    }
    Line::from(out_spans).style(line.style)
}

pub(super) fn render_detail(f: &mut Frame, area: Rect, detail: &mut DetailState, app: &App) {
    let mode = if detail.raw_json {
        "Raw JSON"
    } else {
        "Structured"
    };

    let needle = detail.search.trim().to_ascii_lowercase();
    let active_line = detail.match_lines.get(detail.match_idx).copied();
    let key = (detail.raw_json, needle.clone(), active_line);
    if detail.cache_key.as_ref() != Some(&key) {
        let mut built = build_body_lines(detail, &app.theme);
        if !needle.is_empty() {
            built = built
                .into_iter()
                .enumerate()
                .map(|(i, line)| {
                    let is_active = active_line.is_some_and(|al| usize::from(al) == i);
                    highlight_line(line, &needle, is_active, &app.theme)
                })
                .collect();
        }
        detail.cached_lines = built;
        detail.cache_key = Some(key);
    }
    let total_lines = detail.cached_lines.len();

    let cur_line = (detail.scroll as usize + 1).min(total_lines.max(1));
    let title = format!(
        " {} · {mode} ({cur_line}/{total_lines}) [/ search · J JSON · w wrap · l logs · M monitor · Esc back] ",
        detail.title
    );
    let block = Block::bordered()
        .border_style(Style::default().fg(app.theme.border_focused))
        .title(Line::from(title).bold());
    let inner = block.inner(area);
    f.render_widget(block, area);
    if inner.height == 0 || inner.width == 0 {
        return;
    }

    let show_search = detail.searching || !detail.search.is_empty();
    let (body_area, search_area) = if show_search && inner.height >= 2 {
        (
            Rect::new(inner.x, inner.y, inner.width, inner.height - 1),
            Some(Rect::new(
                inner.x,
                inner.y + inner.height - 1,
                inner.width,
                1,
            )),
        )
    } else {
        (inner, None)
    };

    let max_scroll = total_lines
        .saturating_sub(body_area.height as usize)
        .min(u16::MAX as usize) as u16;
    let scroll = detail.scroll.min(max_scroll);

    let mut p = Paragraph::new(detail.cached_lines.as_slice()).scroll((scroll, 0));
    if app.detail_wrap {
        p = p.wrap(Wrap { trim: false });
    }
    f.render_widget(p, body_area);

    if let Some(sa) = search_area {
        let count = detail.match_lines.len();
        let status_text = if detail.searching {
            format!(
                " / {}█   ({count} matches · Enter confirm · Esc clear)",
                detail.search
            )
        } else if count == 0 {
            format!(" / {}   (no matches · / edit · Esc clear)", detail.search)
        } else {
            format!(
                " / {}   (match {}/{count} · n/N next/prev · / edit · Esc clear)",
                detail.search,
                detail.match_idx + 1
            )
        };
        let bar = Paragraph::new(Line::from(Span::styled(
            status_text,
            Style::default()
                .fg(app.theme.accent)
                .add_modifier(Modifier::BOLD),
        )));
        f.render_widget(bar, sa);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn cloud_run_detail_surfaces_containers_env_volumes_probes_traffic_and_conditions() {
        let raw = json!({
            "name": "projects/demo/locations/asia-southeast1/services/api",
            "uri": "https://api-xyz.run.app",
            "creator": "dev@example.com",
            "lastModifier": "ci@example.com",
            "createTime": "2026-01-01T00:00:00Z",
            "updateTime": "2026-02-01T00:00:00Z",
            "generation": "5",
            "observedGeneration": "5",
            "launchStage": "GA",
            "ingress": "INGRESS_TRAFFIC_INTERNAL_ONLY",
            "invokerIamDisabled": false,
            "latestReadyRevision": "projects/demo/locations/asia-southeast1/services/api/revisions/api-00005",
            "trafficStatuses": [{"percent": 100, "revision": "projects/demo/locations/asia-southeast1/services/api/revisions/api-00005", "tag": "live"}],
            "conditions": [{"type": "Ready", "state": "CONDITION_SUCCEEDED", "lastTransitionTime": "2026-02-01T00:00:05Z"}],
            "annotations": {"run.googleapis.com/client-name": "gcloud"},
            "template": {
                "serviceAccount": "api-sa@demo.iam.gserviceaccount.com",
                "timeout": "300s",
                "executionEnvironment": "EXECUTION_ENVIRONMENT_GEN2",
                "scaling": {"minInstanceCount": 1, "maxInstanceCount": 10},
                "maxInstanceRequestConcurrency": 80,
                "containers": [{
                    "name": "app",
                    "image": "asia-southeast1-docker.pkg.dev/demo/repo/api:v1",
                    "ports": [{"name": "http1", "containerPort": 8080}],
                    "resources": {"limits": {"cpu": "1000m", "memory": "2048Mi"}, "cpuIdle": true, "startupCpuBoost": true},
                    "startupProbe": {"httpGet": {"path": "/healthz", "port": 8080}, "periodSeconds": 10},
                    "volumeMounts": [{"name": "cloudsql", "mountPath": "/cloudsql"}],
                    "env": [
                        {"name": "LOG_LEVEL", "value": "info"},
                        {"name": "DB_PASSWORD", "value": "super-secret"},
                        {"name": "API_TOKEN", "valueSource": {"secretKeyRef": {"secret": "projects/demo/secrets/tok", "version": "latest"}}}
                    ]
                }],
                "volumes": [{"name": "cloudsql", "cloudSqlInstance": {"instances": ["demo:asia-southeast1:pg"]}}]
            }
        });
        let r = kctl_resources::cloudrun::parse_run_service("demo", &raw);
        let text: String = build_run_lines(&r, &Palette::default())
            .into_iter()
            .map(|l| l.to_string())
            .collect::<Vec<_>>()
            .join("\n");
        assert!(text.contains("asia-southeast1-docker.pkg.dev/demo/repo/api:v1"));
        assert!(text.contains("1 vCPU · 2Gi"));
        assert!(text.contains("HTTP /healthz:8080"));
        assert!(text.contains("LOG_LEVEL = info"));
        assert!(text.contains("DB_PASSWORD = *** (redacted)"));
        assert!(!text.contains("super-secret"));
        assert!(text.contains("API_TOKEN = secret:tok:latest"));
        assert!(text.contains("Cloud SQL: demo:asia-southeast1:pg"));
        assert!(text.contains("100% → api-00005 [tag:live]"));
        assert!(text.contains("api-sa@demo.iam.gserviceaccount.com"));
        assert!(text.contains("Conditions (1)"));
        assert!(text.contains("Annotations"));
    }
}
