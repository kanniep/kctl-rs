//! Command-palette and action-form parsers (pure, unit-testable).

use super::*;

/// Parse a command-palette line (pure, unit-testable).
pub fn parse_command(raw: &str) -> Result<Command, String> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Err("empty command — try cai, sql, scope org/<id>, profile <name>, q".into());
    }
    let (head, rest) = raw.split_once(' ').unwrap_or((raw, ""));
    let rest = rest.trim();
    match head {
        "q" | "quit" | "exit" => Ok(Command::Quit),
        "cai" | "resources" | "assets" => Ok(Command::View(ViewKind::Cai)),
        "run" | "sql" | "redis" | "alloydb" => ViewKind::parse(head)
            .map(Command::View)
            .map_err(|e| e.to_string()),
        "scope" => parse_scope_arg(rest).map(Command::Scope),
        "profile" => {
            if rest.is_empty() {
                Err("usage: profile <name>".into())
            } else {
                Ok(Command::Profile(rest.to_string()))
            }
        }
        other => Err(format!(
            "unknown command {other:?} — try cai, sql, scope org/<id>, profile <name>, q"
        )),
    }
}

fn parse_scope_arg(rest: &str) -> Result<ScopeSpec, String> {
    let (kind, ids) = rest
        .split_once('/')
        .ok_or_else(|| "usage: scope org/<id> | folder/<id> | proj/<id>".to_string())?;
    let ids: Vec<String> = ids
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if ids.is_empty() {
        return Err("empty scope id".into());
    }
    let numeric = |raw: &str, prefix: &str, what: &str| -> Result<String, String> {
        let id = raw.trim_start_matches(prefix).to_string();
        if id.is_empty() || !id.chars().all(|c| c.is_ascii_digit()) {
            return Err(format!("invalid {what} id {id:?}: expected a numeric id"));
        }
        Ok(id)
    };
    let spec = match kind {
        "org" | "organization" => ScopeSpec {
            org: Some(numeric(&ids[0], "organizations/", "org")?),
            recursive: true,
            ..Default::default()
        },
        "folder" => {
            let mut folders = Vec::new();
            for i in &ids {
                folders.push(numeric(i, "folders/", "folder")?);
            }
            ScopeSpec {
                folders,
                recursive: true,
                ..Default::default()
            }
        }
        "proj" | "project" => ScopeSpec {
            projects: ids,
            recursive: true,
            ..Default::default()
        },
        other => return Err(format!("unknown scope kind {other:?} (org|folder|proj)")),
    };
    spec.validate().map_err(|e| e.to_string())?;
    Ok(spec)
}

pub(crate) fn parse_window_form(service: ServiceKind, raw: &str) -> Result<MaMutation, String> {
    let parts: Vec<&str> = raw.split_whitespace().collect();
    if parts.len() < 2 || parts.len() > 3 {
        return Err("usage: DAY HOUR [TRACK]  e.g. SUN 2 stable".into());
    }
    let hour: i64 = parts[1]
        .parse()
        .map_err(|_| format!("invalid hour {:?}", parts[1]))?;
    maintenance::set_window_mutation(service, parts[0], hour, parts.get(2).copied())
}

pub(crate) fn parse_scale_form(raw: &str) -> Result<RunMutation, String> {
    let parts: Vec<&str> = raw.split_whitespace().collect();
    if parts.is_empty() || parts.len() > 2 {
        return Err("usage: MIN [MAX]  e.g. 0 10  (- skips a field)".into());
    }
    let parse = |s: &str| -> Result<Option<i64>, String> {
        if s == "-" {
            Ok(None)
        } else {
            s.parse::<i64>()
                .map(Some)
                .map_err(|_| format!("invalid count {s:?}"))
        }
    };
    let min = parse(parts[0])?;
    let max = if parts.len() > 1 {
        parse(parts[1])?
    } else {
        None
    };
    let m = RunMutation::Scale { min, max };
    cloudrun::validate_mutation(&m).map_err(|e| e.to_string())?;
    Ok(m)
}

pub(crate) fn parse_reschedule_form(raw: &str) -> Result<MaMutation, String> {
    let parts: Vec<&str> = raw.split_whitespace().collect();
    if parts.is_empty() || parts.len() > 2 {
        return Err("usage: immediate | next-window | specific-time [RFC3339]".into());
    }
    maintenance::reschedule_mutation(parts[0], parts.get(1).copied())
}

pub(crate) fn parse_deny_form(raw: &str) -> Result<MaMutation, String> {
    let parts: Vec<&str> = raw.split_whitespace().collect();
    if parts.len() == 1 && parts[0].eq_ignore_ascii_case("clear") {
        return maintenance::deny_period_mutation(None, None, "00:00", true);
    }
    if parts.len() < 2 || parts.len() > 3 {
        return Err("usage: YYYY-MM-DD YYYY-MM-DD [HH:MM]  or  clear".into());
    }
    maintenance::deny_period_mutation(
        Some(parts[0]),
        Some(parts[1]),
        parts.get(2).copied().unwrap_or("00:00"),
        false,
    )
}

#[cfg(test)]
mod proptests {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        #[test]
        fn command_never_panics(s in any::<String>()) {
            let _ = parse_command(&s);
        }

        #[test]
        fn command_trim_invariant(s in any::<String>()) {
            prop_assert_eq!(
                format!("{:?}", parse_command(&s)),
                format!("{:?}", parse_command(s.trim()))
            );
        }

        #[test]
        fn scale_form_never_panics(s in any::<String>()) {
            let _ = parse_scale_form(&s);
        }

        #[test]
        fn window_form_never_panics(s in any::<String>()) {
            let _ = parse_window_form(ServiceKind::Sql, &s);
        }

        #[test]
        fn reschedule_form_never_panics(s in any::<String>()) {
            let _ = parse_reschedule_form(&s);
        }

        #[test]
        fn deny_form_never_panics(s in any::<String>()) {
            let _ = parse_deny_form(&s);
        }

        #[test]
        fn quit_aliases(s in prop_oneof![Just("q".to_string()), Just("quit".to_string()), Just("exit".to_string())]) {
            prop_assert!(matches!(parse_command(&s), Ok(Command::Quit)));
        }

        #[test]
        fn scope_proj_roundtrip(id in "[a-z][a-z0-9-]{4,28}[a-z0-9]") {
            if let Ok(Command::Scope(spec)) = parse_command(&format!("scope proj/{id}")) {
                prop_assert_eq!(spec.projects, vec![id]);
            }
        }

        #[test]
        fn scale_form_valid(lo in 0i64..50, hi in 50i64..100) {
            let m = parse_scale_form(&format!("{lo} {hi}")).unwrap();
            prop_assert_eq!(m, RunMutation::Scale { min: Some(lo), max: Some(hi) });
        }
    }
}
