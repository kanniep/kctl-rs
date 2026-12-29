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
        "run" | "sql" | "redis" | "alloydb" | "iam" | "iam-view" | "secrets" | "sm" | "secret"
        | "storage" | "buckets" => ViewKind::parse(head)
            .map(Command::View)
            .map_err(|e| e.to_string()),
        "gcs" => Ok(Command::StorageProvider(StorageProviderFilter::Gcp)),
        "s3" => Ok(Command::StorageProvider(StorageProviderFilter::Aws)),
        "scope" => {
            if rest.is_empty() {
                Ok(Command::ScopePicker)
            } else {
                parse_scope_arg(rest).map(Command::Scope)
            }
        }
        "scopes" => Ok(Command::ScopePicker),
        "cols" | "columns" => Ok(Command::Columns),
        "layout" => Ok(Command::Layout(rest.to_string())),
        "agent" => Ok(Command::Agent),
        "bookmark" => Ok(Command::Bookmark(rest.to_string())),
        "go" => {
            if rest.is_empty() {
                Err("usage: go <name>".into())
            } else {
                Ok(Command::Go(rest.to_string()))
            }
        }
        "profile" => {
            if rest.is_empty() {
                Err("usage: profile <name>".into())
            } else {
                Ok(Command::Profile(rest.to_string()))
            }
        }
        "cloud" => {
            if rest.is_empty() {
                Err("usage: cloud <gcp|aws|azure|hwc>".into())
            } else {
                kctl_cloud::CloudProvider::parse_id(rest)
                    .map(Command::Cloud)
                    .ok_or_else(|| {
                        format!("unknown cloud {rest:?} — expected gcp, aws, azure, or hwc")
                    })
            }
        }
        other => Err(format!(
            "unknown command {other:?} — try cai, sql, scope org/<id>, profile <name>, q"
        )),
    }
}

/// A command-palette completion candidate (pure data; rendered by the TUI).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Suggestion {
    /// Full input text inserted when this candidate is accepted.
    pub text: String,
    /// Short description shown beside the candidate.
    pub hint: &'static str,
}

/// Canonical palette commands: (command, hint, takes_argument).
const COMMANDS: &[(&str, &str, bool)] = &[
    ("cai", "resource explorer (assets)", false),
    ("run", "Cloud Run services", false),
    ("sql", "Cloud SQL instances", false),
    ("redis", "Memorystore Redis", false),
    ("alloydb", "AlloyDB clusters", false),
    ("iam", "IAM principals, bindings, roles", false),
    (
        "secrets",
        "Secret Manager secrets, versions, hygiene",
        false,
    ),
    ("scope", "auto | org/<id> | folder/<id> | proj/<id>", true),
    ("scopes", "pick accessible folders/projects", false),
    ("cols", "pick visible columns for current view", false),
    ("profile", "profile <name>", true),
    ("bookmark", "save current scope as <name>", true),
    ("go", "jump to bookmark <name>", true),
    (
        "storage",
        "Object storage buckets, objects, posture (GCS/S3)",
        false,
    ),
    ("agent", "tool-calling agent", false),
    ("cloud", "switch cloud: gcp | aws | azure | hwc", true),
    ("quit", "exit kctl", false),
];

/// Aliases accepted by parse_command, mapped to their canonical command.
const ALIASES: &[(&str, &str)] = &[
    ("resources", "cai"),
    ("assets", "cai"),
    ("sm", "secrets"),
    ("secret", "secrets"),
    ("buckets", "storage"),
    ("gcs", "storage"),
    ("s3", "storage"),
    ("q", "quit"),
    ("exit", "quit"),
];

/// Scope argument kinds: (prefix, hint).
const SCOPE_KINDS: &[(&str, &str)] = &[
    ("auto", "all accessible folders & projects"),
    ("org/", "organization id"),
    ("folder/", "folder id(s), comma-separated"),
    ("proj/", "project id(s), comma-separated"),
];

fn canonical(head: &str) -> Option<&'static str> {
    if let Some((c, _, _)) = COMMANDS.iter().find(|(c, _, _)| *c == head) {
        return Some(c);
    }
    ALIASES.iter().find(|(a, _)| *a == head).map(|(_, c)| *c)
}

/// Live command-palette suggestions for the current input (pure, unit-testable).
///
/// While typing the command head, prefix-matches canonical commands and their
/// aliases. Once the head is complete (scope / profile), suggests argument
/// forms. Returns an empty vec when nothing can be completed (free-form ids).
pub fn command_suggestions(input: &str) -> Vec<Suggestion> {
    let trimmed = input.trim_start();
    let (head, rest) = match trimmed.split_once(' ') {
        Some((h, r)) => (h, Some(r)),
        None => (trimmed, None),
    };
    let head = head.to_ascii_lowercase();

    if let Some(rest) = rest {
        return match canonical(&head) {
            Some("scope") => {
                let rest = rest.trim_start();
                if rest.contains('/') {
                    return vec![];
                }
                SCOPE_KINDS
                    .iter()
                    .filter(|(k, _)| k.starts_with(rest))
                    .map(|(k, hint)| Suggestion {
                        text: format!("scope {k}"),
                        hint,
                    })
                    .collect()
            }
            _ => vec![],
        };
    }

    let mut out: Vec<Suggestion> = Vec::new();
    for (cmd, hint, takes_arg) in COMMANDS {
        let matched = cmd.starts_with(&head)
            || ALIASES
                .iter()
                .any(|(a, c)| c == cmd && a.starts_with(&head));
        if matched {
            out.push(Suggestion {
                text: if *takes_arg {
                    format!("{cmd} ")
                } else {
                    (*cmd).to_string()
                },
                hint,
            });
        }
    }
    out
}

fn parse_scope_arg(rest: &str) -> Result<ScopeSpec, String> {
    if rest.eq_ignore_ascii_case("auto") || rest.eq_ignore_ascii_case("accessible") {
        return Ok(ScopeSpec::accessible());
    }
    let (kind, ids) = rest
        .split_once('/')
        .ok_or_else(|| "usage: scope auto | org/<id> | folder/<id> | proj/<id>".to_string())?;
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

#[cfg(test)]
mod suggestion_tests {
    use super::*;

    fn texts(input: &str) -> Vec<String> {
        command_suggestions(input)
            .into_iter()
            .map(|s| s.text)
            .collect()
    }

    #[test]
    fn empty_lists_all_commands() {
        let t = texts("");
        assert_eq!(t.len(), 17);
        assert!(t.iter().any(|x| x == "cloud "));
        assert!(t.iter().any(|x| x == "cols"));
        for c in [
            "cai", "run", "sql", "redis", "alloydb", "iam", "secrets", "quit",
        ] {
            assert!(t.iter().any(|x| x == c), "missing {c}");
        }
        assert!(t.iter().any(|x| x == "scope "));
        assert!(t.iter().any(|x| x == "scopes"));
        assert!(t.iter().any(|x| x == "profile "));
        assert!(t.iter().any(|x| x == "bookmark "));
        assert!(t.iter().any(|x| x == "go "));
        assert!(t.iter().any(|x| x == "storage"));
        assert!(t.iter().any(|x| x == "agent"));
    }

    #[test]
    fn bookmark_and_go_commands_parse() {
        assert!(matches!(
            parse_command("bookmark prod"),
            Ok(Command::Bookmark(s)) if s == "prod"
        ));
        assert!(matches!(
            parse_command("go prod"),
            Ok(Command::Go(s)) if s == "prod"
        ));
        assert!(parse_command("go").is_err());
    }

    #[test]
    fn storage_gcs_and_s3_commands_parse() {
        assert_eq!(
            parse_command("storage").unwrap(),
            Command::View(ViewKind::Storage)
        );
        assert_eq!(
            parse_command("buckets").unwrap(),
            Command::View(ViewKind::Storage)
        );
        assert_eq!(
            parse_command("gcs").unwrap(),
            Command::StorageProvider(StorageProviderFilter::Gcp)
        );
        assert_eq!(
            parse_command("s3").unwrap(),
            Command::StorageProvider(StorageProviderFilter::Aws)
        );
    }

    #[test]
    fn agent_command_parses() {
        assert_eq!(parse_command("agent").unwrap(), Command::Agent);
    }

    #[test]
    fn prefix_matches_head_and_aliases() {
        assert_eq!(texts("sc"), vec!["scope ", "scopes"]);
        let s = texts("s");
        assert!(s.contains(&"sql".to_string()) && s.contains(&"scope ".to_string()));
        assert_eq!(texts("q"), vec!["quit"]);
        let r = texts("r");
        assert!(r.contains(&"run".to_string()) && r.contains(&"redis".to_string()));
        assert!(r.contains(&"cai".to_string())); // resources alias
        assert_eq!(texts("SC"), vec!["scope ", "scopes"]); // case-insensitive
        assert!(texts("zzz").is_empty());
    }

    #[test]
    fn scope_argument_completion() {
        assert_eq!(
            texts("scope "),
            vec!["scope auto", "scope org/", "scope folder/", "scope proj/"]
        );
        assert_eq!(texts("scope a"), vec!["scope auto"]);
        assert_eq!(texts("scope o"), vec!["scope org/"]);
        assert_eq!(texts("scope f"), vec!["scope folder/"]);
        assert_eq!(texts("scope p"), vec!["scope proj/"]);
        assert!(texts("scope org/").is_empty()); // typing ids
        assert!(texts("scope org/123").is_empty());
    }

    #[test]
    fn freeform_args_have_no_completion() {
        assert!(texts("profile ").is_empty());
        assert!(texts("profile acme").is_empty());
        assert!(texts("cai ").is_empty());
    }

    #[test]
    fn leading_whitespace_ignored() {
        assert_eq!(texts("  sc"), vec!["scope ", "scopes"]);
    }
}
