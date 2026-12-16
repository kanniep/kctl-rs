//! Declarative column engine: per-view column specs, pure cell extraction,
//! and `:layout` parsing. Pure (no ratatui) so it is unit-testable and the
//! renderer stays a thin driver. Widths convert to ratatui constraints in ui.

use super::{Row, ViewKind, short_type};

/// Column width (converted to a ratatui Constraint by the renderer).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Width {
    Fixed(u16),
    Min(u16),
}

/// One table column: stable key, header title, width, and whether compact
/// mode hides it (secondary columns drop out in the dense one-line view).
#[derive(Debug, Clone, Copy)]
pub struct Column {
    pub key: &'static str,
    pub title: &'static str,
    pub width: Width,
    pub secondary: bool,
}

const fn col(key: &'static str, title: &'static str, width: Width, secondary: bool) -> Column {
    Column {
        key,
        title,
        width,
        secondary,
    }
}

const RUN_COLUMNS: &[Column] = &[
    col("sel", "SEL", Width::Fixed(4), false),
    col("project", "PROJECT", Width::Fixed(18), true),
    col("location", "LOCATION", Width::Fixed(17), true),
    col("kind", "KIND", Width::Fixed(8), true),
    col("name", "NAME", Width::Min(12), false),
    col("min", "MIN", Width::Fixed(7), false),
    col("max", "MAX", Width::Fixed(7), false),
    col("ingress", "INGRESS", Width::Fixed(30), true),
    col("status", "STATUS", Width::Fixed(12), false),
];

const MA_COLUMNS: &[Column] = &[
    col("sel", "SEL", Width::Fixed(4), false),
    col("project", "PROJECT", Width::Fixed(18), true),
    col("location", "LOCATION", Width::Fixed(17), true),
    col("name", "NAME", Width::Min(14), false),
    col("version", "VERSION", Width::Fixed(14), false),
    col("window", "WINDOW", Width::Fixed(20), true),
    col("status", "STATUS", Width::Fixed(17), false),
];

const CAI_COLUMNS: &[Column] = &[
    col("sel", "SEL", Width::Fixed(4), false),
    col("project", "PROJECT", Width::Fixed(20), true),
    col("type", "TYPE", Width::Fixed(24), false),
    col("location", "LOCATION", Width::Fixed(18), true),
    col("name", "NAME", Width::Min(16), false),
    col("state", "STATE", Width::Fixed(10), false),
];

/// Default ordered columns for a view.
pub fn default_columns(view: ViewKind) -> Vec<Column> {
    let cols = if view == ViewKind::Run {
        RUN_COLUMNS
    } else if view.service().is_some() {
        MA_COLUMNS
    } else {
        CAI_COLUMNS
    };
    cols.to_vec()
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
        "version" => row
            .ma()
            .and_then(|m| m.current_version.clone())
            .unwrap_or_else(|| "-".into()),
        "window" => row
            .ma()
            .map(|m| m.window_display())
            .unwrap_or_else(|| "-".into()),
        "type" => match row {
            Row::Cai(a) => short_type(&a.asset_type).to_string(),
            _ => "-".into(),
        },
        _ => "-".into(),
    }
}

/// Parse a `:layout` argument into an ordered list of valid column keys.
/// `default` (or empty) restores the view's default columns. Keys may be
/// comma- or whitespace-separated; order is preserved and duplicates dropped,
/// so users can reorder and hide columns by listing only the ones they want.
pub fn parse_layout(input: &str, view: ViewKind) -> Result<Vec<String>, String> {
    let defaults = default_columns(view);
    let input = input.trim();
    if input.is_empty() || input.eq_ignore_ascii_case("default") {
        return Ok(defaults.iter().map(|c| c.key.to_string()).collect());
    }
    let valid: Vec<&str> = defaults.iter().map(|c| c.key).collect();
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
    }

    #[test]
    fn parse_layout_reorders_and_hides() {
        let keys = parse_layout("name,min,max,status", ViewKind::Run).unwrap();
        assert_eq!(keys, vec!["name", "min", "max", "status"]);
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
        for view in [ViewKind::Run, ViewKind::Sql, ViewKind::Cai] {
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
}

#[cfg(test)]
mod proptests {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        #[test]
        fn layout_never_panics_any_input(s in any::<String>()) {
            for v in [ViewKind::Cai, ViewKind::Run, ViewKind::Sql, ViewKind::Redis, ViewKind::AlloyDb] {
                let _ = parse_layout(&s, v);
            }
        }

        #[test]
        fn layout_subsequence_roundtrips(
            keys in proptest::sample::subsequence(
                default_columns(ViewKind::Run).iter().map(|c| c.key.to_string()).collect::<Vec<_>>(),
                1..9,
            )
        ) {
            let parsed = parse_layout(&keys.join(","), ViewKind::Run).unwrap();
            prop_assert_eq!(parsed, keys);
        }
    }
}
