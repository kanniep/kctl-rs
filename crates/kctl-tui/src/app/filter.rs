//! Typed command-palette filter grammar (pure, unit- and property-tested).
//!
//! Backward compatible: a bare word is a substring match on the row haystack.
//! Extensions: ~fuzzy subsequence, a|b OR (spaces AND within a branch),
//! key=value field match (project/location/name/kind/state), numeric
//! comparisons min>0 / max>=10 / min!=2, and label:key=value.

use super::*;
use std::collections::BTreeMap;

/// Numeric comparison operator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Op {
    Gt,
    Ge,
    Lt,
    Le,
    Eq,
    Ne,
}

impl Op {
    fn apply(self, a: i64, b: i64) -> bool {
        match self {
            Self::Gt => a > b,
            Self::Ge => a >= b,
            Self::Lt => a < b,
            Self::Le => a <= b,
            Self::Eq => a == b,
            Self::Ne => a != b,
        }
    }
}

/// One filter atom.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Term {
    /// Substring on the lowercase haystack.
    Text(String),
    /// Subsequence (fuzzy) on the haystack.
    Fuzzy(String),
    /// Field equality/substring (project, location, name, kind, state).
    Field(String, String),
    /// Numeric comparison on min/max instances.
    Cmp(String, Op, i64),
    /// Label key contains value.
    Label(String, String),
    /// Negation of another term.
    Not(Box<Term>),
}

/// A query: OR of branches, each branch an AND of terms. Empty matches all.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Query(pub Vec<Vec<Term>>);

/// Parse a filter line into a Query. Pure; never panics.
pub fn parse_filter(text: &str) -> Query {
    let text = text.trim();
    if text.is_empty() {
        return Query(vec![]);
    }
    let mut branches = Vec::new();
    for branch in text.split('|') {
        let terms: Vec<Term> = branch.split_whitespace().filter_map(parse_term).collect();
        if !terms.is_empty() {
            branches.push(terms);
        }
    }
    Query(branches)
}

fn parse_term(tok: &str) -> Option<Term> {
    if tok.is_empty() {
        return None;
    }
    if let Some(rest) = tok.strip_prefix('~') {
        return Some(Term::Fuzzy(rest.to_lowercase()));
    }
    if let Some(rest) = tok.strip_prefix("label:") {
        if let Some((k, v)) = rest.split_once('=') {
            return Some(Term::Label(k.to_lowercase(), v.to_lowercase()));
        }
        return Some(Term::Text(tok.to_lowercase()));
    }
    for op in [">=", "<=", "!=", "==", ">", "<", "="] {
        if let Some((k, v)) = tok.split_once(op) {
            let key = k.to_lowercase();
            if let Ok(n) = v.parse::<i64>() {
                if key == "min" || key == "max" {
                    let o = match op {
                        ">=" => Op::Ge,
                        "<=" => Op::Le,
                        "!=" => Op::Ne,
                        ">" => Op::Gt,
                        "<" => Op::Lt,
                        _ => Op::Eq,
                    };
                    return Some(Term::Cmp(key, o, n));
                }
            }
            let val = v.to_lowercase();
            return Some(match op {
                "=" | "==" => Term::Field(key, val),
                "!=" => Term::Not(Box::new(Term::Field(key, val))),
                _ => Term::Text(tok.to_lowercase()),
            });
        }
    }
    Some(Term::Text(tok.to_lowercase()))
}

fn fuzzy(hay: &str, needle: &str) -> bool {
    let mut it = hay.chars();
    for c in needle.chars() {
        if !it.any(|h| h == c) {
            return false;
        }
    }
    true
}

fn field(row: &Row, key: &str) -> Option<String> {
    Some(match key {
        "project" => row.project().to_string(),
        "location" | "region" => row.location().to_string(),
        "name" => row.name().to_string(),
        "kind" | "type" => row.type_label(),
        "state" | "status" => row.state(),
        _ => return None,
    })
}

fn numeric(row: &Row, key: &str) -> Option<i64> {
    let r = row.run()?;
    match key {
        "min" => r.min_instances,
        "max" => r.max_instances,
        _ => None,
    }
}

fn labels_of(row: &Row) -> Option<&BTreeMap<String, String>> {
    match row {
        Row::Cai(a) => Some(&a.labels),
        Row::Run(r) => Some(&r.labels),
        Row::Ma(_) => None,
    }
}

impl Term {
    fn matches(&self, row: &Row, hay: &str) -> bool {
        match self {
            Self::Text(s) => hay.contains(s.as_str()),
            Self::Fuzzy(s) => fuzzy(hay, s),
            Self::Field(k, v) => field(row, k)
                .map(|fv| fv.to_lowercase().contains(v.as_str()))
                .unwrap_or(false),
            Self::Cmp(k, o, n) => numeric(row, k).map(|x| o.apply(x, *n)).unwrap_or(false),
            Self::Label(k, v) => labels_of(row)
                .and_then(|m| m.get(k))
                .map(|lv| lv.to_lowercase().contains(v.as_str()))
                .unwrap_or(false),
            Self::Not(t) => !t.matches(row, hay),
        }
    }
}

impl Query {
    /// True when any branch matches (all of its terms match). Empty matches all.
    pub fn matches(&self, row: &Row, hay: &str) -> bool {
        if self.0.is_empty() {
            return true;
        }
        self.0
            .iter()
            .any(|branch| branch.iter().all(|t| t.matches(row, hay)))
    }

    /// Some(text) only for a single bare substring term: enables the monotonic
    /// narrowing fast path in recompute_filtered.
    pub fn plain_substring(&self) -> Option<&str> {
        if self.0.len() == 1 && self.0[0].len() == 1 {
            if let Term::Text(s) = &self.0[0][0] {
                return Some(s);
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kctl_resources::cloudrun::parse_run_service;
    use proptest::prelude::*;
    use serde_json::json;

    fn run_row(min: Option<i64>, max: Option<i64>) -> Row {
        let raw = json!({
            "name": "projects/app-pro/locations/asia-southeast1/services/api",
            "template": {"scaling": {"minInstanceCount": min, "maxInstanceCount": max}},
            "ingress": "INGRESS_TRAFFIC_ALL",
            "labels": {"env": "pro", "team": "core"},
            "latestReadyRevision": "api-00001",
            "terminalCondition": {"state": "CONDITION_SUCCEEDED"}
        });
        Row::Run(parse_run_service("app-pro", &raw))
    }

    fn hay(row: &Row) -> String {
        row.haystack()
    }

    #[test]
    fn empty_matches_all() {
        let r = run_row(Some(0), Some(10));
        assert!(parse_filter("").matches(&r, &hay(&r)));
        assert!(parse_filter("   ").matches(&r, &hay(&r)));
    }

    #[test]
    fn plain_substring_and_fastpath() {
        let r = run_row(Some(0), Some(10));
        let q = parse_filter("api");
        assert_eq!(q.plain_substring(), Some("api"));
        assert!(q.matches(&r, &hay(&r)));
        assert!(!parse_filter("zzz").matches(&r, &hay(&r)));
        assert!(parse_filter("min>0").plain_substring().is_none());
    }

    #[test]
    fn numeric_comparisons() {
        let r = run_row(Some(2), Some(10));
        let h = hay(&r);
        assert!(parse_filter("min>0").matches(&r, &h));
        assert!(parse_filter("min>=2").matches(&r, &h));
        assert!(!parse_filter("max<5").matches(&r, &h));
        assert!(parse_filter("max<=10").matches(&r, &h));
        assert!(!parse_filter("min!=2").matches(&r, &h));
        assert!(parse_filter("min=2").matches(&r, &h));
        let cai = Row::Cai(kctl_resources::CaiAdapter::normalize(
            &json!({"name":"//x/projects/p/locations/l/services/s","assetType":"run.googleapis.com/Service"}),
        ));
        assert!(!parse_filter("min>0").matches(&cai, &hay(&cai)));
    }

    #[test]
    fn field_and_label_and_or() {
        let r = run_row(Some(0), Some(10));
        let h = hay(&r);
        assert!(parse_filter("project=app-pro").matches(&r, &h));
        assert!(parse_filter("kind=service").matches(&r, &h));
        assert!(parse_filter("label:env=pro").matches(&r, &h));
        assert!(!parse_filter("label:env=dev").matches(&r, &h));
        assert!(parse_filter("zzz|api").matches(&r, &h));
        assert!(!parse_filter("zzz|qqq").matches(&r, &h));
        assert!(parse_filter("project=app-pro min>=0").matches(&r, &h));
        assert!(!parse_filter("project=app-pro min>5").matches(&r, &h));
    }

    #[test]
    fn fuzzy_subsequence() {
        let r = run_row(Some(0), Some(10));
        let h = hay(&r);
        assert!(parse_filter("~api").matches(&r, &h));
        assert!(parse_filter("~asia").matches(&r, &h));
        assert!(!parse_filter("~zzz").matches(&r, &h));
    }

    #[test]
    fn negation() {
        let r = run_row(Some(0), Some(10));
        let h = hay(&r);
        assert!(parse_filter("kind!=job").matches(&r, &h));
        assert!(!parse_filter("kind!=service").matches(&r, &h));
    }

    proptest::proptest! {
        #[test]
        fn parse_never_panics(s in proptest::prelude::any::<String>()) {
            let _ = parse_filter(&s);
        }

        #[test]
        fn matches_never_panics(s in proptest::prelude::any::<String>()) {
            let r = run_row(Some(1), Some(5));
            let h = hay(&r);
            let _ = parse_filter(&s).matches(&r, &h);
        }

        #[test]
        fn plain_substring_equiv(s in "[a-z][a-z0-9-]{0,20}") {
            let r = run_row(Some(1), Some(5));
            let h = hay(&r);
            let q = parse_filter(&s);
            prop_assert_eq!(q.matches(&r, &h), h.contains(&s));
        }
    }
}
