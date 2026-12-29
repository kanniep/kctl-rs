//! Multi-scope types: Org | Folder | Project (docs/plan/01, section 3).
//!
//! ScopeSpec is the validated, normalized input shared by every CLI command
//! and the TUI. Resolution against live GCP APIs lives in kctl-gcp.
//! File I/O (projects file) is async — never blocks the event loop.

use std::collections::{BTreeMap, HashMap};
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::error::CoreError;

/// A Cloud Asset Inventory search root.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", content = "id", rename_all = "lowercase")]
pub enum CaiScope {
    /// organizations/`<id>`
    Organization(String),
    /// folders/`<id>`
    Folder(String),
    /// projects/`<id>`
    Project(String),
}

impl CaiScope {
    /// CAI REST path segment, e.g. "folders/123".
    pub fn as_path(&self) -> String {
        match self {
            CaiScope::Organization(id) => format!("organizations/{id}"),
            CaiScope::Folder(id) => format!("folders/{id}"),
            CaiScope::Project(id) => format!("projects/{id}"),
        }
    }
}

/// Node kind in the resolved hierarchy tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NodeKind {
    Org,
    Folder,
    Project,
}

/// Parent reference of a project (organizations/`<id>` or folders/`<id>`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HierarchyParent {
    pub kind: NodeKind,
    pub id: String,
}

/// One node of the Org -> Folder -> Project tree (TUI scope pane).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HierarchyNode {
    pub kind: NodeKind,
    pub id: String,
    pub display_name: String,
    pub children: Vec<HierarchyNode>,
}

/// A resolved ACTIVE project with human-readable ancestry.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProjectNode {
    pub project_id: String,
    pub project_number: String,
    pub display_name: String,
    pub parent: Option<HierarchyParent>,
    /// Ancestry display names, root-first (org id / folder names).
    pub ancestry_path: Vec<String>,
    /// Ancestry ids matching ancestry_path (without prefixes).
    pub ancestry_ids: Vec<String>,
    pub labels: BTreeMap<String, String>,
    /// alpha | beta | pro via the active profile's project_mode_map.
    pub inferred_mode: Option<String>,
}

/// Non-fatal discovery problem (e.g. 403 on one subfolder).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScopeWarning {
    pub scope: String,
    pub message: String,
}

/// Fully resolved scope: hierarchy tree + deduplicated projects + CAI roots.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ScopeTree {
    pub roots: Vec<HierarchyNode>,
    pub projects: Vec<ProjectNode>,
    pub cai_roots: Vec<CaiScope>,
    pub warnings: Vec<ScopeWarning>,
}

/// O(1) lookup index mapping project IDs and numeric project numbers to
/// canonical project IDs.
///
/// Build once via [`ScopeTree::project_index`] before hot asset-mapping loops
/// to avoid O(assets * projects) linear scans.
#[derive(Debug, Clone, Default)]
pub struct ProjectIndex {
    by_key: HashMap<String, String>,
}

impl ProjectIndex {
    /// Build an O(1) lookup index from a slice of resolved projects.
    ///
    /// Preserves exact [`ScopeTree::project_id_for`] precedence:
    /// 1. Exact `project_id` matches take precedence over `project_number`.
    /// 2. Non-empty `project_number` matches map to the first matching project's ID.
    pub fn from_projects(projects: &[ProjectNode]) -> Self {
        let mut by_key = HashMap::with_capacity(projects.len().saturating_mul(2));
        for p in projects {
            by_key
                .entry(p.project_id.clone())
                .or_insert_with(|| p.project_id.clone());
        }
        for p in projects {
            if !p.project_number.is_empty() {
                by_key
                    .entry(p.project_number.clone())
                    .or_insert_with(|| p.project_id.clone());
            }
        }
        Self { by_key }
    }

    /// Build an O(1) lookup index from a [`ScopeTree`].
    pub fn from_tree(tree: &ScopeTree) -> Self {
        Self::from_projects(&tree.projects)
    }

    /// Look up the canonical project ID for a project ID or numeric project number.
    /// Returns `None` when `id_or_number` is not present in the index.
    pub fn lookup(&self, id_or_number: &str) -> Option<&str> {
        self.by_key.get(id_or_number).map(String::as_str)
    }

    /// Resolve a project ID or numeric project number to its canonical project ID
    /// without allocating. Unknown values pass through unchanged.
    pub fn resolve<'a>(&'a self, id_or_number: &'a str) -> &'a str {
        self.lookup(id_or_number).unwrap_or(id_or_number)
    }

    /// Resolve a CAI-reported project number (or an existing project ID) to the
    /// canonical project ID. Unknown values pass through unchanged.
    ///
    /// Matches [`ScopeTree::project_id_for`] semantics in O(1) time.
    pub fn project_id_for(&self, id_or_number: &str) -> String {
        self.resolve(id_or_number).to_string()
    }

    /// Number of indexed keys (project IDs + distinct non-empty project numbers).
    pub fn len(&self) -> usize {
        self.by_key.len()
    }

    /// True when the index contains no entries.
    pub fn is_empty(&self) -> bool {
        self.by_key.is_empty()
    }
}

impl ScopeTree {
    /// Build an O(1) [`ProjectIndex`] for repeated project ID / number lookups.
    pub fn project_index(&self) -> ProjectIndex {
        ProjectIndex::from_tree(self)
    }

    /// Resolve a CAI-reported project number (or an existing project ID) to the
    /// canonical project ID. Unknown values pass through unchanged.
    pub fn project_id_for(&self, id_or_number: &str) -> String {
        if let Some(p) = self.projects.iter().find(|p| p.project_id == id_or_number) {
            return p.project_id.clone();
        }
        self.projects
            .iter()
            .find(|p| !p.project_number.is_empty() && p.project_number == id_or_number)
            .map(|p| p.project_id.clone())
            .unwrap_or_else(|| id_or_number.to_string())
    }
}

/// Validated, normalized scope input (Org | Folder(s) | Project(s) | file | Accessible).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScopeSpec {
    pub org: Option<String>,
    pub folders: Vec<String>,
    pub projects: Vec<String>,
    pub env_mode: Option<String>,
    pub recursive: bool,
    /// Auto-discover all folders and projects accessible to the caller (CRM v3 :search).
    pub accessible: bool,
}

fn strip_prefix_id(raw: &str, prefix: &str) -> String {
    raw.trim().trim_start_matches(prefix).trim().to_string()
}

fn validate_numeric(id: &str, what: &str) -> Result<String, CoreError> {
    if id.is_empty() || !id.chars().all(|c| c.is_ascii_digit()) {
        return Err(CoreError::Scope(format!(
            "invalid {what} id {id:?}: expected a numeric id (e.g. 123456789012)"
        )));
    }
    Ok(id.to_string())
}

impl ScopeSpec {
    /// Build a spec from raw flag values, loading --projects-file asynchronously.
    pub async fn new(
        org: Option<&str>,
        folders: &[String],
        projects: &[String],
        projects_file: Option<&Path>,
        env_mode: Option<&str>,
        recursive: bool,
    ) -> Result<Self, CoreError> {
        let org = match org {
            Some(o) if !o.trim().is_empty() => Some(validate_numeric(
                &strip_prefix_id(o, "organizations/"),
                "org",
            )?),
            _ => None,
        };
        let mut folder_ids = Vec::new();
        for f in folders {
            for part in f.split(',') {
                let id = strip_prefix_id(part, "folders/");
                if id.is_empty() {
                    continue;
                }
                folder_ids.push(validate_numeric(&id, "folder")?);
            }
        }
        folder_ids.sort();
        folder_ids.dedup();

        let mut project_ids: Vec<String> = Vec::new();
        for p in projects {
            for part in p.split(',') {
                let id = part.trim().to_string();
                if !id.is_empty() {
                    project_ids.push(id);
                }
            }
        }
        if let Some(path) = projects_file {
            project_ids.extend(load_projects_file(path).await?);
        }
        project_ids.sort();
        project_ids.dedup();

        let env_mode = env_mode
            .map(|m| m.trim().to_lowercase())
            .filter(|m| !m.is_empty());

        let spec = Self {
            org,
            folders: folder_ids,
            projects: project_ids,
            env_mode,
            recursive,
            accessible: false,
        };
        spec.validate()?;
        Ok(spec)
    }

    /// Auto-discover all accessible folders and projects (no org-level access required).
    pub fn accessible() -> Self {
        Self {
            accessible: true,
            recursive: true,
            ..Default::default()
        }
    }

    /// Enforce mutual exclusivity and non-emptiness.
    pub fn validate(&self) -> Result<(), CoreError> {
        if self.accessible
            && (self.org.is_some() || !self.folders.is_empty() || !self.projects.is_empty())
        {
            return Err(CoreError::Scope(
                "--accessible cannot be combined with --org/--folder/--project/--projects-file"
                    .into(),
            ));
        }
        if self.org.is_some() && (!self.folders.is_empty() || !self.projects.is_empty()) {
            return Err(CoreError::Scope(
                "--org cannot be combined with --folder/--project/--projects-file".into(),
            ));
        }
        if !self.accessible
            && self.org.is_none()
            && self.folders.is_empty()
            && self.projects.is_empty()
        {
            return Err(CoreError::Scope(
                "provide a scope: --accessible, --org <id>, --folder <id,...>, -p/--project <id,...> or -f/--projects-file <path>".into(),
            ));
        }
        Ok(())
    }

    /// Human-readable scope label for headers / logs.
    pub fn label(&self) -> String {
        if self.accessible {
            return "accessible".into();
        }
        if let Some(org) = &self.org {
            return format!("org/{org}");
        }
        let mut parts = Vec::new();
        if !self.folders.is_empty() {
            parts.push(format!("folders/[{}]", self.folders.join(",")));
        }
        if !self.projects.is_empty() {
            parts.push(format!("projects/[{}]", self.projects.join(",")));
        }
        parts.join(" + ")
    }
}

/// Parse a projects file: one project id per line, '#' comments and blanks ignored.
pub async fn load_projects_file(path: &Path) -> Result<Vec<String>, CoreError> {
    let raw = tokio::fs::read_to_string(path).await.map_err(|e| {
        CoreError::Scope(format!("cannot read projects file {}: {e}", path.display()))
    })?;
    let mut out = Vec::new();
    for line in raw.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        out.push(line.to_string());
    }
    Ok(out)
}

/// Reusable clap scope flags (enabled via the kctl-core "clap" feature).
#[cfg(feature = "clap")]
#[derive(Debug, Clone, Default, clap::Args)]
pub struct ScopeArgs {
    /// Organization id (entire hierarchy). Mutually exclusive with folder/project flags.
    #[arg(long, value_name = "ORG_ID")]
    pub org: Option<String>,
    /// Folder id(s), repeatable or comma-separated (recursive by default).
    #[arg(long, value_name = "ID", value_delimiter = ',')]
    pub folder: Vec<String>,
    /// Project id(s), repeatable or comma-separated.
    #[arg(short = 'p', long, value_name = "ID", value_delimiter = ',')]
    pub project: Vec<String>,
    /// File with one project id per line ('#' comments ignored).
    #[arg(short = 'f', long, value_name = "PATH")]
    pub projects_file: Option<std::path::PathBuf>,
    /// Filter resolved projects by deployment mode (alpha|beta|pro, profile-driven).
    #[arg(long, value_name = "MODE")]
    pub env_mode: Option<String>,
    /// Do not recurse into subfolders (folder scope only).
    #[arg(long)]
    pub no_recursive: bool,
    /// Auto-discover all folders and projects accessible to the caller (no org access required).
    #[arg(long)]
    pub accessible: bool,
}

#[cfg(feature = "clap")]
impl ScopeArgs {
    /// Validate flags and load the projects file into a ScopeSpec (async I/O).
    pub async fn to_spec(&self) -> Result<ScopeSpec, CoreError> {
        if self.accessible {
            if self.org.is_some()
                || !self.folder.is_empty()
                || !self.project.is_empty()
                || self.projects_file.is_some()
            {
                return Err(CoreError::Scope(
                    "--accessible cannot be combined with --org/--folder/--project/--projects-file"
                        .into(),
                ));
            }
            let env_mode = self
                .env_mode
                .as_deref()
                .map(|m| m.trim().to_lowercase())
                .filter(|m| !m.is_empty());
            return Ok(ScopeSpec {
                accessible: true,
                env_mode,
                recursive: !self.no_recursive,
                ..Default::default()
            });
        }
        ScopeSpec::new(
            self.org.as_deref(),
            &self.folder,
            &self.project,
            self.projects_file.as_deref(),
            self.env_mode.as_deref(),
            !self.no_recursive,
        )
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn spec_normalizes_and_dedups() {
        let spec = ScopeSpec::new(
            None,
            &["folders/200".into(), "100,200".into()],
            &["app-pro".into(), "app-alpha,app-pro".into()],
            None,
            Some("PRO"),
            true,
        )
        .await
        .unwrap();
        assert_eq!(spec.folders, vec!["100", "200"]);
        assert_eq!(spec.projects, vec!["app-alpha", "app-pro"]);
        assert_eq!(spec.env_mode.as_deref(), Some("pro"));
        assert_eq!(
            spec.label(),
            "folders/[100,200] + projects/[app-alpha,app-pro]"
        );
    }

    #[tokio::test]
    async fn org_prefix_stripped_and_label() {
        let spec = ScopeSpec::new(Some("organizations/123"), &[], &[], None, None, true)
            .await
            .unwrap();
        assert_eq!(spec.org.as_deref(), Some("123"));
        assert_eq!(spec.label(), "org/123");
    }

    #[tokio::test]
    async fn org_is_exclusive_and_empty_is_rejected() {
        assert!(
            ScopeSpec::new(Some("1"), &["2".into()], &[], None, None, true)
                .await
                .is_err()
        );
        assert!(
            ScopeSpec::new(None, &[], &[], None, None, true)
                .await
                .is_err()
        );
        assert!(
            ScopeSpec::new(Some("abc"), &[], &[], None, None, true)
                .await
                .is_err()
        );
        assert!(
            ScopeSpec::new(None, &["folders/x".into()], &[], None, None, true)
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn projects_file_comments_and_blanks() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("projects.txt");
        tokio::fs::write(&path, "# fleet\napp-alpha\n\napp-pro\n  app-beta  \n")
            .await
            .unwrap();
        let spec = ScopeSpec::new(None, &[], &[], Some(&path), None, true)
            .await
            .unwrap();
        assert_eq!(spec.projects, vec!["app-alpha", "app-beta", "app-pro"]);
        assert!(
            ScopeSpec::new(
                None,
                &[],
                &[],
                Some(&tmp.path().join("missing.txt")),
                None,
                true
            )
            .await
            .is_err()
        );
    }

    #[test]
    fn accessible_scope_validates_and_labels() {
        let spec = ScopeSpec::accessible();
        assert!(spec.validate().is_ok());
        assert_eq!(spec.label(), "accessible");

        let bad = ScopeSpec {
            accessible: true,
            org: Some("1".into()),
            ..Default::default()
        };
        assert!(bad.validate().is_err());

        let bad_proj = ScopeSpec {
            accessible: true,
            projects: vec!["p".into()],
            ..Default::default()
        };
        assert!(bad_proj.validate().is_err());
    }

    #[test]
    fn project_id_for_maps_numbers_and_passes_through_unknown() {
        let tree = ScopeTree {
            projects: vec![ProjectNode {
                project_id: "app-pro".into(),
                project_number: "101654295629".into(),
                display_name: "Payments Pro".into(),
                parent: None,
                ancestry_path: vec![],
                ancestry_ids: vec![],
                labels: BTreeMap::new(),
                inferred_mode: None,
            }],
            ..Default::default()
        };
        assert_eq!(tree.project_id_for("101654295629"), "app-pro");
        assert_eq!(tree.project_id_for("app-pro"), "app-pro");
        assert_eq!(tree.project_id_for("unknown"), "unknown");

        let index = tree.project_index();
        assert_eq!(index.project_id_for("101654295629"), "app-pro");
        assert_eq!(index.project_id_for("app-pro"), "app-pro");
        assert_eq!(index.project_id_for("unknown"), "unknown");
        assert_eq!(index.lookup("101654295629"), Some("app-pro"));
        assert_eq!(index.lookup("unknown"), None);
    }

    #[test]
    fn project_index_matches_scope_tree_across_edge_cases_and_serde() {
        let make_project = |id: &str, number: &str| ProjectNode {
            project_id: id.into(),
            project_number: number.into(),
            display_name: id.into(),
            parent: None,
            ancestry_path: vec![],
            ancestry_ids: vec![],
            labels: BTreeMap::new(),
            inferred_mode: None,
        };

        // Empty tree
        let empty = ScopeTree::default();
        let empty_idx = empty.project_index();
        assert!(empty_idx.is_empty());
        assert_eq!(empty_idx.len(), 0);
        for probe in ["", "123", "app-pro", "projects/123"] {
            assert_eq!(empty_idx.project_id_for(probe), empty.project_id_for(probe));
            assert_eq!(empty_idx.lookup(probe), None);
        }

        // Edge cases: empty project_number, duplicate project_number, project_id colliding
        // with another project's project_number, and prefixed strings.
        let tree = ScopeTree {
            projects: vec![
                make_project("first-num-owner", "555"),
                make_project("second-num-owner", "555"),
                make_project("no-number-proj", ""),
                make_project("num-holder", "999"),
                make_project("999", "888"),
            ],
            ..Default::default()
        };
        let raw_json = serde_json::to_string(&tree).unwrap();
        let deserialized: ScopeTree = serde_json::from_str(&raw_json).unwrap();
        let idx = deserialized.project_index();
        assert!(!idx.is_empty());

        let probes = [
            "555",
            "first-num-owner",
            "second-num-owner",
            "no-number-proj",
            "",
            "999",
            "888",
            "num-holder",
            "projects/555",
            "projects/999",
            "unknown-project",
        ];
        for probe in probes {
            assert_eq!(
                idx.project_id_for(probe),
                deserialized.project_id_for(probe),
                "mismatch for probe {probe:?}"
            );
            assert_eq!(idx.resolve(probe), deserialized.project_id_for(probe));
        }
        // Precedence sanity checks:
        assert_eq!(idx.resolve("555"), "first-num-owner");
        assert_eq!(idx.resolve("999"), "999");
        assert_eq!(idx.resolve("888"), "999");
        assert_eq!(idx.resolve(""), "");
        assert_eq!(idx.resolve("projects/555"), "projects/555");
    }

    #[test]
    fn project_index_matches_scope_tree_on_large_fleet() {
        let projects: Vec<ProjectNode> = (0..1000)
            .map(|i| ProjectNode {
                project_id: format!("svc-proj-{i:04}"),
                project_number: format!("{}", 100_000_000_000u64 + i as u64),
                display_name: format!("Service {i}"),
                parent: None,
                ancestry_path: vec![],
                ancestry_ids: vec![],
                labels: BTreeMap::new(),
                inferred_mode: None,
            })
            .collect();
        let tree = ScopeTree {
            projects,
            ..Default::default()
        };
        let idx = tree.project_index();
        assert_eq!(idx.len(), 2000);
        for i in [0usize, 1, 499, 999] {
            let num = format!("{}", 100_000_000_000u64 + i as u64);
            let id = format!("svc-proj-{i:04}");
            assert_eq!(idx.project_id_for(&num), tree.project_id_for(&num));
            assert_eq!(idx.project_id_for(&id), tree.project_id_for(&id));
            assert_eq!(idx.resolve(&num), id);
        }
        assert_eq!(idx.project_id_for("999999999999"), "999999999999");
    }

    #[test]
    fn cai_scope_paths() {
        assert_eq!(
            CaiScope::Organization("1".into()).as_path(),
            "organizations/1"
        );
        assert_eq!(CaiScope::Folder("2".into()).as_path(), "folders/2");
        assert_eq!(CaiScope::Project("p".into()).as_path(), "projects/p");
    }
}

#[cfg(test)]
mod proptests {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        #[test]
        fn scope_helpers_never_panic(s in any::<String>()) {
            let _ = validate_numeric(&s, "org");
            let _ = strip_prefix_id(&s, "organizations/");
        }

        #[test]
        fn numeric_ids_validate(s in "[0-9]{1,20}") {
            prop_assert_eq!(validate_numeric(&s, "org").unwrap(), s);
        }
    }
}
