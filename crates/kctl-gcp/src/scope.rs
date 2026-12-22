//! CRM v3 recursive Org -> Folder -> Project resolution (docs/plan/01, section 3.3).
//!
//! Strategy B of the multi-scope engine: bounded-concurrency hierarchy walk with
//! non-fatal per-folder warnings, ACTIVE-only filtering and dedup. Strategy A
//! (CAI pre-discovery) lands with the resource adapters in Milestone 1/2.

use std::collections::{BTreeMap, HashSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use futures::future::{BoxFuture, join_all};
use futures::stream::{FuturesUnordered, StreamExt};
use serde_json::Value;
use tokio::sync::{Semaphore, mpsc};

use kctl_core::config::infer_mode;
use kctl_core::scope::{
    CaiScope, HierarchyNode, HierarchyParent, NodeKind, ProjectNode, ScopeSpec, ScopeTree,
    ScopeWarning,
};

use crate::client::{GcpClient, RequestOpts};
use crate::error::GcpApiError;

const DEFAULT_CRM_BASE: &str = "https://cloudresourcemanager.googleapis.com";
const DEFAULT_CONCURRENCY: usize = 16;
const LIST_PAGE_SIZE: u32 = 300;

/// CRM endpoint (KCTL_CRM_ENDPOINT override for tests/emulators).
pub fn crm_base() -> String {
    std::env::var("KCTL_CRM_ENDPOINT")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| DEFAULT_CRM_BASE.into())
}

struct WalkCtx {
    mode_map: BTreeMap<String, String>,
    projects: Mutex<Vec<ProjectNode>>,
    seen_projects: Mutex<HashSet<String>>,
    visited_folders: Mutex<HashSet<String>>,
    warnings: Mutex<Vec<ScopeWarning>>,
}

impl WalkCtx {
    fn warn(&self, scope: &str, message: String) {
        self.warnings.lock().unwrap().push(ScopeWarning {
            scope: scope.to_string(),
            message,
        });
    }
}

/// Identity of a hierarchy node being walked.
#[derive(Clone)]
struct NodeRef {
    kind: NodeKind,
    id: String,
    display: String,
}

/// Root-first ancestry accumulated during the walk.
#[derive(Clone, Default)]
struct Ancestry {
    ids: Vec<String>,
    names: Vec<String>,
}

/// Resolves a ScopeSpec into a ScopeTree via CRM v3 REST.
/// Boxed per-stream CRM search task (folders / projects race).
type SearchTask<'a> = Pin<Box<dyn Future<Output = ()> + Send + 'a>>;

pub struct ScopeResolver<'a> {
    client: &'a GcpClient,
    crm_base: String,
    concurrency: usize,
}

impl<'a> ScopeResolver<'a> {
    pub fn new(client: &'a GcpClient) -> Self {
        Self {
            client,
            crm_base: crm_base(),
            concurrency: DEFAULT_CONCURRENCY,
        }
    }

    pub fn with_crm_base(mut self, base: impl Into<String>) -> Self {
        self.crm_base = base.into();
        self
    }

    pub fn with_concurrency(mut self, concurrency: usize) -> Self {
        self.concurrency = concurrency.max(1);
        self
    }

    /// Resolve the full scope: hierarchy tree, ACTIVE projects, CAI roots, warnings.
    pub async fn resolve(
        &self,
        spec: &ScopeSpec,
        mode_map: &BTreeMap<String, String>,
    ) -> Result<ScopeTree, GcpApiError> {
        self.resolve_with_progress(spec, mode_map, None).await
    }

    /// Like resolve(), but sends partial trees over progress as soon as they
    /// are usable for discovery: org/folder CAI roots immediately (no CRM call
    /// needed), or the accessible project fleet once projects:search lands.
    /// Callers can start resource discovery before the full hierarchy (folder
    /// display names, ancestry) is assembled.
    pub async fn resolve_with_progress(
        &self,
        spec: &ScopeSpec,
        mode_map: &BTreeMap<String, String>,
        progress: Option<&mpsc::Sender<ScopeTree>>,
    ) -> Result<ScopeTree, GcpApiError> {
        spec.validate()
            .map_err(|e| GcpApiError::transport(e.to_string()))?;
        let ctx = Arc::new(WalkCtx {
            mode_map: mode_map.clone(),
            projects: Mutex::new(Vec::new()),
            seen_projects: Mutex::new(HashSet::new()),
            visited_folders: Mutex::new(HashSet::new()),
            warnings: Mutex::new(Vec::new()),
        });
        let sem = Arc::new(Semaphore::new(self.concurrency));
        if spec.accessible {
            return Ok(self.resolve_accessible(&sem, &ctx, spec, progress).await);
        }
        // Org/folder CAI roots are known from the spec before any CRM call:
        // let discovery start immediately while the hierarchy walk runs.
        if let Some(p) = progress
            && (spec.org.is_some() || !spec.folders.is_empty())
        {
            let mut cai_roots = Vec::new();
            if let Some(org) = &spec.org {
                cai_roots.push(CaiScope::Organization(org.clone()));
            }
            cai_roots.extend(spec.folders.iter().map(|f| CaiScope::Folder(f.clone())));
            let _ = p
                .send(ScopeTree {
                    roots: vec![],
                    projects: vec![],
                    cai_roots,
                    warnings: vec![],
                })
                .await;
        }
        let mut roots: Vec<HierarchyNode> = Vec::new();

        if let Some(org) = &spec.org {
            let node = self
                .node_for_parent(
                    sem.clone(),
                    ctx.clone(),
                    NodeRef {
                        kind: NodeKind::Org,
                        id: org.clone(),
                        display: format!("org/{org}"),
                    },
                    Ancestry {
                        ids: vec![org.clone()],
                        names: vec![format!("org/{org}")],
                    },
                    spec.recursive,
                )
                .await;
            roots.push(node);
        }

        for fid in &spec.folders {
            let display = self.folder_display_name(&sem, fid, &ctx).await;
            let node = self
                .node_for_parent(
                    sem.clone(),
                    ctx.clone(),
                    NodeRef {
                        kind: NodeKind::Folder,
                        id: fid.clone(),
                        display: display.clone(),
                    },
                    Ancestry {
                        ids: vec![fid.clone()],
                        names: vec![display],
                    },
                    spec.recursive,
                )
                .await;
            roots.push(node);
        }

        if !spec.projects.is_empty() {
            let futs: Vec<_> = spec
                .projects
                .iter()
                .map(|pid| self.enrich_project(sem.clone(), ctx.clone(), pid.clone()))
                .collect();
            roots.extend(join_all(futs).await.into_iter().flatten());
        }

        let mut projects = ctx.projects.lock().unwrap().clone();
        projects.sort_by(|a, b| a.project_id.cmp(&b.project_id));

        if let Some(mode) = &spec.env_mode {
            projects.retain(|p| p.inferred_mode.as_deref() == Some(mode.as_str()));
            let keep: HashSet<String> = projects.iter().map(|p| p.project_id.clone()).collect();
            roots.retain_mut(|r| prune(r, &keep));
        }

        let cai_roots = if let Some(org) = &spec.org {
            vec![CaiScope::Organization(org.clone())]
        } else {
            let mut cai = Vec::new();
            cai.extend(spec.folders.iter().map(|f| CaiScope::Folder(f.clone())));
            cai.extend(
                projects
                    .iter()
                    .map(|p| CaiScope::Project(p.project_id.clone())),
            );
            cai
        };

        Ok(ScopeTree {
            roots,
            projects,
            cai_roots,
            warnings: ctx.warnings.lock().unwrap().clone(),
        })
    }

    /// Discover all folders and projects accessible to the caller via CRM v3 :search
    /// (works for service accounts without org-level permissions).
    async fn resolve_accessible(
        &self,
        sem: &Semaphore,
        ctx: &WalkCtx,
        spec: &ScopeSpec,
        progress: Option<&mpsc::Sender<ScopeTree>>,
    ) -> ScopeTree {
        let folders_url = format!("{}/v3/folders:search", self.crm_base);
        let projects_url = format!("{}/v3/projects:search", self.crm_base);
        // Run both searches concurrently but react as soon as the project
        // fleet lands: emit a partial tree so discovery can start without
        // waiting on the folder stream (usually smaller, but not always).
        let (stx, mut srx) = mpsc::channel::<(u8, Vec<Value>)>(2);
        let mut searches: FuturesUnordered<SearchTask<'_>> = FuturesUnordered::new();
        {
            let stx = stx.clone();
            searches.push(Box::pin(async move {
                let r = self.search_bounded(sem, &folders_url, "folders", ctx).await;
                let _ = stx.send((0, r)).await;
            }));
        }
        {
            let stx = stx.clone();
            searches.push(Box::pin(async move {
                let r = self
                    .search_bounded(sem, &projects_url, "projects", ctx)
                    .await;
                let _ = stx.send((1, r)).await;
            }));
        }
        drop(stx);
        let mut raw_folders: Option<Vec<Value>> = None;
        let mut raw_projects: Option<Vec<Value>> = None;
        let mut emitted = false;
        while raw_folders.is_none() || raw_projects.is_none() {
            tokio::select! {
                _ = searches.next() => {}
                msg = srx.recv() => match msg {
                    Some((0, r)) => raw_folders = Some(r),
                    Some((1, r)) => raw_projects = Some(r),
                    _ => break,
                },
                else => break,
            }
            if !emitted
                && let Some(p) = progress
                && let Some(rp) = &raw_projects
            {
                let mut nodes: Vec<ProjectNode> = rp
                    .iter()
                    .filter_map(|v| project_node_from_raw(v, &ctx.mode_map, &[], &[]))
                    .collect();
                if let Some(mode) = &spec.env_mode {
                    nodes.retain(|p| p.inferred_mode.as_deref() == Some(mode.as_str()));
                }
                let cai_roots = if nodes.len() > 8 {
                    match &raw_folders {
                        Some(rf) => {
                            let (meta, _, root_ids) = folder_graph(rf);
                            let mut cr: Vec<CaiScope> = root_ids
                                .iter()
                                .map(|fid| CaiScope::Folder(fid.clone()))
                                .collect();
                            for n in &nodes {
                                let outside = match &n.parent {
                                    Some(par) if par.kind == NodeKind::Folder => {
                                        !meta.contains_key(&par.id)
                                    }
                                    _ => true,
                                };
                                if outside {
                                    cr.push(CaiScope::Project(n.project_id.clone()));
                                }
                            }
                            cr
                        }
                        None => vec![],
                    }
                } else {
                    nodes
                        .iter()
                        .map(|p| CaiScope::Project(p.project_id.clone()))
                        .collect()
                };
                if !cai_roots.is_empty() || nodes.is_empty() {
                    let _ = p
                        .send(ScopeTree {
                            roots: vec![],
                            projects: nodes,
                            cai_roots,
                            warnings: vec![],
                        })
                        .await;
                    emitted = true;
                }
            }
        }
        let raw_folders = raw_folders.unwrap_or_default();
        let raw_projects = raw_projects.unwrap_or_default();

        let (folder_meta, mut child_folders, mut root_folder_ids) = folder_graph(&raw_folders);
        let sort_fids = |ids: &mut Vec<String>| {
            ids.sort_by(|a, b| {
                let da = folder_meta.get(a).map(|(d, _)| d.as_str()).unwrap_or(a);
                let db = folder_meta.get(b).map(|(d, _)| d.as_str()).unwrap_or(b);
                da.cmp(db).then_with(|| a.cmp(b))
            });
        };
        sort_fids(&mut root_folder_ids);
        for children in child_folders.values_mut() {
            sort_fids(children);
        }

        // Compute root-first ancestry (ids, names) for any folder in folder_meta.
        let folder_ancestry = |start: &str| -> (Vec<String>, Vec<String>) {
            let mut ids = Vec::new();
            let mut names = Vec::new();
            let mut seen = HashSet::new();
            let mut cur = Some(start.to_string());
            while let Some(fid) = cur {
                if !seen.insert(fid.clone()) {
                    break;
                }
                let Some((display, parent_fid)) = folder_meta.get(&fid) else {
                    break;
                };
                ids.push(fid);
                names.push(display.clone());
                cur = parent_fid.clone().filter(|p| folder_meta.contains_key(p));
            }
            ids.reverse();
            names.reverse();
            (ids, names)
        };

        // Ingest active projects and group leaves under their accessible parent folder (or root).
        let mut folder_projects: BTreeMap<String, Vec<HierarchyNode>> = BTreeMap::new();
        let mut root_projects: Vec<HierarchyNode> = Vec::new();
        for p in &raw_projects {
            let parent_fid = p
                .get("parent")
                .and_then(Value::as_str)
                .and_then(|s| s.strip_prefix("folders/"))
                .filter(|fid| folder_meta.contains_key(*fid))
                .map(str::to_string);
            let (ancestor_ids, ancestor_names) = match &parent_fid {
                Some(fid) => folder_ancestry(fid),
                None => (vec![], vec![]),
            };
            let leaves =
                ingest_projects(ctx, std::slice::from_ref(p), &ancestor_ids, &ancestor_names);
            if let Some(fid) = parent_fid {
                folder_projects.entry(fid).or_default().extend(leaves);
            } else {
                root_projects.extend(leaves);
            }
        }
        root_projects.sort_by(|a, b| a.id.cmp(&b.id));
        for leaves in folder_projects.values_mut() {
            leaves.sort_by(|a, b| a.id.cmp(&b.id));
        }

        let mut built_visited = HashSet::new();
        let mut roots: Vec<HierarchyNode> = root_folder_ids
            .iter()
            .filter_map(|fid| {
                build_folder_node(
                    fid,
                    &folder_meta,
                    &child_folders,
                    &folder_projects,
                    &mut built_visited,
                )
            })
            .collect();
        roots.extend(root_projects);

        let mut projects = ctx.projects.lock().unwrap().clone();
        projects.sort_by(|a, b| a.project_id.cmp(&b.project_id));

        if let Some(mode) = &spec.env_mode {
            projects.retain(|p| p.inferred_mode.as_deref() == Some(mode.as_str()));
            let keep: HashSet<String> = projects.iter().map(|p| p.project_id.clone()).collect();
            roots.retain_mut(|r| prune(r, &keep));
        }

        // For larger fleets organized in folders, use top-level Folder CAI roots
        // (plus any root-level projects outside folders) so CAI pre-filter / fast-path
        // can cover the fleet in a handful of calls. If folder CAI IAM is denied,
        // two_stage_discover automatically caches the denial and falls back to project fan-out.
        let cai_roots = if projects.len() > 8 && !root_folder_ids.is_empty() {
            let mut cr: Vec<CaiScope> = root_folder_ids
                .iter()
                .map(|fid| CaiScope::Folder(fid.clone()))
                .collect();
            for node in &roots {
                if node.kind == NodeKind::Project {
                    cr.push(CaiScope::Project(node.id.clone()));
                }
            }
            cr
        } else {
            projects
                .iter()
                .map(|p| CaiScope::Project(p.project_id.clone()))
                .collect()
        };

        ScopeTree {
            roots,
            projects,
            cai_roots,
            warnings: ctx.warnings.lock().unwrap().clone(),
        }
    }

    async fn search_bounded(
        &self,
        sem: &Semaphore,
        url: &str,
        key: &str,
        ctx: &WalkCtx,
    ) -> Vec<Value> {
        let _permit = sem.acquire().await.expect("semaphore closed");
        match self
            .client
            .list_all(url, key, vec![], LIST_PAGE_SIZE, false)
            .await
        {
            Ok(v) => v,
            Err(e) => {
                ctx.warn("accessible", format!("cannot search {key}: {e}"));
                vec![]
            }
        }
    }

    async fn folder_display_name(&self, sem: &Semaphore, fid: &str, ctx: &WalkCtx) -> String {
        let _permit = sem.acquire().await.expect("semaphore closed");
        let url = format!("{}/v3/folders/{fid}", self.crm_base);
        match self
            .client
            .request(reqwest::Method::GET, &url, RequestOpts::default())
            .await
        {
            Ok(v) => v
                .get("displayName")
                .and_then(Value::as_str)
                .unwrap_or(fid)
                .to_string(),
            Err(e) => {
                ctx.warn(
                    &format!("folders/{fid}"),
                    format!("cannot read folder metadata: {e}"),
                );
                fid.to_string()
            }
        }
    }

    async fn enrich_project(
        &self,
        sem: Arc<Semaphore>,
        ctx: Arc<WalkCtx>,
        pid: String,
    ) -> Option<HierarchyNode> {
        let _permit = sem.acquire().await.expect("semaphore closed");
        let url = format!("{}/v3/projects/{pid}", self.crm_base);
        match self
            .client
            .request(reqwest::Method::GET, &url, RequestOpts::default())
            .await
        {
            Ok(p) => ingest_projects(&ctx, std::slice::from_ref(&p), &[], &[])
                .into_iter()
                .next(),
            Err(e) => {
                ctx.warn(
                    &format!("projects/{pid}"),
                    format!("cannot read project metadata: {e}"),
                );
                let node = ProjectNode {
                    project_id: pid.clone(),
                    project_number: String::new(),
                    display_name: pid.clone(),
                    parent: None,
                    ancestry_path: vec![],
                    ancestry_ids: vec![],
                    labels: BTreeMap::new(),
                    inferred_mode: infer_mode(&pid, &ctx.mode_map),
                };
                ctx.projects.lock().unwrap().push(node);
                Some(HierarchyNode {
                    kind: NodeKind::Project,
                    id: pid.clone(),
                    display_name: pid,
                    children: vec![],
                })
            }
        }
    }

    async fn list_children(
        &self,
        sem: &Semaphore,
        parent: &str,
        ctx: &WalkCtx,
    ) -> (Vec<Value>, Vec<Value>) {
        let projects_url = format!("{}/v3/projects", self.crm_base);
        let folders_url = format!("{}/v3/folders", self.crm_base);
        let (projects, folders) = tokio::join!(
            self.list_bounded(sem, &projects_url, "projects", parent, ctx),
            self.list_bounded(sem, &folders_url, "folders", parent, ctx),
        );
        (folders, projects)
    }

    async fn list_bounded(
        &self,
        sem: &Semaphore,
        url: &str,
        key: &str,
        parent: &str,
        ctx: &WalkCtx,
    ) -> Vec<Value> {
        let _permit = sem.acquire().await.expect("semaphore closed");
        match self
            .client
            .list_all(
                url,
                key,
                vec![("parent".into(), parent.to_string())],
                LIST_PAGE_SIZE,
                false,
            )
            .await
        {
            Ok(v) => v,
            Err(e) => {
                // One denied subfolder must never abort sibling discovery.
                ctx.warn(parent, format!("cannot list {key}: {e}"));
                vec![]
            }
        }
    }

    fn node_for_parent(
        &self,
        sem: Arc<Semaphore>,
        ctx: Arc<WalkCtx>,
        node: NodeRef,
        ancestry: Ancestry,
        recursive: bool,
    ) -> BoxFuture<'_, HierarchyNode> {
        Box::pin(async move {
            let NodeRef { kind, id, display } = node;
            if kind == NodeKind::Folder && !ctx.visited_folders.lock().unwrap().insert(id.clone()) {
                return HierarchyNode {
                    kind,
                    id,
                    display_name: display,
                    children: vec![],
                };
            }
            let parent_path = match kind {
                NodeKind::Org => format!("organizations/{id}"),
                NodeKind::Folder => format!("folders/{id}"),
                NodeKind::Project => unreachable!("project nodes are leaves"),
            };
            let (folders, projects) = self.list_children(&sem, &parent_path, &ctx).await;
            let leaves = ingest_projects(&ctx, &projects, &ancestry.ids, &ancestry.names);
            let mut children = Vec::new();
            if recursive {
                let mut futs = Vec::new();
                for f in folders {
                    if f.get("state").and_then(Value::as_str).unwrap_or("ACTIVE") != "ACTIVE" {
                        continue;
                    }
                    let fid = f
                        .get("name")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .trim_start_matches("folders/")
                        .to_string();
                    if fid.is_empty() {
                        continue;
                    }
                    let fname = f
                        .get("displayName")
                        .and_then(Value::as_str)
                        .unwrap_or(&fid)
                        .to_string();
                    let mut child_ancestry = ancestry.clone();
                    child_ancestry.ids.push(fid.clone());
                    child_ancestry.names.push(fname.clone());
                    futs.push(self.node_for_parent(
                        sem.clone(),
                        ctx.clone(),
                        NodeRef {
                            kind: NodeKind::Folder,
                            id: fid,
                            display: fname,
                        },
                        child_ancestry,
                        recursive,
                    ));
                }
                children.extend(join_all(futs).await);
            }
            children.extend(leaves);
            HierarchyNode {
                kind,
                id,
                display_name: display,
                children,
            }
        })
    }
}

/// Accessible folder index: id -> (display_name, parent), child map, root ids.
type FolderGraph = (
    BTreeMap<String, (String, Option<String>)>,
    BTreeMap<String, Vec<String>>,
    Vec<String>,
);

/// Index ACTIVE accessible folders (pure; shared by early + full trees).
fn folder_graph(raw: &[Value]) -> FolderGraph {
    let mut folder_meta: BTreeMap<String, (String, Option<String>)> = BTreeMap::new();
    for f in raw {
        if f.get("state").and_then(Value::as_str).unwrap_or("ACTIVE") != "ACTIVE" {
            continue;
        }
        let fid = f
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim_start_matches("folders/")
            .to_string();
        if fid.is_empty() {
            continue;
        }
        let display = f
            .get("displayName")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or(&fid)
            .to_string();
        let parent_fid = f
            .get("parent")
            .and_then(Value::as_str)
            .and_then(|p| p.strip_prefix("folders/"))
            .map(str::to_string);
        folder_meta.insert(fid, (display, parent_fid));
    }
    let mut child_folders: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut root_folder_ids: Vec<String> = Vec::new();
    for (fid, (_, parent_fid)) in &folder_meta {
        if let Some(pfid) = parent_fid
            && folder_meta.contains_key(pfid)
        {
            child_folders
                .entry(pfid.clone())
                .or_default()
                .push(fid.clone());
        } else {
            root_folder_ids.push(fid.clone());
        }
    }
    (folder_meta, child_folders, root_folder_ids)
}

/// Parse one raw CRM v3 project object (ACTIVE only); pure, no dedup state.
fn project_node_from_raw(
    p: &Value,
    mode_map: &BTreeMap<String, String>,
    path_ids: &[String],
    path_names: &[String],
) -> Option<ProjectNode> {
    if p.get("state").and_then(Value::as_str).unwrap_or("ACTIVE") != "ACTIVE" {
        return None;
    }
    let pid = p
        .get("projectId")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    if pid.is_empty() {
        return None;
    }
    let parent = p.get("parent").and_then(Value::as_str).and_then(|s| {
        s.strip_prefix("folders/")
            .map(|id| HierarchyParent {
                kind: NodeKind::Folder,
                id: id.to_string(),
            })
            .or_else(|| {
                s.strip_prefix("organizations/").map(|id| HierarchyParent {
                    kind: NodeKind::Org,
                    id: id.to_string(),
                })
            })
    });
    let labels = p
        .get("labels")
        .and_then(Value::as_object)
        .map(|m| {
            m.iter()
                .map(|(k, v)| (k.clone(), v.as_str().unwrap_or_default().to_string()))
                .collect()
        })
        .unwrap_or_default();
    Some(ProjectNode {
        project_id: pid.clone(),
        project_number: p
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim_start_matches("projects/")
            .to_string(),
        display_name: p
            .get("displayName")
            .and_then(Value::as_str)
            .unwrap_or(&pid)
            .to_string(),
        parent,
        ancestry_path: path_names.to_vec(),
        ancestry_ids: path_ids.to_vec(),
        labels,
        inferred_mode: infer_mode(&pid, mode_map),
    })
}

/// Normalize raw CRM v3 project objects into ProjectNodes + tree leaves (ACTIVE only, dedup).
fn ingest_projects(
    ctx: &WalkCtx,
    raw: &[Value],
    path_ids: &[String],
    path_names: &[String],
) -> Vec<HierarchyNode> {
    let mut leaves = Vec::new();
    for p in raw {
        let Some(node) = project_node_from_raw(p, &ctx.mode_map, path_ids, path_names) else {
            continue;
        };
        let pid = node.project_id.clone();
        if !ctx.seen_projects.lock().unwrap().insert(pid.clone()) {
            continue;
        }
        let display = node.display_name.clone();
        ctx.projects.lock().unwrap().push(node);
        leaves.push(HierarchyNode {
            kind: NodeKind::Project,
            id: pid,
            display_name: display,
            children: vec![],
        });
    }
    leaves
}

/// Build a HierarchyNode for an accessible folder and its accessible descendants.
fn build_folder_node(
    fid: &str,
    folder_meta: &BTreeMap<String, (String, Option<String>)>,
    child_folders: &BTreeMap<String, Vec<String>>,
    folder_projects: &BTreeMap<String, Vec<HierarchyNode>>,
    visited: &mut HashSet<String>,
) -> Option<HierarchyNode> {
    if !visited.insert(fid.to_string()) {
        return None;
    }
    let (display, _) = folder_meta.get(fid)?;
    let mut children: Vec<HierarchyNode> = Vec::new();
    if let Some(subfolders) = child_folders.get(fid) {
        for sfid in subfolders {
            if let Some(node) =
                build_folder_node(sfid, folder_meta, child_folders, folder_projects, visited)
            {
                children.push(node);
            }
        }
    }
    if let Some(leaves) = folder_projects.get(fid) {
        children.extend(leaves.iter().cloned());
    }
    Some(HierarchyNode {
        kind: NodeKind::Folder,
        id: fid.to_string(),
        display_name: display.clone(),
        children,
    })
}

/// Drop project leaves not in keep; drop folders/orgs left empty.
fn prune(node: &mut HierarchyNode, keep: &HashSet<String>) -> bool {
    match node.kind {
        NodeKind::Project => keep.contains(&node.id),
        _ => {
            node.children.retain_mut(|c| prune(c, keep));
            !node.children.is_empty()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    /// KCTL_CRM_ENDPOINT is process-global: serialize the two endpoint tests.
    static CRM_ENV: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    async fn client_at(server: &MockServer) -> Arc<GcpClient> {
        unsafe { std::env::set_var("KCTL_CRM_ENDPOINT", server.uri()) };
        Arc::new(
            GcpClient::new(Arc::new(crate::TokenProvider::static_token("t")), None)
                .await
                .unwrap(),
        )
    }

    #[tokio::test]
    async fn accessible_progress_emits_projects_before_slow_folders() {
        let _g = CRM_ENV.lock().await;
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v3/folders:search"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_delay(std::time::Duration::from_millis(400))
                    .set_body_json(json!({"folders": [{
                        "name": "folders/100", "displayName": "Prod",
                        "state": "ACTIVE", "parent": "organizations/1"
                    }]})),
            )
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/v3/projects:search"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(json!({"projects": [{
                    "name": "projects/1234", "projectId": "app-pro",
                    "displayName": "app-pro", "state": "ACTIVE", "parent": "folders/100"
                }]})),
            )
            .mount(&server)
            .await;
        let client = client_at(&server).await;
        let (tx, mut rx) = mpsc::channel(4);
        let spec = ScopeSpec::accessible();
        let handle = tokio::spawn(async move {
            let resolver = ScopeResolver::new(&client);
            resolver
                .resolve_with_progress(&spec, &BTreeMap::new(), Some(&tx))
                .await
        });
        // Early tree lands while the folders stream is still in flight.
        let early = tokio::time::timeout(std::time::Duration::from_millis(250), rx.recv())
            .await
            .expect("early progress within 250ms")
            .expect("progress channel open");
        assert_eq!(early.projects.len(), 1);
        assert_eq!(early.projects[0].project_id, "app-pro");
        assert!(early.roots.is_empty());
        let full = handle.await.unwrap().unwrap();
        assert_eq!(full.roots.len(), 1);
        assert_eq!(full.projects[0].ancestry_path, vec!["Prod"]);
    }

    #[tokio::test]
    async fn org_spec_emits_cai_roots_before_hierarchy_walk() {
        let _g = CRM_ENV.lock().await;
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v3/folders"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_delay(std::time::Duration::from_millis(400))
                    .set_body_json(json!({"folders": []})),
            )
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/v3/projects"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"projects": []})))
            .mount(&server)
            .await;
        let client = client_at(&server).await;
        let (tx, mut rx) = mpsc::channel(4);
        let spec = ScopeSpec {
            org: Some("1".into()),
            ..Default::default()
        };
        let handle = tokio::spawn(async move {
            let resolver = ScopeResolver::new(&client);
            resolver
                .resolve_with_progress(&spec, &BTreeMap::new(), Some(&tx))
                .await
        });
        let early = tokio::time::timeout(std::time::Duration::from_millis(250), rx.recv())
            .await
            .expect("early progress within 250ms")
            .expect("progress channel open");
        assert!(early.projects.is_empty());
        assert_eq!(early.cai_roots, vec![CaiScope::Organization("1".into())]);
        let full = handle.await.unwrap().unwrap();
        assert_eq!(full.cai_roots, early.cai_roots);
    }
}
