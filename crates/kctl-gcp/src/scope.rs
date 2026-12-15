//! CRM v3 recursive Org -> Folder -> Project resolution (docs/plan/01, section 3.3).
//!
//! Strategy B of the multi-scope engine: bounded-concurrency hierarchy walk with
//! non-fatal per-folder warnings, ACTIVE-only filtering and dedup. Strategy A
//! (CAI pre-discovery) lands with the resource adapters in Milestone 1/2.

use std::collections::{BTreeMap, HashSet};
use std::sync::{Arc, Mutex};

use futures::future::{BoxFuture, join_all};
use serde_json::Value;
use tokio::sync::Semaphore;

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

/// Normalize raw CRM v3 project objects into ProjectNodes + tree leaves (ACTIVE only, dedup).
fn ingest_projects(
    ctx: &WalkCtx,
    raw: &[Value],
    path_ids: &[String],
    path_names: &[String],
) -> Vec<HierarchyNode> {
    let mut leaves = Vec::new();
    for p in raw {
        if p.get("state").and_then(Value::as_str).unwrap_or("ACTIVE") != "ACTIVE" {
            continue;
        }
        let pid = p
            .get("projectId")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        if pid.is_empty() || !ctx.seen_projects.lock().unwrap().insert(pid.clone()) {
            continue;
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
        let display = p
            .get("displayName")
            .and_then(Value::as_str)
            .unwrap_or(&pid)
            .to_string();
        let node = ProjectNode {
            project_id: pid.clone(),
            project_number: p
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim_start_matches("projects/")
                .to_string(),
            display_name: display.clone(),
            parent,
            ancestry_path: path_names.to_vec(),
            ancestry_ids: path_ids.to_vec(),
            labels,
            inferred_mode: infer_mode(&pid, &ctx.mode_map),
        };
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
