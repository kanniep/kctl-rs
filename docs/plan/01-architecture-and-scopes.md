# 01 — Workspace Architecture & Multi-Scope Engine

## 1. Crate Graph & Responsibilities

```text
kctl-rs/
├── Cargo.toml
├── docs/plan/
└── crates/
    ├── kctl-core/       # Config & profiles, paths, error types, output formatting, ScopeSpec types
    ├── kctl-gcp/        # Auth/token cache, GcpClient (HTTP/2 + retry/quota), CRM v3 ScopeResolver, CAI client, LRO pollers
    ├── kctl-resources/  # ResourceAdapter trait + Universal CAI, Cloud Run, Cloud SQL, Memorystore Redis, AlloyDB
    ├── kctl-tui/        # k9s-style Ratatui 0.30 explorer, scope tree, command palette, diff modal, LRO drawer
    └── kctl-cli/        # Clap binary (kctl), TTY -> TUI dispatch, scriptable subcommands, self-update
```

*(Phase 2+ adds `crates/kctl-etl` for streaming NDJSON/CSV inventory exports and `crates/kctl-harden` for the 374-rule security posture engine without coupling them to Phase 1 resource operations.)*

### Strict Dependency Direction
- `kctl-core` depends on no internal crates.
- `kctl-gcp` -> `kctl-core`.
- `kctl-resources` -> `kctl-core`, `kctl-gcp`.
- `kctl-tui` -> `kctl-core`, `kctl-gcp`, `kctl-resources`.
- `kctl-cli` -> `kctl-core`, `kctl-gcp`, `kctl-resources`, `kctl-tui`.

`kctl-core`, `kctl-gcp`, and `kctl-resources` **never** depend on `ratatui`, `crossterm`, or `indicatif`, and never write directly to `stdout`/`stderr`.

---

## 2. Config & Profile Compatibility (`~/.config/kctl/`)

`kctl-rs` reads and writes the exact same XDG configuration layout as Python `kctl`, allowing both binaries to coexist during migration with zero reconfiguration:

- `~/.config/kctl/config.toml` (override directory via `KCTL_CONFIG_DIR`)
- `~/.config/kctl/profiles/<name>.toml`
- `~/.cache/kctl/tokens/` and `~/.cache/kctl/version.json` (override via `KCTL_CACHE_DIR`)

### Neutral Profile Example (`~/.config/kctl/profiles/acme.toml`)
```toml
name = "acme"
org_id = "123456789012"
default_region = "asia-southeast1"
quota_project = "ops-shared-alpha"
alert_email = "platform-ops@example.com"
project_mode_map = { alpha = "alpha", beta = "beta", pro = "pro", prod = "pro", prd = "pro" }

[cmek]
kms_project_template = "kms-{mode}"
keyring_template = "{mode}-shared-cmek-keyring"
key_template = "{mode}-{service}-cmek-key"

[logging]
log_project_template = "log-{mode}"
log_bucket_template = "log-{mode}-bucket"
log_sink_template = "log-{mode}-logsink"

[distribution]
binary_ar_project = "ops-shared-alpha"
binary_ar_location = "asia-southeast1"
binary_ar_repo = "cli-binaries"
```

Unknown TOML keys in legacy sections (`[harden]`, `[iam]`, `billing_accounts`, etc.) are preserved/tolerated via `#[serde(default)]` so existing user profiles load without error from day one.

---

## 3. First-Class Multi-Scope Engine (`Org | Folder | Project`)

The defining capability of `kctl-rs` is operating across **any level of the GCP resource hierarchy** without forcing operators to loop over projects in shell scripts.

### 3.1 Unified `ScopeSpec` Input

Every resource command and the TUI accept the same composable scope specification (implemented as a reusable `#[derive(clap::Args)]` struct `ScopeArgs`):

| Flag / Source | Accepted Values | Meaning |
|---|---|---|
| `--accessible` | Flag (mutually exclusive with explicit scopes) | Auto-discover all folders & projects accessible to the caller via CRM v3 `:search` (no org access required) |
| `--org <ORG_ID>` | `123456789012` or `organizations/123456789012` | Entire GCP organization hierarchy |
| `--folder <ID[,ID...]>` | Repeatable / CSV (`100200`, `folders/100200`) | One or more folders (recursive by default; `--no-recursive` optional) |
| `-p, --project <ID[,ID...]>` | Repeatable / CSV (`app-alpha,app-pro`) | Explicit project IDs |
| `-f, --projects-file <PATH>` | Newline/comment `#` file of project IDs | Static fleet list |
| `--env-mode <MODE>` | `alpha`, `beta`, `pro` (via profile `project_mode_map`) | Filter resolved projects by deployment environment |
| *TUI Default Fallback* | `--accessible` (auto-discover) | Allows running bare `kctl` with zero flags (works with both org admins and non-org service accounts) |

*(For CLI commands, if no explicit `--org`/`--folder`/`-p`/`-f` is supplied, mutations fail fast with a clear usage error rather than guessing an implicit org scope.)*

### 3.2 Core Scope Data Model (`kctl-core::scope`)

```rust
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CaiScope {
    Organization(String), // "organizations/123456789012"
    Folder(String),       // "folders/987654321"
    Project(String),      // "projects/my-app-pro"
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProjectNode {
    pub project_id: String,
    pub project_number: String,
    pub display_name: String,
    pub parent: HierarchyParent,
    /// Full human-readable ancestry path, e.g. ["acme.example", "Production", "Payments"]
    pub ancestry_path: Vec<String>,
    pub ancestry_ids: Vec<String>,
    pub labels: BTreeMap<String, String>,
    pub inferred_mode: Option<String>, // "alpha" | "beta" | "pro" via profile.project_mode_map
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ScopeTree {
    pub roots: Vec<HierarchyNode>,          // Org -> Folder -> Subfolder -> Project tree for TUI
    pub projects: Vec<ProjectNode>,         // Deduplicated, sorted ACTIVE projects
    pub cai_roots: Vec<CaiScope>,           // Minimal covering CAI roots for searchAllResources
    pub warnings: Vec<ScopeWarning>,        // Non-fatal 403 / skipped folder notices
}
```

### 3.3 Dual Resolution Strategies (`kctl-gcp::scope_resolver`)

Different GCP APIs have fundamentally different multi-scope characteristics. `ScopeResolver` provides two coordinated strategies—and combines them automatically:

#### Strategy A — Direct CAI Scope Streaming (Fastest Fleet Discovery: 1 API Stream)
Cloud Asset Inventory (`cloudasset.googleapis.com/v1/{scope}:searchAllResources`) natively accepts `organizations/{id}`, `folders/{id}`, or `projects/{id}`.
- **Used for:** Universal resource browsing, fast fleet-wide existence discovery (finding which 18 out of 450 projects actually own Cloud SQL, Redis, AlloyDB, or Cloud Run resources!), label/location filtering, and Cloud Run NAT capacity sums.
- **Why this matters:** Instead of calling `sqladmin.googleapis.com` or `redis.googleapis.com` across 450 projects (hitting disabled-API 403s and burning quota), CAI pinpoints the exact active projects + resource names in **1–2 paginated HTTP/2 calls**, and domain adapters only fan out live detail GET/LIST calls to projects that actually host those resources!
- **Fallback:** If CAI is disabled or lacks caller permissions on a scope, `ScopeResolver` emits a structured `ScopeWarning` and seamlessly falls back to Strategy B (CRM v3 project fan-out).

#### Strategy B — CRM v3 Hierarchy Walk (`Org -> Folder -> Project` Tree)
Recursively walks Cloud Resource Manager v3 REST endpoints with a bounded semaphore (default concurrency `16`):
- `GET https://cloudresourcemanager.googleapis.com/v3/folders?parent={organizations/ID|folders/ID}`
- `GET https://cloudresourcemanager.googleapis.com/v3/projects?parent={organizations/ID|folders/ID}`
- **Rules:**
  1. Only `state == "ACTIVE"` folders and projects are traversed/included.
  2. Cycle-safe `visited_folders: HashSet<String>` and deduplicated `seen_projects: HashSet<String>`.
  3. Permission errors (`403`) on one subfolder record a `ScopeWarning` and continue sibling discovery—never aborting the tree.
  4. Preserves folder `displayName` hierarchy so the TUI left-hand tree renders human-friendly folder names (`Production / Core Banking / app-pro`) rather than opaque numeric folder IDs.
  5. Cached in-memory during a TUI session (with manual `R` refresh and TTL) so switching between Cloud Run, Cloud SQL, and Redis views across an org is instantaneous.
