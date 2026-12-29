# 04 — `k9s`-Style TUI & Scriptable CLI UX Specification

> **Status:** M1 shipped the CAI explorer shell; M2 shipped live `:sql`/`:redis`/`:alloydb` views, `w`/`u`/`r`/`D` action modals with dry-run diff confirmation (typed `apply` for multi-project pro mutations), and the live LRO ops drawer. M3 shipped the live `:run` view (key 2), `s` scaling diff modal, `n` NAT capacity audit modal, and `kctl gcp run` CLI (scale/ingress/egress/labels/nat-audit). M5 ships the `:iam` view (key 6), IAM dossier/role explorer, bulk IAM mutation modals, and `kctl gcp iam` CLI (list/who-has/grant/revoke/sync-roles/roles/sa). Labels editing in the TUI is CLI-driven (`set-labels`); a dedicated `l` modal remains optional polish.

## 1. Entrypoint Dispatch Rules (`kctl-cli`)

`kctl` is **TUI-first on interactive terminals** and **strictly non-interactive in automation**:

| Invocation | `stdin` & `stdout` TTY? | Behavior |
|---|---|---|
| `kctl` (or `kctl --org ...`, `kctl --folder ...`, `kctl -p ...`) | **Yes** | Launches the `k9s`-style TUI Explorer initialized at the given scope (or profile default `org_id` / active `gcloud` project) |
| `kctl` (no subcommand) | **No** (CI / pipe) | Prints top-level CLI `--help` and exits cleanly (never enters raw terminal mode on non-TTY) |
| `kctl tui [scope flags] [--view run\|sql\|redis\|alloydb\|iam\|cai]` | **Yes** | Explicitly launches TUI at the requested view and scope |
| `kctl tui ...` | **No** | Exits with code `2` and clear message: `kctl tui requires an interactive TTY` |
| `kctl gcp <domain> <action> ...` / `kctl config ...` / `kctl update` | **Either** | Runs deterministic CLI subcommand (tables/progress on TTY; clean text or `--json` on pipes; mutations default to dry-run without `--apply`/`--yes`) |

---

## 2. `k9s`-Style TUI Explorer Layout (`ratatui 0.30`)

```text
┌─ kctl 0.1.0 ─ Profile: acme ─ Quota: ops-shared-alpha ─────────── Scope: org/123456 > Production (18 projs) ─ Ops: 3 running ─┐
│ Scope Hierarchy [t]        │ Cloud SQL Instances (:sql)  Filter [/]: update_available                   Selected: 2 / 14      │
│ ▾ org/123456 (acme)        │ SEL  PROJECT         LOC               NAME              VER          WINDOW          MA STATUS  │
│   ▸ Sandbox (6)            │ [x]  pay-core-pro    asia-southeast1   ledger-primary    PG_16.4      SUN 02:00 (st)  UPDATE(1)  │
│   ▾ Production (18) ◄      │ [x]  pay-core-pro    asia-southeast1   ledger-replica    PG_16.4      SUN 03:00 (st)  UPDATE(1)  │
│     ▾ Payments (4)         │ [ ]  auth-api-pro    asia-southeast1   identity-db       PG_15.8      SAT 20:00 (st)  UP_TO_DATE │
│       • pay-core-pro       │ [ ]  order-svc-pro   asia-southeast1   orders-mysql      MYSQL_8_0    unset           NO_WINDOW  │
│       • pay-batch-pro      │                                                                                                  │
│     ▸ Retail (14)          ├──────────────────────────────────────────────────────────────────────────────────────────────────┤
│   ▸ Shared-Infra (5)       │ Inspector / Live Operations [i: JSON | d: Details | o: LRO Drawer (3 active, 1 done)]            │
│                            │ • pay-core-pro/orders-db   APPLY PG_16_20260901 -> RUNNING (2m 14.0s) ⠋                          │
│                            │ • auth-api-beta/cache-01   SET_WINDOW SUN 02:00 -> UPDATED (18.4s) ✓                             │
└─ [:] Cmd  [/] Filter  [t] Scope Tree  [Space] Select  [w] Window  [u] Apply MA  [r] Resched  [s] Scale  [o] Ops  [?] Help ────┘
```

*(Leverages `ratatui 0.30` collapsed border merging via `MergeStrategy` for clean single-line pane junctions, `tui-tree-widget 0.24` for the Scope Hierarchy, `tui-input 0.15` for `/` & `:` bars, and `tui-scrollview 0.6` for JSON inspection and diff previews.)*

**Lazy service-launcher welcome page**: any launch without an explicit scope starts on a service launcher (1 Cloud Run, 2 Cloud SQL, 3 Memorystore Redis, 4 AlloyDB, 5 CAI Resources; Cloud Run is the default view) with **zero API calls** — a navigable menu (`j/k` + `Enter`) offering: discover accessible scopes (`auto`), recent scopes, bookmarks, and the scope picker (`P`). View keys `1`–`5` and `:view` commands exit it and load that view (auto scope if none resolved yet); the first `Reload`/`SwitchView`/`PrevScope` action clears the flag. Explicit `-p/--folder/--org/--view` launches skip the welcome page and load immediately. Headless/test entry points are unaffected (`App::new` defaults `welcome=false`).

**Responsive layout rules** (industry pattern from k9s/sofka/lazygit): pane shares are config-driven percentages with discrete zoom modes plus left-button border dragging (hit-tested against the last rendered geometry published by `ui::render` into `App::pane_layout`); the scope tree auto-hides below `[defaults.ui].min_width` without losing the toggle preference; table columns drop secondary columns by priority when the pane is too narrow (auto-compact, `Ctrl-e` forces it); tables never wrap while documents (inspector/drawer/diff/help) wrap via `w`/`detail_wrap` with display-row scroll clamping; modals are percentage-sized but clamped to stay usable on small terminals; the status bar drops low-priority segments (history trail, then counts) and the hint bar falls back to a short key set instead of clipping mid-word.

### 2.1 Global Keybindings (`k9s`-Inspired Muscle Memory)

| Key | Action |
|---|---|
| `:` | Open command palette (`:run`, `:sql`, `:redis`, `:alloydb`, `:iam`, `:cai [assetType]`, `:scope <auto\|org\|folder\|proj>`, `:scopes`, `:profile <name>`, `:ops`, `:q`) |
| `P` | Open interactive **Accessible Scope Picker** modal (CRM v3 `:search`; filter, multi-select folders/projects with `Space`, `Enter` to apply — no org access required) |
| `/` | Live incremental filter across project, folder ancestry, location, name, version, status, or `label:k=v` (`Esc` clears, `Enter` locks filter) |
| `t` | Toggle/focus left **Scope Tree** (`Org -> Folder -> Subfolder -> Project`); `Enter` on any node rescopes the active resource table live! |
| `Tab` / `Esc` | Switch focus between Scope Tree and table (`Esc` returns to table without hiding the tree); `Backspace` in the tree steps back through scope history |
| `+` / `_` / `F` | Cycle screen zoom **normal → half → full** (lazygit/sofka-style discrete modes, not drag resize): full gives the focused pane the whole content area and hides status/hints chrome; `F` toggles full, or whole-terminal diff while a diff modal is open |
| `Alt+←/→/↑/↓` / **mouse drag** | Resize panes and columns: drag the tree\|table or table\|bottom pane border, or any table column separator (visible │ grab handles between columns), with the left mouse button (`:layout reset-cols` resets column widths), or nudge panes with Alt-arrows (clamped 15–60% / 15–70%, session-only). Startup defaults live in `[defaults.ui]`: `tree_percent`, `bottom_percent`, `min_width` (auto-hide tree below this terminal width, preference preserved), `detail_wrap` |
| `w` (inspector/drawer open) | Toggle document line wrap for the session (wrap-aware display-row scrolling); otherwise the maintenance-window form |
| `1`..`6` | Quick-switch views: `1` CAI All, `2` Cloud Run, `3` Cloud SQL, `4` Memorystore Redis, `5` AlloyDB, `6` IAM |
| `m` | Cycle environment mode filter (`ALL` -> `alpha` -> `beta` -> `pro` -> `ALL`, powered by profile `project_mode_map`) |
| `Space` / `Ctrl-a` | Toggle selection on focused row / select all rows matching current `/` filter (for cross-folder bulk updates!) |
| `Enter` / `y` | Inspect full resource details / raw GCP JSON in scrollable inspector (`y` copies resource ID or JSON) |
| `o` | Toggle bottom **Background LRO & Audit Drawer** (watch running operations, durations, warnings, and `tracing` logs) |
| `R` | Force refresh active resource discovery (Ctrl-R refreshes CRM scope hierarchy cache) |
| `?` / `q` | Context-sensitive keybinding help modal / Quit (warns if background LRO pollers are still tracked, while noting GCP server-side LROs continue safely) |

### 2.2 Domain Action Keys & Safe Dry-Run Diff Modal

| View | Keys | Bulk Action (Operates on `[x]` selected rows, or current row if none selected) |
|---|---|---|
| **Cloud SQL / Redis / AlloyDB** | `w` | **Set Maintenance Window** (day `MON..SUN`, hour `0..23` UTC, optional SQL `track`) |
| **Cloud SQL / Redis / AlloyDB** | `u` | **Apply Latest Maintenance Version** (filters to `UPDATE_AVAILABLE`, tracks live LRO durations) |
| **Cloud SQL / Redis** | `r` | **Reschedule Scheduled Maintenance** (`IMMEDIATE`, `NEXT_AVAILABLE_WINDOW`, `SPECIFIC_TIME`) |
| **AlloyDB** | `D` | **Set / Clear Deny Maintenance Period** (`YYYY-MM-DD`..`YYYY-MM-DD`) |
| **Cloud Run** | `s` | **Scale Instances** (`minInstanceCount` / `maxInstanceCount`) across selected Services |
| **Cloud Run** | `n` | **NAT Port Capacity Summary Modal** for current folder/org scope (`64` vs `256` ports/instance) |
| **Cloud Run / SQL / Redis** | `l` | **Edit Labels** (add/update/remove `key=value` labels across selected resources) |
| **IAM** | `g` / `x` / `s` | **Bulk Grant** / **Bulk Revoke** / **Sync Roles** modals across selected scope targets (optional condition/expiry; dry-run diff + etag-conflict handling) |
| **IAM** | `c` / `e` / `d` | **Custom Role Create** / **Edit Permissions** / **Delete/Undelete** modals with before/after permission diff |
| **IAM** | `Enter` / `a` | **Principal Dossier** modal (direct vs inherited bindings, hierarchy tree, permissions, SA keys, risk findings) / **Analyze Principal** input |
| **Secrets** | `Enter` / `v` | **Secret Metadata & Versions Inspector** (metadata, version states, hygiene findings) / **Explicit Masked Reveal** (opt-in local payload fetch, masked by default, never logged) |
| **Secrets** | `d` / `e` / `D` / `p` | **Disable Version** / **Enable Version** / **Destroy Version** / **Update Policy** (expiry, rotation, labels) via dry-run diff confirmation modal |
| **Storage** | `Enter` / `Backspace` | **Drill-Down** into bucket / prefix folder (`/` delimiter) and navigate back up the breadcrumb hierarchy |
| **Storage** | `v` / `h` / `D` | **Bounded Object Preview** (`<= 64 KiB`, binary-safe) / **Harden Bucket** (PAP, UBLA, versioning, CMEK) / **Delete Object** — mutations always route through the dry-run diff confirmation modal |

**IAM View (`:iam`, key `6`):**
- **Three tabs:** **Bindings** (flattened policy rows with principal/role/scope/condition columns and filter pills for public/primitive/conditional/deleted), **Principals** (aggregated principal summaries + risk badges; `Enter` opens the Principal Access Dossier), and **Roles** (predefined/org/project custom roles; `Enter` shows detail and optional role diff).
- **Scope Tree + Pill Bar:** the left Scope Hierarchy stays live for rescoping; a compact pill bar above the table shows active Org/Folder/Project targets, target expansion mode (`direct` vs `expand-projects`), and active risk/filter pills.
- **Bulk Modals:** Grant, Revoke, Sync Roles, and custom-role Create/Update/Delete/Undelete open over selected rows/targets; all are dry-run by default and route through the shared diff confirmation modal (including typed `apply` for multi-project `pro` scopes).

**Secret Manager View (`:secrets`):**
- **Metadata-First Table:** Lists secrets across the active Org/Folder/Project scope with version counts (`enabled/disabled/destroyed`), encryption mode (CMEK vs Google-managed), rotation/expiry status, and hygiene severity badges — never fetches payloads during discovery.
- **Masked Reveal UX:** Inspecting a secret shows metadata, version states, and hygiene findings. Viewing a version's payload requires an explicit operator reveal action, renders masked by default with short-lived reveal toggle, clears on close, and never writes secret bytes to logs or AI context.

**Object Storage View (`:storage` / `:gcs` / `:s3`):**
- **Bucket List & Posture Badges:** Lists GCS buckets across Org/Folder/Project scope (or AWS S3 buckets across Org/OU/Account scope) with location/region, storage class, Public Access Prevention / Block Public Access, Uniform Access, Versioning, KMS/CMEK status, and posture finding counts.
- **Prefix & Object Drill-Down:** Pressing `Enter` drills into a bucket or virtual prefix folder with a live breadcrumb bar, lazy pagination, and bounded `<= 64 KiB` binary-safe preview (`v`). Hardening (`h`) and object deletion (`D`) always open the dry-run diff confirmation modal before dispatching writes.

**Mandatory Two-Step Confirmation in TUI:**
1. Pressing any action key (`w`, `u`, `r`, `s`, `l`, `g`, `x`, `c`, `e`, `d`) opens an input form -> immediately computes the adapter plan (`plan_mutation` / `plan_policy_mutations` / `plan_role_mutations`).
2. Renders the **Dry-Run Diff Preview Modal** showing exact counts (`WillChange: 6`, `Unchanged: 2`, `Skipped: 0`) and a scrollable `PROJECT / RESOURCE | FIELD | BEFORE -> AFTER` table.
3. Pressing `Enter` (or typing `apply` when mutating `pro`-mode resources across `>1` project!) dispatches `execute_plan()` to background workers and docks progress into the `o` Operations drawer.

### 2.3 Async Event Loop Architecture (`kctl-tui::app`)
- Main UI loop uses `tokio::select!` over:
  1. `crossterm::event::EventStream` (keyboard/resize events — instant zero-lag response).
  2. `mpsc::Receiver<AppEvent>` (`ScopeLoaded`, `DiscoveryChunk`, `DiscoveryDone`, `InspectLoaded`, `OperationEvent`, `TracingLog`).
  3. `30 FPS` render/spinner tick timer (only redraws when state is dirty or active spinners exist).
- All terminal initialization goes through `ratatui::run()` paired with a panic hook so raw mode and alternate screen always restore cleanly.

---

## 3. Scriptable CLI Command Tree (`kctl-cli`)

Every TUI feature has a 1:1 non-interactive CLI counterpart sharing the same `ScopeArgs` (`--org`, `--folder`, `-p/--project`, `-f/--projects-file`, `--env-mode`):

```bash
# Launch k9s-style TUI explorer (default on TTY)
kctl [--org <id> | --folder <id,...> | -p <proj,...>] [--view cai|run|sql|redis|alloydb|iam|secrets|storage]
kctl tui [--org <id> | --folder <id,...> | -p <proj,...>] [--view ...]

# Universal multi-scope GCP resource exploration (CAI)
kctl gcp resources search <SCOPE_FLAGS> [--type <asset-type,...>] [--query <q>] [--location <loc>] [--json]
kctl gcp resources tree   <SCOPE_FLAGS> [--json]   # Print resolved Org -> Folder -> Project hierarchy

# Cloud Run multi-scope inspection, scaling & NAT audit
kctl gcp run list      <SCOPE_FLAGS> [--region <r>] [--kind service|job|all] [--json]
kctl gcp run inspect   -p <proj> --region <r> <service-or-job> [--json]
kctl gcp run scale     <SCOPE_FLAGS> [--service <name,...>] [--region <r>] [--min <n>] [--max <n>] [--apply] [--no-wait] [--concurrency 4] [--json]
kctl gcp run set-ingress <SCOPE_FLAGS> --service <name,...> --ingress <all|internal|internal-lb> [--apply] [--json]
kctl gcp run nat-audit <SCOPE_FLAGS> [--all-envs | --env-mode pro] [--json]

# Cloud SQL multi-scope inspection & maintenance (also aliased under `sql ma ...` for kctl compat)
kctl gcp sql list            <SCOPE_FLAGS> [--instance <name,...>] [--region <r>] [--only-updates] [--only-unset] [--json]
kctl gcp sql set-window      <SCOPE_FLAGS> --day <MON..SUN|1..7> --hour <0..23> [--track canary|stable|week5] [--instance <name,...>] [--apply] [--no-wait] [--json]
kctl gcp sql apply-ma        <SCOPE_FLAGS> [--instance <name,...>] [--region <r>] [--apply] [--no-wait] [--concurrency 4] [--json]
kctl gcp sql reschedule-ma   <SCOPE_FLAGS> --type <immediate|next-window|specific-time> [--time <rfc3339>] [--instance <name,...>] [--apply] [--json]

# Memorystore Redis multi-scope inspection & maintenance
kctl gcp redis list          <SCOPE_FLAGS> [--instance <name,...>] [--region <r>] [--only-updates] [--only-unset] [--json]
kctl gcp redis set-window    <SCOPE_FLAGS> --day <MON..SUN|1..7> --hour <0..23> [--instance <name,...>] [--apply] [--no-wait] [--json]
kctl gcp redis apply-ma      <SCOPE_FLAGS> [--instance <name,...>] [--region <r>] [--apply] [--no-wait] [--concurrency 4] [--json]
kctl gcp redis reschedule-ma <SCOPE_FLAGS> --type <immediate|next-window|specific-time> [--time <rfc3339>] [--instance <name,...>] [--apply] [--json]

# AlloyDB multi-scope inspection & maintenance
kctl gcp alloydb list        <SCOPE_FLAGS> [--cluster <name,...>] [--region <r>] [--only-updates] [--only-unset] [--json]
kctl gcp alloydb set-window  <SCOPE_FLAGS> --day <MON..SUN|1..7> --hour <0..23> [--cluster <name,...>] [--apply] [--no-wait] [--json]
kctl gcp alloydb apply-ma    <SCOPE_FLAGS> [--cluster <name,...>] [--region <r>] [--apply] [--no-wait] [--concurrency 4] [--json]
kctl gcp alloydb deny-period <SCOPE_FLAGS> (--start <YYYY-MM-DD> --end <YYYY-MM-DD> [--time <HH:MM>] | --clear) [--apply] [--json]

# IAM multi-scope governance, audits & safe mutations (dry-run default; --apply required for writes)
kctl gcp iam list      <SCOPE_FLAGS> [--principal <member>] [--role <role>] [--permission <perm>] [--only-primitive] [--only-public] [--only-conditional] [--only-deleted] [--exclude-google-managed] [--target-mode direct|expand-projects] [--json]
kctl gcp iam who-has   <SCOPE_FLAGS> --member <member> [--expand-permissions] [--include-keys] [--target-mode direct|expand-projects] [--json]
kctl gcp iam grant     <SCOPE_FLAGS> --member <member,...> --role <role,...> [--condition-title <t> --condition-expression <expr> | --expires-in-hours <h>] [--target-mode direct|expand-projects] [--apply] [--json]
kctl gcp iam revoke    <SCOPE_FLAGS> --member <member,...> --role <role,...> [--condition-title <t> | --all-conditions] [--target-mode direct|expand-projects] [--apply] [--json]
kctl gcp iam sync-roles <SCOPE_FLAGS> --member <member> --roles <role,...> [--target-mode direct|expand-projects] [--apply] [--json]
kctl gcp iam roles     <list|describe|create|update|delete|undelete> <SCOPE_FLAGS> [--parent predefined|organizations/<id>|projects/<id>] [--role-name <name>] [--compare-to <role>] [--role-id <id>] [--title <t>] [--description <d>] [--stage <stage>] [--permissions <perm,...>] [--add-permissions <perm,...>] [--remove-permissions <perm,...>] [--set-permissions <perm,...>] [--include-predefined] [--show-deleted] [--apply] [--json]
kctl gcp iam sa        <SCOPE_FLAGS> [--include-keys] [--json]

# Secret Manager multi-scope metadata discovery, hygiene audit & safe mutations (dry-run default; --apply required for writes)
kctl gcp secrets list            <SCOPE_FLAGS> [--name <substr>] [--label <k=v>] [--cmek | --google-managed] [--only-with-findings] [--include-versions] [--json]
kctl gcp secrets inspect         -p <proj> <secret-id> [--json]
kctl gcp secrets audit           <SCOPE_FLAGS> [--max-enabled-versions <n>] [--expiry-warn-days <d>] [--min-severity <high|medium|low|info>] [--json]
kctl gcp secrets access          -p <proj> <secret-id> [--version <id|latest>] [--reveal]   # Explicit local operator access only (masked by default; never logged)
kctl gcp secrets add-version     -p <proj> <secret-id> (--data-file <path> | --stdin) [--apply] [--json]  # Diff shows SHA-256 fingerprint + byte length only
kctl gcp secrets disable-version -p <proj> <secret-id> --version <id> [--apply] [--json]
kctl gcp secrets enable-version  -p <proj> <secret-id> --version <id> [--apply] [--json]
kctl gcp secrets destroy-version -p <proj> <secret-id> --version <id> [--apply] [--json]
kctl gcp secrets update-policy   -p <proj> <secret-id> [--expire-time <rfc3339> | --clear-expire-time] [--rotation-period <dur> | --clear-rotation-period] [--label <k=v>...] [--remove-label <k>...] [--apply] [--json]

# GCS Object Storage multi-scope bucket discovery, posture audit, browsing, transfer & hardening (dry-run default; --apply required for writes)
kctl gcp storage buckets         <SCOPE_FLAGS> [--name <substr>] [--location <loc>] [--only-with-findings] [--json]
kctl gcp storage ls              <bucket> [--prefix <p>] [--delimiter <d>] [--page-token <tok>] [--max-results <n>] [--json]
kctl gcp storage inspect         <bucket> [--object <key>] [--json]
kctl gcp storage audit           <SCOPE_FLAGS> [--min-severity <high|medium|low|info>] [--json]
kctl gcp storage cat             <bucket> <object> [--max-bytes <n>] [--json]   # Bounded <= 64 KiB binary-safe preview
kctl gcp storage cp              <src> <dst> [--apply] [--json]                 # Streaming upload/download (gs://bucket/key <-> local path)
kctl gcp storage rm              <bucket> <object> [--apply] [--json]           # Dry-run delete diff; --apply required
kctl gcp storage harden          <bucket> [--enforce-public-access-prevention] [--enable-uniform-access] [--enable-versioning] [--kms-key <key>] [--apply] [--json]

# AWS S3 Object Storage multi-account discovery, posture audit, browsing, transfer & hardening (dry-run default; --apply required for writes)
kctl aws s3 buckets              <AWS_SCOPE_FLAGS> [--name <substr>] [--only-with-findings] [--json]
kctl aws s3 ls                   <bucket> [--region <r>] [--prefix <p>] [--delimiter <d>] [--page-token <tok>] [--max-results <n>] [--json]
kctl aws s3 inspect              <bucket> [--region <r>] [--object <key>] [--json]
kctl aws s3 audit                <AWS_SCOPE_FLAGS> [--min-severity <high|medium|low|info>] [--json]
kctl aws s3 cat                  <bucket> <object> [--region <r>] [--max-bytes <n>] [--json]
kctl aws s3 cp                   <src> <dst> [--region <r>] [--apply] [--json]
kctl aws s3 rm                   <bucket> <object> [--region <r>] [--apply] [--json]
kctl aws s3 harden               <bucket> [--region <r>] [--enforce-public-access-prevention] [--enable-versioning] [--kms-key <arn>] [--apply] [--json]

# Configuration, profiles, completions & atomic single-binary update
kctl config init | show [--json] | set <key> <value> | use-profile <name>
kctl completions <bash|zsh|fish>
kctl update [--yes]
```

*(Backward-compatible subcommand aliases `kctl gcp sql ma check|set-window|apply|reschedule`, `kctl gcp memorystore ma ...`, and `kctl gcp alloydb ma ...` are preserved via thin Clap aliases so existing runbooks and scripts keep working unchanged.)*
