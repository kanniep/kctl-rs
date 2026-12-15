# 04 — `k9s`-Style TUI & Scriptable CLI UX Specification

> **Status:** M1 shipped the CAI explorer shell; M2 shipped live `:sql`/`:redis`/`:alloydb` views, `w`/`u`/`r`/`D` action modals with dry-run diff confirmation (typed `apply` for multi-project pro mutations), and the live LRO ops drawer. M3 shipped the live `:run` view (key 2), `s` scaling diff modal, `n` NAT capacity audit modal, and `kctl gcp run` CLI (scale/ingress/egress/labels/nat-audit). Labels editing in the TUI is CLI-driven (`set-labels`); a dedicated `l` modal remains optional polish.

## 1. Entrypoint Dispatch Rules (`kctl-cli`)

`kctl` is **TUI-first on interactive terminals** and **strictly non-interactive in automation**:

| Invocation | `stdin` & `stdout` TTY? | Behavior |
|---|---|---|
| `kctl` (or `kctl --org ...`, `kctl --folder ...`, `kctl -p ...`) | **Yes** | Launches the `k9s`-style TUI Explorer initialized at the given scope (or profile default `org_id` / active `gcloud` project) |
| `kctl` (no subcommand) | **No** (CI / pipe) | Prints top-level CLI `--help` and exits cleanly (never enters raw terminal mode on non-TTY) |
| `kctl tui [scope flags] [--view run\|sql\|redis\|alloydb\|cai]` | **Yes** | Explicitly launches TUI at the requested view and scope |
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

### 2.1 Global Keybindings (`k9s`-Inspired Muscle Memory)

| Key | Action |
|---|---|
| `:` | Open command palette (`:run`, `:sql`, `:redis`, `:alloydb`, `:cai [assetType]`, `:scope <org\|folder\|proj>`, `:profile <name>`, `:ops`, `:q`) |
| `/` | Live incremental filter across project, folder ancestry, location, name, version, status, or `label:k=v` (`Esc` clears, `Enter` locks filter) |
| `t` | Toggle/focus left **Scope Tree** (`Org -> Folder -> Subfolder -> Project`); `Enter` on any node rescopes the active resource table live! |
| `1`..`5` | Quick-switch views: `1` CAI All, `2` Cloud Run, `3` Cloud SQL, `4` Memorystore Redis, `5` AlloyDB |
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

**Mandatory Two-Step Confirmation in TUI:**
1. Pressing any action key (`w`, `u`, `r`, `s`, `l`) opens an input form -> immediately computes `adapter.plan_mutation()`.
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
kctl [--org <id> | --folder <id,...> | -p <proj,...>] [--view cai|run|sql|redis|alloydb]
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

# Configuration, profiles, completions & atomic single-binary update
kctl config init | show [--json] | set <key> <value> | use-profile <name>
kctl completions <bash|zsh|fish>
kctl update [--yes]
```

*(Backward-compatible subcommand aliases `kctl gcp sql ma check|set-window|apply|reschedule`, `kctl gcp memorystore ma ...`, and `kctl gcp alloydb ma ...` are preserved via thin Clap aliases so existing runbooks and scripts keep working unchanged.)*
