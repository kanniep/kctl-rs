<p align="center">
  <img src="docs/assets/logo.svg?v=3" alt="kctl — multi-scope GCP explorer &amp; ops" width="640">
</p>

# kctl-rs

TUI-first (`k9s`-style) multi-cloud, multi-scope platform operations explorer and CLI in Rust (**GCP**, **AWS**, **Azure**, and **Huawei Cloud**).

Manage, inspect, and safely update cloud resources across **Organization / Folder / Project** (GCP), **Organization / OU / Account** (AWS), **Management Group / Subscription** (Azure), and **Domain / Enterprise Project** (Huawei Cloud) from a single native binary with `<5 ms` cold startup, zero runtime dependencies, and zero hardcoded organization branding.

## Install

Prebuilt binaries for **macOS** (Intel / Apple Silicon) and **Linux** (x86_64 / arm64) — no Rust toolchain required.

**One-liner (macOS / Linux):**

```sh
curl -fsSL https://raw.githubusercontent.com/kanniep/kctl-rs/main/install.sh | sh
```

Installs `kctl` to `~/.local/bin` (override with `KCTL_INSTALL_DIR`), verifies the SHA-256 checksum, and can pin a release with `KCTL_VERSION=v0.1.0`. Make sure `~/.local/bin` is on your `PATH`.

**Manual download:** grab the archive for your platform from [Releases](https://github.com/kanniep/kctl-rs/releases/latest) — `kctl-darwin-arm64`, `kctl-darwin-amd64`, `kctl-linux-amd64`, `kctl-linux-arm64` — verify against `SHA256SUMS.txt`, extract, and place `kctl` on your `PATH`.

**Stay current:** `kctl update` self-updates to the latest release (atomic, SHA-256-verified).

**From source** (Rust 1.88+): `cargo install --path crates/kctl-cli`.

## Highlights

- **Multi-Scope by Default:** Every view and command operates seamlessly across `--org <id>`, `--folder <id,...>`, `-p/--project <id,...>`, or `-f/--projects-file <path>`—combining Cloud Asset Inventory (CAI) streaming search with Cloud Resource Manager (CRM v3) hierarchy resolution.
- **`k9s`-Style Interactive TUI:** Running `kctl` on a TTY launches an interactive `Org -> Folder -> Project` resource explorer (`ratatui 0.30`), complete with `:command` palette, `/` live filtering, multi-resource selection, dry-run diff previews, and a live background Long-Running Operation (LRO) drawer.
- **Deterministic Automation CLI:** Every capability is equally exposed via scriptable subcommands (`kctl gcp ...`, `kctl aws ...`, `kctl azure ...`, `kctl hwc ...`) with `--json`, strict non-TTY safety, and dry-run by default (`--apply` / `--yes` required to mutate).
- **Multi-Cloud Backends (Opt-In Cargo Features, Default-On):**
  - **GCP (`kctl gcp`):** CAI universal search, Cloud Run, Cloud SQL, Memorystore Redis, AlloyDB, Observability, Investigation, and AI Agent.
  - **AWS (`kctl aws`):** Pure-Rust SigV4, STS `AssumeRole` + Organizations `Org -> OU -> Account` scope, Resource Explorer 2 / RGTA fleet index, EC2 & RDS views with dry-run mutations.
  - **Azure (`kctl azure`):** ARM transport, Service Principal / `az` CLI auth, 1-call Management Group descendants, Azure Resource Graph fleet index, `202` LRO poller, Container Apps & Flexible Server PostgreSQL.
  - **Huawei Cloud (`kctl hwc`):** Pure-Rust `SDK-HMAC-SHA256` + IAM token auth, `Domain -> Enterprise Project` + regional project resolver, Config RMS fleet index, Job poller, ECS & RDS.
- **Phase 1 Resource Domains:**
  - **Universal CAI Resource Explorer:** Search, filter, and inspect any GCP asset across org, folder, or project scopes.
  - **Cloud Run (`v2`):** Fleet service/job discovery, min/max scaling, ingress/VPC-egress inspection & updates, and NAT port capacity analysis.
  - **Cloud SQL (`v1`):** Fleet discovery, maintenance windows, update tracks, rescheduling, and in-place maintenance upgrades with live LRO timing.
  - **Memorystore Redis (`v1`):** Fleet discovery, maintenance windows, rescheduling, and maintenance version upgrades with AIP-151 LRO tracking.
  - **AlloyDB (`v1`):** Cluster/instance discovery, maintenance windows, deny periods, and `LATEST` maintenance upgrades.
- **Profile-Driven Portability:** Zero org-specific naming, emails, or project IDs in source code. Conventions—including `[aws]`, `[azure]`, and `[hwc]` provider tables—live exclusively in `~/.config/kctl/profiles/<profile>.toml`.

## TUI Keybindings

Running `kctl` on a TTY opens the interactive explorer. Keys are view-guarded where noted; press `?` in-app for the same reference.

**Navigation & selection**

| Key | Action |
| --- | --- |
| j / Down | cursor down |
| k / Up | cursor up |
| g / G | jump to top / bottom |
| PgDn / PgUp | move +/- 10 rows |
| Left / Right | collapse / expand tree node (tree focus) |
| Enter | tree: load selected scope; table: open inspector |
| Esc | close inspector, or clear selection & ops drawer |
| Space | toggle row selection (table) |
| Ctrl-a | select all filtered rows |
| y | yank resource id to the status bar |

**Views & panels**

| Key | Action |
| --- | --- |
| 1 / 2 / 3 / 4 / 5 | CAI / Cloud Run / SQL / Redis / AlloyDB view |
| : | command palette |
| / | live filter (text, `~fuzzy`, `a\|b`, `key=val`, `min>0`, `label:k=v`) |
| ? | help overlay |
| t | toggle scope tree |
| o | toggle background LRO ops drawer |
| m | cycle mode filter (pro/stg/dev) |
| R or Ctrl-r | reload current scope |
| j / k (arrows) | navigate rows; g/G top/bottom; PgUp/PgDn page |
| S | cycle table sort column + direction |
| - | back to previous view (breadcrumb trail in status bar) |
| Ctrl-e | toggle compact table (dense columns) |
| mouse wheel | scroll focused pane / ops drawer / explain modal |
| q | quit |

**Actions** (guarded by view)

| Key | Action | View |
| --- | --- | --- |
| s | scale min/max instances | Run |
| n | NAT port capacity audit | Run |
| M | monitoring drill-down (metrics + logs) | Run |
| I | investigate drill-down (alerts/errors/traces) | Run |
| X | explain resource: ranked findings (why unhealthy) | all views |
| w | set maintenance window | SQL/Redis/AlloyDB |
| u | apply latest maintenance version | SQL/Redis/AlloyDB |
| r | reschedule maintenance | SQL/Redis/AlloyDB |
| D | set deny period | SQL/Redis/AlloyDB |

**Command palette** (`:`): `cloud <gcp|aws|azure|hwc>` switches cloud provider; `cai` / `run` / `sql` / `redis` / `alloydb` switch GCP views; `scope org/<id>`, `scope folder/<id,...>`, `scope proj/<id,...>` change scope; `profile <name>` switch profile; `q` quit. As you type, matching commands appear in a live suggestion list: **Tab** completes the highlighted entry, **Up/Down** move the selection, **Enter** runs it (e.g. `:sc` Tab -> `scope `, then `o` Tab -> `scope org/`). `:layout name,min,max,status` reorders/hides columns (`:layout default` resets); `S` sorts the column, `Ctrl-e` toggles compact mode.

**Modals**: Enter confirms, Esc cancels (forms and dry-run diffs). Investigate: Tab cycles board/drill, `[` / `]` shrink/grow the time range, `r` refreshes. Monitor: Tab toggles metrics/logs. Explain (`X`): severity-ranked findings with recommendations, `r` refreshes logs+alerts, `j`/`k` scroll.

**Skins**: semantic color palette selectable via `defaults.skin` in config or the `KCTL_SKIN` env var — `classic` (default), `catppuccin`, `dracula`. Threshold bands color the Cloud Run MIN cell (ok / warn / critical).

## Demo

Launch the explorer (requires an interactive TTY and GCP credentials via ADC or `CLOUDSDK_AUTH_ACCESS_TOKEN`):

```sh
kctl                 # interactive TUI across your default scope
kctl --org 123456    # scope to an organization
kctl -p app-pro      # scope to a project
kctl tui --snapshot --view run   # render one frame headlessly (no TTY; demos/CI)
kctl --readonly      # explore without any mutation capability
```

A real rendered Cloud Run frame (captured headlessly via ratatui's TestBackend; border glyphs ASCII-normalized for the README):

```text
 kctl  0.1.0 | profile: acme | quota: ops-alpha | scope: org/1 | view: Cloud Run  3 resources | 3/3 shown | 0 sel
+-- Scope [t] ----------------++-- Cloud Run -- /: - -----------------------------------------------------+
|v org/1                     ||  SEL  PROJECT  LOCATION KIND     NAME         MIN     MAX     INGRESS      STATUS      |
|  > Production              ||> [ ]  app-pro  asia-sou Service  api          2       10      INGRESS_TRAF READY       |
|                            ||  [ ]  app-pro  asia-sou Service  web          5       10      INGRESS_TRAF READY       |
|                            ||  [ ]  app-pro  asia-sou Job      nightly      1 (job) -       -            READY       |
:                            ::                                                                              :
+----------------------------++------------------------------------------------------------------------------+
 [:] cmd  [/] filter  [s] scale  [n] nat  [M] monitor  [I] invest  [Space] sel  [Enter] inspect  [o] ops  [?] help  [q] quit
```

All mutations are dry-run by default: the TUI shows a field-level diff preview and requires explicit confirmation; the CLI requires `--apply` / `--yes`. **Read-only mode** (`--readonly` flag or `defaults.readonly = true` in config) disables every mutation in both the TUI and CLI. Credentials are redacted from the inspector and log tails (`[REDACTED]`).

### Multi-Cloud CLI

```sh
# AWS (Organizations / OU / Account, multi-region, dry-run by default)
kctl aws resources --org o-1234567890 --json
kctl aws ec2 -a 111122223333 --region us-east-1 --action stop         # dry-run diff
kctl aws rds --ou ou-abc-123 --maintenance-window sun:03:00-sun:04:00 --apply

# Azure (Management Group / Subscription)
kctl azure resources --mg mg-root --json
kctl azure apps --sub 00000000-0000-0000-0000-000000000000 --min-replicas 2
kctl azure postgres --mg mg-root --maintenance-window Sun 03:00

# Huawei Cloud (Domain / Enterprise Project, multi-region)
kctl hwc resources --domain my-domain --json
kctl hwc ecs --ep 0 --region ap-southeast-2 --action stop             # dry-run diff
kctl hwc rds --ep 0 --region ap-southeast-2 --maintenance-window 02:00-03:00
```

### Diagnose from the CLI (GCP)

```sh
kctl gcp explain -p app-pro --service run        # ranked findings per Cloud Run resource
kctl gcp explain -p app-pro --service sql --resource ledger --json
kctl gcp agent -p app-pro "triage open alerts and error groups"
kctl gcp agent --backend anthropic -p app-pro "why is api returning 5xx?"   # openai | responses | anthropic
kctl gcp investigate -p app-pro                  # fleet error-group triage
kctl gcp metrics -p app-pro                      # curated dashboards
kctl gcp logs -p app-pro                         # recent logs
```

## Architecture & Implementation Plan

Read `docs/plan/` in order before implementing:

1. [`docs/plan/00-README.md`](docs/plan/00-README.md) — Master index, locked-in decisions, scope exclusions, and verified 2026 crate manifest.
2. [`docs/plan/01-architecture-and-scopes.md`](docs/plan/01-architecture-and-scopes.md) — Workspace crate graph, config/profile compatibility, and the `Org | Folder | Project` scope engine.
3. [`docs/plan/02-transport-auth-and-lro.md`](docs/plan/02-transport-auth-and-lro.md) — `GcpClient` (`reqwest 0.13` + `rustls` + HTTP/2), token cache & ADC auth, dry-run diffing, and unified LRO pollers.
4. [`docs/plan/03-resource-adapters.md`](docs/plan/03-resource-adapters.md) — `ResourceAdapter` trait and exact GCP REST specifications for CAI, Cloud Run, Cloud SQL, Memorystore Redis, and AlloyDB.
5. [`docs/plan/04-tui-and-cli-ux.md`](docs/plan/04-tui-and-cli-ux.md) — `k9s`-style TUI layout, keybindings, bulk update workflow, and scriptable CLI command tree.
6. [`docs/plan/05-roadmap-and-distribution.md`](docs/plan/05-roadmap-and-distribution.md) — Vertical-slice milestones, parity testing gates, static binary builds, and Phase 2+ roadmap.
7. [`docs/plan/06-observability.md`](docs/plan/06-observability.md) — Curated metrics and resource-scoped log drill-downs.
8. [`docs/plan/07-investigation.md`](docs/plan/07-investigation.md) — Error-group triage, trace waterfalls, Pulse signals, and deterministic `explain`.
9. [`docs/plan/08-ai-agent.md`](docs/plan/08-ai-agent.md) — Multi-scope streaming AI operations agent (`:agent` & `kctl gcp agent`) with staged dry-run `Modal::Diff` handoff, native OpenAI Responses / Anthropic Messages backends (strict schemas, prompt caching, thinking replay), observation masking + history compaction, spotlighting prompt-injection defense, OTel GenAI spans, and a trajectory eval harness.
10. [`docs/plan/09-multi-cloud.md`](docs/plan/09-multi-cloud.md) — Multi-cloud architecture (`kctl-cloud`, `kctl-aws`, `kctl-azure`, `kctl-hwc`), shared transport engines, strangler-pattern TUI `ProviderBackend`, and phased delivery (MC-0 through MC-3).
