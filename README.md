# kctl-rs

TUI-first (`k9s`-style) multi-scope cloud & platform operations explorer and CLI in Rust (GCP first).

Manage, inspect, and safely update cloud resources across **Organization**, **Folder(s)**, or **Project(s)** from a single ~6–8 MB native binary with `<5 ms` cold startup, zero runtime dependencies, and zero hardcoded organization branding.

## Highlights

- **Multi-Scope by Default:** Every view and command operates seamlessly across `--org <id>`, `--folder <id,...>`, `-p/--project <id,...>`, or `-f/--projects-file <path>`—combining Cloud Asset Inventory (CAI) streaming search with Cloud Resource Manager (CRM v3) hierarchy resolution.
- **`k9s`-Style Interactive TUI:** Running `kctl` on a TTY launches an interactive `Org -> Folder -> Project` resource explorer (`ratatui 0.30`), complete with `:command` palette, `/` live filtering, multi-resource selection, dry-run diff previews, and a live background Long-Running Operation (LRO) drawer.
- **Deterministic Automation CLI:** Every capability is equally exposed via scriptable subcommands (`kctl gcp ...`) with `--json`, strict non-TTY safety, and dry-run by default (`--apply` / `--yes` required to mutate).
- **Phase 1 Resource Domains:**
  - **Universal CAI Resource Explorer:** Search, filter, and inspect any GCP asset across org, folder, or project scopes.
  - **Cloud Run (`v2`):** Fleet service/job discovery, min/max scaling, ingress/VPC-egress inspection & updates, and NAT port capacity analysis.
  - **Cloud SQL (`v1`):** Fleet discovery, maintenance windows, update tracks, rescheduling, and in-place maintenance upgrades with live LRO timing.
  - **Memorystore Redis (`v1`):** Fleet discovery, maintenance windows, rescheduling, and maintenance version upgrades with AIP-151 LRO tracking.
  - **AlloyDB (`v1`):** Cluster/instance discovery, maintenance windows, deny periods, and `LATEST` maintenance upgrades.
- **Profile-Driven Portability:** Zero org-specific naming, emails, or project IDs in source code. Conventions live exclusively in `~/.config/kctl/profiles/<profile>.toml`.

## Architecture & Implementation Plan

Read `docs/plan/` in order before implementing:

1. [`docs/plan/00-README.md`](docs/plan/00-README.md) — Master index, locked-in decisions, scope exclusions, and verified 2026 crate manifest.
2. [`docs/plan/01-architecture-and-scopes.md`](docs/plan/01-architecture-and-scopes.md) — Workspace crate graph, config/profile compatibility, and the `Org | Folder | Project` scope engine.
3. [`docs/plan/02-transport-auth-and-lro.md`](docs/plan/02-transport-auth-and-lro.md) — `GcpClient` (`reqwest 0.13` + `rustls` + HTTP/2), token cache & ADC auth, dry-run diffing, and unified LRO pollers.
4. [`docs/plan/03-resource-adapters.md`](docs/plan/03-resource-adapters.md) — `ResourceAdapter` trait and exact GCP REST specifications for CAI, Cloud Run, Cloud SQL, Memorystore Redis, and AlloyDB.
5. [`docs/plan/04-tui-and-cli-ux.md`](docs/plan/04-tui-and-cli-ux.md) — `k9s`-style TUI layout, keybindings, bulk update workflow, and scriptable CLI command tree.
6. [`docs/plan/05-roadmap-and-distribution.md`](docs/plan/05-roadmap-and-distribution.md) — Vertical-slice milestones, parity testing gates, static binary builds, and Phase 2+ roadmap.
