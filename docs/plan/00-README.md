# `kctl-rs` — Master Architecture & Migration Plan

This directory defines the architecture, crate selection, multi-scope GCP engine, `k9s`-style TUI, CLI specification, and phased implementation roadmap for **`kctl-rs`**—the Rust successor to `kctl`.

## Document Index (Read in Order)

1. [**01-architecture-and-scopes.md**](01-architecture-and-scopes.md) — Cargo workspace layout, profile/config compatibility (`~/.config/kctl/`), and the first-class **Multi-Scope Engine** (`Org | Folder | Project` via CRM v3 hierarchy trees + Cloud Asset Inventory streaming).
2. [**02-transport-auth-and-lro.md**](02-transport-auth-and-lro.md) — `GcpClient` (`reqwest 0.13` + HTTP/2 + retry/quota/pagination), credential bootstrap (`gcloud` token cache + ADC), dry-run `MutationPlan` diffing, and unified Long-Running Operation (LRO) pollers.
3. [**03-resource-adapters.md**](03-resource-adapters.md) — `ResourceAdapter` trait and exact GCP REST specifications for Phase 1 domains: **Universal CAI Explorer**, **Cloud Run**, **Cloud SQL**, **Memorystore Redis**, and **AlloyDB**.
4. [**04-tui-and-cli-ux.md**](04-tui-and-cli-ux.md) — `k9s`-style TUI-first explorer design (`ratatui 0.30`), keybindings, scope tree navigation, bulk update modal + live LRO drawer, and scriptable CLI command tree.
5. [**05-roadmap-and-distribution.md**](05-roadmap-and-distribution.md) — Vertical-slice milestones (M0 → M4), testing & parity gates, static `musl`/`darwin-arm64` single-binary distribution, `kctl update`, and Phase 2+ expansion.
6. [**06-observability.md**](06-observability.md) — Curated Cloud Monitoring metrics & Cloud Logging drill-down across scopes (`M` modal + `kctl gcp metrics|logs`).
7. [**07-investigation.md**](07-investigation.md) — Root-cause cockpit correlating Error Reporting, firing alerts, Cloud Trace waterfalls, Pulse signals, and `explain` diagnostics (`I` / `X` modals + `kctl gcp investigate|explain`).
8. [**08-ai-agent.md**](08-ai-agent.md) — Multi-scope streaming AI operations agent (`kctl-ai`), Vertex AI ADC / OpenAI / Gemini / Ollama support, 17-tool suite, and staged dry-run proposal handoff (`:agent` + `kctl gcp agent`).
9. [**09-multi-cloud.md**](09-multi-cloud.md) — Multi-cloud foundation (AWS, Azure, Huawei Cloud): research, provider-neutral contracts (`kctl-cloud`), reusable transport engines, unified error taxonomy, scope-model mapping, strangler migration plan, and the MC-0..MC-3 roadmap.

---

## Locked-In Architectural Decisions

| Decision | Choice | Rationale |
|---|---|---|
| **Repository** | Standalone public repo (`kctl-rs`) | Isolates Cargo CI/releases from legacy Python/PyInstaller pipeline; zero org branding in git history |
| **Binary Name** | `kctl` (with `gcp-harden` argv0 compatibility in Phase 2+) | Drop-in CLI and config path (`~/.config/kctl/`) compatibility |
| **Primary UX** | **TUI-first explorer (`k9s`-style)** + scriptable subcommands | `kctl` on an interactive TTY opens the multi-scope explorer; subcommands & `--json` serve CI/automation |
| **Core Differentiator** | **Unified `Org / Folder / Project` Scope** | Operate across an entire org, multiple folders, or selected projects in one view or command |
| **Phase 1 Focus** | CAI Resource Exploration + Cloud Run, Cloud SQL, Memorystore Redis (+ AlloyDB shared maintenance) | Highest operational leverage for fleet inspection, scaling, and maintenance rollouts |
| **Safety Model** | Dry-run `MutationPlan` diff first everywhere | CLI requires `--apply`/`--yes`; TUI previews exact per-resource diffs in a confirmation modal before mutating |
| **Excluded Scope** | **No Parquet/Arrow**, **No PDF generation** | Eliminates ~100+ transitive crates and ~15–20 MB binary bloat; use streaming NDJSON/CSV and JSON/Markdown |

---

## Verified Crate Manifest (2026 Ecosystem Baseline)

> **Activation note:** the manifest below is the full Phase-1 target. The repo `Cargo.toml` activates entries milestone-by-milestone (cargo 1.100 warns on unused workspace dependencies): M0 ships clap/tokio/reqwest(+hickory-dns)/webpki-root-certs/serde/toml/sha2/wiremock/assert_cmd; M1 landed ratatui/crossterm/tui-input/tui-tree-widget/tui-scrollview/comfy-table/owo-colors/insta/tokio-util (throbber-widgets-tui replaced by a built-in braille spinner; indicatif deferred; jiff landed in M2); M3 added no new crates; M4 added flate2/tar/rustls(ring) + tokio io-std and switched reqwest to rustls-no-provider (ring provider) for static musl builds (csv/urlencoding/indicatif still deferred). The CLI runs one `current_thread` event loop with `max_blocking_threads(2)` (tokio::fs only) — no worker thread pools (docs/plan/02 section 5).

```toml
[workspace]
resolver = "3"
members = [
  "crates/kctl-core",
  "crates/kctl-gcp",
  "crates/kctl-resources",
  "crates/kctl-tui",
  "crates/kctl-cli",
]

[workspace.package]
edition = "2024"
rust-version = "1.85"
license = "MIT"

[workspace.dependencies]
# CLI & shell completions
clap = { version = "4.6.10", features = ["derive", "env"] }
clap_complete = "4.6.12"

# Async runtime & cancellation
tokio = { version = "1.54.2", features = ["rt-multi-thread", "macros", "process", "fs", "sync", "time", "signal", "io-util"] }
tokio-util = { version = "0.7.20", features = ["rt"] }
futures = "0.3"

# HTTP/2 GCP transport (reqwest 0.13: rustls default; query opt-in;
# hickory-dns = fully async DNS instead of the getaddrinfo blocking threadpool)
reqwest = { version = "0.13.5", default-features = false, features = ["rustls", "http2", "json", "query", "stream", "gzip", "hickory-dns"] }
# Bundled Mozilla X.509 roots: no blocking OS cert-store reads, static-binary friendly
webpki-root-certs = "1.0.12"
urlencoding = "2.1.3"

# Serialization & configuration
serde = { version = "1.0.230", features = ["derive"] }
serde_json = "1.0.157"
toml = "1.2.3"
csv = "1.4.0"

# Time, paths, regex, errors, diagnostics
jiff = { version = "1.1.1", features = ["serde"] }
dirs = "7.0.0"
regex = "1.13.2"
thiserror = "2.0.21"
anyhow = "1.0.105"
tracing = "0.1.45"
tracing-subscriber = { version = "0.3.24", features = ["env-filter", "json"] }

# TUI (ratatui 0.30 modular release + crossterm 0.29 async event-stream)
ratatui = { version = "0.30.2", features = ["crossterm", "layout-cache"] }
crossterm = { version = "0.29.0", features = ["event-stream"] }
tui-input = { version = "0.15.6", features = ["ratatui-crossterm"] }
ratatui-textarea = "0.9.5"
tui-tree-widget = "0.24.1"
tui-scrollview = "0.6.8"
throbber-widgets-tui = "0.11.1"

# Non-TUI CLI rendering
comfy-table = "8.0.1"
owo-colors = { version = "4.4.2", features = ["supports-colors"] }
indicatif = "0.18.6"

# Self-update & integrity
sha2 = "0.11.3"
flate2 = "1.1.11"
tar = "0.4.47"

# Dev / testing
wiremock = "0.6.5"
assert_cmd = "2.2.2"
insta = { version = "1.49.0", features = ["json"] }
tempfile = "3.19"
```

### Static `musl` Cross-Compile Note (`reqwest 0.13`)
In `reqwest 0.13`, `features = ["rustls"]` enables `aws-lc-rs` + `rustls-platform-verifier`. If cross-compiling static `x86_64-unknown-linux-musl` binaries hits C toolchain friction from `aws-lc-rs`, switch `reqwest` to `features = ["rustls-no-provider", ...]` with `rustls = { version = "0.23.49", features = ["ring"] }` and call `rustls::crypto::ring::default_provider().install_default()` at the top of `main()`.

---

## Performance & Footprint Targets

| Metric | Python `kctl` (v0.3.x) | `kctl-rs` Target |
|---|---|---|
| Cold CLI startup (`kctl --version` / `--help`) | ~150–220 ms (onedir + PEP 810 lazy imports) | **< 5 ms** |
| TUI interactive first paint | N/A | **< 25 ms** (async scope/resource load streams in) |
| Release artifact | ~13 MB tarball (~49 MB unpacked `onedir` directory) | **Single ~6–8 MB static binary** |
| Memory during multi-folder fleet discovery | 80–250 MB | **< 25 MB** (streaming pages + bounded channels) |
