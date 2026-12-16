# AGENTS.md — `kctl-rs`

TUI-first (`k9s`-style) multi-scope GCP resource explorer and operations CLI written in Rust (Edition 2024).

## Source of Truth
Read `docs/plan/00-README.md` through `07-investigation.md` before implementing or changing architecture. Keep code and plan docs synchronized—never silently diverge.

## Non-Negotiable Invariants

1. **Zero Organization Branding (Public Repository)**
   - Never commit organization names, internal domains, emails, project IDs, bucket names, or naming prefixes anywhere in code, tests, fixtures, comments, or docs.
   - All organization conventions (quota project, default `org_id`, `project_mode_map`, CMEK/logging templates, Artifact Registry coordinates) live exclusively in user-local `~/.config/kctl/profiles/<name>.toml`.
2. **Multi-Scope First (`Org | Folder | Project`)**
   - Resource exploration and bulk update flows must accept unified `ScopeSpec` inputs (`--org`, `--folder`, `-p/--project`, `-f/--projects-file`, plus live scope switching in the TUI).
   - Never hardcode single-project assumptions into resource adapters; isolate per-project APIs behind `ScopeResolver` + bounded concurrency semaphores.
   - One denied subfolder or disabled API (`403`/`404` service disabled) must surface as a non-fatal warning—never abort sibling folder/project discovery.
3. **Safe by Default (CLI & TUI)**
   - Reads never mutate.
   - All mutations compute a typed `MutationPlan` (`before -> after` diff per resource) first.
   - CLI mutations default to dry-run and require `--apply` (or `--yes`); never prompt when `stdin` or `stdout` is non-TTY.
   - TUI mutations always display the dry-run diff modal and require explicit confirmation before dispatching REST writes.
   - `--json` outputs machine-readable JSON on `stdout` (warnings/progress go to `stderr` or are suppressed).
4. **TUI / Domain Separation**
   - Domain crates (`kctl-core`, `kctl-gcp`, `kctl-resources`) must have zero dependency on `ratatui` or `crossterm`, and must never write directly to `stdout`/`stderr`.
   - Progress, warnings, and LRO lifecycle updates flow over typed async channels (`tokio::sync::mpsc`) consumed by either `kctl-tui` or the CLI renderer.
   - While raw terminal mode is active, route `tracing` output to an in-memory ring buffer (TUI log drawer) or `~/.cache/kctl/kctl.log`—never print to `stdout`/`stderr`.
5. **Explicit Exclusions**
   - **No Parquet / Arrow** (`arrow`/`parquet` crates are permanently excluded; tabular exports use streaming NDJSON + CSV only).
   - **No PDF rendering** (PDF report generation crates are permanently excluded; reports emit JSON / Markdown).
6. **Fully async — no resource-consuming thread pools**
   - One `current_thread` tokio event loop; `max_blocking_threads(2)` hard-caps the incidental `tokio::fs` pool. No worker pools, no `spawn_blocking` fan-out, no rayon, no manual threads.
   - All disk I/O via `tokio::fs`; DNS via reqwest `hickory-dns` (async — not the `getaddrinfo` threadpool); TLS roots bundled (`webpki-root-certs`) with optional async-loaded `KCTL_CA_BUNDLE`/`SSL_CERT_FILE`; `gcloud` via `tokio::process`.
   - Pagination is a lazy async Stream (`iter_pages`); progress/LRO events flow over `tokio::sync::mpsc`. GCP REST exposes no SSE/WebSocket for these APIs — never fake server-push; a future `kctl serve` daemon may expose SSE/WS (post-Phase-1).

## Key Crate Rules (2026 Ecosystem)
- **`reqwest 0.13`**: this repo uses `rustls-no-provider` + the **ring** crypto provider (pure-Rust-friendly static `musl` builds; avoids aws-lc-rs/cmake). Features: `["rustls-no-provider", "http2", "json", "query", "stream", "gzip", "hickory-dns"]` (`query` is opt-in in 0.13; `hickory-dns` replaces the getaddrinfo blocking threadpool). The `ring` provider is installed once via `kctl_gcp::ensure_crypto_provider()` before any client is built (called in `GcpClient::new` and `plain_https_client`). TLS roots: `tls_certs_only(webpki-root-certs)` — no blocking OS cert-store reads. (The aws-lc `rustls` feature is the upstream default but is intentionally not used here.)
- **`ratatui 0.30` + `crossterm 0.29` (`event-stream`)**: Use `ratatui::run()` + panic restoration hook; use `Line` for `Block::title()` (`widgets::block::Title` was removed in 0.30); pair with `tui-input 0.15`, `ratatui-textarea 0.9`, `tui-tree-widget 0.24`, and `tui-scrollview 0.6` (do not use unmaintained `tui-textarea 0.7`).

## Quality Gates
Before committing code changes:
```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

### Pre-release gate (local + CI)
Run the unified gate before tagging a release — it must exit 0:
```bash
scripts/quality-gate.sh
```
Required: `fmt --check`, `clippy -D warnings`, `cargo test --workspace`,
`cargo llvm-cov --fail-under-lines 80`, `rustdoc -D warnings`, `cargo deny check`
(advisories/licenses/bans/sources), the zero-org-branding grep, and MSRV (1.88).
`typos`, strict `insta --check`, `cargo audit`, and `gitleaks` also run when installed.

CI mirrors this in `.github/workflows/quality-gate.yml` (reusable). `release.yml`
calls it as a `gate` job that `build` (and thus `release`) `needs`, so a `v*` tag
cannot publish unless tests, formatting, coverage, and every security scan pass.

### Full gate suite
- **Every push/PR** (`ci.yml`): fmt/clippy/tests on ubuntu+macos+windows,
  coverage >=80%, strict insta (`--check --unreferenced=reject`), typos,
  dependency-review (PRs). `security.yml`: gitleaks, RustSec audit, cargo-deny,
  zero-org-branding.
- **Invariant lints** (compile-time): `forbid(unsafe_code)` in core/resources;
  `deny(clippy::print_stdout/print_stderr)` in core/gcp/resources; workspace
  `clippy::{dbg_macro,todo,unimplemented}=deny` + `rustdoc::broken_intra_doc_links=deny`.
- **MSRV**: `rust-version = 1.88` verified by a dedicated CI job + local gate.
- **Scheduled depth**: `fuzz.yml` (weekly libFuzzer on parsers + config),
  `mutants.yml` (monthly cargo-mutants on core/resources), `scorecard.yml`
  (OpenSSF Scorecard). Dependabot keeps cargo + actions patched weekly.
- **Release integrity**: actions pinned to commit SHA; release tarballs get
  SLSA build-provenance attestation (`attest-build-provenance`) + SHA256SUMS.

### Branch protection (GitHub repo settings — not in code)
Protect `main`: require a PR plus the `CI`, `Security`, and `Quality Gate` checks
to pass before merge, require branches up to date, and block force-pushes. This
makes the gate mandatory for contributors, not just for releases.

### GitHub Free plan limits (public repo — stay within them)
kanniep/kctl-rs is **public**, so GitHub Actions minutes on standard runners
(ubuntu/macos/windows) are **free and unlimited** — there is no 2,000 min/month
cap (that applies to *private* repos only). The real ceilings to respect:
- **Actions cache: 10 GB/repo.** rust-cache uses save-if: ${{ github.ref ==
  'refs/heads/main' }} everywhere so PRs and tag builds restore but never save
  (stops cache proliferation). Inspect: gh api repos/kanniep/kctl-rs/actions/cache/usage;
  prune stale caches: gh api -X DELETE repos/kanniep/kctl-rs/actions/caches/<id>
  (keep newest per job/OS). The usage metric lags; the caches list total_count is
  authoritative.
- **Concurrent jobs: 20 total / 5 macOS** (Free). A push triggers ~8 jobs (1 macOS),
  well under. ci.yml/security.yml use cancel-in-progress concurrency so superseded
  runs do not pile up.
- **API rate limits: 5,000 req/hr (PAT), 1,000 req/hr/repo (GITHUB_TOKEN).** Batch
  gh calls; never loop per-item API calls. install.sh uses releases/latest/download
  (a redirect, no API quota).
- **Scheduled depth is bounded**: fuzz weekly (30 min), mutants monthly (180 min),
  scorecard weekly + on branch-protection change (not per push).
- **Job timeout <= 6 h**; every job sets an explicit timeout-minutes.

