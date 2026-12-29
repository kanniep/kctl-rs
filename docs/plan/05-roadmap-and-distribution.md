# 05 — Implementation Roadmap, Testing Gates & Binary Distribution

## 1. Vertical-Slice Milestones (Phase 1: Multi-Scope Resource Exploration & Updates)

### Milestone 0 — Toolchain, Workspace & Core GCP Engine (`kctl-core`, `kctl-gcp`) — DONE
- [x] Scaffold Cargo workspace (`kctl-core`, `kctl-gcp`, `kctl-resources`, `kctl-tui`, `kctl-cli`) with Edition 2024 and release profile (`opt-level = "z"`, `lto = "thin"`, `strip = true`, `codegen-units = 1`).
- [x] Port `Config` & `Profile` loader/writer (`~/.config/kctl/config.toml` + `profiles/<name>.toml`) with schema compatibility (unknown keys tolerated).
- [x] Implement `TokenProvider` (`CLOUDSDK_AUTH_ACCESS_TOKEN*` -> principal-keyed `0600` disk/memory cache -> async `gcloud auth print-access-token`). *ADC metadata-server fallback deferred to M2.*
- [x] Implement `GcpClient` (`reqwest 0.13` HTTP/2 + `hickory-dns` async DNS, bundled `webpki-root-certs` TLS roots, `x-goog-user-project`, 429/5xx + `RetryInfo` + per-minute quota backoff, single-flight 401 refresh, lazy streaming `iter_pages`, `list_all`). *`list_aggregated` lands with Compute adapters in M2.*
- [x] Implement `ScopeResolver` (`--org`, `--folder`, `-p/--project`, `-f/--projects-file`, `--env-mode`): CRM v3 recursive folder/project tree + CAI covering-root calculation + non-fatal warning collection + env-mode tree pruning.
- [x] Implement unified LRO pollers (`poll_sql_operation` Cloud SQL Admin v1; `poll_aip_operation` AIP-151 for Redis/AlloyDB/Cloud Run v2) emitting `OperationEvent` over mpsc. *Background `OperationManager` registry lands with the TUI drawer in M1/M2.*
- **Acceptance Gate (measured):** release binary **7.8 MB**; `kctl --version` median **4.8 ms** / `--help` **5.0 ms** including ~1.7 ms Python spawn-harness overhead (`/bin/true` baseline) → net process startup **~3 ms**; `--version`/`--help`/completions never build a runtime. One `current_thread` event loop, `max_blocking_threads(2)` (tokio::fs only), hickory async DNS (no getaddrinfo threadpool), bundled Mozilla TLS roots (no blocking OS cert-store reads) — see 02 section 5. **43 tests** green (`cargo fmt --check`, `clippy -D warnings`, `cargo test --workspace`), incl. wiremock gates for 403 subfolder resilience, 429 RetryInfo backoff, single 401 replay, lazy streaming pagination (`take(1)` = 1 request), quota header, and end-to-end `gcp resources tree` org/folder resolution.

### Milestone 1 — Universal CAI Explorer & `k9s`-Style TUI Shell (`kctl-tui`, `kctl-resources::cai`) — DONE
- [x] Implement `CaiAdapter` (`{org|folder|project}:searchAllResources` lazy streaming via `iter_pages`, server-side type/query filters, client-side location/text filters, item-limit early stop, cross-root dedup, denied-root resilience, raw JSON inspector from `readMask=*`).
- [x] Implement `kctl gcp resources search` CLI subcommand (`comfy-table` + `--json`; `--type/--query/--location/--text/--limit`, env-mode client-side filter, warnings on stderr).
- [x] Build `kctl-tui` shell on `ratatui 0.30.2` + `crossterm 0.29` (`event-stream`), one `tokio::select!` loop (keys + worker events + 30fps tick):
  - Collapsible left `Scope Hierarchy` tree (`tui-tree-widget`, root auto-open) with live rescoping on `Enter`; `t` focus/toggle.
  - `:` command palette (`cai`, `scope org|folder|proj/<id>`, `profile <name>`, `q`; service views placeholder until M2/M3), `/` live filter (`tui-input`), multi-row selection (`Space` / `Ctrl-a`), `Enter` JSON inspector (`tui-scrollview`), `o` log drawer (LRO ops populate in M2), `m` env-mode cycle, `R` refresh, `?` help overlay.
  - Automatic TTY dispatch (`kctl` -> TUI on TTY, `--help` on non-TTY; `kctl tui` exits 2 on non-TTY). Gen-tagged events + `CancellationToken` drop stale loads on rapid rescoping. Tracing routed to `~/.cache/kctl/kctl.log` while the TUI owns the terminal.
- **Acceptance Gate (measured):** **66 tests** green workspace-wide, incl. 3 `insta` `TestBackend` snapshots (main layout, filter+inspector, help overlay), non-TTY refusal, command parsing, stale-generation rejection, tree->scope mapping, and wiremock CAI streaming/limit/dedup gates; `clippy -D warnings` clean.
- *Notes:* `throbber-widgets-tui` replaced by a built-in braille spinner (fewer deps); `indicatif`/`jiff` deferred to M2; service action keys (`w/u/r/s/l`) land with M2/M3 adapters.

### Milestone 2 — Cloud SQL, Memorystore Redis & AlloyDB Adapters — DONE
- [x] Two-stage CAI pre-filter + live service hydration via one unified `MaintenanceAdapter { service: ServiceKind }` (Sql / Redis / AlloyDb) across `org | folder | project` scopes — CAI pinpoints hosting projects, live APIs hydrate real-time maintenance state only there; full CAI denial falls back to CRM project fan-out; API-disabled projects silently empty; denied projects become warnings. Endpoint bases injectable via `MaEndpoints` (tests) / `KCTL_*_ENDPOINT` env.
- [x] Dry-run `plan_mutation()` (WillChange / Unchanged / NotApplicable field diffs) + concurrent `apply_mutation()` (bounded semaphore, unified LRO polling, per-resource + fleet `min/avg/max` timing) for:
  - `set-window` (SQL day/hour/track, Redis `weeklyMaintenanceWindow`, AlloyDB `maintenanceWindows`)
  - `apply-ma` (SQL/Redis `maintenanceVersion`, AlloyDB `MAINTENANCE_VERSION_SELECTION_POLICY_LATEST` + post-LRO instance version re-read)
  - `reschedule-ma` (SQL & Redis `IMMEDIATE` / `NEXT_AVAILABLE_WINDOW` / `SPECIFIC_TIME`, RFC3339 validated via jiff)
  - `deny-period` (AlloyDB `denyMaintenancePeriods` set & `--clear`, date/time validation)
- [x] TUI views `:sql` / `:redis` / `:alloydb` (keys 3/4/5) live; action modals `w` (window form), `u` (apply), `r` (reschedule), `D` (deny) -> dry-run diff preview modal -> explicit Enter confirm (multi-project pro-mode mutations require typing `apply`); live LRO ops drawer (`o`) fed by `OperationEvent`; auto re-discovery after apply.
- [x] CLI `kctl gcp sql|redis|alloydb list|set-window|apply-ma|reschedule-ma|deny-period` (+ `memorystore` alias, + `ma check|set-window|apply|reschedule|deny-period` compat subgroup). Dry-run default; `--apply` executes with stderr LRO progress; `--json` everywhere; `--instance/--region/--only-updates/--only-unset/--no-wait/--concurrency/--poll-interval/--timeout`.
- **Acceptance Gate (measured):** wiremock pins exact methods/URLs/`updateMask`/bodies/LRO transitions for all 3 engines (22 engine tests) + 6 CLI e2e gates (dry-run-never-writes, payload pins, compat aliases); **100 tests** green workspace-wide, `clippy -D warnings` clean; 5 TUI snapshots incl. SQL view + diff modal.

### Milestone 3 — Cloud Run Multi-Scope Explorer, Scaling & NAT Audit — DONE
- [x] `CloudRunAdapter` (`run.googleapis.com/v2` Services & Jobs) across org/folder/project scopes: two-stage CAI pre-discovery (`Service`+`Job` asset types) -> live wildcard `locations/-/services|jobs` hydration; full-CAI-denial fallback to CRM fan-out; API-disabled projects silently empty; `RunEndpoints` injectable / `KCTL_RUN_ENDPOINT` env.
- [x] Multi-scope `scale` (`template.scaling.minInstanceCount`/`maxInstanceCount`), `set-ingress` (`INGRESS_TRAFFIC_*`), `set-egress` (`template.vpcAccess.egress`), `set-labels` (merge + null-removal) — etag-safe fetch-modify-patch with single 409/412 ABORTED conflict re-fetch+retry, field-masked `updateMask`, Cloud Run v2 AIP-151 LRO polling, per-resource + fleet timing. Jobs skip scale/ingress/egress (`NOT_APPLICABLE`).
- [x] Multi-scope `nat-audit` (CLI `--json` + TUI `n` summary modal): profile-driven `project_mode_map` pro-suffix filter, Job baseline 1, Knative `minScale` annotation -> v2 `minInstanceCount` fallback, 64/256 ports-per-instance vs 64512/IP, half-even pct + floor-div remaining — exact Python `audit.py` math parity.
- [x] `:run` TUI view (key 2) live with `s` scaling form -> dry-run diff modal -> confirm (typed `apply` for multi-project pro) and `n` NAT modal; generalized `AnyMutation`/`AnyTargets` diff path shared with maintenance; `kctl gcp run list|scale|set-ingress|set-egress|set-labels|nat-audit` (dry-run default, `--apply`, `--json`, `--service/--kind/--location/--text/--min-gt/--limit`).
- **Acceptance Gate (measured):** 7 wiremock engine gates (discovery prefilter/fallback, scale payload+LRO, etag-conflict retry, ingress/egress/labels pins, job/unchanged no-write skips, NAT CAI parity) + 5 CLI e2e gates + 8 engine unit tests + 3 new TUI snapshots (run view / scale diff / NAT modal); **128 tests** green workspace-wide, `clippy -D warnings` clean.

### Milestone 4 — Single-Binary Release, `kctl update` & CI Hardening — DONE
- [x] `kctl update` (atomic single-binary self-replace + SHA-256 verification): GitHub Releases (default public repo) or profile/config-driven Artifact Registry Generic repo (`version.json` + per-asset sha256); `--check` (report only), `--version <tag>` (pin), `--force` (reinstall), `--yes` (required on non-TTY). Flow: download -> streaming SHA-256 verify -> in-memory gzip+tar extract -> same-dir temp + 0755 + atomic rename over `current_exe`; refuses unverified/mismatched updates. 24h non-blocking version check cached in `~/.cache/kctl/version.json` (detached refresh task + dim stderr notice; never blocks normal commands).
- [x] GitHub Actions workflows:
  - `ci.yml`: `cargo fmt --check`, `cargo clippy --workspace --all-targets --locked -- -D warnings`, `cargo test --workspace --locked` (ubuntu + macos matrix).
  - `security.yml`: `gitleaks`, `rustsec/actions/cargo-audit-install` + `cargo audit`, and the zero-org-branding grep invariant gate.
  - `release.yml`: tag `vX.Y.Z` builds static `kctl-linux-amd64.tar.gz` (`x86_64-unknown-linux-musl`, musl-tools), `kctl-linux-arm64.tar.gz` (`aarch64-unknown-linux-musl`, cross), `kctl-darwin-amd64.tar.gz` (`x86_64-apple-darwin`) + `kctl-darwin-arm64.tar.gz` (`aarch64-apple-darwin`, cross-compiled on one `macos-15-intel` runner) + `SHA256SUMS.txt` -> GitHub Release.
- [x] Static-binary TLS: reqwest switched to `rustls-no-provider` + the **ring** crypto provider (`kctl_gcp::ensure_crypto_provider()`), eliminating aws-lc-rs/cmake so musl cross-builds are clean; `plain_https_client()` reuses bundled roots for the update engine.
- **Acceptance Gate (measured):** 10 update-engine tests (7 unit: platform asset / SHA256SUMS parse / version compare / tar extract / atomic-replace+perms / sha256 known vector / cache TTL; 3 wiremock: GitHub manifest+sha attach, Generic version.json, download->verify->extract->replace flow) + 2 CLI e2e (`update --check`, non-TTY `--yes` guard with a no-download pin); workspace **140 tests** green, `clippy -D warnings` clean.

### Milestone 5 — IAM Governance, Access Audit & Safe Mutations — DONE
- [x] Foundation `kctl-gcp::iam` + CAI IAM search: policy binding/condition/role/service-account-key models, CRM v3 `getIamPolicy`/`setIamPolicy` with etag-conflict retry, IAM roles list/get/CRUD, service-account + key listing, and `searchAllIamPolicies` / policy analysis streaming.
- [x] `IamAdapter` (`kctl-resources::iam`): CAI fast-path discovery + CRM v3 fallback (non-fatal 403/404 warnings), flattened `IamBindingRecord` filters, Principal Access Graph/dossier with permission expansion and SA-key inventory, custom-role listing/diff, `Direct`/`ExpandProjects` target resolution, and typed dry-run `IamMutationPlan`/`IamRoleMutationPlan` planning + explicit apply.
- [x] Deterministic IAM risk rules (`explain_iam_bindings`, `explain_principal_dossier`): public access, primitive Owner/Editor on prod/broad scopes, org-wide admin, deleted principals, broad unconditional admin, stale user-managed SA keys (>90d), and expired/near-expiry conditions.
- [x] AI agent (`kctl-ai`): 7 read-only/dry-run IAM tools (`search_iam_policies`, `analyze_iam_access`, `list_service_accounts`, `list_iam_roles`, `describe_iam_role`, `plan_iam_mutation`, `plan_role_permission_update`); plan tools return dry-run JSON only and never apply or stage writes.
- [x] CLI/TUI surface: `:iam` view (key 6, Bindings/Principals/Roles tabs, dossier, scope tree + pill bar, bulk modals, diff confirm) and `kctl gcp iam list|who-has|grant|revoke|sync-roles|roles|sa --target-mode` (dry-run default, `--apply` required for writes, `--json`).
- **Acceptance Gate:** wiremock IAM engine gates (CAI + CRM fallback, policy/role planning and apply, etag retry, SA keys), deterministic explain-rule tests, and AI tool tests asserting zero write requests from IAM plan tools; workspace `fmt --check`, `clippy -D warnings`, and `cargo test --workspace` green.

### Milestone 6 — Secret Manager Governance, Hygiene Audit & Safe Mutations — IN PROGRESS
- [x] Foundation `kctl-gcp::secrets` + `SecretAdapter` (`kctl-resources::secrets`): metadata-only multi-scope discovery (non-fatal 403/404 warnings, `KCTL_SECRETMANAGER_ENDPOINT`), deterministic hygiene audit (`SECRET_EXPIRED`, `SECRET_NO_ENABLED_VERSIONS`, `SECRET_VERSION_SPRAWL`, `SECRET_EXPIRING_SOON`, `SECRET_MISSING_ROTATION`, `SECRET_GOOGLE_MANAGED_ENCRYPTION`), and typed dry-run `SecretMutationPlan` with SHA-256 payload fingerprints and zero payload logging.
- [x] AI agent (`kctl-ai`): 4 metadata/hygiene/dry-run-only tools (`list_secrets`, `inspect_secret`, `audit_secrets`, `plan_secret_mutation`) with an enforced no-payload-access security boundary (no `access_secret`/`reveal_secret` tool, `add_version` rejected, zero write calls).
- [ ] CLI & TUI surface: `kctl gcp secrets` subcommands and `:secrets` TUI view with explicit masked reveal UX and dry-run diff confirmation.

### Milestone 7 — Multi-Scope Object Storage: GCS & AWS S3 — IN PROGRESS
- [x] Neutral contracts (`kctl-cloud::storage`): `StorageBucket`, `StorageObject`, `ObjectPage`, `BucketPosture`, `ObjectPreview`, `StorageHardenPatch`, `StorageMutationPlan`, and deterministic posture auditing (`STORAGE_PUBLIC_ACCESS_NOT_ENFORCED`, `STORAGE_UNIFORM_ACCESS_DISABLED`, `STORAGE_VERSIONING_DISABLED`, `STORAGE_NO_CMEK`).
- [x] GCS (`kctl-gcp::storage` + `GcsStorageAdapter` in `kctl-resources::storage`) & AWS S3 (`kctl-aws::services::s3`): multi-scope bucket discovery with non-fatal 403/404 warnings, paginated object browsing, bounded `<= 64 KiB` Range preview, streaming upload/download, and typed dry-run bucket hardening & object deletion.
- [x] AI agent (`kctl-ai`): 4 storage tools (`list_storage`, `audit_storage`, `preview_storage`, `plan_storage_harden`) with enforced no-upload/no-delete/no-apply security boundary, `<= 64 KiB` redacted binary-safe previews, and zero write calls.
- [ ] CLI & TUI surface: `kctl gcp storage` / `kctl aws s3` subcommands and `:storage` (`:gcs` / `:s3`) TUI drill-down, bounded preview, and dry-run hardening modals.

---

## 2. Phase 2+ Expansion Roadmap (Post-Phase 1)

Once Phase 1 multi-scope resource exploration & updates ship and stabilize in daily operations:

1. **Phase 2 — Multi-Scope Governance, Cost & Operational Audits (IAM shipped in Milestone 5):**
   - `orgpolicy` (`check` drift + `set` across org/folders/projects), `cost` (`waste` & `budgets`), `audit` (`expiry` for certs/SA keys), `net` (`cert` & batched `sync-lb-dns`), `monitoring` (`setup-alerts` / `verify-alerts`), and `project` (`setup` / `cleanup`).
2. **Phase 3 — Streaming CAI Inventory ETL & Capacity (`crates/kctl-etl`):**
   - Constant-memory streaming **NDJSON + CSV** exporter (`serde_json` + `csv` + streaming/resumable GCS upload) and BigQuery view deployer (**Parquet permanently excluded**).
3. **Phase 4 — 374-Rule Security Hardening Engine (`crates/kctl-harden`):**
   - Port CAI + direct-fallback collector, JSON path evaluator helpers validated 100% against `rules_catalog.json` + `evaluator_statuses.json` golden fixtures, typed `enum RestAction` applier (retiring regex re-parsing of `gcloud` strings), interactive TUI rule explorer/applier, and JSON/Markdown before-after reports (**PDF permanently excluded**).
