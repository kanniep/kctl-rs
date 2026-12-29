# 09 — Multi-Cloud Foundation: AWS, Azure, Huawei Cloud

Status: **MC-0 (audited foundation landed)** — research complete, `kctl-cloud` neutral contracts + `kctl-core::redact` multi-cloud secret masking landed.
Sibling docs: [00-README](00-README.md) · [01 architecture](01-architecture-and-scopes.md) · [02 transport](02-transport-auth-and-lro.md) · [03 adapters](03-resource-adapters.md)

## 1. Non-Negotiable Principles

1. **Hand-rolled wire transports everywhere.** No `aws-sdk-rust`, no `azure-sdk-for-rust`, no HWC SDK.
   - `aws-sdk-rust` pulls the smithy/`aws-lc-rs` mega-tree, clashing with our `ring` + static-`musl` + small-footprint invariants.
   - `azure-sdk-for-rust` is still beta (churn risk); ARM REST is uniform and hand-rolls cleanly.
   - Huawei Cloud has **no official Rust SDK**.
   - Shared TLS (`ring` + bundled `webpki-root-certs` + async `KCTL_CA_BUNDLE`), async `hickory-dns`, retry discipline, and API `AuditLog` behave identically across all four clouds.
2. **Multi-scope first (3-tier hierarchy + 2D `(account, region)` hydration).** Every cloud supports management-root, group, and leaf-unit scopes (`Org/OU/Account`, `Root MG/MG/Subscription`, `Domain/Enterprise Project/Project`) plus 2D regional fan-out where endpoints are regional.
3. **Safe by default.** Every cloud uses the shared `kctl_cloud::plan` dry-run pipeline (`PlannedChange` -> diff review -> explicit confirm / `--apply` -> `BatchMutationReport`).
4. **Single `current_thread` Tokio loop, `mpsc` progress, lazy page streams.** No worker thread pools, no `spawn_blocking` fan-out.
5. **Zero organization branding.** Provider conventions (AWS `assume_role_name` / `aggregator_region`, Azure `tenant_id` / `default_management_group`, HWC `domain_name` / `default_regions`) live exclusively in user-local `~/.config/kctl/profiles/<name>.toml` under `[aws]`, `[azure]`, `[hwc]` tables.

## 2. Per-Cloud Protocol & Discovery Research

### 2.1 AWS

| Concern | Finding |
|---|---|
| Hierarchy | Organization (`o-*` / root `r-*`) -> nested Organizational Units (`ou-*`) -> Account (12-digit ID), orthogonal to Regions. |
| Scope walk | Organizations (`awsJson1_1`, `X-Amz-Target: AmazonOrganizationsV20161128.*`): `ListOrganizationalUnitsForParent` + `ListAccountsForParent` recursive walk; `ListAccounts` for flat enumeration. |
| Wire protocols | **Four protocols (not pure JSON REST):** (1) `awsQuery`/`ec2Query` (form POST -> **XML** response: STS `AssumeRole`, EC2, RDS, ElastiCache, IAM — parsed via pure-Rust `roxmltree`); (2) `awsJson1_0`/`1_1` (`POST /` + `X-Amz-Target`: Organizations, RGTA, ECS, CloudWatch); (3) `restJson1` (Resource Explorer 2, Lambda, EKS); (4) `restXml` (S3, Route 53). |
| Fleet discovery | **Resource Explorer 2** (`POST /Search`, `restJson1`): querying an **Organization Aggregator Index** in its configured aggregator region returns cross-account, cross-region hits using standard regional **SigV4** (no P-256 SigV4a required). Honors `Count.Complete` (`FleetSearchBatch::complete`). Fallback: regional Resource Groups Tagging API (`GetResources`, tagged resources) or bounded 2D `(account, region)` fan-out. |
| Auth & multi-account | Env vars -> `~/.aws/credentials` & `config` -> `aws configure export-credentials` (SSO bootstrap) -> **per-account STS `AssumeRole`** cached in `CredentialCache<(AccountId, RoleName), AwsCredentials>`. Standard SigV4 (`sha2` + `hmac`, ~150 LoC, verified against AWS test vectors). |
| Async ops | No unified LRO service; client-side **waiters** polling service `Describe*` endpoints until terminal state, emitting `CloudOperationEvent`. |

### 2.2 Azure

| Concern | Finding |
|---|---|
| Hierarchy | Tenant Root Management Group -> nested Management Groups -> Subscription -> Resource Group. |
| Scope walk | `GET /providers/Microsoft.Management/managementGroups/{id}/descendants?api-version=2021-04-01` returns the **entire subtree (child MGs + subscriptions) in one paginated call**. |
| Wire protocol | Uniform ARM JSON REST (`https://management.azure.com/...?...&api-version=YYYY-MM-DD`); pagination via `nextLink` / `$skipToken`. Response headers carry `Retry-After`, `Azure-AsyncOperation`, and `Location`. |
| Fleet discovery | **Azure Resource Graph**: `POST /providers/Microsoft.ResourceGraph/resources?api-version=2024-04-01` (KQL query across `managementGroups` or `subscriptions` with `options.allowPartialScopes = true`). Cleanest 1:1 CAI analog. |
| Auth | `AZURE_ACCESS_TOKEN` -> cached Entra bearer token -> `az account get-access-token --resource https://management.azure.com/` subprocess bootstrap (mirrors `gcloud`) + OAuth2 client-credentials for Service Principals (`login.microsoftonline.com`). |
| Async ops | `202 Accepted` (or `201` with `provisioningState = Creating/Updating`) + `Azure-AsyncOperation` / `Location` response-header polling -> `CloudOperationEvent`. |

### 2.3 Huawei Cloud (HWC)

| Concern | Finding |
|---|---|
| Hierarchy (2D) | IAM **Domain** (account) -> **Enterprise Project (EPS)** (`ep_id`, cross-region team/env grouping, `0` = `default`) × regional **IAM Project** (`project_id`, 1:1 with region e.g. `ap-southeast-3`). Scope tree presents `Domain -> EnterpriseProject` to operators; HWC transport resolves `region -> iam_project_id` via `GET /v3/auth/projects`. |
| Fleet discovery | **Config / RMS**: `GET /v1/resource-manager/domains/{domain_id}/all-resources` with `region_id`, `ep_id`, and `type` (`<service>.<type>`, e.g. `ecs.cloudservers`) filters + `marker` pagination (`limit <= 200`), plus RMS structured SQL query endpoint. |
| Auth | Two modes: (1) AK/SK request signing (`SDK-HMAC-SHA256`, stateless across all regions/projects — preferred); (2) IAM `POST /v3/auth/tokens` -> `X-Subject-Token` (~24h TTL, project- or domain-scoped, cached in `CredentialCache`). |
| Async ops | Per-service **Job API** (e.g. ECS/RDS `GET /v1/{project_id}/jobs/{job_id}`, status `RUNNING | SUCCESS | FAIL`) -> `CloudOperationEvent`. |

## 3. Audited Target Architecture

### 3.1 Vertical Crate Graph

```
kctl-cli / kctl-tui / kctl-ai
   ├── [feature = "gcp"]   kctl-resources ──► kctl-gcp ──┐
   ├── [feature = "aws"]   kctl-aws ─────────────────────┤
   ├── [feature = "azure"] kctl-azure ───────────────────┼──► kctl-cloud ──► kctl-core
   └── [feature = "hwc"]   kctl-hwc ─────────────────────┘
```

Why **vertical per-cloud crates** (`kctl-aws`, `kctl-azure`, `kctl-hwc` each owning `transport/`, `scope/`, `index/`, and `services/`):
- Keeps `kctl-gcp` + `kctl-resources` untouched (zero blast radius on existing 412+ tests and GCP JSON schemas).
- Parallel compilation and Cargo feature isolation (`gcp`, `aws`, `azure`, `hwc`).
- Keeps per-crate `cargo-mutants` runs bounded well below the 180-minute GitHub Actions ceiling.
- Internal wire helpers (AWS SigV4/XML codecs, Azure ARM header parsers, HWC `region -> project_id` cache) stay `pub(crate)` instead of leaking across crate boundaries.

### 3.2 Composable Transport Components — No `CloudClient` God-Trait

**Audit decision:** We deliberately do **not** define a cross-cloud `CloudClient::request_json(url, Value) -> Value` trait. AWS uses 4 wire protocols (including form+XML `awsQuery` and `X-Amz-Target` RPC) plus per-account STS `AssumeRole` signing; Azure requires raw response headers (`Azure-AsyncOperation`, `Location`, `Retry-After`); HWC scopes tokens per regional `project_id`; and no caller above the provider crate ever constructs raw URLs.

Instead, `kctl-cloud` shares **composable lower-level building blocks** (engines land in MC-1 with `kctl-aws`):

| Shared Component (`kctl-cloud`) | Responsibility |
|---|---|
| `audit::AuditLog` (landed MC-0) | Bounded 500-entry HTTP audit ring shared by `GcpClient`, `AwsClient`, `AzureClient`, `HwcClient` for the TUI drawer. |
| `plan::*` (landed MC-0) | `ResourceId`, `PlannedChange`, `FieldDiff`, `ChangeDisposition`, `BatchMutationReport`, `ApplyOptions`, `TimingStats`. |
| `http_pool` (MC-1) | `ring` crypto provider init, bundled `webpki-root-certs`, async `KCTL_CA_BUNDLE`/`SSL_CERT_FILE` loader, HTTP/2 pool defaults. |
| `retry` (MC-1) | Exponential backoff + jitter, `Retry-After` parsing, and long per-minute quota backoff (`CloudError::is_minute_quota`). |
| `cred_cache` (MC-1) | Generic async single-flight `CredentialCache<K, V>` (in-memory TTL + optional `0600` disk cache) powering AWS STS `(account, role)` sessions, Azure Entra tokens, and HWC IAM tokens. |
| `discover_2d` (MC-1) | Bounded-concurrency two-stage discovery over 2D `ScanTarget { account, region }`: `FleetIndex` pre-filter -> matched `(account, region)` hydration -> full `scope.scan_targets(&regions)` fallback when index is denied or incomplete. |

### 3.3 Unified Error Taxonomy (`kctl_cloud::error`)

| `ErrorKind` | GCP | AWS | Azure | HWC |
|---|---|---|---|---|
| `Transport` | status 0 | DNS/TLS/timeout | same | same |
| `AuthExpired` | 401 | `ExpiredToken` / `ExpiredTokenException` | 401 / `AADSTS*` | 401 / token expired |
| `PermissionDenied` | 403 | `AccessDenied` / `UnauthorizedOperation` | 403 / `AuthorizationFailed` | 403 / `APIGW.0302` |
| `ApiDisabled` | `SERVICE_DISABLED` | `OptInRequired` | `MissingSubscriptionRegistration` | service unsubscribed |
| `NotFound` | 404 | 404 / `*NotFound*` | 404 / `ResourceNotFound` | 404 |
| `RateLimited` (`+minute_quota`) | 429 / `RATE_LIMIT_EXCEEDED` | 429 / `Throttling*` / `RequestLimitExceeded` | 429 | 429 |
| `Conflict` | 409 | 409 | 409 | 409 |
| `InvalidInput` | 400 | 400 / `ValidationException` | 400 | 400 |
| `Server` | 5xx | 5xx | 5xx | 5xx |

`From<GcpApiError> for CloudError` and `From<OperationEvent> for CloudOperationEvent` are implemented and unit-tested in `kctl-gcp`.

### 3.4 3-Tier Scope Model, `ScopeUri`, & 2D `ScanTarget` (`kctl_cloud::scope`)

| Neutral Type | GCP | AWS | Azure | HWC |
|---|---|---|---|---|
| `ScopeRoot::Root` / `Management` | `organizations/<id>` | Org `o-*` / Root `r-*` | Tenant Root MG | IAM Domain |
| `ScopeRoot::Group` / `Group` | `folders/<id>` | OU `ou-*` | Management Group | Enterprise Project (`ep_id`) |
| `ScopeRoot::Unit` / `Unit` | `projects/<id>` | Account (12-digit) | Subscription (UUID) | Regional IAM Project |
| `AccountNode::aliases` | `[project_number]` | `[account_alias]` | `[]` | `[]` |
| `ScopeUri` canonical form | `gcp:org/1`, `gcp:folder/2`, `gcp:project/p` | `aws:org/o-1`, `aws:ou/ou-1`, `aws:account/123` | `azure:root/t`, `azure:mg/m`, `azure:sub/s` | `hwc:domain/d`, `hwc:ep/0`, `hwc:project/p` |
| `ScanTarget` hydration unit | `(project, None)` (`locations/-`) | `(account, Some(region))` | `(subscription, None)` | `(ep_or_domain, Some(region))` |

Legacy unprefixed bookmark strings (`org/123`, `folder/456`, `project/app`) parse seamlessly as `CloudProvider::Gcp`.

### 3.5 Fleet Index Contract (`kctl_cloud::index`)

`FleetIndex` is `dyn`-compatible (`BoxFuture`) and returns `FleetSearchBatch { items, warnings, complete }`:
- **`warnings`**: preserves non-fatal `403` / disabled-index warnings per sibling root (Invariant #2).
- **`complete`**: surfaces partial indexing (e.g. AWS RE2 `Count.Complete == false` or skipped Azure subscriptions) so two-stage discovery knows when to fall back or warn.
- **`matched_targets(&CloudScopeTree, include_region)`**: resolves account aliases and collapses hits into deduplicated `(account, region)` `ScanTarget`s.

### 3.6 Data-Driven TUI Boundary (`kctl_cloud::view`)

To prevent `kctl-tui` (`ViewKind`, `Row`, `columns.rs`) from growing a 20-arm match matrix across 4 clouds, `kctl-cloud::view` defines `dyn`-safe UI contracts:
- `ColumnSpec` & `ColumnWidth`: static declarative columns (`default_on`, `secondary` compact-mode flag).
- `ViewCapabilities`: explicit feature flags (`discover`, `mutate`, `logs`, `metrics`, `explain`, `investigate`) so TUI keys (`l`, `m`, `X`, `I`) degrade gracefully per view.
- `ViewSpec`: static view descriptor (`provider`, `key`, `label`, `aliases`, `columns`, `capabilities`).
- `TabularRow` (`dyn`-safe): `resource_id()`, `cell(col_key)`, `sort_val(col_key)`, `raw()`.
- `ProviderBackend` (`dyn`-safe via `BoxFuture`): `provider()`, `views()`, `default_view_key()`, `resolve_scope()`, `discover_view()`, `inspect_raw()`.

### 3.7 Security & Multi-Cloud Secret Redaction (`kctl_core::redact`)

Landed in MC-0 before any multi-cloud payloads reach the TUI inspector or `kctl-ai` LLM tool outputs:
- **Masked keys**: `accountKey`, `primaryKey`, `secondaryKey`, `sharedKey`, `sharedAccessKey`, `accessKey`/`SecretAccessKey`, `SessionToken`, `X-Auth-Token`, `X-Subject-Token`, `connectionString`.
- **Masked text/URL patterns**: AWS `AKIA[0-9A-Z]{16}` & `ASIA[0-9A-Z]{16}` (strict uppercase + boundary check; zero false positives on `asia-east1` or `Asia`), SigV4 `X-Amz-Security-Token=` & `X-Amz-Signature=`, Azure `AccountKey=` & SAS `?sig=`/`&sig=`, HWC `X-Auth-Token:` & `X-Subject-Token:`.
- **Preserved pagination cursors**: `pageToken`/`nextPageToken` (GCP), `NextToken`/`ContinuationToken` (AWS), `$skipToken`/`continuationToken` (Azure) are explicitly excluded from ``token`` masking.

## 4. Profile Configuration Schema (`kctl-core::config`)

All organization-specific conventions live strictly in `~/.config/kctl/profiles/<name>.toml` (Invariant #1: zero org branding in code/docs/tests). Unknown keys remain tolerated for backward compatibility.

```toml
# ~/.config/kctl/profiles/<name>.toml

[aws]
# Default AWS CLI profile name (overridable via AWS_PROFILE / --profile)
profile = "default"
# Cross-account role assumed in member accounts during Org/OU scans
assume_role_name = "ReadOnlyOpsRole"
# Optional external ID passed to STS AssumeRole
external_id = ""
# Region hosting the Resource Explorer 2 Organization Aggregator Index
aggregator_region = "us-east-1"
# Fallback regions when RE2 is unindexed or disabled
default_regions = ["us-east-1", "ap-southeast-1"]

[azure]
# Default root management group ID for Org-wide discovery
default_management_group = ""
# Optional Entra tenant ID
tenant_id = ""
# Subscription IDs or MG paths excluded from fleet scans
exclude_subscriptions = []

[hwc]
# IAM domain name / ID
domain_name = ""
# Auth mode: "aksk" (SDK-HMAC-SHA256, preferred) | "token" (IAM X-Subject-Token)
auth_mode = "aksk"
# Regions to scan (HWC service endpoints are regional)
default_regions = ["ap-southeast-3", "ap-southeast-1"]
# Default Enterprise Project ID ("0" = default)
default_enterprise_project = "0"
```

## 5. Detailed Phased Implementation Plan

### Phase Overview

| Phase | Scope | Exit Criteria |
|---|---|---|
| **MC-0** (done) | `kctl-cloud` contracts (`provider`, `error`, `audit`, `plan`, `scope`, `index`, `operation`, `view`); `kctl-gcp` & `kctl-resources` bridges/re-exports; multi-cloud `kctl-core::redact`; `mutants.yml` updated; this doc | All workspace gates green (`fmt`, `clippy`, `test`, `rustdoc`, `deny`, branding); `kctl-cloud` >= 94% line coverage; zero GCP behavior or JSON drift |
| **MC-1a** (done) | Shared transport engines in `kctl-cloud`: `http_pool`, `retry`, `cred_cache`, `discover_2d` | Unit + `wiremock` tests in `kctl-cloud`, >= 85% coverage, `cargo deny check` green |
| **MC-1b** (done) | `kctl-aws` crate core: SigV4 signer, credential chain + STS `AssumeRole` (`roxmltree`), Organizations resolver, RE2 + RGTA `FleetIndex` | Official AWS SigV4 test vectors passing; `wiremock` Org/OU/Account + RE2/fallback tests green |
| **MC-1c** (done) | First AWS vertical slice (EC2 + RDS read + dry-run mutation), `[aws]` profile config, `kctl aws` CLI, data-driven `ProviderBackend` switcher in `kctl-tui` | AWS Org-scope 2D discovery + dry-run diff in CLI & TUI; GCP `insta` snapshots byte-identical |
| **MC-2** (done) | `kctl-azure` crate (ARM transport, `az` CLI / SP auth, 1-call MG descendants resolver, Azure Resource Graph `FleetIndex`, `202 + Azure-AsyncOperation` poller, Container Apps & Flexible Server Postgres views) + `kctl azure` CLI | Zero new match arms in `kctl-tui` table/tree/modals; workspace coverage >= 80% |
| **MC-3** (done) | `kctl-hwc` crate (`SDK-HMAC-SHA256` AK/SK + IAM token auth, `Domain -> EPS` + `region -> project_id` resolver, Config RMS `FleetIndex`, Job poller, ECS & RDS views) + `kctl hwc` CLI | Same bar across all 4 clouds |

---

### MC-1a — Shared Engines in `kctl-cloud`

Landed behind an optional `transport` feature (or direct workspace deps on `reqwest`, `rustls`, `webpki-root-certs`, `tokio`, `futures`, `sha2`, `jiff`) so pure contract consumers stay fast while all provider crates share one engine:

1. **`crates/kctl-cloud/src/http_pool.rs`**:
   - `ensure_crypto_provider()`: process-wide idempotent `rustls::crypto::ring::default_provider().install_default()` (replaces duplicated init in `kctl-gcp`).
   - `build_http_client(opts: HttpPoolOptions) -> Result<reqwest::Client, CloudError>`: bundled Mozilla roots (`webpki-root-certs`), optional async-loaded `KCTL_CA_BUNDLE` / `SSL_CERT_FILE` via `tokio::fs`, `hickory-dns`, HTTP/2 pool defaults (`connect_timeout = 10s`, `read_timeout = 45s`, `max_connections = 40`).
2. **`crates/kctl-cloud/src/retry.rs`**:
   - `RetrySchedule`: standard backoff (`1s, 2s, 4s, 8s`) + per-minute quota backoff (`15s, 25s, 35s, 45s`) + deterministic/jittered delay calculation.
   - `parse_retry_after(header: Option<&str>) -> Option<Duration>`: parses integer-seconds and HTTP-date `Retry-After` headers (Azure ARM, AWS 429, HWC).
   - `retry_async(...)`: generic retry driver over `CloudError::is_retryable()`, `is_minute_quota()`, and single-flight 401/expired-credential replay.
3. **`crates/kctl-cloud/src/cred_cache.rs`**:
   - `CredentialCache<K, V>`: async single-flight (`tokio::sync::Mutex` stampede guard per key) + in-memory TTL + optional `0600` disk cache under `kctl_core::paths::tokens_dir()` (SHA-256 keyed).
   - Powers AWS `(account_id, role_name) -> StsCredentials`, Azure `(tenant, resource) -> AccessToken`, HWC `(domain, project_id) -> IamToken`.
4. **`crates/kctl-cloud/src/discover_2d.rs`**:
   - `two_stage_discover_2d(...)`: runs `FleetIndex::search` across `scope.fleet_roots`; if available & complete, collapses hits via `FleetSearchBatch::matched_targets(&scope, regional)` into concrete `(account, region)` `ScanTarget`s; if denied/disabled/incomplete, records a `CloudScopeWarning` and falls back to `scope.scan_targets(&regions)`.
   - Bounded concurrency (`Semaphore`, default 16), emitting `DiscoveryProgress` over `tokio::sync::mpsc`.

---

### MC-1b — `kctl-aws` Transport, Scope & Fleet Index

New workspace crate `crates/kctl-aws` (`#![forbid(unsafe_code)]`, `#![deny(clippy::print_stdout, clippy::print_stderr)]`). New workspace deps (verified MIT/Apache-2.0 for `cargo deny`): `hmac` (RustCrypto, matches existing `sha2`) and `roxmltree` (pure-Rust XML parser, zero unsafe).

```
crates/kctl-aws/src/
├── lib.rs          # AwsBackend (impl ProviderBackend) + public exports
├── sigv4.rs        # AWS SigV4 canonical request + signing key + Authorization header
├── auth.rs         # Credential chain (env, ~/.aws, export-credentials) + STS AssumeRole
├── client.rs       # AwsClient: awsJson1_1, restJson1, awsQuery/ec2Query (XML) helpers + AuditLog
├── error.rs        # AWS JSON (__type) + XML (<Error><Code>) -> CloudError parser
├── scope.rs        # Organizations recursive Org -> OU -> Account resolver
├── index.rs        # Resource Explorer 2 FleetIndex + RGTA GetResources fallback
├── waiter.rs       # Generic AWS client-side waiter emitting CloudOperationEvent
└── services/       # (MC-1c+) ec2.rs, rds.rs, s3.rs
```

Key technical details:
- **SigV4 (`sigv4.rs`)**: ~150 LoC using `sha2` + `hmac`; unit-tested directly against the official AWS SigV4 test suite vectors (GET, POST, query sorting, URI double-encoding, session token `X-Amz-Security-Token`, unsigned payload).
- **Auth (`auth.rs`)**:
  1. Env vars (`AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, optional `AWS_SESSION_TOKEN`).
  2. Static/shared credentials (`~/.aws/credentials` & `~/.aws/config`, async `tokio::fs`).
  3. Process/SSO bootstrap: `aws configure export-credentials --profile <name> --format process` via `tokio::process` (with 15s timeout, mirroring `gcloud`).
  4. Member-account elevation: STS `AssumeRole` (`POST https://sts.amazonaws.com/` form-encoded -> XML parsed with `roxmltree`), cached in `CredentialCache<(String, String), AwsCredentials>` with early refresh 5 min before `Expiration`.
- **Organizations Scope Resolver (`scope.rs`)**:
  - `ListRoots` / `ListOrganizationalUnitsForParent` / `ListAccountsForParent` (`X-Amz-Target: AmazonOrganizationsV20161128.*`) with bounded concurrency.
  - Builds `CloudScopeTree` with `CloudNodeKind::{Management, Group, Unit}`; non-fatal `CloudScopeWarning` on any denied OU; `ACTIVE`-only account filtering.
- **Fleet Index (`index.rs`)**:
  - Primary: Resource Explorer 2 `POST https://resource-explorer-2.<aggregator_region>.amazonaws.com/Search` (`restJson1`, standard regional SigV4). Paginates via `NextToken`; maps `Count.Complete` -> `FleetSearchBatch::complete`.
  - Fallback: when RE2 returns `ResourceNotFoundException` / `AccessDeniedException`, returns warning + `complete: false` so `discover_2d` falls back cleanly to RGTA or bounded 2D `(account, region)` hydration.

---

### MC-1c — First AWS Services + CLI & TUI Wiring

1. **Profile config (`crates/kctl-core/src/config.rs`)**: add optional `aws`, `azure`, `hwc` tables to `ProfileConfig` with safe defaults (`#[serde(default)]`).
2. **AWS services (`crates/kctl-aws/src/services/`)**:
   - **EC2 (`ec2.rs`)**: `DescribeInstances` (`ec2Query` XML), `TabularRow` columns (`sel`, `account`, `region`, `id`, `name`, `type`, `state`, `az`, `ip`, `tags`), dry-run + `--apply` mutations (`start`, `stop`, `reboot`) with waiter polling.
   - **RDS (`rds.rs`)**: `DescribeDBInstances` (`awsQuery` XML), maintenance-window & engine-version view (direct operational counterpart to GCP Cloud SQL `ma`), dry-run + `--apply` `ModifyDBInstance` maintenance-window update.
   - **S3 (`s3.rs`)**: `restXml` + SigV4 multi-account bucket discovery (`ListBuckets` + regional posture hydration via `GetBucketLocation`, `GetPublicAccessBlock`, `GetBucketVersioning`, `GetBucketEncryption`, `GetBucketTagging`), paginated `ListObjectsV2`, bounded `<= 64 KiB` Range preview, streaming upload/download (including multipart upload), and dry-run hardening (`PutPublicAccessBlock`, `PutBucketVersioning`, `PutBucketEncryption`) / `DeleteObject` aligned with `kctl-cloud::storage`.
3. **CLI (`crates/kctl-cli`)**:
   - Add `kctl aws` subcommand behind Cargo feature `aws` (enabled by default in `kctl-cli`): `kctl aws resources`, `kctl aws ec2`, `kctl aws rds`, `kctl aws s3`.
   - Scope flags: `--org <id>`, `--ou <id>`, `-a/--account <id>`, `--accounts-file <path>`, `--region <r>` (repeatable), `--all-regions`, `--mode <m>`, `--json`, `--apply` / `--yes` (dry-run by default).
4. **TUI (`crates/kctl-tui`)**:
   - Register `BTreeMap<CloudProvider, Arc<dyn ProviderBackend>>` alongside the existing GCP engine (strangler pattern: existing GCP views/snapshots remain byte-identical during transition).
   - Add `:cloud <gcp|aws|azure|hwc>` command + cloud badge in header + scope-picker URI routing (`ScopeUri`).
   - Generic table/sort/filter/inspector renderer consumes `&dyn TabularRow` and `ViewSpec::columns` directly—proving zero new match arms when Azure and HWC arrive.

---

### MC-2 — `kctl-azure` Vertical Crate

```
crates/kctl-azure/src/
├── lib.rs          # AzureBackend (impl ProviderBackend)
├── auth.rs         # AZURE_ACCESS_TOKEN -> CredentialCache -> `az account get-access-token` / SP client_credentials
├── client.rs       # AzureClient: ARM JSON REST, api-version injection, nextLink pagination, header preservation + AuditLog
├── error.rs        # ARM {"error":{"code","message"}} -> CloudError
├── scope.rs        # 1-call Management Group /descendants + /subscriptions resolver
├── index.rs        # Azure Resource Graph POST /providers/Microsoft.ResourceGraph/resources (KQL, allowPartialScopes)
├── lro.rs          # 202 Accepted + Azure-AsyncOperation / Location + Retry-After poller -> CloudOperationEvent
└── services/       # containerapps.rs, postgres.rs (Flexible Server maintenance/scaling)
```

CLI: `kctl azure resources|apps|postgres` with `--mg <id>`, `-s/--sub <id>`, `--rg <name>`, `--json`, dry-run/`--apply`. TUI requires **zero** renderer/modal code changes.

---

### MC-3 — `kctl-hwc` Vertical Crate

```
crates/kctl-hwc/src/
├── lib.rs          # HwcBackend (impl ProviderBackend)
├── signer.rs       # SDK-HMAC-SHA256 canonical request signer (AK/SK mode)
├── auth.rs         # AK/SK primary + IAM POST /v3/auth/tokens (X-Subject-Token, 24h CredentialCache)
├── client.rs       # HwcClient: regional endpoint resolution + region -> iam_project_id cache + AuditLog
├── error.rs        # HWC {"error_code","error_msg"} -> CloudError
├── scope.rs        # Domain -> Enterprise Projects (EPS) + GET /v3/auth/projects region map
├── index.rs        # Config RMS GET /v1/resource-manager/domains/{domain_id}/all-resources (marker pagination)
├── job.rs          # Per-service GET /v1/{project_id}/jobs/{job_id} poller -> CloudOperationEvent
└── services/       # ecs.rs, rds.rs
```

CLI: `kctl hwc resources|ecs|rds` with `--domain <id>`, `--ep <id>`, `--region <r>`, `--json`, dry-run/`--apply`. TUI requires **zero** renderer/modal code changes.

---

## 6. Cross-Cutting Verification & Quality Gates

Every MC-1..MC-3 PR must pass `scripts/quality-gate.sh`:
- `cargo fmt --all -- --check`
- `cargo clippy --workspace --all-targets -- -D warnings` (with `#![forbid(unsafe_code)]` and `#![deny(clippy::print_stdout, clippy::print_stderr)]` on every cloud crate)
- `cargo test --workspace` + `cargo insta test --workspace --check --unreferenced=reject` (GCP snapshots byte-identical)
- `cargo llvm-cov --workspace --fail-under-lines 80`
- `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps`
- `cargo deny check` (advisories, licenses, bans, sources)
- Zero-org-branding check + MSRV `1.88` check
- `mutants.yml`: add each new pure/core crate (`kctl-aws`, `kctl-azure`, `kctl-hwc`) selectively or keep pure logic modules covered.

## 7. Open Verification Items (Checked During MC-1..MC-3)

1. **AWS RE2 unindexed fallback UX**: when no aggregator index exists in `[aws].aggregator_region`, emit a single `CloudScopeWarning` and fall back to bounded 2D `(account, region)` hydration across `[aws].default_regions`.
2. **AWS SSO bootstrap**: prefer `aws configure export-credentials --profile <name> --format process` via `tokio::process` (mirrors `gcloud` / `az` subprocess pattern) before hand-rolling SSO OIDC device refresh.
3. **HWC RMS endpoint topology**: verify global `rms.myhuaweicloud.com` vs regional `rms.<region>.myhuaweicloud.com` routing across International (`ap-southeast-*`) vs Mainland partitions.
4. **Azure MSAL encryption on macOS/Windows**: macOS Keychain / Windows DPAPI encrypt local MSAL caches; use `az account get-access-token` subprocess + `CredentialCache` as the primary interactive path and OAuth2 client-credentials for Service Principals.
