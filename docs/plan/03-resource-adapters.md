# 03 — Phase 1 GCP Resource Adapters (Exploration & Updates)

## 1. Unified `ResourceAdapter` Trait (`kctl-resources`)

> **Implementation note (M2):** the three maintenance adapters ship as one unified `MaintenanceAdapter { service: ServiceKind, endpoints: Option<MaEndpoints> }` (constructors `::sql()` / `::redis()` / `::alloydb()`) sharing the discovery/plan/apply engine in `kctl_resources::maintenance` — DRY across SQL/Redis/AlloyDB. `CaiAdapter` (M1) is the read-only universal explorer. `CloudRunAdapter` (M3, `kctl_resources::cloudrun`) follows the same trait with etag-safe fetch-modify-patch + v2 LRO and a Python-parity NAT audit engine. All adapters share `adapter::two_stage_discover<T>` (CAI pre-filter + bounded `DISCOVERY_CONCURRENCY` fan-out + fallback), each keeping its own client-side filtering. The TUI state machine is split across `kctl_tui::app::{types,parse,mod}` (mod.rs re-exports preserve public paths).

Every resource family implements a shared async adapter contract so both the `k9s`-style TUI and scriptable CLI subcommands get multi-scope discovery, deep inspection, dry-run diffing, and concurrent LRO updates without duplicated glue.

```rust
pub trait ResourceAdapter: Send + Sync {
    type Item: ResourceSummary + Serialize + Send + Sync;
    type Filter: Default + Send + Sync;
    type Mutation: Send + Sync;

    fn kind(&self) -> ResourceKind;           // CaiAsset | CloudRun | CloudSql | Redis | AlloyDb
    fn aliases(&self) -> &[&str];             // e.g. &["sql", "cloudsql"] for :sql palette
    fn cai_asset_types(&self) -> &[&str];     // CAI fast-path pre-discovery types

    async fn discover(
        &self,
        client: &GcpClient,
        scope: &ScopeTree,
        filter: &Self::Filter,
        events: Option<&mpsc::Sender<DiscoveryEvent>>,
    ) -> Result<DiscoveryBatch<Self::Item>>;

    async fn inspect_raw(
        &self,
        client: &GcpClient,
        item: &Self::Item,
    ) -> Result<serde_json::Value>;

    fn plan_mutation(
        &self,
        targets: &[Self::Item],
        mutation: &Self::Mutation,
    ) -> Result<Vec<PlannedChange>>;

    async fn apply_mutation(
        &self,
        client: &GcpClient,
        targets: &[Self::Item],
        mutation: &Self::Mutation,
        opts: ApplyOptions, // concurrency, wait, poll_interval, timeout
        ops_tx: mpsc::Sender<OperationEvent>,
    ) -> Result<BatchMutationReport>;
}
```

### Two-Stage Multi-Scope Discovery Optimization
When a user scopes to an **Organization** or large **Folder** (e.g., 200+ projects):
1. **Stage 1 (CAI Pre-Filter):** Query `cloudasset.googleapis.com/v1/{cai_root}:searchAllResources` with `assetTypes = self.cai_asset_types()` (`quota = true`, `pageSize = 500`). Extract the subset of `project_id`s (and locations) that actually contain matching resources.
2. **Stage 2 (Live Service API Hydration):** Fan out live service API `LIST` calls (`sqladmin`, `redis`, `alloydb`, `run`) **only** to those matching projects (bounded by `Semaphore(concurrency)`), retrieving real-time fields CAI lags on or omits (such as `availableMaintenanceVersions`, `scheduledMaintenance`, active revision traffic splits, or in-flight state).
3. **Automatic Fallback:** If CAI returns `403` / disabled on a scope, fall back to walking `scope.projects` directly, treating per-project `is_api_disabled()` (`403`/`404`) as a silent empty result and genuine `403` permission denials as non-fatal `DiscoveryWarning`s.

---

## 2. Domain 1: Universal CAI Resource Explorer (`:cai` / `kctl gcp resources`)

Explore **any** GCP resource across `organizations/{id}`, `folders/{id}`, or `projects/{id}`.

- **Primary Endpoint:** `GET https://cloudasset.googleapis.com/v1/{scope}:searchAllResources`
  - Query params: `assetTypes` (optional multi-value), `query` (CAI query syntax: labels, state, location, displayName, network), `readMask=*`, `pageSize=500`, `orderBy=assetType,project,displayName`.
  - Always sends `x-goog-user-project` (`quota = true`).
- **Key Columns:** `Project` (with folder ancestry tooltip/column), `AssetType` (shortened, e.g. `compute/Instance`, `storage/Bucket`, `run/Service`), `Location`, `Name`, `State`, `Labels`.
- **Capabilities:**
  - Instant cross-org search by free-text query, asset type, location, project mode (`alpha`/`beta`/`pro`), or label key/value.
  - Full `versionedResources[0].resource` JSON inspector + IAM policy fetch (`searchAllIamPolicies` / resource `getIamPolicy`) on demand.
  - Pivot directly from any Cloud Run, Cloud SQL, Redis, or AlloyDB row into its dedicated operational adapter view (`Enter`) to run domain mutations.

---

## 3. Domain 2: Cloud Run (`:run` / `kctl gcp run`)

Manage **Cloud Run Services & Jobs** across org, folders, and projects, plus fleet-wide NAT port capacity planning.

- **CAI Asset Types:** `run.googleapis.com/Service`, `run.googleapis.com/Job`
- **Live REST Endpoints (`https://run.googleapis.com/v2`):**
  - List Services across all regions of a project: `GET /v2/projects/{project}/locations/-/services` (or per discovered region `{loc}` when `-` wildcard is restricted)
  - List Jobs: `GET /v2/projects/{project}/locations/-/jobs`
  - Get Service detail: `GET /v2/projects/{project}/locations/{location}/services/{service}`
  - Update Service: `PATCH /v2/projects/{project}/locations/{location}/services/{service}?updateMask={mask}` -> returns Cloud Run v2 `google.longrunning.Operation`
- **Normalized Summary Fields:**
  - `project`, `folder_path`, `location`, `kind` (`Service` | `Job`), `name`, `uri`
  - `min_instances` (`template.scaling.minInstanceCount`, default `0`; Jobs baseline `1` for NAT audit)
  - `max_instances` (`template.scaling.maxInstanceCount`)
  - `cpu` / `memory` / `concurrency` (`template.maxInstanceRequestConcurrency`)
  - `ingress` (`INGRESS_TRAFFIC_ALL`, `INGRESS_TRAFFIC_INTERNAL_ONLY`, `INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER`)
  - `vpc_egress` (`PRIVATE_RANGES_ONLY`, `ALL_TRAFFIC`, connector / Direct VPC subnet)
  - `latest_ready_revision`, `reconciling` / `terminal_condition`, `labels`
- **Supported Multi-Scope Actions:**
  1. **Bulk Scale (`scale`):** Patch `template.scaling.minInstanceCount` and/or `template.scaling.maxInstanceCount` (`updateMask=template.scaling.minInstanceCount,template.scaling.maxInstanceCount`) across selected services (e.g., scale down non-prod folder `min-instances` to `0`, or raise prod floor before traffic events).
  2. **Network / Ingress / Labels Update (`set-ingress`, `set-egress`, `set-labels`):** Safe field-masked `PATCH` preserving existing revision template fields (`etag` concurrency-safe fetch-modify-patch).
  3. **NAT Port Capacity Audit (`nat-audit`):** Sums `min_instances` (+ Job baseline `1`) across folders/org (with optional `--env-mode pro` filter from profile `project_mode_map`), computing port demand at `64` (as-is) and `256` (to-be) ports/instance against `64,512` usable ports per NAT IP.

---

## 4. Domain 3: Cloud SQL (`:sql` / `kctl gcp sql`)

Fleet-wide **Cloud SQL** posture inspection and maintenance lifecycle across org, folders, and projects.

- **CAI Asset Type:** `sqladmin.googleapis.com/Instance`
- **Live REST Endpoints (`https://sqladmin.googleapis.com/v1`):**
  - List Instances: `GET /v1/projects/{project}/instances`
  - Patch Instance: `PATCH /v1/projects/{project}/instances/{instance}`
  - Reschedule Maintenance: `POST /v1/projects/{project}/instances/{instance}/rescheduleMaintenance`
  - Poll Operation: `GET /v1/projects/{project}/operations/{operation}` (`status == "DONE"`)
- **Normalized Summary Fields:**
  - `project`, `folder_path`, `location` (`region`), `name`, `database_version` (e.g. `POSTGRES_16`, `MYSQL_8_0`), `state` (`RUNNABLE`, etc.)
  - `tier`, `availability_type` (`REGIONAL` HA vs `ZONAL`), `storage_gb`, `private_ip` / `public_ip`
  - `window_day` (`1=MONDAY .. 7=SUNDAY`), `window_hour` (`0..23` UTC), `update_track` (`canary` | `stable` | `week5`)
  - `current_version` (`maintenanceVersion`), `available_versions` (`availableMaintenanceVersions`), `latest_version`, `scheduled_start` (`scheduledMaintenance.startTime`)
  - `ma_status`: `UPDATE_AVAILABLE` | `SCHEDULED` | `NO_WINDOW` | `UP_TO_DATE`
- **Supported Multi-Scope Actions:**
  1. **`set-window`:** `PATCH` `{"settings": {"maintenanceWindow": {"day": 1..7, "hour": 0..23, "updateTrack": ...}}}` (skips instances already matching target window/track -> `UNCHANGED`).
  2. **`apply` (In-Place Maintenance Upgrade):** `PATCH` `{"maintenanceVersion": latest_version}` on instances with `available_versions`, tracking per-instance wall time and fleet `min / avg / max` duration.
  3. **`reschedule`:** `POST .../rescheduleMaintenance` with `{"reschedule": {"rescheduleType": "IMMEDIATE" | "NEXT_AVAILABLE_WINDOW" | "SPECIFIC_TIME", "scheduleTime"?: rfc3339}}` on instances with `scheduled_start`.
  4. **`set-labels`:** `PATCH` `settings.userLabels` with `settingsVersion` optimistic concurrency.

---

## 5. Domain 4: Memorystore Redis (`:redis` / `kctl gcp redis`)

Fleet-wide **Memorystore for Redis** inspection and maintenance management across org, folders, and projects.

- **CAI Asset Type:** `redis.googleapis.com/Instance`
- **Live REST Endpoints (`https://redis.googleapis.com/v1`):**
  - List Instances across all regions: `GET /v1/projects/{project}/locations/-/instances` (or regional fallback `--region`)
  - Patch Instance: `PATCH /v1/projects/{project}/locations/{location}/instances/{instance}?updateMask={mask}`
  - Reschedule Maintenance: `POST /v1/projects/{project}/locations/{location}/instances/{instance}:rescheduleMaintenance`
  - Poll AIP-151 LRO: `GET /v1/{operation_name}` (`done == true`)
- **Normalized Summary Fields:**
  - `project`, `folder_path`, `location`, `name`, `redis_version`, `tier` (`BASIC` | `STANDARD_HA`), `memory_size_gb`, `replica_count`, `state`
  - `auth_enabled`, `transit_encryption_mode`
  - `window_day` (`MONDAY`..`SUNDAY` from `maintenancePolicy.weeklyMaintenanceWindow[0].day`), `window_hour` (`startTime.hours`)
  - `current_version` (`maintenanceVersion`), `available_versions` (`availableMaintenanceVersions`), `latest_version`, `scheduled_start` (`maintenanceSchedule.startTime`)
  - `ma_status`: `UPDATE_AVAILABLE` | `SCHEDULED` | `NO_WINDOW` | `UP_TO_DATE`
- **Supported Multi-Scope Actions:**
  1. **`set-window`:** `PATCH ?updateMask=maintenancePolicy` setting `weeklyMaintenanceWindow[0] = { day, startTime: { hours, minutes: 0, seconds: 0, nanos: 0 } }`.
  2. **`apply`:** `PATCH ?updateMask=maintenanceVersion` with `{"maintenanceVersion": latest_version}` + AIP-151 LRO tracking.
  3. **`reschedule`:** `POST ...:rescheduleMaintenance` with `{"rescheduleType": "IMMEDIATE" | "NEXT_AVAILABLE_WINDOW" | "SPECIFIC_TIME", "scheduleTime"?: rfc3339}`.
  4. **`set-labels` / `scale-memory`:** Field-masked `PATCH ?updateMask=labels` or `memorySizeGb` (with HA capacity guardrails in diff preview).

---

## 6. Domain 5: AlloyDB (`:alloydb` / `kctl gcp alloydb`)

Shares the exact maintenance engine, TUI table views, and AIP-151 LRO poller with Cloud SQL and Redis:

- **CAI Asset Types:** `alloydb.googleapis.com/Cluster`, `alloydb.googleapis.com/Instance`
- **Live REST Endpoints (`https://alloydb.googleapis.com/v1`):**
  - `GET /v1/projects/{project}/locations/-/clusters` + `/v1/projects/{project}/locations/-/instances` (correlating `maintenanceVersionName` per cluster)
  - **`set-window`:** `PATCH .../clusters/{cluster}?updateMask=maintenanceUpdatePolicy` (`maintenanceWindows`)
  - **`deny-period`:** `PATCH .../clusters/{cluster}?updateMask=maintenanceUpdatePolicy.denyMaintenancePeriods` (set `startDate`/`endDate`/`time` or `--clear`)
  - **`apply`:** `PATCH .../clusters/{cluster}?updateMask=maintenanceVersionSelectionPolicy` (`MAINTENANCE_VERSION_SELECTION_POLICY_LATEST`), followed by post-LRO instance version re-read to verify upgraded `maintenanceVersionName`.

## 7. Domain 6: IAM Governance, Access Audit & Safe Mutations (`:iam` / `kctl gcp iam`)

Multi-scope IAM exploration, principal access analysis, custom-role management, and policy/role mutation planning across `Organization | Folder | Project` scopes:

- **Discovery (`IamAdapter::discover_bindings`):**
  - **CAI fast path** for org/folder scopes via `searchAllIamPolicies` (server-side `policy:` / `permission:` query pushdown, streaming pages, cross-scope dedup, non-fatal 403/404 denied-root warnings).
  - **CRM v3 fallback** (`projects.getIamPolicy` / `folders.getIamPolicy` / `organizations.getIamPolicy`) for explicit projects, `--accessible` scopes, and CAI-denied or partial roots; one denied scope never aborts sibling discovery.
  - Filters: `principal`, `role`, `permission`, `only_primitive`, `only_public`, `only_conditional`, `only_deleted`, `exclude_google_managed`. Flattened `IamBindingRecord` rows retain scope, resource name, ancestry (org/folders/project), condition, origin (direct vs inherited), principal kind, and risk flags.
  - Endpoint overrides for tests/emulators: `KCTL_CAI_ENDPOINT`, `KCTL_CRM_V3_ENDPOINT`, `KCTL_IAM_ENDPOINT`.
- **Principal Access Graph (`build_principal_dossier` / `build_principal_summaries`):**
  - Aggregates direct and inherited bindings per principal across the resolved scope hierarchy (org -> folder -> project tree), grouped by `PrincipalKind` (`user`, `serviceAccount`, `group`, `allUsers`, `allAuthenticatedUsers`, deleted identities).
  - Optional permission expansion (roles -> included permissions) and service-account key inventory (`user_managed_keys`, oldest key ages, stale-key flags at >90 days); returns a typed `PrincipalAccessDossier` with deterministic `Finding`s.
- **Custom Roles:** `list_roles` over `predefined`, `organizations/<id>`, and `projects/<id>` parents (optional predefined/deleted inclusion), role detail, and deterministic `compute_role_diff` (added/removed/common permissions) for version-to-version or role-to-role comparison.
- **Target Expansion Modes:** `TargetExpansionMode::Direct` operates on explicit org/folder/project targets; `TargetExpansionMode::ExpandProjects` recursively resolves org/folders to leaf projects via `ScopeResolver`. `resolve_iam_targets` dedups and stably sorts targets and emits typed `DiscoveryEvent` warnings for inaccessible branches.
- **Mutation Planning & Apply:**
  - Policy mutations (`IamPolicyMutation`): `Grant` (members, roles, optional `IamCondition` / time-bound expiry via `temporary_for_hours` / `temporary_until`), `Revoke` (condition-title targeting or all conditions), and `SyncRoles` (desired role set for one member).
  - Role mutations (`IamRoleMutation`): `CreateRole`, `UpdateRolePermissions` (add/remove/set permissions plus metadata), `DeleteRole`, and `UndeleteRole`.
  - `plan_policy_mutations` / `plan_role_mutations` compute typed before/after `PlannedChange` diffs, warnings, and skipped/unchanged dispositions without writing. Apply is explicit (`apply_policy_mutations` / `apply_role_mutations`), uses etag-safe CRM read-modify-write with conflict re-fetch/retry, bounded concurrency, and non-fatal per-target warnings.
- **Risk Rules (`explain_iam_bindings` / `explain_principal_dossier`):**
  - `IAM_PUBLIC_ACCESS` (Critical): `allUsers` / `allAuthenticatedUsers` bindings.
  - `IAM_PRIMITIVE_ROLE` (High): primitive `roles/owner` / `roles/editor` on production-like or broad scopes.
  - `IAM_ORG_WIDE_ADMIN` (High): admin roles granted at organization scope.
  - `IAM_DELETED_PRINCIPAL` (Medium): bindings referencing deleted/orphaned identities.
  - `IAM_BROAD_ADMIN_GRANT` (Medium): unconditional admin grants outside org scope.
  - `IAM_STALE_SA_KEY` (Medium): user-managed service-account keys older than 90 days.
  - `IAM_EXPIRED_CONDITION` (Info): expired or near-expiry (<=7 days) conditional grants.

## 8. Domain 7: Secret Manager Governance, Hygiene Audit & Safe Mutations (`:secrets` / `kctl gcp secrets`)

Multi-scope Secret Manager inventory, deterministic hygiene auditing, and typed dry-run mutation planning across `Organization | Folder | Project` scopes:

- **Metadata-Only Default (`SecretAdapter::discover` / `discover_at`):**
  - Resolves all projects from `ScopeTree` and fans out Secret Manager v1 `list_secrets` (and optional `list_versions`) under a bounded concurrency semaphore.
  - **Hard security invariant:** Discovery, listing, hygiene auditing, and mutation planning are strictly metadata-only and **NEVER** call `:access` (`access_secret_version`).
  - Non-fatal resilience: HTTP `403`/`404` or disabled Secret Manager API on individual projects is recorded as a non-fatal warning so sibling projects still complete.
  - Filters: `name_contains`, `project`, `labels`, `cmek`, `only_with_findings`, plus configurable `SecretAuditConfig`. Endpoint override for tests/emulators: `KCTL_SECRETMANAGER_ENDPOINT`.
- **Deterministic Hygiene Rules (`audit_secret_hygiene` / `explain_secret`):**
  - `SECRET_EXPIRED` (High): `expireTime` is in the past.
  - `SECRET_NO_ENABLED_VERSIONS` (High): secret has zero `ENABLED` versions.
  - `SECRET_VERSION_SPRAWL` (Medium): `ENABLED` version count exceeds `max_enabled_versions` (default `3`).
  - `SECRET_EXPIRING_SOON` (Medium): `expireTime` falls within `expiry_warn_days` (default `30`).
  - `SECRET_MISSING_ROTATION` (Low): neither `rotationPeriod` nor `expireTime` is configured.
  - `SECRET_GOOGLE_MANAGED_ENCRYPTION` (Info): secret uses Google-managed encryption rather than Cloud KMS CMEK.
- **Typed Dry-Run `SecretMutationPlan` & Zero Payload Logging:**
  - Supports `DisableVersion`, `EnableVersion`, `DestroyVersion`, `AddVersion`, and `UpdatePolicy` (`expireTime`, `rotationPeriod`, and label add/update/remove patches).
  - `plan_secret_mutations` computes `WillChange` / `Unchanged` / `NotApplicable` `PlannedChange` diffs without writing; `apply_secret_mutations` defaults to `dry_run: true` (0 writes) and executes only when explicitly applied.
  - **Zero payload logging:** `SecretPayload` redacts its `Debug` output to `"[REDACTED]"`, `SecretMutation` intentionally omits `Serialize`, and `AddVersion` diffs represent new payloads solely by their SHA-256 fingerprint and byte length (`sha256:<hex> (<N> bytes)`) — raw secret bytes never enter logs, diffs, or JSON reports.

## 9. Domain 8: Multi-Scope Object Storage — GCS & AWS S3 (`:storage` / `kctl gcp storage` / `kctl aws s3`)

Unified multi-scope object storage exploration, deterministic security posture auditing, bounded object preview, streaming transfers, and dry-run hardening across both GCP Cloud Storage (GCS) and AWS S3:

- **Cloud-Neutral Storage Contracts (`kctl-cloud::storage`):**
  - Shared types: `StorageProvider` (`Gcs | S3`), `StorageBucket`, `StorageObject`, `ObjectPage` (paginated objects + delimiter `prefixes` + `next_page_token`), `BucketPosture`, `StorageAuditConfig`, `StorageFinding`, `StorageHardenPatch`, `ObjectPreview`, `ObjectTransferPlan`, and `StorageMutationPlan`.
  - **Deterministic Posture Rules (`audit_bucket_posture`):**
    - `STORAGE_PUBLIC_ACCESS_NOT_ENFORCED` (High): GCS `publicAccessPrevention != "enforced"` or S3 Public Access Block not fully enabled.
    - `STORAGE_UNIFORM_ACCESS_DISABLED` (Medium): GCS `uniformBucketLevelAccess` disabled (or legacy ACLs enabled).
    - `STORAGE_VERSIONING_DISABLED` (Low): object versioning disabled on the bucket.
    - `STORAGE_NO_CMEK` (Info): bucket uses provider-managed encryption instead of KMS/CMEK.
- **GCS Adapter (`kctl-gcp::storage` + `GcsStorageAdapter` in `kctl-resources::storage`):**
  - Multi-scope `discover_buckets` fans out GCS JSON API `GET /storage/v1/b?project=...` across `ScopeTree` projects under a bounded concurrency semaphore; HTTP `403`/`404` or disabled API on individual projects is surfaced as a non-fatal warning. Endpoint override for tests/emulators: `KCTL_STORAGE_ENDPOINT`.
  - Paginated object browsing (`list_objects_page`) with `prefix`, `delimiter` (default `/`), `page_token`, and `max_results`.
  - Bounded object preview (`preview_object`) via HTTP `Range` header capped at `<= 64 KiB` (`65,536` bytes), detecting binary content (`is_binary`) without buffering large objects into memory.
  - Streaming upload/download via `tokio::fs` + `reqwest` streams (resumable upload for large GCS objects), plus typed dry-run `StorageMutationPlan` for bucket hardening (`publicAccessPrevention`, `uniformBucketLevelAccess`, `versioning`, `defaultKmsKeyName`) and object deletion (dry-run default; `--apply` required for writes).
- **AWS S3 Adapter (`kctl-aws::services::s3`):**
  - Multi-account bucket discovery via `restXml` + SigV4 (`ListBuckets` + regional posture hydration: `GetBucketLocation`, `GetPublicAccessBlock`, `GetBucketVersioning`, `GetBucketEncryption`, `GetBucketTagging`) with non-fatal `403`/`404` warnings per account/bucket.
  - Paginated `ListObjectsV2` browsing, bounded `<= 64 KiB` Range preview, streaming upload/download (with multipart upload support), and typed dry-run hardening (`PutPublicAccessBlock`, `PutBucketVersioning`, `PutBucketEncryption`) and `DeleteObject`.
