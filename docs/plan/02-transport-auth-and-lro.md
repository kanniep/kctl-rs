# 02 — GCP Transport, Authentication & LRO Mutation Engine

## 1. `GcpClient` Specification (`kctl-gcp::client`)

All GCP reads and mutations flow through a single pooled HTTP/2 `GcpClient` built on `reqwest 0.13.5` (`rustls`). Zero shell wrappers, zero `curl` subprocesses.

### Behavioral Contract

| Concern | Specification |
|---|---|
| **TLS & HTTP/2** | `reqwest::Client::builder().tls_backend_rustls()` with multiplexed HTTP/2 keep-alive pooling (`pool_max_idle_per_host = 40`, override via `KCTL_HTTP_MAX_CONNECTIONS`). |
| **Quota Project** | Injects `x-goog-user-project: <quota_project>` when `RequestOpts::quota == true` (always enabled for CAI calls) or when configured via `--quota-project` / `config.toml` / active profile. |
| **Concurrency** | Global client request semaphore + per-operation concurrency bounds prevent multi-folder fan-out from starving sockets or tripping per-minute CRM/SQL rate limits. |
| **Retry & Backoff** | Retries `429`, `500`, `503`, `529` up to 4 attempts: honors `google.rpc.RetryInfo` (`retryDelay`) when present; uses `15s / 25s / 35s / 45s` on per-minute quota exhaustion (`RATE_LIMIT_EXCEEDED` / `Quota exceeded for quota metric`); otherwise `1s / 2s / 4s / 8s` ±25% jitter. Never retries `4xx` except `429`. |
| **401 Refresh** | On `401 Unauthorized`, invalidates in-memory + disk token cache via a single-flight `tokio::sync::Mutex` refresh and replays the request once. |
| **Pagination** | `list_all()` and streaming `iter_pages()` loop `nextPageToken` transparently; `list_aggregated()` handles Compute-style `items.{scope}.{key}` maps. |
| **Error Classification** | `GcpApiError { status, reason, message, details, quota_project }` provides helpers `is_api_disabled()`, `is_permission_denied()`, `is_not_found()`, and preserves canonical substrings (`does not have permission`, `not found`, `disabled`) for downstream evaluator compatibility. |
| **Debug Telemetry** | `KCTL_HTTP_DEBUG=1` emits method, URL, status, attempt, and latency spans to `tracing` (routed to the TUI log ring buffer when TUI is active). |

---

## 2. Authentication & Principal-Scoped Token Cache (`kctl-gcp::auth`)

`kctl-rs` must work out-of-the-box everywhere `gcloud` works (macOS laptops, Linux workstations, Google Cloud Shell, GCE/GKE workloads, CI runners) while honoring service account impersonation seamlessly.

### Credential Resolution Chain (`TokenProvider`)

1. **Explicit Environment Token (Fastest / CI override):**
   - `CLOUDSDK_AUTH_ACCESS_TOKEN` or `CLOUDSDK_AUTH_ACCESS_TOKEN_FILE`.
2. **Principal-Keyed Disk + Memory Token Cache (`~/.cache/kctl/tokens/<sha256>.json`, `0600`):**
   - Reads `~/.config/gcloud/active_config` and `configurations/config_<name>` directly in Rust (zero subprocesses on cache hit!).
   - Cache key hashes `{account}|imp={impersonate_service_account}|cred={credential_file_override}` from `CLOUDSDK_CORE_ACCOUNT`, `CLOUDSDK_AUTH_IMPERSONATE_SERVICE_ACCOUNT`, `CLOUDSDK_AUTH_CREDENTIAL_FILE_OVERRIDE`, and active `gcloud` INI sections.
   - In-memory TTL: 55 minutes; disk TTL: 50 minutes; bypassed when `KCTL_NO_TOKEN_CACHE=1` or on forced `401` refresh.
3. **`gcloud auth print-access-token` Async Bootstrap:**
   - Executed asynchronously (`15s` timeout) on cache miss; automatically handles interactive user credentials, Cloud Shell session auth, and multi-hop `impersonate_service_account`.
4. **Native ADC Fallback (Optional / Headless Containers without `gcloud`):**
   - `GOOGLE_APPLICATION_CREDENTIALS` / GCE Metadata Server (`http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token`) so the static binary also runs inside minimal containers without the Cloud SDK installed.

---

## 3. Safe Mutation Pipeline: `MutationPlan` -> Confirm -> Execute + LRO

Every write operation in `kctl-rs`—whether triggered from a CLI subcommand or an interactive TUI keystroke—passes through the exact same two-phase pipeline:

```text
Target Resources + Desired Spec
        │
        ▼
  1. plan_mutation()   ──► Pure computation (or read-only preflight): produces Vec<PlannedChange>
        │                  Each item classifies: WillChange { before, after } | Unchanged | Skipped { reason }
        │
        ├── CLI (default dry-run): Render table / --json of PlannedChange items & EXIT 0
        ├── CLI (--apply / --yes): Proceed directly to execute_plan()
        └── TUI: Open Diff Confirmation Modal showing exact before -> after per resource;
                 proceed only on explicit user confirm
        │
        ▼
  2. execute_plan()    ──► Bounded tokio::sync::Semaphore (default concurrency = 4 for mutations)
                           Submits PATCH/POST -> registers LRO handle -> emits live OperationEvent
```

### `PlannedChange` Schema (`kctl-resources::plan`)
```rust
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlannedChange {
    pub resource_id: ResourceId,        // service, project, location, name, full_name
    pub action: String,                 // e.g. "set_maintenance_window", "apply_maintenance", "scale_instances"
    pub disposition: ChangeDisposition, // WillChange | Unchanged | NotApplicable { reason }
    pub fields: Vec<FieldDiff>,         // [{ field: "window", before: "unset", after: "SUN 02:00 UTC (stable)" }]
}
```

---

## 4. Unified Long-Running Operation (LRO) Engine (`kctl-gcp::lro`)

GCP services use three distinct LRO conventions across our Phase 1 resource domains. `kctl-gcp` unifies them behind one `LroPoller` trait and a background `OperationManager` so the TUI can track dozens of concurrent multi-project upgrades without blocking UI navigation.

### Supported LRO Protocols

| Protocol | Services | Poll Endpoint | Terminal Condition & Error Field |
|---|---|---|---|
| **Cloud SQL Admin v1** | Cloud SQL | `GET https://sqladmin.googleapis.com/v1/projects/{project}/operations/{op_id}` | `status == "DONE"`; errors in `error.errors[].{code, message}` |
| **Google AIP-151 v1** | Memorystore Redis, AlloyDB | `GET https://{service}.googleapis.com/v1/{op_name}` | `done == true`; phase in `metadata.{statusDetail, verb}`; error in `error.{code, message}` |
| **Cloud Run Admin v2** | Cloud Run Services & Jobs | `GET https://run.googleapis.com/v2/{op_name}` | `done == true`; error in `error.{code, message}`; reconciled revision in `response.latestReadyRevision` |

### Lifecycle Events (`OperationEvent`)

All pollers emit `OperationEvent` messages over an `mpsc::Sender<OperationEvent>` with injectable clock/sleep for deterministic `wiremock` unit tests:

- `Queued { op_key, resource, target_summary }`
- `Started { op_key, lro_name, started_at }`
- `Polled { op_key, phase, elapsed_ms }`
- `Completed { op_key, outcome: Applied | Updated | Rescheduled | Submitted, elapsed_ms, post_state }`
- `Failed { op_key, lro_name, error, elapsed_ms }`

In **TUI mode**, `OperationManager` runs on background Tokio tasks: users can kick off 20 Cloud SQL or Redis maintenance upgrades across 8 folders, close the modal, keep browsing Cloud Run services, and press `o` at any time to inspect live LRO timers, phases, and aggregate `min / avg / max` completion durations.
