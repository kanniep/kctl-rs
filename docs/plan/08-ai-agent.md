# 08 — Multi-Scope AI Operations & Investigation Agent (`kctl-ai`)

`kctl-ai` provides an optional, read-only / dry-run-only operations and root-cause investigation agent accessible from both the interactive TUI (`:agent`) and scriptable CLI (`kctl gcp agent`), plus per-resource diagnostic narration (`X` -> `A` in TUI; `kctl gcp explain --ai` in CLI).

---

## 1. Non-Negotiable Safety & Architecture Invariants

1. **Zero Organization Branding**: System prompts, tool schemas, error messages, and fixtures contain zero organization names, domains, or project prefixes. Runtime context (`scope_label`, resolved `ScopeTree`, `project_mode_map`, active view, and focused resource) is injected dynamically from the user's local session.
2. **Safe by Default (Dry-Run Proposal Staging)**:
   - Read tools execute live against GCP REST APIs under `GcpClient`'s bounded concurrency semaphore.
   - Mutating tools (`plan_storage_harden`, `scale_service`, `plan_cloudrun_mutation`, `plan_maintenance_mutation`, `plan_iam_mutation`, `plan_role_permission_update`, `plan_secret_mutation`) **never dispatch REST writes**. Cloud Run and maintenance tools compute a typed `MutationPlan` (`before -> after` field diff per target) and stage a `StagedProposal`; IAM, Secret Manager, and Object Storage plan tools return dry-run plan JSON only (`dry_run: true`, `applied: false`, `staged: false`) and never stage or apply writes. All 7 mutating tools surface `ToolOutcome::blocked`.
   - In the TUI (`:agent`), staged proposals appear in a live banner; pressing `Ctrl-P` (or `/review`) hands the staged `MutationPlan` directly into `Modal::Diff`, enforcing standard confirmation rules (including typed `apply` confirmation for multi-project `pro` mutations and `--readonly` blocking).
   - In the CLI (`kctl gcp agent`), staged proposals are emitted in the dry-run summary (or `proposals[]` under `--json`).
3. **TUI / Domain Separation & Async Purity**:
   - `kctl-ai` has zero dependency on `ratatui`/`crossterm` and never writes to `stdout`/`stderr`.
   - Runs entirely on the single `current_thread` Tokio runtime: bundled `webpki-root-certs` + async `tokio::fs` `KCTL_CA_BUNDLE`/`SSL_CERT_FILE` loading, `hickory-dns`, HTTP/2 connection reuse, and streaming SSE framing without blocking threads.
4. **Secret Redaction & Context Hygiene**:
   - Outbound system context, tool outputs, and tool errors pass through `kctl_core::redact` before entering LLM message history.
   - `list_cloudrun` and `inspect_cloudrun` scrub raw revision container templates so environment variable values never enter model context.
   - `cap_tool_output` enforces a 24 KiB per-tool JSON ceiling (halving array items or emitting a UTF-8-safe preview with `truncated: true`) so large fleet discoveries never blow the context window.
5. **Hard No-Payload-Access Security Boundary (Secret Manager)**:
   - `kctl-ai` **NEVER** registers any tool that calls `access_secret_version` or returns secret payload bytes/strings (verified by a dedicated security unit test checking all registered tool names and the system prompt).
   - `plan_secret_mutation` strictly rejects `add_version` plaintext payloads and never calls `apply_secret_mutations` with `dry_run: false`; it returns the typed dry-run diff plus the exact `kctl gcp secrets ... --apply` CLI command for manual operator execution.
   - The system prompt explicitly states that secret payload values are intentionally inaccessible to the AI agent and directs operators to `kctl gcp secrets` or `:secrets` for local masked access.
6. **Hard No-Upload / No-Delete / No-Apply Security Boundary (Object Storage)**:
   - `kctl-ai` **NEVER** registers any tool that uploads objects, deletes objects, or applies bucket mutations (verified by a dedicated security unit test checking all registered tool names and the system prompt).
   - `preview_storage` fetches at most `64 KiB` (`65,536` bytes) via HTTP `Range`, omits raw bytes for binary content, and scrubs all text previews through `kctl_core::redact::redact_text` before returning to the model.
   - `plan_storage_harden` computes a typed dry-run `StorageMutationPlan` diff only (`dry_run: true`, `applied: false`, `staged: false`) and emits the exact `kctl gcp storage harden ... --apply` CLI command for manual operator review; uploads, downloads, deletions, and apply operations must be run explicitly via `kctl gcp storage` or `kctl aws s3`.

---

## 2. Multi-Provider Streaming Transport & Auth

Configured under `[defaults.ai]` in `~/.config/kctl/config.toml`:

```toml
[defaults.ai]
enabled = true
base_url = "https://api.openai.com/v1" # OpenAI, Gemini OpenAI endpoint, Vertex AI, Ollama, vLLM
model = "gpt-4o-mini"
auth = "api-key"                       # "api-key" | "gcp-adc" | "none"
api_key_env = "OPENAI_API_KEY"
vertex_project = "ops-project"         # optional; falls back to resolved quota_project
vertex_location = "global"
timeout_secs = 60
max_turns = 12
# reasoning_effort = "low"             # optional: minimal | low | medium | high
# backend = "openai"                   # openai (chat completions) | responses | anthropic; auto-detects claude-* / anthropic.com
max_output_tokens = 8192               # per-turn output cap (required by Anthropic; Responses max_output_tokens)
context_window = 131072                # assumed model window for masking/compaction (0 disables)
mask_keep_turns = 4                    # recent tool turns whose outputs are never masked
compaction = true                      # rolling observation masking + history compaction
```

All keys are settable via `kctl config set defaults.ai.<key> <value>` (`backend=auto` / `reasoning_effort=none` reset to defaults). CLI override: `kctl gcp agent --backend <openai|responses|anthropic>`.

- **Vertex AI Native ADC (`auth = "gcp-adc"`)**: Reuses `kctl_gcp::TokenProvider` (`gcloud` cache / Application Default Credentials) so GCP operators need zero external API keys.
- **SSE Delta Accumulator (`stream.rs`)**:
  - Incremental UTF-8 byte buffering across arbitrary TCP chunk boundaries (never corrupts multi-byte runes with `U+FFFD`).
  - Incremental tool-call assembly across OpenAI, Gemini, and Ollama quirks (synthesizing missing tool call IDs, distinguishing parallel tool calls when providers emit `index: 0` repeatedly, preserving Gemini 2.5+/3 `extra_content.google.thought_signature` across tool turns, and falling back to non-streaming JSON when a proxy ignores `stream: true`).
  - Transient retry with jittered backoff on `429`, `502`, `503`, `504`, and `529` before stream start.

---

## 3. Parallel Agent Loop & 31-Tool Multi-Scope Suite

- **Concurrent Tool Execution**: When the model emits multiple tool calls in a single turn (e.g. querying alerts, logs, error groups, and Cloud Run services simultaneously), `run_agent` executes them concurrently via `futures::future::join_all` while preserving deterministic result ordering.
- **Self-Repair & Loop Breaker**: Malformed JSON tool arguments return structured `ToolError` feedback to the model instead of aborting the run; repeated identical `(tool_name, canonical_args)` calls append a loop-breaker hint nudging synthesis.
- **Tools**:
  - *Scope & Inventory*: `resolve_scope`, `search_assets`
  - *Cloud Run*: `list_cloudrun`, `inspect_cloudrun`, `cloudrun_nat_audit`
  - *Stateful Maintenance*: `list_maintenance` (`sql | redis | alloydb`)
  - *Object Storage Governance, Browsing & Preview (read-only; `<= 64 KiB` redacted preview)*: `list_storage` (multi-scope Org/Folder/Project bucket discovery with posture & finding counts, or paginated object/prefix listing when `bucket` is supplied), `audit_storage` (multi-scope bucket posture audit returning deterministic `StorageFinding`s with severity counts and `min_severity` filter), `preview_storage` (bounded `<= 64 KiB` Range preview, binary-safe, `redact_text` scrubbed)
  - *Observability & Triage*: `list_alerts`, `query_logs`, `query_metrics`, `list_error_groups`, `list_traces`, `get_trace`, `investigate_service` (correlates alerts + error groups + traces + Pulse golden signals + deterministic `explain` findings)
  - *IAM Governance & Audits (read-only)*: `search_iam_policies` (multi-scope binding search with principal/role/permission and risk filters + summary counts), `analyze_iam_access` (principal access dossier: direct/inherited bindings, hierarchy, effective permissions, SA keys, deterministic risk findings), `list_service_accounts` (scope SA inventory with stale-key flags), `list_iam_roles` (predefined/org/project custom roles), `describe_iam_role` (role detail + optional `compare_to` permission diff)
  - *Dry-Run Proposal Staging*: `scale_service`, `plan_cloudrun_mutation`, `plan_maintenance_mutation`
  - *IAM Dry-Run Planning (never applies or stages)*: `plan_iam_mutation` (`grant` / `revoke` / `sync_roles`, optional time-bound condition / `expires_in_hours`, target expansion mode) and `plan_role_permission_update` (`create` / `update` / `delete` / `undelete` custom roles), both returning typed before/after plan JSON with `dry_run: true`, `applied: false`, `staged: false` and zero REST writes
  - *Secret Manager Governance & Hygiene Audits (metadata-only; NEVER accesses payloads)*: `list_secrets` (multi-scope Org/Folder/Project discovery with `scope`, `name_contains`, `label`, `include_versions`, `limit`, returning metadata + version counts + finding counts), `inspect_secret` (single secret metadata + versions + hygiene findings), `audit_secrets` (multi-scope hygiene audit returning prioritized `SecretHygieneFinding`s with configurable `max_enabled_versions`, `expiry_warn_days`, `min_severity`, `limit`)
  - *Secret Manager Dry-Run Planning (never applies, never stages, never accepts `add_version` payloads)*: `plan_secret_mutation` (`disable_version` / `enable_version` / `destroy_version` / `update_policy`), returning typed before/after `SecretMutationPlan` diff JSON (`dry_run: true`, `applied: false`, `staged: false`) plus the exact `kctl gcp secrets ... --apply` CLI command for manual operator review
  - *Object Storage Dry-Run Hardening (never applies, never stages, no upload/delete tools)*: `plan_storage_harden` (`enforce_public_access_prevention`, `enable_uniform_access`, `enable_versioning`, `kms_key_name`), returning typed before/after `StorageMutationPlan` diff JSON (`dry_run: true`, `applied: false`, `staged: false`) plus the exact `kctl gcp storage harden ... --apply` CLI command for manual operator review

---

## 4. Native Provider Backends

`kctl_ai::provider::Backend` selects the wire protocol per endpoint (config `backend`, auto-detection, or CLI `--backend`):

| Backend | Endpoint | Why |
|---|---|---|
| `openai` (default) | `{base}/chat/completions` | Widest compatibility: OpenAI, Gemini OpenAI endpoint, Vertex AI, Ollama, vLLM, LiteLLM. Keeps Gemini `extra_content.thought_signature` echo, Ollama `index=0` parallel-call separation, `content: null` tool-only assistant messages, and non-SSE JSON fallback. |
| `responses` | `{base}/responses` | Native OpenAI Responses API: `strict: true` constrained tool schemas (`schema::strictify` makes every object `additionalProperties: false` with all properties required and optional ones nullable), `prompt_cache_key` cache-affinity routing (stable hash of model + system prefix), `reasoning.effort`, `store: false` stateless mapping of kctl history to `input` items, and `usage.input_tokens_details.cached_tokens` accounting. OpenAI reports ~3% SWE-bench improvement over chat completions for reasoning models. |
| `anthropic` | `{base}/v1/messages` (`anthropic-version: 2023-06-01`, `x-api-key`) | Native Messages API: `cache_control: ephemeral` breakpoints on the static system + tools prefix and a rolling breakpoint on the second-to-last message (up to 90% input-cost reduction on multi-turn tool loops), `cache_read_input_tokens` / `cache_creation_input_tokens` accounting, extended `thinking` budgets from `reasoning_effort` (low 2048 / medium 8192 / high 16384), and signature-preserving thinking-block replay on assistant turns. Consecutive tool results are grouped into one `user` message of `tool_result` blocks. |

All backends share the pooled HTTP/2 client, async `KCTL_CA_BUNDLE`/`SSL_CERT_FILE` loading, Vertex ADC auth, jittered retry on `429/502/503/504/529` (+ `Retry-After`), and 401 ADC token refresh. Provider context-window rejections (400/413 with overflow markers) are classified as `AiError::ContextOverflow` so the agent loop can compact and retry.

---

## 5. Context Engineering (Two-Tier Window Management)

Industry research (JetBrains Research NeurIPS 2025 DL4C, arXiv:2508.21433; Anthropic context-engineering cookbook; HolmesGPT context-management) shows tool-heavy agents spend >80% of tokens on raw tool observations, and that **observation masking beats naive summarization** because it preserves the cached prefix and the model's decision trail:

1. **Rolling observation masking** (`agent::mask_tool_outputs`): when the tokenizer-free estimate (`estimate_tokens`: UTF-8 bytes/4 + framing overhead) crosses 70% of `context_window`, tool outputs older than the most recent `mask_keep_turns` tool-calling turns are replaced with compact stubs (`{"masked": true, "original_bytes": N, "note": ...}`). Assistant text, `tool_calls`, and reasoning state are preserved verbatim; masking is idempotent.
2. **History compaction** (`compact_history`): above 85% (or on `ContextOverflow`), history older than the newest user question is summarized by a no-tools LLM call into one `[Compacted prior conversation]` message; the turn is retried once. Summarizer usage is added to the run total.
3. **Per-tool caps** (tier 0, unchanged): `cap_tool_output` 24 KiB ceiling, row caps, log truncation + secret scrubbing.

`AgentProgress::ContextManaged { masked, compacted }` surfaces management events in the TUI transcript (`ctx` note) and CLI stderr. `Usage` tracks `cached_tokens` / `cache_write_tokens` end-to-end (TUI usage line shows `(N cached)`; CLI JSON includes them).

---

## 6. Prompt-Injection Defense (Spotlighting)

Following OWASP LLM01:2026 and Microsoft spotlighting/datamarking guidance, every tool result fed back to the model is wrapped between **per-session secret boundary nonces** (`agent::spotlight_nonce`, 128-bit OS-seeded via `RandomState`, no extra dependency):

```text
<<<UNTRUSTED_TOOL_DATA {nonce}>>>
{tool output}
<<<END_UNTRUSTED_TOOL_DATA {nonce}>>>
```

The system prompt carries a data-boundary addendum (rule 6) declaring marker content untrusted and non-authoritative; untrusted cloud data cannot forge the nonce. Audit trails (`ExecutedAction`) and UI progress keep raw outputs. This layers on top of the structural defense: the agent can only stage `MutationPlan` dry-run proposals, never dispatch writes or shell commands.

---

## 7. Telemetry (OpenTelemetry GenAI Semantic Conventions)

The loop emits `tracing` spans aligned with the OTel GenAI semconv: `invoke_agent` (agent name, conversation id = spotlight nonce, request model, provider, cumulative usage, error.type), per-turn `chat` (usage input/output/cache-read tokens), and per-call `execute_tool` (tool name, call id, `kctl.tool.blocked`). While the TUI raw mode is active these flow to the in-memory log drawer / `~/.cache/kctl/kctl.log` per the workspace logging invariant; CLI runs can export them via the standard tracing subscriber.

---

## 8. Trajectory Eval Harness

`crates/kctl-ai/tests/evals.rs` is a golden-trajectory regression harness (inspired by kubectl-ai k8s-bench and HolmesGPT's incident evals): each `EvalScenario` scripts a deterministic LLM trajectory (wiremock cassettes) against canned GCP-shaped evidence and asserts the investigation contract — root-cause keywords + concrete evidence citations in the final answer, dry-run proposal staging (plan tools must be `blocked`, never live), and a bounded turn budget. Seed scenarios: Cloud Run OOM 5xx spike (parallel metrics+logs gathering, memory proposal) and Cloud NAT port exhaustion. Extend by adding fixtures; backend protocol behavior is covered by `tests/backends.rs` (strict schemas, cache breakpoints, thinking replay, SSE assembly, overflow classification) and context engineering by `tests/context.rs`.

---

## 9. Industry Benchmarks & References

Compared against kubectl-ai (GoogleCloudPlatform), HolmesGPT (CNCF), Datadog Bits AI SRE, Gemini Cloud Assist Investigations, OpenAI Codex CLI (codex-rs), and Block Goose. kctl's differentiators: multi-scope Org/Folder/Project fan-out inside single tool calls, typed MutationPlan staging (no raw shell/kubectl strings), single current_thread Tokio footprint, and zero-org-branding. Adopted industry standards: Responses API strict schemas + cache routing, Anthropic cache_control + thinking replay, observation masking + compaction, spotlighting, OTel GenAI spans, trajectory evals. Deferred (P1): MCP server/client, think tool + runbooks, CLI sessions/--apply/PROD guardrails.

- OpenAI Responses migration: https://developers.openai.com/api/docs/guides/migrate-to-responses
- Anthropic prompt caching / context engineering: https://docs.anthropic.com/en/docs/build-with-claude/prompt-caching , https://anthropic.com/engineering/effective-context-engineering-for-ai-agents
- JetBrains observation masking: https://blog.jetbrains.com/research/2025/12/efficient-context-management (arXiv:2508.21433)
- HolmesGPT: https://holmesgpt.dev/
- Datadog Bits AI SRE: https://www.datadoghq.com/blog/building-bits-ai-sre/
- Gemini Cloud Assist Investigations: https://docs.cloud.google.com/cloud-assist/investigations
- MCP tool annotations (future P1): https://modelcontextprotocol.io/specification/2026-07-28/schema
- OWASP LLM01 + Microsoft spotlighting: https://developer.microsoft.com/blog/protecting-against-indirect-injection-attacks-mcp
- OTel GenAI semconv: https://github.com/open-telemetry/semantic-conventions-genai
