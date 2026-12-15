# 07 — Investigation Cockpit (M6): Root-Cause When Something Is Wrong

> Status: M6a (transport + engine), M6b (CLI), and M6c (TUI error-group triage
> board + alerts/traces tabs + trace waterfall/trace->logs drill) landed. 179 tests green.

## Goal
Move from observing (M5 metrics/logs) to **investigating**: when something is
wrong, automatically correlate the signals an SRE gathers by hand across four
consoles — open alerts, top error groups (count + trend), and slow traces — and
pivot to the smoking gun. **Easier and faster than the console.**

## Graceful degradation (works without tracing)
Logs are the universal substrate. Each enhancement degrades independently:
- Error groups: Error Reporting `groupStats` when available; **else client-side
  grouping of ERROR/CRITICAL Cloud Logging entries** (normalize message ->
  signature -> count -> rank). Works with zero Error Reporting integration.
- Alerts: open incidents if alert policies exist; else "none configured".
- Traces: optional. Disabled API -> `tracing_available=false` (reported, never
  fatal); empty success -> "no matching traces". The error board + logs still work.

## Transport (kctl-gcp)
- errorreporting.rs: GET /v1beta1/projects/{p}/groupStats (order=COUNT_DESC,
  timeRange.period, serviceFilter.service) -> ErrorGroup{count, timedCounts trend,
  affectedServices, first/lastSeen}. KCTL_ERRORREPORTING_ENDPOINT.
- trace.rs: Cloud Trace **v1** read (v2 is write-only batchWrite).
  GET /v1/projects/{p}/traces (filter `latency:Nms`/`root:`/`span:`, view=ROOTSPAN)
  -> TraceSummary sorted by latency desc; GET .../traces/{id} -> span waterfall
  (sorted by start, status from labels). KCTL_TRACE_ENDPOINT.
- monitoring.rs: GET /v3/projects/{p}/alerts?filter=state="OPEN" -> Alert
  {state, policy, condition, resource, start}. Read-only.

## Engine (kctl-resources::investigate)
- error_signature + group_error_logs (the no-ER fallback).
- InvestigateBases (injectable/env), Investigation{alerts, error_groups, traces,
  tracing_available, error_reporting_available}.
- investigate(): concurrent gather over a Range; ER-first then log fallback;
  trace search optional. service_name narrows ER; min_latency_ms filters traces.

## CLI (M6b)
kctl gcp investigate|errors|alerts|traces|trace ... --json (read-only).

## TUI (M6c) — centerpiece: error-group triage board
- I key on a resource opens the investigation pane: ranked error groups (count +
  trend sparkline + affected services + source badge), open alerts, slow traces.
- Drill: error group -> exemplar logs; trace -> span waterfall -> trace->logs
  pivot (Logging filter trace="projects/{p}/traces/{id}").
- Trace slice second: search + waterfall + correlation pivot.

## Invariants
Read-only; async polling on the single event loop (no GCP streaming, no thread
pools); zero org branding; CLI parity for every pane.
