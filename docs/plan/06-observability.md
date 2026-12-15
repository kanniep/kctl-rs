# 06 — TUI Observability (M5): Metrics + Logs Drill-Down

> Status: M5a (transport + engine), M5b (CLI metrics/logs), and M5c (TUI drill-down pane) landed. 162 tests green.

## Goal
Full-loop monitoring inside the TUI for the four explorer services (Cloud Run,
Cloud SQL, Memorystore Redis, AlloyDB) — **easier than the GCP console**: one-key
drill-down from a resource row to curated metric charts + a live log tail, no MQL
or console navigation. Every TUI capability has a --json CLI counterpart.

## Transport (kctl-gcp)
- monitoring.rs: Cloud Monitoring v3 GET projects/{p}/timeSeries (filter,
  interval.startTime/endTime, aggregation.alignmentPeriod/perSeriesAligner/
  crossSeriesReducer, view=FULL), paginated via list_all, quota-bearing.
  Normalizes points (doubleValue/int64Value/distributionValue.mean) to
  MetricPoint{time epoch secs, value}, chronological ascending.
- logging.rs: Cloud Logging v2 POST entries:list {resourceNames, filter,
  orderBy:"timestamp desc", pageSize}; normalizes LogEntry{timestamp, severity,
  message(text/json/proto payload), resource}.
- Env overrides: KCTL_MONITORING_ENDPOINT, KCTL_LOGGING_ENDPOINT. Reuses the
  shared GcpClient (HTTP/2 + retry + quota + ring TLS). Polling only (no GCP
  streaming exists) — consistent with docs/plan/02 section 5.

## Engine (kctl-resources::observability)
- ObsService + curated MetricDef sets per service (metric_type, title, unit,
  aligner, reducer) — no operator MQL.
- ObsTarget derived from RunResource/MaResource: monitored-resource type +
  label selectors (cloud_run_revision/service_name, cloudsql_database/database_id,
  redis_instance/instance_id, alloydb_instance/cluster_id).
- Range {1h,6h,24h,7d} -> interval seconds + alignment period; cycle/parse.
- fetch_metrics: concurrent bounded per-metric timeSeries queries -> MetricSeries
  {points, current}. fetch_logs: resource-scoped filter (+severity floor +text).

## CLI (M5b)
- kctl gcp metrics <run|sql|redis|alloydb> --org/--folder/-p [--resource NAME]
  [--range 1h|6h|24h|7d] --json: discover resources, fetch curated metrics,
  render current values + trend (table) or JSON series.
- kctl gcp logs <service> ... [--severity] [--text] [--limit N] --json:
  resource-scoped log tail (table timestamp/severity/message or JSON).

## TUI (M5c)
- Key M on a selected run/sql/redis/alloydb row opens Modal::Monitor for that
  resource: tabbed Metrics / Logs.
- Metrics: ratatui Chart (axes, legend, Braille/line) per metric with range
  picker (cycle 1h/6h/24h/7d); auto-refresh (~30s) via gen-tagged worker.
- Logs: severity-colored tail, auto-refresh (~10s), severity filter, scroll.
- Esc closes back to the explorer. Worker forwards MonitorData events.

## Safety / invariants
- Read-only: monitoring/logging never mutate. No new thread pools (async polling
  on the single event loop). Zero org branding. CLI parity for every pane.
