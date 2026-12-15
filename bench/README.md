# kctl-rs benchmarks

Three layers, all reproducible. Dev-only — nothing here links into the shipped
`kctl` binary.

## Environment caveat (read first)

This host runs the **powersave** CPU governor (~900 MHz vs 4 GHz max) with no
sudo to change it, and `perf` is unavailable (`perf_event_paranoid=3`).
**Absolute milliseconds here are ~4x inflated** versus a normal machine. Judge
**relative** results (vs a `/bin/true` baseline, or criterion's stored
baseline) and track **regressions**, not absolute numbers. Pin a core with
`taskset` to cut scheduler noise.

## Tools

- **criterion** (workspace dev-dependency) — statistical microbenchmarks with
  warmup, outlier detection, and regression comparison against a stored baseline.
- **hyperfine** (`cargo install hyperfine`) — process-startup benchmarking.

## Layer 1 — startup / CLI latency

```bash
./bench/startup.sh                 # builds release, pins core 2, hyperfine
BENCH_CORE=3 ./bench/startup.sh    # pick a different core
```

Measures `--version`, `--help`, `gcp --help` against `/bin/true`.
Baseline (powersave, pinned): `/bin/true` min ~0.67 ms; `kctl --version`
min ~2.82 ms → **~2.1 ms net** startup; RSS +2.4 MiB. At full clock this is
sub-millisecond net. clap builds the command tree eagerly even for `--version`;
that ~2 ms is the floor for a derive-clap CLI of this size.

## Layer 2 — microbenchmarks (criterion)

```bash
cargo bench -p kctl-resources --bench engine    # normalize / parse / plan / nat
cargo bench -p kctl-tui       --bench tui       # filter recompute / frame render
cargo bench -p kctl-gcp       --bench transport # loopback list_all throughput
cargo bench -p kctl-cli       --bench update    # sha256 / tar extract / sums parse
# quick pass:
cargo bench -p kctl-tui --bench tui -- --warm-up-time 1 --measurement-time 2 --sample-size 15
# save/compare baselines:
cargo bench -- --save-baseline main
cargo bench -- --baseline main
```

Criterion HTML reports land in `target/criterion/`.

### Measured (powersave host; relative is what matters)

| Bench | Before | After | Note |
|---|---|---|---|
| tui/recompute_filtered_1000 | 3.07 ms | 2.04 ms | **-33%** |
| tui/recompute_filtered_10000 | 37.3 ms | 21.5 ms | **-42%** (full scan) |
| tui/filter_narrow_10000 | ~21.5 ms | **0.053 ms** | **~400x** (incremental narrowing) |
| tui/render_frame_1000 | 8.74 ms | 1.16 ms | **-82%** (windowing) |
| tui/render_frame_10000 | O(fleet) | 1.15 ms | **O(viewport)** — flat vs fleet size |
| resources/sql/plan_1000 | 1.25 ms | — | fleet dry-run plan |
| resources/run/nat_summary_1000 | 1.71 ms | — | NAT math |
| gcp/list_all_500_loopback | 1.63 ms | — | ~306k items/s loopback |
| update/extract_8mb | 8.5 ms | — | gzip+tar in memory |
| update/sha256_8mb | 74 ms | — | ~108 MB/s (sha2, no ASM) |

## Layer 3 — engine throughput

`kctl-gcp/benches/transport.rs` spins a loopback wiremock server serving canned
CAI pages and measures `GcpClient::list_all` items/sec — exercises the real
HTTP/2 + JSON + paging path without GCP quota.

## Optimizations applied

1. **Precomputed search haystacks** (`App::haystacks`): the lowercase per-row
   search string is built **once at load**, not per keystroke. `recompute_filtered`
   now scans precomputed strings — removed 10k allocations per filter update on a
   10k-row org (-38%).
2. **Borrowed render cells**: `render_table` builds cells from `&str` borrowed
   from row data instead of `String::clone()` per cell per frame.
3. **Render windowing**: `render_table` now constructs only the visible viewport
   (~37 rows) per frame, not the whole filtered fleet, with a selection-derived
   scroll offset and a viewport-local `TableState`. Render is now **O(viewport)**:
   1k and 10k rows both draw in ~1.15 ms (-82% / -95% vs the old O(fleet) path).
   Selection highlight, `▶` symbol, and `[x]` markers are preserved (snapshots
   unchanged).
4. **Incremental filtering**: substring matching is monotonic, so when the mode
   is unchanged and the new text contains the previous base text, `recompute_filtered`
   re-filters only the previous match set (O(matches)) instead of the whole fleet.
   Typing another character at 10k rows drops from ~21.5 ms to **~53 µs (~400x)**.
   Widening (backspace), mode changes, and reloads fall back to a full scan;
   correctness is pinned by `incremental_filter_matches_full_scan`.

## Known future work (not yet done)

- **sha2 ASM**: the `sha2` crate has no ASM acceleration here; a one-shot update
  hash of 8 MB at ~74 ms is acceptable, so not prioritized.
