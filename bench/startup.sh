#!/usr/bin/env bash
# Startup-latency benchmark: release build, pinned core, hyperfine vs /bin/true.
# NOTE: absolute ms depend on the CPU governor; compare relative to /bin/true.
set -euo pipefail
cd "$(dirname "$0")/.."
. "$HOME/.cargo/env"
cargo build --release
CORE="${BENCH_CORE:-2}"
exec taskset -c "$CORE" hyperfine --warmup 3 --min-runs 40 \
  '/bin/true' \
  './target/release/kctl --version' \
  './target/release/kctl --help' \
  './target/release/kctl gcp --help'
