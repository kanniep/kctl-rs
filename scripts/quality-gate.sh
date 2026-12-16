#!/usr/bin/env bash
# Unified pre-release quality gate. Mirrors .github/workflows/quality-gate.yml.
# Required: fmt --check, clippy -D warnings, tests, coverage >=80% lines,
#           rustdoc -D warnings, cargo deny, zero org-branding, MSRV (if installed).
# Optional (run only if installed): cargo audit, gitleaks.
# Usage: scripts/quality-gate.sh   (exit 0 = safe to release)
set -uo pipefail
cd "$(dirname "$0")/.."
# shellcheck disable=SC1091
[ -f "$HOME/.cargo/env" ] && source "$HOME/.cargo/env"

fail=0
step() {
  local name="$1"; shift
  printf '\n=== %s ===\n' "$name"
  if "$@"; then printf 'PASS: %s\n' "$name"; else printf 'FAIL: %s\n' "$name"; fail=1; fi
}

step "format (fmt --check)" cargo fmt --all -- --check
step "lint (clippy -D warnings)" cargo clippy --workspace --all-targets --locked -- -D warnings
step "tests" cargo test --workspace --locked
step "coverage >=80% lines" cargo llvm-cov --workspace --locked --fail-under-lines 80
step "docs (rustdoc -D warnings)" env RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked
step "supply-chain + licenses (cargo deny)" cargo deny check

printf '\n=== branding invariant ===\n'
if grep -rniE "tisco|tis-|trendai|kantapon@" \
    --exclude-dir=target --exclude-dir=.git \
    --exclude=security.yml --exclude=quality-gate.yml --exclude=quality-gate.sh .; then
  echo "FAIL: org branding found - public repo must be brand-free"; fail=1
else
  echo "PASS: branding clean"
fi

if rustup toolchain list 2>/dev/null | grep -q "1.88"; then
  step "MSRV (1.88)" cargo +1.88.0 check --workspace --locked
else
  echo "SKIP: MSRV toolchain 1.88 not installed (CI verifies MSRV)"
fi
if command -v typos >/dev/null 2>&1; then
  step "typos" typos
else
  echo "SKIP: typos not installed (CI runs crate-ci/typos)"
fi
if command -v cargo-insta >/dev/null 2>&1; then
  step "snapshots (insta --check)" cargo insta test --workspace --check --unreferenced=reject
else
  echo "SKIP: cargo-insta not installed (cargo test still checks snapshot drift)"
fi
if command -v cargo-audit >/dev/null 2>&1; then
  step "vulnerability audit (cargo audit)" cargo audit
else
  echo "SKIP: cargo audit not installed (cargo deny advisories already covers RustSec)"
fi
if command -v gitleaks >/dev/null 2>&1; then
  step "secret scan (gitleaks)" gitleaks detect --source . --no-banner --redact
else
  echo "SKIP: gitleaks not installed (CI runs gitleaks)"
fi

printf '\n========================\n'
if [ "$fail" -eq 0 ]; then echo "QUALITY GATE: PASS"; else echo "QUALITY GATE: FAIL"; fi
exit "$fail"
