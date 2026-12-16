#!/usr/bin/env bash
# Unified pre-release quality gate. Mirrors .github/workflows/quality-gate.yml.
# Required: fmt --check, clippy -D warnings, tests, coverage >=80% lines,
#           cargo deny (advisories/licenses/bans/sources), zero org-branding.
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
step "supply-chain + licenses (cargo deny)" cargo deny check

printf '\n=== branding invariant ===\n'
if grep -rniE "tisco|tis-|trendai|kantapon@" \
    --exclude-dir=target --exclude-dir=.git \
    --exclude=security.yml --exclude=quality-gate.yml --exclude=quality-gate.sh .; then
  echo "FAIL: org branding found - public repo must be brand-free"; fail=1
else
  echo "PASS: branding clean"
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
