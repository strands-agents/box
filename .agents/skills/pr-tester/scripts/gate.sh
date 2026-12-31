#!/usr/bin/env bash
# gate.sh — run the repo's per-package gates and summarize them.
# For each package: cargo build, cargo test --no-fail-fast, cargo clippy --all-targets,
# all with --all-features, then cargo fmt --check. Prints pass/fail/ignored totals, failed
# test names, and every `skipping:` line. Exit 0 only when every gate passed.
# Usage: gate.sh <package> [package ...]     (run from the box repo root)
# Env:   CARGO_BUILD_JOBS (default 3; lower it if the linker is killed with signal 9)
#        LOG_DIR (default /tmp/box-gates)
# Requires: cargo with clippy and rustfmt, awk, grep.
set -uo pipefail
[ $# -gt 0 ] || { echo "usage: gate.sh <package> [package ...]" >&2; exit 2; }
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-3}"
LOG_DIR="${LOG_DIR:-/tmp/box-gates}"
mkdir -p "$LOG_DIR"
status=0

for pkg in "$@"; do
  log="$LOG_DIR/$pkg"
  echo "=== $pkg (logs: $log.*.log)"
  cargo build -p "$pkg" --all-features >"$log.build.log" 2>&1 \
    && echo "build: ok" || { echo "build: FAILED"; status=1; continue; }

  cargo test -p "$pkg" --all-features --no-fail-fast -- --nocapture >"$log.test.log" 2>&1
  test_exit=$?
  grep -E '^test result' "$log.test.log" \
    | awk '{p+=$4; f+=$6; i+=$8} END {printf "test: %d passed, %d failed, %d ignored\n", p, f, i}'
  grep -E '^test .* FAILED$' "$log.test.log" | sort -u
  grep -o 'skipping:.*' "$log.test.log" | sort | uniq -c | sed 's/^/  /'
  if grep -qE 'signal 9|terminated with signal' "$log.test.log"; then
    echo "test: the linker was killed (out of memory); rerun with a lower CARGO_BUILD_JOBS"
  fi
  [ "$test_exit" -eq 0 ] || status=1

  warnings=$(cargo clippy -p "$pkg" --all-features --all-targets 2>&1 | tee "$log.clippy.log" \
    | grep -cE '^(warning|error)')
  echo "clippy: $warnings warning/error lines"
  [ "$warnings" -eq 0 ] || status=1

  cargo fmt -p "$pkg" --check >"$log.fmt.log" 2>&1 \
    && echo "fmt: ok" || { echo "fmt: FAILED"; status=1; }
done
exit "$status"
