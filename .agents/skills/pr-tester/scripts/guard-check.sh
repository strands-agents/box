#!/usr/bin/env bash
# guard-check.sh — prove a test pins its guard: apply a patch that removes the guard, require a
# selected test to FAIL on its own assertion, then restore the tree and require it to PASS.
# Usage: guard-check.sh <mutation.patch> <cargo test args...>
#   e.g. guard-check.sh /tmp/no-filter.patch -p strands-box-containment --all-features --lib a_mount_at
# The patch is applied with `git apply` and always reversed, even on interrupt. A mutation that
# stops the crate compiling proves nothing, so it is reported as such rather than as pinned.
# Requires: git, cargo.
set -uo pipefail
patch="${1:?usage: guard-check.sh <mutation.patch> <cargo test args...>}"
shift
[ $# -gt 0 ] || { echo "give the cargo test arguments that select the test" >&2; exit 2; }
git apply --check "$patch" || { echo "the patch does not apply cleanly" >&2; exit 2; }

mutated=/tmp/guard-check.mutated.log
restored=/tmp/guard-check.restored.log
restore() { git apply -R "$patch" 2>/dev/null || true; }
git apply "$patch"
trap restore EXIT INT TERM

echo "=== with the guard removed (must fail)"
cargo test "$@" >"$mutated" 2>&1
grep -E '^test .* (ok|FAILED)$|^test result' "$mutated"
restore
trap - EXIT INT TERM

if grep -qE 'could not compile|^error(\[E[0-9]+\])?:' "$mutated" \
   && ! grep -qE '^test .* FAILED$' "$mutated"; then
  echo "INCONCLUSIVE: the mutation does not compile; remove the guard's effect, not its code"
  exit 1
fi
if ! grep -qE '^test .* (ok|FAILED)$' "$mutated"; then
  echo "NO TEST RAN: the arguments selected no test"; exit 1
fi
if ! grep -qE '^test .* FAILED$' "$mutated"; then
  echo "NOT PINNED: every selected test passed with the guard removed"; exit 1
fi

echo "=== with the guard restored (must pass)"
cargo test "$@" >"$restored" 2>&1
grep -E '^test .* (ok|FAILED)$|^test result' "$restored"
if grep -qE '^test .* FAILED$' "$restored"; then
  echo "FAILS EVEN WITH THE GUARD"; exit 1
fi
echo "PINNED: fails without the guard, passes with it"
