---
name: pr-tester
description: Produce the testing evidence strands-agents/box reviewers expect before a PR opens. Runs the per-package gates with --all-features, reports counts and every skipping line, proves each new test fails with its guard removed, compares base and head (including test-integ verdicts), and names platforms and what is not covered. Use when asked to test, verify, run the gates, or prove a strands-agents/box change, or before committing or opening a PR there.
---

# PR tester

## Overview
Turn a working-tree change into verified, base-compared test evidence that a reviewer can trust.

## Usage
Use this skill when:
- A strands-agents/box change is ready to commit or open, or a reviewer asked for evidence.
- A test was added and nobody has shown it fails without the code it pins.
- A suite came back red and you must tell a regression from a pre-existing or environment failure.

The repo's [Verify before commit](../../../AGENTS.md#verify-before-commit) and
[CONTRIBUTING.md](../../../CONTRIBUTING.md) are authoritative; this skill runs them consistently.
[test-critic](../../agents/test-critic.md) is the review of record for pins; `guard-check.sh` is the
author's quick check before it.

## Core Concepts
- **Gate**: build, test, clippy `--all-targets`, all `-p <pkg> --all-features`, plus `fmt --check`,
  for each changed package. `--all-features` matters: without it `box_shell` and
  `box_credentials` silently do not run.
- **Pin**: every new test MUST be shown to pin its guard. A test pins a guard only if it fails on its own assertion when the guard's effect is
  removed. A mutation that stops compilation proves nothing.
- **Base comparison**: a red suite is evidence only next to the same suite on the base commit.
  Report shared failures with both SHAs instead of hiding them.
- **Isolation**: the agent MUST NOT rebuild helper binaries (`strands-box-contain-trampoline`) while a suite runs
  against them. Mid-run rebuilds produce `B0117` ("changed after this run loaded") and `B0107`
  ("hard links outside the installation inventory") failures that are artifacts. Give parallel
  reviewers their own `CARGO_TARGET_DIR`.

## Workflow
1. List changed packages: `git diff --name-only origin/main...HEAD` plus untracked files.
2. Rebuild helpers before integration tests: `cargo build -p strands-box --all-features --bins`
   (or `just build-cli` for CLI paths).
3. Run `scripts/gate.sh <pkg>...`. Lower `CARGO_BUILD_JOBS` if the linker is killed (signal 9).
4. For every failure: rerun it alone. If it passes alone, find the interference; if it fails,
   run it on base in a separate worktree (`git worktree add --detach /tmp/base <sha>`).
5. For every new test, write a patch that removes the guard's effect and run
   `scripts/guard-check.sh <patch> <cargo test args>`. Also mutate assertions that claim a
   refusal (for example, grant write and expect the read-only test to fail).
6. Bound every contained child in tests with a deadline that fails rather than hangs; check a
   wrong-target mutation hits the bound.
7. For Core containment changes, run `test-integ/run.sh` on head and base with release builds and
   `--features test-support`, then `scripts/integ-compare.py <base-dir> <head-dir>`.
8. Write the evidence block: per-package counts, `skipping:` lines, base/head SHAs, shared
   failures, platforms, and **Not covered**.

## Quick Reference
| Need | Command |
| --- | --- |
| All gates for one package | `scripts/gate.sh strands-box-containment` |
| Prove a pin | `scripts/guard-check.sh /tmp/drop-guard.patch -p <pkg> --all-features --lib <test>` |
| Compare integ verdicts | `scripts/integ-compare.py /tmp/det-base /tmp/det-head` |
| Integ on head | `cargo build -p strands-box -p strands-box-containment --release --features test-support && PATH=$PWD/target/release:$PATH test-integ/run.sh` |

## Common Mistakes
- Quoting counts from a run that a concurrent rebuild disturbed.
- Calling a test "pinned" because the mutated crate failed to compile.
- Fixtures that depend on the test runner's own stdin (`/dev/stdin` canonicalizes through it).
- Running privileged harness steps (for example, test-integ copying into `/usr/bin` on Linux) as
  root on a shared host to make them pass. Report them as environment failures instead.
