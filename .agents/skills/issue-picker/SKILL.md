---
name: issue-picker
description: Choose and claim a strands-agents/box issue safely before writing code. Confirms the bug on current main, finds overlapping or duplicate open PRs, checks frozen-surface approval needs, assigns the user only with their OK, and reproduces the bug first. Use when asked to pick, take, triage, or start an issue in strands-agents/box, or "what should I work on next" there.
---

# Issue picker

## Overview
Turn a candidate issue into a confirmed, unclaimed, reproduced task before any fix is written.

## Usage
Use this skill when:
- The user names a strands-agents/box issue to take, or asks which open issue to pick next.
- A fix is about to start and nobody has checked for duplicates or confirmed the bug on `main`.

The repository's [`AGENTS.md`](../../../AGENTS.md) is authoritative for the freeze and approval rules.

## Core Concepts
- **Taken** means an open PR fixes it, another person is assigned, or a recent PR overlaps even
  without naming the issue. A keyword search alone has missed duplicates; also scan every open PR
  created in the last 14 days.
- **Frozen surface**: the repo `AGENTS.md` freeze list. Touching one needs the user's approval
  before code, so decide it now, not after the fix.
- **Reproduce first**: the agent MUST NOT write a fix before reproducing; a fix without a reproduction on current `main` is not started.

## Workflow
1. Run `scripts/check-issue.sh <N> <keyword>...` from a box clone. Read every listed PR title.
2. If an overlapping PR exists, stop and report it with author and how it overlaps.
3. Read the issue and the code it names. State "Still relevant on current `main` (`<sha>`): …"
   or report that it is already fixed and by which commit.
4. Decide whether the fix touches a frozen surface or a sandbox minimum. If so, present the
   options and get approval before writing code.
5. The agent MUST ask the user before assigning them (`gh issue edit <N> --add-assignee @me`): assignment is
   public.
6. Reproduce with the smallest command or test, using the real binary or trampoline where the bug
   is about containment. Record the exact error text: it goes in the PR's User impact bullet.
7. For a security-relevant fix, read [the security model](../../../docs/design/security.md) and
   report through [SECURITY.md](../../../SECURITY.md) instead of a public issue or PR.

## Quick Reference
| Check | Command |
| --- | --- |
| Preflight | `scripts/check-issue.sh 939 dev/fd stdin` |
| Who touched the code | `git log --oneline -10 <upstream>/main -- <path>` |
| Assign (after OK) | `gh issue edit 939 --repo strands-agents/box --add-assignee @me` |

## Common Mistakes
- Reporting an issue as free after searching only its number: duplicates rarely cite it.
- Assigning or commenting without asking: both are public.
- Starting the fix before reproducing, then discovering a second cause (for example, a seccomp
  refusal behind a missing file).
