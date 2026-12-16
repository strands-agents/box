---
name: box-changes
description: Explain what changed in Strands Box (strands-agents/box) over a period or between two refs - new features, fixes, breaking changes, new design decisions, new message codes, user-doc changes, and changes to containment, policy, egress, and credentials - grouped for a reader rather than as a commit list. Use when asked "what changed in box", "what's new since a date or release", "summarize recent merges", "catch me up on strands box", or before picking up work after time away.
---

# Box changes

## Overview
Turn a range of strands-agents/box history into a short, accurate briefing of what changed and why it matters.

## Usage
Use this skill when:
- Someone asks what changed in Box since a date, a release, or their last pull.
- You return to the repo and need to know which merges touch your area before starting work.
- A reviewer or PR body needs the context of recent related changes.

## Core Concepts
- **Source of truth is the repository.** Read history from git and the merged text; do not guess
  intent from a subject line when the PR or the decision entry says more.
- **Decisions explain the why.** `docs/design/decisions.md` (and `docs/design/cli/decisions.md`)
  record each accepted design choice; a new heading there is usually the most important change.
- **Message codes are user-visible.** A new code in `docs/user/message-codes.md` is a new thing
  users can see; mention it with its meaning.
- **Security-sensitive paths.** Changes under `crates/containment`, `crates/policy`,
  `crates/egress-gateway`, `crates/credentials`, and `.github/workflows` deserve a line each.

## Workflow
1. `git fetch origin` in the checkout, then run
   `scripts/changes.sh --since '<date>'` or `scripts/changes.sh <from-ref> [<to-ref>]`.
   It prints commits by conventional type and scope, `!` and `BREAKING CHANGE` markers, files per
   area, decision headings added, message codes added, user-doc diffstat, and touched
   security-sensitive paths. It is read-only.
2. For each feat, breaking change, and decision heading, read the merged text before describing it:
   `git show <sha> --stat`, the decision entry itself, and `gh pr view <n> --repo strands-agents/box`
   for the PR body when the subject is not enough.
3. Write the briefing:
   - **Headline**: 1-3 sentences on what matters most in the range.
   - **New for users**: features, config, CLI, message codes, with the doc that explains each.
   - **Fixed**: grouped by area; one line each, with the PR number.
   - **Design decisions**: each new or changed decision in one sentence of what and why.
   - **Breaking or behavior changes**: what a user or contributor must do differently.
   - **Security-relevant**: changes to containment, policy, egress, credentials, or workflows.
   - **Open threads** (optional): follow-ups the PRs or decisions name as not done.
4. Keep agent and CI-housekeeping commits (`agents:`, `ci:`) to one line unless asked.

## Quick Reference
| Ask | Command |
| --- | --- |
| Last two weeks | `scripts/changes.sh --since '14 days ago'` |
| Since a release tag | `scripts/changes.sh v<x.y.z>` |
| Between two commits | `scripts/changes.sh <a> <b>` |
| One PR's full story | `gh pr view <n> --repo strands-agents/box --comments` |

## Common Mistakes
- Listing commits instead of explaining them. Group, then say why each group matters.
- Describing a fix from its subject alone when the PR body names a narrower scope.
- Running on a stale checkout. Fetch first; the script defaults to `origin/main`.
