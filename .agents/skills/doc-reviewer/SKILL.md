---
name: doc-reviewer
description: Bring strands-agents/box docs back in line with a PR's code change, and only where the change made them wrong or incomplete. Runs the repo's docs-sync and update rules, edits only pages the diff affects, checks every new sentence is pinned by a test or code, and removes test names and duplicated facts. Use when a strands-agents/box PR changes behaviour, a refusal, a grant, a flag, or a config key, or when asked whether a PR's docs are current.
---

# Doc reviewer

## Overview
Update the docs a strands-agents/box change makes stale, and leave every other page alone.

## Usage
Use this skill when:
- A PR's code changes what an operator sees, can configure, or can reach.
- docs-sync, feature-critic, or a reviewer reports a stale or unpinned doc sentence.
- The user asks "do the docs need updating for this PR?"

Do not use it to improve docs the diff does not affect; propose those as a separate PR.

## Core Concepts
- **Owner page**: `.agents/references/doc-updates.md` maps each kind of change to the one page that
  owns the fact. A fact has one owner; elsewhere, link to it.
- **Scope**: a doc edit belongs in the PR only if the diff made a sentence wrong, or left the
  owning page silent about a behaviour the diff adds. Pages the diff does not touch stay as they are.
- **Pinned claim**: each new sentence is backed by a named test or by code it cites. A claim
  nothing pins is either tested (hand to `pr-tester`) or cut.
- **No test names on pages**: tests are implementation details (`claim-verification.md`).
- **Voice**: Core pages follow `.agents/references/voice-guide.md`; CLI docs follow
  `crates/cli/AGENTS.md#docs`.

## Workflow
1. Read `.agents/references/doc-updates.md` and the diff (`git diff $(git merge-base origin/main HEAD)`).
2. Run the repo's `docs-sync` skill read-only. Collect each page it names and the exact sentence.
3. Grep the repo for the changed symbols, messages, keys, and paths across `docs/`, crate
   `README.md` and `AGENTS.md`, pack READMEs, and `test-corpus/` notes. Confirm each hit is
   affected by the diff before editing it; platform-specific sentences often still hold.
4. The agent MUST edit only the owner pages the diff affects. Draft Core prose with the repo's `docs-writer`; keep each edit to the
   behaviour the diff changed, including its limits and residuals.
5. For every new or changed sentence, the agent SHOULD name the test or code that pins it. Cut or test the rest.
6. Run the repo's `docs-reviewer` on the edited pages, and check that names, paths, and counts
   agree across the edited pages and the diff; compile any Mermaid block with `mmdc`; run
   `cargo test -p strands-box --test site_manifest --locked --all-features` when a published page
   or manifest changed.
7. Report: pages edited, why each was in scope, pages checked and left unchanged, and any
   follow-up docs work proposed for a separate PR.

## Quick Reference
| Change in the diff | Usually owns the update |
| --- | --- |
| What a sandbox grants or how a part works | `docs/design/<area>.md` |
| A filesystem list or what is refused | `docs/user/config.md` and `docs/design/containment.md` |
| Host requirements | `docs/user/linux-requirements.md` |
| A CLI verb, flag, or pack | `docs/cli/` (CLI ownership rules) |
| A trade-off a crate's guidance states | that crate's `AGENTS.md` (only when asked) |

Always confirm against `doc-updates.md`; this table is a reminder, not the rule.

## Common Mistakes
- Updating a page "while you're there": it enlarges the PR and the review.
- Stating a refusal that holds only for some launch modes (a path that canonicalizes through the
  caller's own stdin or stdout) as if it always holds.
- Leaving a doc claim that only a hand measurement supports.
- Editing the repo's `AGENTS.md` files without the user asking.
