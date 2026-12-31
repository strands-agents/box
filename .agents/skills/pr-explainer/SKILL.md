---
name: pr-explainer
description: Gather the facts for a strands-agents/box PR description, so the author can write it in their own words - the template's fields (user impact with exact error text, risk from pr-risk.md, likelihood, rationale, testing evidence, not covered), a diff summary, and optionally a before/after change view. Use when preparing a strands-agents/box PR, summarizing a diff, explaining what a PR does, or collecting evidence for review replies.
---

# PR explainer

## Overview
Write what a strands-agents/box PR changes, for whom, and how it was proven, in the repo's format.

## Usage
Use this skill when:
- A branch is verified and needs a PR description, or an existing description is out of date.
- The user asks for a diff summary or "what does this PR do".
- Review comments need replies that cite fixing SHAs.

[CONTRIBUTING.md](../../../CONTRIBUTING.md#using-ai-tools) asks authors to write the description in
their own words. This skill gathers the facts the template needs and summarizes the diff; the author
writes the prose. Take evidence from `pr-tester` and verdicts from the critics; never invent counts,
test names, or measurements.

## Core Concepts
- **Template**: `.github/pull_request_template.md` is the only format. Every bullet is
  `**Label: Short answer**. Explanation.` with one to three bold words.
- **Risk**: choose with `.github/strands/pr-risk.md` and state the concrete failure and its
  trigger. Rate against the table (a grant, default, or enforcement change is high), not by size.
- **Claims are checked**: each count, test name, and "fails without its guard" line must match the
  latest run. Re-check after any new commit.
- **Public and permanent**: the description is public. Link only public pages, and leave out
  private hostnames, account IDs, and private ticket links.

## Workflow
1. Gather: `git log --oneline <upstream>/main..HEAD` (`<upstream>`: the remote whose URL is `strands-agents/box`), `git diff --stat`, the issue
   (`gh issue view <N>`), `pr-tester` evidence, and the critics' findings with their fixes.
2. Write the facts into `.agents/drafts/pr-<N>.md` (ignored by git) under the template's section
   headings: counts, test names, the risk row, the exact error text, and related PRs. The author
   turns them into the description.
3. User impact: who is affected, what happens today (quote the exact error), what happens after.
4. Related work: name each overlapping open PR and how it interacts.
5. Approval: if the change needed approval (frozen surface, sandbox minimum), say it was given
   before code; list interface changes in their own subsection.
6. Self-check the author's text: every bold label answers in one to three words; each fact
   matches the latest run; title is `type(scope): outcome`; `Fixes #N` present.
7. For a reviewer who does not know the code, offer the repo's `change-view` skill.
8. Show the draft to the user. The agent MUST NOT push or open the PR without their explicit OK.

## Diff summary format
- One line: commit count, files, insertions/deletions, and how much is tests.
- **Production code**: per file, each behaviour change in one bullet.
- **Tests**: new tests by name, each with the behaviour it pins; changed tests and why.
- **Docs**: each page and the sentence-level change.

## Review replies
Reply on each thread with the fixing SHA and what changed; say how and why you deviated from a
suggestion; when declining, give the scope reason and where it will be handled. Offer the facts
for each reply; the author writes and posts it.

## Common Mistakes
- Leaving a placeholder (for example, a pending test-integ result) in a posted body.
- Keeping a risk level or claim from an earlier draft after the code changed.
- Citing a measurement as tested when only a hand probe supports it.
