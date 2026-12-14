---
name: change-view
description: Draw what a pull request changes at Box's boundaries, as a before/after page a reviewer reads before the diff. Writes a JSON model from the diff and the code it touches, checks the model's files, counts and code citations against git, and renders a self-contained HTML page and a pull request comment with scripts/change_view.py. Use when asked for a change view, a system diff, or a before/after of a pull request, or to explain what a pull request does to someone who does not know the code it touches.
---

# Change view

A change view shows a reviewer what a pull request changes for the people and components on each
side of a boundary, before they read the diff. Each boundary gets the behavior before the change and
after it, side by side, and every claim links to the code it rests on.

You write a JSON model. `scripts/change_view.py` checks it against git and draws it. Never write
HTML, SVG or Mermaid yourself: a pull request's text is untrusted, and the script escapes every
string and builds every link.

Invocation: `/change-view <PR number or URL>` [`focus: <boundary or flow to lead with>`]

## 1. Read the change

Work in a clone of `strands-agents/box`. Below, `<remote>` is the remote whose URL is
`strands-agents/box` (`git remote -v`); in a fork clone that is usually `upstream`, not `origin`.

```bash
gh pr view <N> -R strands-agents/box --json number,title,author,baseRefOid,headRefOid,files
git fetch <remote> main pull/<N>/head
BASE=$(git merge-base <baseRefOid> <headRefOid>); HEAD=<headRefOid>
git diff --stat "$BASE" "$HEAD"
git diff "$BASE" "$HEAD"
```

`baseRefOid` is the tip of `main`, not where the branch started. Diffing from it shows every later
commit on `main` as reverted. Always diff from the merge base, and check that `git diff --stat`
lists the same files as `gh`'s `files`.

Read the code, not the description. Descriptions go stale across pushes, and the author's account is
what the reviewer must check, not what the view should repeat. Use the description only to learn
the problem the change claims to solve.

For each changed function, read its callers at the base, across the whole tree:
`git grep -n <symbol> "$BASE"` and `git show "$BASE":<path>`. The before side is how the code
behaves at the base, traced end to end, not the removed lines alone.

## 2. Find the boundaries

A boundary is a place where the change is visible to something outside the code that changed. Use
these four kinds, which follow [the Box contract](../../../crates/box/AGENTS.md#the-box-contract):

| Kind | What crosses it in Box |
|---|---|
| `user` | `box.toml` and `policy.dw` acceptance, CLI verbs, flags, output and exit codes, error text, message codes |
| `interaction` | Calls between crates or processes: `box` to `policy`, broker protocol, MCP servers, egress gateway, telemetry |
| `stored` | Records, history, the canonical Cedar schema, event schema, anything a later run or an older binary reads |
| `reach` | What the workload can read, write, spawn or connect to: containment, mounts, the composed environment |

Include a boundary only when its before and after differ, and never describe what the change leaves
alone. A refactor with no boundary change still gets one boundary: the `interaction` it preserves,
with matching sides and a summary that says so.

## 3. Write each side

For each boundary, write `before` and `after`:

- `summary`: one sentence on what happens, seen from outside. The comment shows the two as
  `before → after` on one line, so state the behavior, not the problem the change solves.
- `outcome`: `ok` (it works), `warning` (it works and the user is warned), `refused` (it is stopped
  and the user is told), `error` (it fails and the user is told), or `silent` (it goes wrong and
  nobody is told).
- `output`: the exact text a user sees, from a test, a run, or a format string. Do not paraphrase
  error text. If you cannot get the exact text, leave `output` out.
- `sequence`: for `interaction`, and for `user` when the order of steps is the point. Name actors
  after real crates, functions or processes. Mark each step `added`, `removed` or `changed`; leave
  unchanged steps unmarked. A before step cannot be `added` and an after step cannot be `removed`.

Get exact output by running the code when you can. For a load error, a throwaway test in a detached
worktree (`git worktree add --detach /tmp/cv-probe "$HEAD"`) that prints the error is enough;
remove the worktree after.

## 4. Cite the code

Every boundary and every checklist item needs `evidence`. For a claim about one place, give all of
`{path, side, line, symbol}`: `side` is `base` or `head`, `line` is the line at that commit, and
`symbol` is a name of at least three characters that appears, as a whole name, on that line or
within two lines of it. For a claim about a whole file, give `path` and `side` alone. Cite where
the behavior lives; cite a test only when the test is the only place the behavior is stated.

These citations are commit-pinned links in a generated page, so they use line numbers. Committed
prose still cites symbols, as the root `AGENTS.md` says.

## 5. Write the checklist

One to four points the reviewer must check, most consequential first. Prefer cases the change
handles wrongly or did not consider: an input that was accepted before and is refused now, an error
that blames the wrong input, a catch-all arm, a cost paid on every run. Each point names the case
and cites the code. Do not restate what the views already show.

Give each changed file a `group`: `user` for docs pages and resources users read, `boundary` for
code that runs at a boundary from step 2, `logic` for other code, `tests`, and `docs` for other
documentation.

## Keep it short

The view is read before the diff, so every line costs the reviewer time. Scale it to the change:

- A change of a few lines in one place gets one boundary, no `sequence`, at most two checklist
  items, and one or two citations per item. Below the gate's size (`--gate`, step 6) the reviewer
  workflow posts no view, unless the pull request has the `change-view` label.
- Add a `sequence` only when the order of calls is what changed. An `output` block often says more
  than a diagram.
- Write each summary in one sentence. Do not repeat in the summary what the before and after
  sides show.
- A checklist item that only restates the change is noise. Drop it; one real item beats three.
- The comment links only the first citation of each boundary and each checklist item; the page
  shows them all. Put first the citation that proves the claim, and give it a `symbol`: the
  comment shows the symbol as the link text, or the file name and line when there is no symbol.
- The comment keeps to a size budget. Over it, the renderer drops diagrams, then output blocks,
  then the last boundaries, and points to the full page. Put the most important boundary first.

## 6. Check and render

From the root of the clone:

```bash
python3 scripts/change_view.py model.json --check . \
  --html /tmp/change-view-<N>.html --markdown /tmp/change-view-<N>.md
```

To see whether the reviewer workflow would post a view, run
`python3 scripts/change_view.py --gate "$BASE" "$HEAD" --check .`. It prints `post` or `skip` and
counts neither tests, docs nor lock files.

`--check` is required, so nothing renders unchecked. `--check .` runs every check against the clone: it must have a remote for the model's `pr.repo` and
hold both commits; `pr.base` must be an ancestor of `pr.head`; `files` must equal
`git diff --numstat --no-renames` between them, count for count; and every citation must name a text file
(not a directory, symlink or binary file) at its side, a line inside it, and its symbol beside that
line. Exit 1 names the field to fix;
exit 3 means the clone cannot answer (fetch the commits, or run from the right clone). Fix every
refusal and run it again. The checks do not prove the prose right; they stop the errors a reader
cannot see.

The model's fields, limits and an example are in [references/model.md](references/model.md).

## 7. Deliver

Reply with the HTML path and the comment. Do not post the comment, attach files, or edit the pull
request unless the user asks. When they do, post `/tmp/change-view-<N>.md` as one comment, and on
later runs edit that comment (it starts with `<!-- change-view`) instead of adding another.

## Rules

- Draw only what the diff and the code it touches show. When you cannot tell what the code does,
  say so in the summary instead of guessing.
- Above about 40 files, list every file but draw boundaries only for the changes that cross one,
  and say which files the view does not cover.
- Write `[redacted]` for any credential, token or customer data in the diff.
