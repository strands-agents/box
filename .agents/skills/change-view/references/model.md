# Change view model

`scripts/change_view.py` refuses a model that breaks any rule below and names the field.

## Example

```json
{
  "version": 1,
  "pr": {"repo": "strands-agents/box", "number": 785, "title": "fix(box): ...",
         "base": "<merge base, 40 hex>", "head": "<head commit, 40 hex>", "author": "akujane"},
  "summary": "A box.toml with two MCP servers whose names fold together now fails to load.",
  "unchanged": ["policy crate API", "stored records and history"],
  "boundaries": [{
    "kind": "user",
    "title": "Loading box.toml",
    "before": {"summary": "It loads; one server serves no tools.", "outcome": "silent"},
    "after": {
      "summary": "It fails to load and names both servers.",
      "outcome": "refused",
      "output": "invalid MCP server \"a_b\": ...",
      "sequence": {
        "actors": [{"id": "load", "label": "config load"}, {"id": "policy", "label": "policy crate"}],
        "steps": [
          {"from": "load", "to": "policy", "label": "composition check", "change": "added"},
          {"over": "load", "label": "load error", "outcome": "refused", "change": "added"}
        ]
      }
    },
    "evidence": [{"path": "crates/box/src/record/config/mcp.rs", "side": "head", "line": 205,
                  "symbol": "refuse_a_shared_namespace"}]
  }],
  "files": [{"path": "crates/box/src/record/config/mcp.rs", "added": 160, "removed": 0, "group": "logic"}],
  "checklist": [{"text": "A box.toml that loaded before now fails to load.",
                 "evidence": [{"path": "crates/box/src/record/config/mcp.rs", "side": "head", "line": 205}]}]
}
```

`evidence` belongs to a boundary, not to a side. `sequence` belongs to a side.

## Top level

| Field | Type | Rule |
|---|---|---|
| `version` | integer | `1` |
| `pr` | object | See below |
| `summary` | string | What the change does at its boundaries, in one or two sentences |
| `unchanged` | list of strings | Optional, at most 12. Frozen surfaces the change leaves alone |
| `boundaries` | list | 1 to 10. Titles are unique |
| `files` | list | Every file in the diff, once |
| `checklist` | list | 1 to 6, most consequential first |

## `pr`

| Field | Rule |
|---|---|
| `repo` | `owner/name` |
| `number` | The pull request number |
| `title` | The pull request title |
| `base` | The merge base of the pull request's base branch and its head: a full 40-character sha |
| `head` | The head commit: a full 40-character sha, different from `base` |
| `author` | Optional login |

Every link is built from `repo`, the commit of the citation's side, and its path.

## Boundary

| Field | Rule |
|---|---|
| `kind` | `user`, `interaction`, `stored` or `reach` |
| `title` | Short name of the boundary, one line |
| `before`, `after` | A side, below |
| `evidence` | 1 to 8 citations |

A side has `summary` (required), `outcome` (`ok`, `warning`, `refused`, `error` or `silent`), `output`
(exact text a user sees, up to 1200 characters), and `sequence`.

A `sequence` has `actors` and `steps`:

- `actors`: 1 to 7, each `{id, label}`. `id` is a letter followed by up to 31 letters, digits or
  `_`; it only connects steps to actors, and the Mermaid diagram uses generated ids instead. `label`
  is one line of at most 40 characters.
- `steps`: 1 to 16. A step is a message `{from, to, label, change}` or a note
  `{over, label, change, outcome}`. `from`, `to` and `over` name an actor `id`; a message with `from`
  equal to `to` is a call within one component. `change` is `same` (the default), `added`, `removed`
  or `changed`. A label is one line; a label longer than its diagram can show ends with an ellipsis,
  and the page shows the whole label on hover.

## Citation

| Field | Rule |
|---|---|
| `path` | Relative path in the repository, naming a text file at `side`: not a directory, symlink, submodule or binary file |
| `side` | `base` or `head` |
| `line` | Optional, from 1, at most the file's line count at `side` |
| `symbol` | Optional, at least 3 characters, matched as a whole name. With `line`, it must appear on that line or within two lines of it; without, anywhere in the file |

## File

`{path, added, removed, group}`. `group` is `user`, `boundary`, `logic`, `tests` or `docs`.
`--check` requires the list to equal `git diff --numstat --no-renames <base> <head>`: a renamed file
is a removed path and an added path. A binary file, an empty new file and a mode-only change are
each listed, with 0 and 0.

## Checklist item

`{text, evidence}` with 1 to 8 citations.

## Limits

Strings hold no control or formatting characters (bidirectional overrides included). Summaries,
outputs and checklist text may hold newlines and tabs; titles, labels, paths and symbols are one
line. Summaries and checklist text are at most 600 characters, titles and labels 120, actor labels
40, paths 300.
