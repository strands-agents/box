#!/usr/bin/env python3
"""Render a change view: a before/after page of what a pull request changes at Box's boundaries.

An agent reads the diff and writes a JSON model (see .agents/skills/change-view/references/model.md).
This script checks the model and renders it. A model's strings come from a pull request, so the
script treats them as untrusted: it escapes every string for the format it lands in, builds every
link itself from the checked repository, commit and path, and the page loads nothing.

Usage:
  change_view.py MODEL.json --check REPO_DIR [--html OUT.html] [--markdown OUT.md] [--html-link URL]
  change_view.py --gate BASE HEAD --check REPO_DIR

--gate prints `post` when the diff from BASE to HEAD is big enough to earn a posted view, else
`skip`. Tests, docs and lock files do not count toward its size.

--check REPO_DIR is required. It checks the model against a git checkout of the pull request's repository that holds
both commits: the checkout must have a remote for the model's repository, base must be an ancestor of head, the model's files and line counts must equal
`git diff --numstat --no-renames base head`, and every citation must name a text file at its commit
(not a directory, symlink or binary file), a line inside it, and a symbol on or within two lines of that line. The model is
written by an agent; these checks stop the errors a reader cannot see.

Exit status: 0 rendered, 1 the model breaks a rule, 2 bad arguments, 3 the checkout cannot be read.
"""

import argparse
import json
import re
import subprocess
import sys
import unicodedata
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import quote

VERSION = 1
KINDS = ("user", "interaction", "stored", "reach")
KIND_LABELS = {
    "user": "What the user sees",
    "interaction": "Calls between components",
    "stored": "What is stored",
    "reach": "What the workload can reach",
}
CHANGES = ("same", "added", "removed", "changed")
GROUPS = ("user", "boundary", "logic", "tests", "docs")
OUTCOMES = ("ok", "warning", "refused", "silent", "error")
SIDES = ("base", "head")

REPO = re.compile(r"(?!\.{1,2}/)[A-Za-z0-9_.-]+/(?!\.{1,2}\Z)[A-Za-z0-9_.-]+")
SHA = re.compile(r"[0-9a-f]{40}")
ACTOR_ID = re.compile(r"[A-Za-z][A-Za-z0-9_]{0,31}")

MAX_TEXT = 600
MAX_LABEL = 120
MAX_ITEMS = 60
MIN_SYMBOL = 3


class ModelError(ValueError):
    """The model breaks a rule. The message names the field."""


class CheckError(RuntimeError):
    """The checkout cannot answer a check; the model may be fine."""


# ── Validation ────────────────────────────────────────────────────────────────


def _obj(value: Any, where: str, required: Tuple[str, ...], optional: Tuple[str, ...] = ()) -> Dict:
    if not isinstance(value, dict):
        raise ModelError(f"{where}: expected an object")
    unknown = sorted(set(value) - set(required) - set(optional))
    if unknown:
        raise ModelError(f"{where}: unknown field {unknown[0]!r}")
    for key in required:
        if key not in value:
            raise ModelError(f"{where}.{key}: required")
    return value


def _text(value: Any, where: str, limit: int = MAX_TEXT, newlines: bool = True) -> str:
    if not isinstance(value, str):
        raise ModelError(f"{where}: expected a string")
    if not value.strip():
        raise ModelError(f"{where}: must not be empty")
    if len(value) > limit:
        raise ModelError(f"{where}: longer than {limit} characters")
    allowed = "\n\t" if newlines else ""
    for char in value:
        if char not in allowed and unicodedata.category(char) in ("Cc", "Cf", "Cs", "Zl", "Zp"):
            # Cf holds the bidirectional overrides that make a path read differently than it is.
            raise ModelError(f"{where}: contains a control or formatting character U+{ord(char):04X}")
    return value


def _list(value: Any, where: str, minimum: int = 0, maximum: int = MAX_ITEMS) -> List:
    if not isinstance(value, list):
        raise ModelError(f"{where}: expected a list")
    if not minimum <= len(value) <= maximum:
        raise ModelError(f"{where}: expected {minimum} to {maximum} items, got {len(value)}")
    return value


def _choice(value: Any, where: str, choices: Tuple[str, ...]) -> str:
    if value not in choices:
        raise ModelError(f"{where}: expected one of {', '.join(choices)}")
    return value


def _count(value: Any, where: str) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or value < 0:
        raise ModelError(f"{where}: expected a non-negative integer")
    return value


def _path(value: Any, where: str) -> str:
    path = _text(value, where, limit=300, newlines=False)
    parts = path.split("/")
    if path.startswith("/") or "\\" in path or any(p in ("", ".", "..") for p in parts):
        raise ModelError(f"{where}: expected a relative repository path")
    return path


def _evidence(value: Any, where: str) -> None:
    item = _obj(value, where, ("path", "side"), ("line", "symbol"))
    _path(item["path"], f"{where}.path")
    _choice(item["side"], f"{where}.side", SIDES)
    if "line" in item and _count(item["line"], f"{where}.line") == 0:
        raise ModelError(f"{where}.line: lines start at 1")
    if "symbol" in item:
        symbol = _text(item["symbol"], f"{where}.symbol", limit=MAX_LABEL, newlines=False)
        if len(symbol.strip()) < MIN_SYMBOL:
            raise ModelError(f"{where}.symbol: at least {MIN_SYMBOL} characters, so it names one place")


def _evidence_list(value: Any, where: str, minimum: int) -> None:
    for i, item in enumerate(_list(value, where, minimum=minimum, maximum=8)):
        _evidence(item, f"{where}[{i}]")


def _sequence(value: Any, where: str, side: str) -> None:
    seq = _obj(value, where, ("actors", "steps"))
    actors = _list(seq["actors"], f"{where}.actors", minimum=1, maximum=7)
    ids = set()
    for i, actor in enumerate(actors):
        a = _obj(actor, f"{where}.actors[{i}]", ("id", "label"))
        if not isinstance(a["id"], str) or not ACTOR_ID.fullmatch(a["id"]):
            raise ModelError(f"{where}.actors[{i}].id: expected a letter then up to 31 letters, digits or _")
        if a["id"] in ids:
            raise ModelError(f"{where}.actors[{i}].id: duplicate {a['id']!r}")
        ids.add(a["id"])
        _text(a["label"], f"{where}.actors[{i}].label", limit=40, newlines=False)
    steps = _list(seq["steps"], f"{where}.steps", minimum=1, maximum=16)
    for i, step in enumerate(steps):
        at = f"{where}.steps[{i}]"
        if not isinstance(step, dict):
            raise ModelError(f"{at}: expected an object")
        if "over" in step:
            s = _obj(step, at, ("over", "label"), ("change", "outcome"))
            if not isinstance(s["over"], str) or s["over"] not in ids:
                raise ModelError(f"{at}.over: unknown actor {s['over']!r}")
        else:
            s = _obj(step, at, ("from", "to", "label"), ("change",))
            for end in ("from", "to"):
                if not isinstance(s[end], str) or s[end] not in ids:
                    raise ModelError(f"{at}.{end}: unknown actor {s[end]!r}")
        _text(s["label"], f"{at}.label", limit=MAX_LABEL, newlines=False)
        change = _choice(s.get("change", "same"), f"{at}.change", CHANGES)
        if side == "before" and change == "added":
            raise ModelError(f"{at}.change: a before step cannot be added")
        if side == "after" and change == "removed":
            raise ModelError(f"{at}.change: an after step cannot be removed")
        if "outcome" in s:
            _choice(s["outcome"], f"{at}.outcome", OUTCOMES)


def _state(value: Any, where: str, side: str) -> None:
    state = _obj(value, where, ("summary",), ("outcome", "output", "sequence"))
    _text(state["summary"], f"{where}.summary")
    if "outcome" in state:
        _choice(state["outcome"], f"{where}.outcome", OUTCOMES)
    if "output" in state:
        _text(state["output"], f"{where}.output", limit=1200)
    if "sequence" in state:
        _sequence(state["sequence"], f"{where}.sequence", side)


def validate(model: Any) -> Dict:
    """Return the model if it follows the schema, else raise ModelError naming the field."""
    m = _obj(model, "model", ("version", "pr", "summary", "boundaries", "files", "checklist"))
    if type(m["version"]) is not int or m["version"] != VERSION:
        raise ModelError(f"model.version: expected {VERSION}")
    pr = _obj(m["pr"], "pr", ("repo", "number", "title", "base", "head"), ("author",))
    if not isinstance(pr["repo"], str) or not REPO.fullmatch(pr["repo"]):
        raise ModelError("pr.repo: expected owner/name")
    if _count(pr["number"], "pr.number") == 0:
        raise ModelError("pr.number: expected a pull request number")
    _text(pr["title"], "pr.title", limit=200, newlines=False)
    for key in ("base", "head"):
        if not isinstance(pr[key], str) or not SHA.fullmatch(pr[key]):
            raise ModelError(f"pr.{key}: expected a full 40-character commit sha")
    if pr["base"] == pr["head"]:
        raise ModelError("pr.base: equals pr.head")
    if "author" in pr:
        _text(pr["author"], "pr.author", limit=60, newlines=False)
    _text(m["summary"], "summary")
    titles = set()
    for i, b in enumerate(_list(m["boundaries"], "boundaries", minimum=1, maximum=10)):
        at = f"boundaries[{i}]"
        _obj(b, at, ("kind", "title", "before", "after", "evidence"))
        _choice(b["kind"], f"{at}.kind", KINDS)
        _text(b["title"], f"{at}.title", limit=MAX_LABEL, newlines=False)
        if b["title"] in titles:
            raise ModelError(f"{at}.title: duplicate {b['title']!r}")
        titles.add(b["title"])
        _state(b["before"], f"{at}.before", "before")
        _state(b["after"], f"{at}.after", "after")
        _evidence_list(b["evidence"], f"{at}.evidence", minimum=1)
    paths = set()
    for i, f in enumerate(_list(m["files"], "files", minimum=1, maximum=400)):
        at = f"files[{i}]"
        _obj(f, at, ("path", "added", "removed", "group"))
        path = _path(f["path"], f"{at}.path")
        if path in paths:
            raise ModelError(f"{at}.path: duplicate {path!r}")
        paths.add(path)
        _count(f["added"], f"{at}.added")
        _count(f["removed"], f"{at}.removed")
        _choice(f["group"], f"{at}.group", GROUPS)
    for i, c in enumerate(_list(m["checklist"], "checklist", minimum=1, maximum=6)):
        at = f"checklist[{i}]"
        _obj(c, at, ("text", "evidence"))
        _text(c["text"], f"{at}.text")
        _evidence_list(c["evidence"], f"{at}.evidence", minimum=1)
    return m


# ── Checks against the checkout ───────────────────────────────────────────────


def _git(repo_dir: Path, *args: str) -> subprocess.CompletedProcess:
    try:
        return subprocess.run(["git", "-C", str(repo_dir), *args], capture_output=True)
    except OSError as error:
        raise CheckError(f"cannot run git: {error}") from error


def parse_numstat(raw: bytes) -> Dict[str, Tuple[int, int]]:
    """Map each path in `git diff --numstat -z --no-renames` output to (added, removed)."""
    stats = {}
    for record in raw.split(b"\0"):
        if not record:
            continue
        parts = record.split(b"\t", 2)
        if len(parts) != 3:
            raise CheckError(f"unexpected numstat record {record[:80]!r}")
        added, removed, path = parts
        stats[path.decode("utf-8", errors="replace")] = (
            0 if added == b"-" else int(added), 0 if removed == b"-" else int(removed))
    return stats


def check_numstat(model: Dict, numstat: Dict[str, Tuple[int, int]]) -> None:
    """Require the model's files and counts to equal the diff's."""
    declared = {f["path"]: (f["added"], f["removed"]) for f in model["files"]}
    for path in sorted(set(numstat) - set(declared)):
        raise ModelError(f"files: {path!r} changed in the diff but is missing")
    for path in sorted(set(declared) - set(numstat)):
        raise ModelError(f"files: {path!r} is not in the diff")
    for path, counts in sorted(declared.items()):
        if counts != numstat[path]:
            raise ModelError(f"files: {path!r} declares +{counts[0]} -{counts[1]}, the diff has "
                             f"+{numstat[path][0]} -{numstat[path][1]}")


def _all_evidence(model: Dict) -> List[Tuple[str, Dict]]:
    found = []
    for i, b in enumerate(model["boundaries"]):
        found += [(f"boundaries[{i}].evidence[{j}]", e) for j, e in enumerate(b["evidence"])]
    for i, c in enumerate(model["checklist"]):
        found += [(f"checklist[{i}].evidence[{j}]", e) for j, e in enumerate(c["evidence"])]
    return found


def symbol_pattern(symbol: str) -> "re.Pattern[str]":
    """Match the symbol as a whole token: no word character may touch a word-character end."""
    word = re.compile(r"[A-Za-z0-9_]")
    left = r"(?<![A-Za-z0-9_])" if word.fullmatch(symbol[0]) else ""
    right = r"(?![A-Za-z0-9_])" if word.fullmatch(symbol[-1]) else ""
    return re.compile(left + re.escape(symbol) + right)


def file_lines(repo_dir: Path, sha: str, path: str) -> Optional[List[str]]:
    """The lines of a text file at a commit, split as git and GitHub count them, or None when the
    path is not a regular text file there (missing, a directory, a symlink, a submodule, binary)."""
    entry = _git(repo_dir, "ls-tree", "-z", sha, "--", path)
    if entry.returncode != 0:
        raise CheckError(f"git cannot list {path} at {sha[:8]}: {entry.stderr.decode(errors='replace').strip()}")
    mode, _, rest = entry.stdout.partition(b" ")
    if not rest.startswith(b"blob ") or mode == b"120000":
        return None
    shown = _git(repo_dir, "cat-file", "blob", f"{sha}:{path}")
    if shown.returncode != 0:
        raise CheckError(f"git cannot read {path} at {sha[:8]}: {shown.stderr.decode(errors='replace').strip()}")
    if b"\0" in shown.stdout:
        return None
    text = shown.stdout.decode("utf-8", errors="replace")
    lines = text.split("\n")
    return lines[:-1] if lines and lines[-1] == "" else lines


def check_repository(model: Dict, repo_dir: Path) -> None:
    """Require the checkout to be the pull request's repository and to hold both commits."""
    pr = model["pr"]
    remotes = _git(repo_dir, "remote", "-v")
    if remotes.returncode != 0:
        raise CheckError(f"{repo_dir} is not a git checkout")
    wanted = re.compile(r"(?:https://|ssh://git@|git@)github\.com[:/]" + re.escape(pr["repo"]) + r"(?:\.git)?/?",
                        re.I)
    urls = [line.split()[1] for line in remotes.stdout.decode(errors="replace").splitlines() if len(line.split()) > 1]
    if not any(wanted.fullmatch(url) for url in urls):
        raise CheckError(f"{repo_dir} has no remote for {pr['repo']}; run the check in a clone of it")
    for side in SIDES:
        if _git(repo_dir, "cat-file", "-e", f"{pr[side]}^{{commit}}").returncode != 0:
            raise CheckError(f"commit {pr[side][:8]} (pr.{side}) is not in {repo_dir}; fetch "
                             f"pull/{pr['number']}/head from the {pr['repo']} remote")
    ancestor = _git(repo_dir, "merge-base", "--is-ancestor", pr["base"], pr["head"])
    if ancestor.returncode not in (0, 1):
        raise CheckError(f"git merge-base failed: {ancestor.stderr.decode(errors='replace').strip()}")
    if ancestor.returncode == 1:
        raise ModelError("pr.base: not an ancestor of pr.head; use `git merge-base <baseRefOid> <head>`")


def check_evidence(model: Dict, repo_dir: Path) -> None:
    """Require each citation to name a file at its commit, a line in it, and a symbol beside it."""
    cache: Dict[Tuple[str, str], Optional[List[str]]] = {}
    for where, e in _all_evidence(model):
        sha = model["pr"][e["side"]]
        key = (sha, e["path"])
        if key not in cache:
            cache[key] = file_lines(repo_dir, sha, e["path"])
        lines = cache[key]
        if lines is None:
            raise ModelError(f"{where}: {e['path']} is not a text file at {e['side']} {sha[:8]}")
        line = e.get("line")
        if line is not None and line > len(lines):
            raise ModelError(f"{where}: {e['path']} has {len(lines)} lines at {e['side']}, not {line}")
        symbol = e.get("symbol")
        if symbol:
            window = lines[max(0, line - 3):line + 2] if line else lines
            pattern = symbol_pattern(symbol)
            if not any(pattern.search(text) for text in window):
                place = f"within two lines of line {line}" if line else "anywhere"
                raise ModelError(f"{where}: {symbol!r} is not {place} in {e['path']} at {e['side']}")


def _top(repo_dir: Path) -> Path:
    """The top of the checkout: paths are repository paths, so every git call runs there."""
    top = _git(repo_dir, "rev-parse", "--show-toplevel")
    if top.returncode != 0:
        raise CheckError(f"{repo_dir} is not a git checkout")
    return Path(top.stdout.decode().strip())


def diff_numstat(repo_dir: Path, base: str, head: str) -> Dict[str, Tuple[int, int]]:
    diff = _git(repo_dir, "diff", "--numstat", "-z", "--no-renames", base, head)
    if diff.returncode != 0:
        raise CheckError(f"git diff failed: {diff.stderr.decode(errors='replace').strip()}")
    return parse_numstat(diff.stdout)


def check(model: Dict, repo_dir: Path) -> None:
    """Every check against the checkout, in the order that gives the clearest refusal."""
    repo_dir = _top(repo_dir)
    check_repository(model, repo_dir)
    check_numstat(model, diff_numstat(repo_dir, model["pr"]["base"], model["pr"]["head"]))
    check_evidence(model, repo_dir)


# ── Gate: which changes earn a posted view ────────────────────────────────────

# Below both sizes a reviewer reads the diff faster than a view of it, so no view is posted.
GATE_FILES = 5
GATE_LINES = 250
# Paths that do not count toward the size: tests (including the test-* crates), docs and lock files.
UNCOUNTED = re.compile(r"""(?x)
    ^test-[^/]+/ | (?:^|/)(?:tests?|testdata|fixtures|docs)/ | (?:^|/)tests?\.rs$
  | (?:^|/)test_[^/]*\.py$ | _tests?\.(?:rs|py)$ | \.(?:test|spec)\.[^/]+$
  | \.(?:md|mdx|txt|snap|lock)$ | (?:^|/)package-lock\.json$
""")


def view_size(numstat: Dict[str, Tuple[int, int]]) -> Tuple[int, int]:
    """The counted files of a diff and the lines they change."""
    counted = [counts for path, counts in numstat.items() if not UNCOUNTED.search(path)]
    return len(counted), sum(added + removed for added, removed in counted)


def worth_a_view(numstat: Dict[str, Tuple[int, int]]) -> bool:
    files, lines = view_size(numstat)
    return files >= GATE_FILES or lines >= GATE_LINES


def gate(repo_dir: Path, base: str, head: str) -> Tuple[bool, str]:
    """Whether the diff from base to head earns a posted view, and why."""
    for name, sha in (("BASE", base), ("HEAD", head)):
        if not SHA.fullmatch(sha):
            raise ModelError(f"--gate {name}: expected a full 40-character commit sha")
    repo_dir = _top(repo_dir)
    for sha in (base, head):
        if _git(repo_dir, "cat-file", "-e", f"{sha}^{{commit}}").returncode != 0:
            raise CheckError(f"commit {sha[:8]} is not in {repo_dir}")
    numstat = diff_numstat(repo_dir, base, head)
    files, lines = view_size(numstat)
    return worth_a_view(numstat), (f"{count(files, 'counted file')}, {count(lines, 'changed line')}; "
                                   f"a view needs {GATE_FILES} files or {GATE_LINES} lines")


# ── Shared helpers ────────────────────────────────────────────────────────────


def _e(text: str) -> str:
    """Escape text for HTML element content and double-quoted attributes."""
    return (text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
            .replace('"', "&quot;").replace("'", "&#x27;"))


def evidence_url(model: Dict, e: Dict) -> str:
    pr = model["pr"]
    anchor = f"#L{e['line']}" if e.get("line") else ""
    return f"https://github.com/{pr['repo']}/blob/{pr[e['side']]}/{quote(e['path'], safe='/')}{anchor}"


def evidence_label(e: Dict) -> str:
    where = e["path"] + (f":{e['line']}" if e.get("line") else "")
    return f"{e['symbol']} ({where})" if e.get("symbol") else where


def pr_url(model: Dict) -> str:
    return f"https://github.com/{model['pr']['repo']}/pull/{model['pr']['number']}"


def totals(model: Dict) -> Tuple[int, int]:
    return sum(f["added"] for f in model["files"]), sum(f["removed"] for f in model["files"])


def count(n: int, noun: str, plural: str = "") -> str:
    return f"{n} {noun if n == 1 else plural or noun + 's'}"


def files_line(model: Dict) -> str:
    added, removed = totals(model)
    return f"{count(len(model['files']), 'file')}, +{added} \u2212{removed}"


def sorted_files(files: List[Dict]) -> List[Dict]:
    return sorted(files, key=lambda f: (-(f["added"] + f["removed"]), f["path"]))


# ── HTML ──────────────────────────────────────────────────────────────────────

CSP = "default-src 'none'; style-src 'unsafe-inline'"

CSS = """
:root{--bg:#fff;--fg:#1f2328;--muted:#59636e;--line:#d1d9e0;--panel:#f6f8fa;
--ok:#1a7f37;--ok-bg:#dafbe1;--bad:#cf222e;--bad-bg:#ffebe9;--warn:#9a6700;--warn-bg:#fff8c5;--accent:#0969da}
@media (prefers-color-scheme:dark){:root{--bg:#0d1117;--fg:#e6edf3;--muted:#9198a1;--line:#3d444d;
--panel:#151b23;--ok:#3fb950;--ok-bg:#12261e;--bad:#f85149;--bad-bg:#25171c;--warn:#d29922;--warn-bg:#272115;--accent:#4493f8}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--fg);font:15px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Helvetica,Arial,sans-serif}
main{max-width:1800px;margin:0 auto;padding:28px 36px 60px}
a{color:var(--accent);text-decoration:none}a:hover{text-decoration:underline}
code,pre,.mono{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:13px}
header{border-bottom:1px solid var(--line);padding-bottom:16px;margin-bottom:20px}
.eyebrow{color:var(--muted);font-size:13px;text-transform:uppercase;letter-spacing:.06em}
h1{font-size:26px;margin:4px 0 8px}h2{font-size:19px;margin:34px 0 12px}h3{font-size:16px;margin:0 0 6px}
.meta{color:var(--muted);font-size:14px}.meta span{margin-right:18px}
.summary{font-size:16px;max-width:1100px;margin:14px 0 0}
.caveat{margin-top:12px;font-size:13px;color:var(--muted);border-left:3px solid var(--warn);padding:2px 10px}
.boundary{border:1px solid var(--line);border-radius:10px;margin:18px 0;overflow:hidden}
.boundary>.head{padding:12px 16px;border-bottom:1px solid var(--line);background:var(--panel);display:flex;gap:12px;align-items:baseline;flex-wrap:wrap}
.kind{font-size:12px;font-weight:600;text-transform:uppercase;letter-spacing:.05em;color:var(--muted)}
.cols{display:grid;grid-template-columns:1fr 1fr}
.col{padding:14px 16px;min-width:0}.col+.col{border-left:1px solid var(--line)}
.side{font-size:12px;font-weight:700;letter-spacing:.06em;text-transform:uppercase;margin-bottom:6px}
.before .side{color:var(--muted)}.after .side{color:var(--accent)}
.outcome{display:inline-block;font-size:12px;font-weight:600;border-radius:6px;padding:1px 8px;margin-left:8px}
.o-ok{color:var(--ok);background:var(--ok-bg)}.o-refused{color:var(--bad);background:var(--bad-bg)}
.o-error{color:var(--bad);background:var(--bad-bg)}.o-silent,.o-warning{color:var(--warn);background:var(--warn-bg)}
.files{color:var(--muted);font-size:14px;margin:6px 0 0}.files code{color:var(--fg)}
pre{background:var(--panel);border:1px solid var(--line);border-radius:6px;padding:10px 12px;white-space:pre-wrap;word-break:break-word;margin:10px 0 0}
svg{display:block;max-width:100%;height:auto;margin-top:10px}
.evidence{padding:8px 16px 12px;border-top:1px dashed var(--line);font-size:13px;color:var(--muted)}
.evidence a,ol.check .ev a{margin-right:14px}
.legend{display:flex;gap:18px;font-size:13px;color:var(--muted);margin:6px 0 0}
.legend i{display:inline-block;width:22px;height:0;border-top:2px solid;vertical-align:middle;margin-right:6px}
ol.check{padding-left:22px}ol.check li{margin:8px 0}ol.check .ev{display:block;font-size:13px}
.groups{color:var(--muted);font-size:14px}
@media (max-width:1000px){.cols{grid-template-columns:1fr}.col+.col{border-left:0;border-top:1px solid var(--line)}}
"""

OUTCOME_TEXT = {"ok": "works", "warning": "warning", "refused": "refused", "silent": "fails silently",
                "error": "error"}
# Up to this many files, a sentence lists them; a chart and a table earn their space only above it.
CHART_MIN_FILES = 3
STROKE = {"same": "var(--muted)", "added": "var(--ok)", "removed": "var(--bad)", "changed": "var(--warn)"}
MARK = {"same": "", "added": "+ ", "removed": "\u2212 ", "changed": "~ "}
MAX_LINES = 3


def wrap(text: str, width: int, max_lines: int = MAX_LINES) -> List[str]:
    """Wrap text to lines of about `width` characters; end with an ellipsis if any text is cut."""
    words, lines, line = text.split(), [], ""
    for word in words:
        while len(word) > width:
            if line:
                lines.append(line)
                line = ""
            lines.append(word[:width])
            word = word[width:]
        if line and len(line) + 1 + len(word) > width:
            lines.append(line)
            line = word
        else:
            line = f"{line} {word}".strip()
    if line:
        lines.append(line)
    if len(lines) > max_lines:
        lines = lines[:max_lines]
        lines[-1] = lines[-1][:max(1, width - 1)].rstrip() + "\u2026"
    return lines


def render_sequence(seq: Dict, title: str, uid: str = "s") -> str:
    """Draw a sequence diagram as inline SVG: actors as columns, steps as rows, change by color."""
    actors = seq["actors"]
    order = [a["id"] for a in actors]
    col, pad_x, top = 190, 30, 58
    last = order[-1]
    # Room for a self-call label on the last column, which has no column to its right.
    right = 150 if any(st.get("from") == st.get("to") == last for st in seq["steps"]) else 0
    width = pad_x * 2 + col * len(actors) + right
    x = {a: pad_x + col * i + col // 2 for i, a in enumerate(order)}
    rows, y = [], top + 18
    for step in seq["steps"]:
        self_call = "over" not in step and step["from"] == step["to"]
        if "over" in step:
            chars = (col - 24) // 7
        elif self_call:
            chars = 34
        else:
            chars = max(18, col * abs(order.index(step["to"]) - order.index(step["from"])) // 7 - 2)
        lines = wrap(MARK[step.get("change", "same")] + step["label"], chars)
        height = 16 * len(lines) + (34 if "over" in step else 30 if self_call else 22)
        rows.append((step, lines, y))
        y += height + 8
    height = y + 10
    out = [f'<svg viewBox="0 0 {width} {height}" width="{width}" role="img" aria-label="{_e(title)}">',
           "<defs>"] + [
        f'<marker id="{uid}-{c}" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" '
        f'orient="auto-start-reverse"><path d="M0,0L10,5L0,10z" fill="{STROKE[c]}"/></marker>' for c in CHANGES
    ] + ["</defs>"]
    for a in actors:
        cx = x[a["id"]]
        out.append(f'<line x1="{cx}" y1="{top}" x2="{cx}" y2="{height - 6}" stroke="var(--line)" stroke-dasharray="3 4"/>')
        out.append(f'<rect x="{cx - col // 2 + 10}" y="8" width="{col - 20}" height="{top - 18}" rx="7" '
                   f'fill="var(--panel)" stroke="var(--line)"/>')
        out.append(f'<text x="{cx}" y="{8 + (top - 18) // 2 + 5}" text-anchor="middle" font-size="13" '
                   f'font-weight="600" fill="var(--fg)">{_e(a["label"])}</text>')
    for step, lines, y0 in rows:
        change = step.get("change", "same")
        color, dash = STROKE[change], ' stroke-dasharray="6 5"' if change == "removed" else ""
        out.append(f"<g><title>{_e(MARK[change] + step['label'])}</title>")
        if "over" in step:
            cx, w = x[step["over"]], col - 16
            h = 16 * len(lines) + 16
            fill = {"refused": "var(--bad-bg)", "error": "var(--bad-bg)", "silent": "var(--warn-bg)",
                    "warning": "var(--warn-bg)",
                    "ok": "var(--ok-bg)"}.get(step.get("outcome", ""), "var(--panel)")
            out.append(f'<rect x="{cx - w // 2}" y="{y0}" width="{w}" height="{h}" rx="6" fill="{fill}" '
                       f'stroke="{color}"{dash}/>')
            for i, text in enumerate(lines):
                out.append(f'<text x="{cx}" y="{y0 + 20 + 16 * i}" text-anchor="middle" font-size="12.5" '
                           f'fill="var(--fg)">{_e(text)}</text>')
            out.append("</g>")
            continue
        x1, x2 = x[step["from"]], x[step["to"]]
        ly = y0 + 16 * len(lines) + 4
        for i, text in enumerate(lines):
            tx = (x1 + x2) // 2 if x1 != x2 else x1 + 12
            anchor = "middle" if x1 != x2 else "start"
            out.append(f'<text x="{tx}" y="{y0 + 12 + 16 * i}" text-anchor="{anchor}" font-size="12.5" '
                       f'fill="var(--fg)">{_e(text)}</text>')
        if x1 == x2:
            out.append(f'<path d="M{x1},{ly + 2} h40 v14 h-38" fill="none" stroke="{color}" stroke-width="2"'
                       f'{dash} marker-end="url(#{uid}-{change})"/>')
        else:
            end = x2 - 6 if x2 > x1 else x2 + 6
            out.append(f'<line x1="{x1}" y1="{ly}" x2="{end}" y2="{ly}" stroke="{color}" stroke-width="2"'
                       f'{dash} marker-end="url(#{uid}-{change})"/>')
        out.append("</g>")
    out.append("</svg>")
    return "".join(out)


def _link(href: str, text: str, cls: str = "") -> str:
    klass = f' class="{cls}"' if cls else ""
    return f'<a href="{_e(href)}" target="_blank" rel="noopener noreferrer"{klass}>{_e(text)}</a>'


def _evidence_links(model: Dict, items: List[Dict]) -> str:
    return "".join(_link(evidence_url(model, e), evidence_label(e), "mono") for e in items)


def _state_html(state: Dict, side: str, title: str, uid: str) -> str:
    outcome = state.get("outcome")
    badge = f'<span class="outcome o-{outcome}">{OUTCOME_TEXT[outcome]}</span>' if outcome else ""
    parts = [f'<div class="col {side}"><div class="side">{side}{badge}</div><div>{_e(state["summary"])}</div>']
    if "output" in state:
        parts.append(f"<pre>{_e(state['output'])}</pre>")
    if "sequence" in state:
        parts.append(render_sequence(state["sequence"], f"{title}, {side}", f"{uid}{side[0]}"))
    parts.append("</div>")
    return "".join(parts)


def render_file_chart(files: List[Dict]) -> str:
    rows = sorted_files(files)
    biggest = max([max(f["added"], f["removed"]) for f in rows] + [1])
    label_w, half, row_h = 470, 300, 26
    width, height = label_w + half * 2 + 40, row_h * len(rows) + 16
    mid = label_w + half
    out = [f'<svg viewBox="0 0 {width} {height}" width="{width}" role="img" aria-label="Lines changed per file">',
           f'<line x1="{mid}" y1="0" x2="{mid}" y2="{height}" stroke="var(--line)"/>']
    for i, f in enumerate(rows):
        y = 8 + i * row_h
        path = f["path"] if len(f["path"]) <= 60 else "\u2026" + f["path"][-59:]
        out.append(f'<g><title>{_e(f["path"])}</title><text x="{label_w - 12}" y="{y + 15}" text-anchor="end" '
                   f'font-size="12.5" font-family="ui-monospace,Menlo,monospace" fill="var(--fg)">{_e(path)}</text></g>')
        # Leave room on each side for the count label, so a long bar never runs it into the path.
        rw, aw = (half - 44) * f["removed"] // biggest, (half - 44) * f["added"] // biggest
        if f["removed"]:
            out.append(f'<rect x="{mid - rw}" y="{y + 3}" width="{max(rw, 2)}" height="16" rx="3" fill="var(--bad)"/>')
        if f["added"]:
            out.append(f'<rect x="{mid}" y="{y + 3}" width="{max(aw, 2)}" height="16" rx="3" fill="var(--ok)"/>')
        out.append(f'<text x="{mid - rw - 6}" y="{y + 15}" text-anchor="end" font-size="12" fill="var(--bad)">'
                   f'\u2212{f["removed"]}</text>')
        out.append(f'<text x="{mid + aw + 6}" y="{y + 15}" font-size="12" fill="var(--ok)">+{f["added"]}</text>')
    out.append("</svg>")
    return "".join(out)


def render_html(model: Dict) -> str:
    pr = model["pr"]
    by_group: Dict[str, List[Dict]] = {}
    for f in model["files"]:
        by_group.setdefault(f["group"], []).append(f)
    title = f"Change view: #{pr['number']} {pr['title']}"
    meta = [f"<span>{_link(pr_url(model), pr['repo'] + '#' + str(pr['number']))}</span>"]
    if pr.get("author"):
        meta.append(f"<span>by {_e(pr['author'])}</span>")
    meta.append(f'<span class="mono">{pr["base"][:8]} \u2192 {pr["head"][:8]}</span>')
    meta.append(f"<span>{files_line(model)}</span>")
    body = [
        '<!doctype html><html lang="en"><head><meta charset="utf-8">',
        f'<meta http-equiv="Content-Security-Policy" content="{CSP}">',
        '<meta name="viewport" content="width=device-width,initial-scale=1">',
        f"<title>{_e(title)}</title><style>{CSS}</style></head><body><main>",
        f'<header><div class="eyebrow">Change view</div><h1>{_e(pr["title"])}</h1>',
        f'<div class="meta">{"".join(meta)}</div><p class="summary">{_e(model["summary"])}</p>',
        '<div class="caveat">An agent drew this from the diff at the head commit. Each claim links to '
        "the code it rests on; check the code before you approve.</div>",
    ]
    body.append("</header>")
    body.append(f"<h2>Boundaries this change crosses ({len(model['boundaries'])})</h2>")
    # The legend explains the diagrams' line styles, so it shows only when there is a diagram.
    if any("sequence" in b[side] for b in model["boundaries"] for side in ("before", "after")):
        body.append('<div class="legend"><span><i style="border-color:var(--ok)"></i>added</span>'
                    '<span><i style="border-color:var(--bad);border-top-style:dashed"></i>removed</span>'
                    '<span><i style="border-color:var(--warn)"></i>changed</span>'
                    '<span><i style="border-color:var(--muted)"></i>unchanged</span></div>')
    for n, b in enumerate(model["boundaries"]):
        body.append(f'<section class="boundary"><div class="head"><span class="kind">{KIND_LABELS[b["kind"]]}</span>'
                    f'<h3>{_e(b["title"])}</h3></div><div class="cols">')
        body.append(_state_html(b["before"], "before", b["title"], f"b{n}"))
        body.append(_state_html(b["after"], "after", b["title"], f"b{n}"))
        body.append(f'</div><div class="evidence">Evidence: {_evidence_links(model, b["evidence"])}</div></section>')
    body.append('<h2>Reviewer checklist</h2><ol class="check">')
    for c in model["checklist"]:
        body.append(f'<li>{_e(c["text"])}<span class="ev">{_evidence_links(model, c["evidence"])}</span></li>')
    body.append("</ol>")
    if len(model["files"]) < CHART_MIN_FILES:
        listed = ", ".join(f"<code>{_e(f['path'])}</code> +{f['added']} \u2212{f['removed']}"
                           for f in sorted_files(model["files"]))
        body.append(f'<p class="files">Files: {listed}</p>')
    else:
        body.append(f'<h2>Files</h2>{render_file_chart(model["files"])}<p class="groups">')
        body.append(" \u00b7 ".join(f"{g}: {count(len(by_group[g]), 'file')}"
                                    f" (+{sum(f['added'] for f in by_group[g])} \u2212{sum(f['removed'] for f in by_group[g])})"
                                    for g in GROUPS if g in by_group))
        body.append("</p>")
    body.append("</main></body></html>\n")
    return "".join(body)


# ── Markdown (a pull request comment) ─────────────────────────────────────────

# Every change view comment starts with MARKER; the full line names the head it describes, so a
# later run can tell a view of this head from a stale one.
MARKER = "<!-- change-view"


def marker_line(head: str) -> str:
    return f"{MARKER} head={head} -->"
# Characters that can start markup anywhere in a line: escapes, code, emphasis, strikethrough,
# links and images, HTML and entities, and table cells.
INLINE = re.compile(r"([\\`*_~\[\]<>&|])")


def _md(text: str) -> str:
    """Make text inert in a GitHub comment while leaving ordinary punctuation readable.

    Every mark that can start inline markup is backslash-escaped, so no link, image, HTML, entity,
    emphasis or table break survives. The `:` of `://` and the `.` of `www.` are escaped, so no bare
    URL becomes a link. A leading mark and a leading `1.` are escaped, so no block starts. A
    zero-width space after `@`, `#` and `GH-` stops mentions and issue references. GitHub reads
    math from the rendered text, where a backslash is gone, so each `$` is wrapped in a span."""
    # Leading spaces would indent a code block.
    text = INLINE.sub(r"\\\1", text.replace("\n", " ").replace("\t", " ").lstrip(" "))
    text = re.sub(r":(?=//)", r"\\:", text)
    text = re.sub(r"(?i)(?<![A-Za-z0-9])(www)\.", r"\1\\.", text)
    text = re.sub(r"[@#]", lambda found: "\\" + found.group(0) + "\u200b", text)
    text = re.sub(r"(?i)(?<![A-Za-z0-9])(gh-)(?=\d)", "\\1\u200b", text)
    text = text.replace("$", "<span>$</span>")
    text = re.sub(r"^(\d{1,9})([.)])", r"\1\\\2", text)
    if text and text[0] in "!\"%'()+,-./:;=?^{}":
        text = "\\" + text
    return text


def _code(text: str) -> str:
    """A code span that the text cannot close: its fence is longer than any backtick run in it."""
    fence = "`" * (max((len(run) for run in re.findall(r"`+", text)), default=0) + 1)
    pad = " " if text.startswith("`") or text.endswith("`") else ""
    return f"{fence}{pad}{text}{pad}{fence}"


def _md_link(text_markdown: str, url: str) -> str:
    return f"[{text_markdown}]({url})"


def _mermaid(text: str) -> str:
    """Make text safe in a Mermaid sequence label; entity codes keep it readable."""
    codes = {"#": "#35;", '"': "#quot;", ";": "#59;", "<": "#lt;", ">": "#gt;", "%": "#37;",
             "\n": " ", "\t": " "}
    return re.sub(r'[#";<>%\n\t]', lambda found: codes[found.group(0)], text)


def render_mermaid(seq: Dict) -> str:
    """A Mermaid sequence diagram. Participants get generated ids (p1, p2, ...), so no model id is
    ever read as Mermaid syntax; the model's ids only connect steps to actors."""
    ids = {a["id"]: f"p{i}" for i, a in enumerate(seq["actors"], 1)}
    lines = ["sequenceDiagram"]
    for a in seq["actors"]:
        lines.append(f'    participant {ids[a["id"]]} as {_mermaid(a["label"])}')
    for step in seq["steps"]:
        change = step.get("change", "same")
        label = _mermaid(MARK[change] + step["label"])
        if "over" in step:
            lines.append(f'    Note over {ids[step["over"]]}: {label}')
        else:
            arrow = "--x" if change == "removed" else "->>"
            lines.append(f'    {ids[step["from"]]}{arrow}{ids[step["to"]]}: {label}')
    return "\n".join(lines)


def short_label(e: Dict) -> str:
    """A citation's link text: its symbol, or its file name and line. The link holds the path."""
    if e.get("symbol"):
        return e["symbol"]
    return e["path"].rsplit("/", 1)[-1] + (f":{e['line']}" if e.get("line") else "")


def _md_evidence(model: Dict, items: List[Dict]) -> str:
    """One link per claim: the first citation. The page shows every citation."""
    e = items[0]
    return _md_link(_code(short_label(e)), evidence_url(model, e))


def _outcomes(b: Dict) -> str:
    """The outcomes of a boundary, shown only when one side does not simply work."""
    before, after = (b[side].get("outcome") for side in ("before", "after"))
    if before in (None, "ok") and after in (None, "ok"):
        return ""
    if before and after:
        return f" ({OUTCOME_TEXT[before]} \u2192 {OUTCOME_TEXT[after]})"
    side, outcome = ("before", before) if before else ("after", after)
    return f" ({side}: {OUTCOME_TEXT[outcome]})"


# The comment's visible length, not counting link targets. Above it, diagrams go first, then
# output blocks, then boundaries from the end; the full page keeps everything.
COMMENT_BUDGET = 3000


def visible_length(text: str) -> int:
    # Only the renderer's own links: _md escapes every `]` that comes from the model.
    return len(re.sub(r"(?<!\\)\]\(https://[^)\s]*\)", "]", text))


def _boundary_md(model: Dict, b: Dict, diagrams: bool, outputs: bool) -> List[str]:
    out = [f"**{_md(b['title'])}**{_outcomes(b)}: {_md(b['before']['summary'])} \u2192 "
           f"{_md(b['after']['summary'])}", ""]
    for side in ("before", "after"):
        state = b[side]
        if outputs and "output" in state:
            fence = "~" * max(3, max((len(r) for r in re.findall(r"~+", state["output"])), default=0) + 1)
            out += [f"_{side.capitalize()}:_", "", fence + "text", state["output"], fence, ""]
        if diagrams and "sequence" in state:
            out += [f"_{side.capitalize()}:_", "", "```mermaid", render_mermaid(state["sequence"]), "```", ""]
    return out + [_md_evidence(model, b["evidence"]), ""]


def _compose(model: Dict, html_link: Optional[str], diagrams: bool, outputs: bool, shown: int) -> str:
    pr = model["pr"]
    boundaries = model["boundaries"]
    out = [marker_line(pr["head"]), f"**Change view** \u00b7 {count(len(boundaries), 'boundary', 'boundaries')} "
                   f"\u00b7 {files_line(model)}", "", _md(model["summary"]), "", "**Check before you approve**", ""]
    for i, c in enumerate(model["checklist"], 1):
        out.append(f"{i}. {_md(c['text'])} ({_md_evidence(model, c['evidence'])})")
    out += ["", "<details><summary>Before \u2192 after at each boundary</summary>", ""]
    for b in boundaries[:shown]:
        out += _boundary_md(model, b, diagrams, outputs)
    sides = [b[side] for b in boundaries for side in ("before", "after")]
    cut = [count(len(boundaries) - shown, "more boundary", "more boundaries")] if shown < len(boundaries) else []
    cut += [] if diagrams or not any("sequence" in state for state in sides) else ["the diagrams"]
    cut += [] if outputs or not any("output" in state for state in sides) else ["the output blocks"]
    if cut:
        where = "are on the full page" if html_link else "are left out to keep this short"
        out += [f"_{' and '.join(cut).capitalize()} {where}._", ""]
    out += ["</details>", ""]
    footer = f"<sub>Drawn by an agent from the diff at {pr['head'][:8]}. Check the linked code before you approve.</sub>"
    out += [(_md_link("Full page", html_link) + " \u00b7 " if html_link else "") + footer, ""]
    return "\n".join(out)


def render_markdown(model: Dict, html_link: Optional[str] = None) -> str:
    """The pull request comment: the summary and checklist in view, each boundary's before and after
    folded below them, kept within COMMENT_BUDGET."""
    total = len(model["boundaries"])
    tiers = [(True, True, total), (False, True, total), (False, False, total)]
    tiers += [(False, False, shown) for shown in range(total - 1, 0, -1)]
    for diagrams, outputs, shown in tiers:
        text = _compose(model, html_link, diagrams, outputs, shown)
        if visible_length(text) <= COMMENT_BUDGET:
            return text
    return text


# ── CLI ───────────────────────────────────────────────────────────────────────

HTTPS_LINK = re.compile(r"https://[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?(?::\d{1,5})?(?:/[A-Za-z0-9._~%!$&'*+,;=:@/-]*)?")


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Check and render a change view model.")
    parser.add_argument("model", type=Path, nargs="?")
    parser.add_argument("--check", type=Path, metavar="REPO_DIR", required=True,
                        help="a clone of the pull request's repository holding both commits")
    parser.add_argument("--gate", nargs=2, metavar=("BASE", "HEAD"),
                        help="print post if the diff from BASE to HEAD earns a posted view, else skip")
    parser.add_argument("--html", type=Path, help="write the page here")
    parser.add_argument("--markdown", type=Path, help="write a pull request comment here")
    parser.add_argument("--html-link", help="an https URL of the page, linked from the comment")
    args = parser.parse_args(argv)
    if args.gate:
        if args.model or args.html or args.markdown or args.html_link:
            print("change-view: --gate takes no model and writes nothing", file=sys.stderr)
            return 2
        try:
            post, reason = gate(args.check, *args.gate)
        except ModelError as error:
            print(f"change-view: {error}", file=sys.stderr)
            return 2
        except CheckError as error:
            print(f"change-view: cannot check: {error}", file=sys.stderr)
            return 3
        print("post" if post else "skip")
        print(f"change-view: {reason}", file=sys.stderr)
        return 0
    if not args.model:
        print("change-view: give a model, or --gate BASE HEAD", file=sys.stderr)
        return 2
    if args.html_link and not HTTPS_LINK.fullmatch(args.html_link):
        print("change-view: --html-link must be a plain https URL", file=sys.stderr)
        return 2
    if not args.html and not args.markdown:
        print("change-view: give --html, --markdown, or both", file=sys.stderr)
        return 2
    try:
        text = args.model.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as error:
        print(f"change-view: cannot read {args.model}: {error}", file=sys.stderr)
        return 2
    try:
        model = validate(json.loads(text))
        check(model, args.check)
    except (ModelError, ValueError, RecursionError) as error:
        print(f"change-view: {error}", file=sys.stderr)
        return 1
    except CheckError as error:
        print(f"change-view: cannot check: {error}", file=sys.stderr)
        return 3
    outputs = [(args.html, render_html(model)), (args.markdown, render_markdown(model, args.html_link))]
    for path, content in outputs:
        if path:
            try:
                path.write_text(content, encoding="utf-8")
            except OSError as error:
                print(f"change-view: cannot write {path}: {error}", file=sys.stderr)
                return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
