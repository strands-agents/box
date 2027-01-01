#!/usr/bin/env python3
"""Deterministic diff-accuracy check for review comments (the critic's first check).

Usage: check-comments.py <output_dir>/diff.txt <comments.json>

<comments.json> is a JSON array, or an object with a "comments" array, of
{"id", "file_path", "code_context", "comment", ...}. A comment passes when its file_path is in
the diff and every non-blank line of code_context matches, in order, consecutive lines of one
hunk for that file. Each line may be copied with or without its diff marker; surrounding
whitespace is ignored. Tests: test_check_comments.py beside this script.

Prints {"passed": [...], "rejected": [{"id", "reason"}]} and exits 1 when any comment was
rejected, 2 on bad input.

Requires: python3.
"""
import json
import re
import sys


def hunks_by_file(diff_path):
    files, current, hunk = {}, None, None
    for raw in open(diff_path, encoding="utf-8", errors="replace"):
        line = raw.rstrip("\n")
        m = re.match(r"^diff --git a/(.+?) b/(.+)$", line)
        if m:
            current = m.group(2)
            files.setdefault(current, [])
            hunk = None
        elif current and line.startswith("@@"):
            hunk = []
            files[current].append(hunk)
        elif hunk is not None and line[:1] in ("+", "-", " ") and line[1:].strip():
            # Inside a hunk, a line starting with +++ or --- is content (an added "++" or a
            # removed "--" line); the file headers come before the first @@ and never reach here.
            # Blank lines are skipped, as they are in code_context.
            hunk.append((line.strip(), line[1:].strip()))
    return files


def line_matches(diff_line, want):
    """A wanted line may be copied with or without its +, - or space marker."""
    raw, text = diff_line
    return want in (raw, text)


def matches(hunk, wanted):
    n = len(wanted)
    return any(
        all(line_matches(hunk[i + j], w) for j, w in enumerate(wanted))
        for i in range(len(hunk) - n + 1)
    )


def main():
    if len(sys.argv) != 3:
        print(__doc__.strip().splitlines()[2], file=sys.stderr)
        return 2
    files = hunks_by_file(sys.argv[1])
    data = json.load(open(sys.argv[2]))
    comments = data.get("comments", []) if isinstance(data, dict) else data
    passed, rejected = [], []
    for c in comments:
        cid = c.get("id", "?")
        # Blank lines, with or without a marker, are skipped on both sides.
        wanted = [l.strip() for l in str(c.get("code_context", "")).splitlines()
                  if l.strip() not in ("", "+", "-")]
        if c.get("file_path") not in files:
            rejected.append({"id": cid, "reason": f"file_path {c.get('file_path')!r} is not in the diff"})
        elif not wanted:
            rejected.append({"id": cid, "reason": "code_context is empty"})
        elif not any(matches(h, wanted) for h in files[c["file_path"]]):
            rejected.append({"id": cid, "reason": "code_context does not match consecutive lines of any hunk"})
        else:
            passed.append(c)
    print(json.dumps({"passed": passed, "rejected": rejected}, indent=2))
    return 1 if rejected else 0


if __name__ == "__main__":
    sys.exit(main())
