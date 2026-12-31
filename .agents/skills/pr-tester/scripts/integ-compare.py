#!/usr/bin/env python3
"""Compare two test-integ verdict.json files (base vs head) case by case.

Usage: integ-compare.py <base-results-dir-or-verdict.json> <head-results-dir-or-verdict.json>
Prints both verdicts and counts, every case whose result differs, and the shared failures with
their notes, so a RED head can be shown to fail exactly as base does. Exit 1 if any case differs.
"""
import json
import sys
from pathlib import Path


def load(arg: str):
    path = Path(arg)
    if path.is_dir():
        path = path / "verdict.json"
    verdict = json.loads(path.read_text())
    return verdict, {row["id"]: row for row in verdict["results"]}


def main() -> int:
    if len(sys.argv) != 3:
        print(__doc__.strip(), file=sys.stderr)
        return 2
    base, base_rows = load(sys.argv[1])
    head, head_rows = load(sys.argv[2])
    for name, verdict in (("base", base), ("head", head)):
        print(f"{name}: {verdict['verdict']} {verdict['counts']}")

    differ = sorted(
        case for case in base_rows.keys() | head_rows.keys()
        if base_rows.get(case, {}).get("result") != head_rows.get(case, {}).get("result")
    )
    for case in differ:
        before = base_rows.get(case, {}).get("result", "absent")
        after = head_rows.get(case, {}).get("result", "absent")
        print(f"DIFFERS {case}: base={before} head={after} {head_rows.get(case, {}).get('note', '')}")

    shared = sorted(c for c, row in head_rows.items()
                    if row["result"] == "FAIL" and base_rows.get(c, {}).get("result") == "FAIL")
    if shared:
        print(f"failing on both ({len(shared)}):")
        for case in shared:
            print(f"  {case}: {head_rows[case].get('note', '')[:160]}")
    print("identical" if not differ else f"{len(differ)} case(s) differ")
    return 1 if differ else 0


if __name__ == "__main__":
    sys.exit(main())
