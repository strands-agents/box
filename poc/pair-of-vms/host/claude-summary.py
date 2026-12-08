#!/usr/bin/env python3
"""PROTOTYPE: summarise a Claude stream-json transcript: turns, wall, cost, tool calls and errors."""
import collections, json, sys
calls, errors, result = collections.Counter(), [], None
names = {}
for line in open(sys.argv[1]):
    try:
        d = json.loads(line)
    except ValueError:
        continue
    if d.get("type") == "result":
        result = d
    for part in (d.get("message") or {}).get("content") or []:
        if not isinstance(part, dict):
            continue
        if part.get("type") == "tool_use":
            calls[part["name"]] += 1; names[part["id"]] = part["name"]
        elif part.get("type") == "tool_result" and part.get("is_error"):
            text = part.get("content")
            text = text if isinstance(text, str) else json.dumps(text)
            errors.append((names.get(part.get("tool_use_id"), "?"), text[:200]))
if result:
    print(f"turns={result.get('num_turns')} wall={result.get('duration_ms', 0)/1000:.0f}s "
          f"cost=${result.get('total_cost_usd', 0):.2f} subtype={result.get('subtype')}")
print("tool calls:", dict(calls))
print("tool errors:", len(errors))
for name, text in errors:
    print("  ", name, text.replace("\n", " "))
if result:
    print("--- result\n" + (result.get("result") or "")[:3000])
