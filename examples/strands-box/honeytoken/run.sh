#!/usr/bin/env bash
set -euo pipefail

if [[ "$(uname -s)" != Linux ]]; then
    echo "skipping: the honeytoken example requires Linux"
    exit 0
fi

cd "$(dirname "$0")"
target_dir=$(cargo metadata --locked --no-deps --format-version 1 |
    python3 -c 'import json, sys; print(json.load(sys.stdin)["target_directory"])')
exec python3 demo.py --box "$target_dir/debug/strands-box"
