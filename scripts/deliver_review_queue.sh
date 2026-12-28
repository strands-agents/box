#!/usr/bin/env bash
set -euo pipefail

snapshot="$RUNNER_TEMP/review-queue.json"
response="$RUNNER_TEMP/response.json"
invoke() {
  aws lambda invoke --function-name "$PUBLISHER" --payload "fileb://$1" "$response" |
    jq -e '.StatusCode == 200 and .FunctionError == null' > /dev/null
}

jq -e '.preview == true' "$snapshot" > /dev/null
invoke "$snapshot"
python3 scripts/collect_review_queue.py "$snapshot" --verify-preview "$response"
if [[ "$PUBLISH" == true ]]; then
  jq '.preview = false' "$snapshot" > "$RUNNER_TEMP/publish.json"
  invoke "$RUNNER_TEMP/publish.json"
  jq -e '.status == "updated" or .status == "posted" or .status == "superseded"' "$response" > /dev/null
fi
