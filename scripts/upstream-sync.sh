#!/usr/bin/env bash
# Fast-forward this copy's main and tags to UPSTREAM_SYNC_SOURCE, as docs/dev/upstream-sync.md describes.
set -euo pipefail

fail() {
  echo "::error::$*"
  exit 1
}

: "${UPSTREAM_SYNC_SOURCE:?}" "${GITHUB_REPOSITORY:?}"
server="${GITHUB_SERVER_URL:-https://github.com}"
name='^[A-Za-z0-9-]+/[A-Za-z0-9_.-]+$'
[[ $UPSTREAM_SYNC_SOURCE =~ $name && ${UPSTREAM_SYNC_SOURCE#*/} != . && ${UPSTREAM_SYNC_SOURCE#*/} != .. ]] ||
  fail "UPSTREAM_SYNC_SOURCE must be owner/name, not '$UPSTREAM_SYNC_SOURCE'."
[[ ${UPSTREAM_SYNC_SOURCE,,} != "${GITHUB_REPOSITORY,,}" ]] ||
  fail "UPSTREAM_SYNC_SOURCE names this repository; set it only in a copy."

if [[ -n ${UPSTREAM_SYNC_TOKEN:-} ]]; then
  token=$UPSTREAM_SYNC_TOKEN
  credential=UPSTREAM_SYNC_TOKEN
else
  token=${GITHUB_TOKEN:?}
  credential=GITHUB_TOKEN
fi

source_url="$server/$UPSTREAM_SYNC_SOURCE.git"
copy_url="$server/$GITHUB_REPOSITORY.git"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
git init -q --bare "$work/repo"
export GIT_DIR="$work/repo"
# The credential goes only to the copy; the source is fetched anonymously.
basic=$(printf 'x-access-token:%s' "$token" | base64 | tr -d '\n')
copy=(-c "http.$copy_url.extraheader=AUTHORIZATION: basic $basic")

git fetch -q --no-tags "$source_url" \
  '+refs/heads/main:refs/source/main' '+refs/tags/*:refs/source-tags/*'
upstream=$(git rev-parse refs/source/main)
copy_main=$(git "${copy[@]}" ls-remote "$copy_url" refs/heads/main | cut -f1)

refspecs=()
if [[ -z $copy_main ]]; then
  refspecs+=(refs/source/main:refs/heads/main)
elif [[ $copy_main != "$upstream" ]]; then
  git "${copy[@]}" fetch -q --no-tags "$copy_url" '+refs/heads/main:refs/copy/main'
  git merge-base --is-ancestor "$copy_main" "$upstream" ||
    fail "main has commits that $UPSTREAM_SYNC_SOURCE does not. Move them to a branch; the sync only fast-forwards."
  refspecs+=(refs/source/main:refs/heads/main)
fi

declare -A copy_tags=()
while read -r oid ref; do
  [[ $ref == *'^{}' ]] || copy_tags[${ref#refs/tags/}]=$oid
done < <(git "${copy[@]}" ls-remote --tags "$copy_url")
moved=()
while read -r oid tag; do
  if [[ -z ${copy_tags[$tag]:-} ]]; then
    refspecs+=("refs/source-tags/$tag:refs/tags/$tag")
  elif [[ ${copy_tags[$tag]} != "$oid" ]]; then
    moved+=("$tag")
  fi
done < <(git for-each-ref --format='%(objectname) %(refname:lstrip=2)' refs/source-tags)
((${#moved[@]} == 0)) ||
  fail "These tags point elsewhere in this copy than in $UPSTREAM_SYNC_SOURCE: ${moved[*]}. Delete or rename them here."

if ((${#refspecs[@]} == 0)); then
  echo "Already in sync with $UPSTREAM_SYNC_SOURCE at ${upstream:0:12}."
  exit 0
fi

if ! git "${copy[@]}" push -q --atomic "$copy_url" "${refspecs[@]}" 2> "$work/push.err"; then
  cat "$work/push.err" >&2
  if [[ $credential == GITHUB_TOKEN ]] &&
    grep -qi 'refusing to allow a GitHub App to create or update workflow' "$work/push.err"; then
    fail "$UPSTREAM_SYNC_SOURCE changed workflow files since the last sync, and GITHUB_TOKEN cannot push those. Add an UPSTREAM_SYNC_TOKEN secret with Contents and Workflows write on this repository."
  elif grep -qiE 'GH013|rule violation|protected branch' "$work/push.err"; then
    [[ $credential == GITHUB_TOKEN ]] &&
      fail "A ruleset or branch protection refused the push. Add an UPSTREAM_SYNC_TOKEN secret whose owner can bypass it for main."
    fail "A ruleset or branch protection refused the push. Let the owner of UPSTREAM_SYNC_TOKEN bypass it for main."
  fi
  fail "The push with $credential was refused."
fi
echo "Synced ${#refspecs[@]} ref(s) from $UPSTREAM_SYNC_SOURCE; main is at ${upstream:0:12}."
