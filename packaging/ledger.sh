#!/bin/bash
# Only the protected upload job advances the data-only branch. Never force a write.
set -euo pipefail
test "$GITHUB_REPOSITORY" = HAKUAGOD/Logsentry
test "$GITHUB_REF" = refs/heads/main
test -s ledger.db
export GIT_AUTHOR_NAME='github-actions[bot]'
export GIT_AUTHOR_EMAIL='41898282+github-actions[bot]@users.noreply.github.com'
export GIT_COMMITTER_NAME="$GIT_AUTHOR_NAME" GIT_COMMITTER_EMAIL="$GIT_AUTHOR_EMAIL"
parent=()
if [[ -n "$PARENT" ]]; then parent=(-p "$PARENT"); fi
blob=$(git hash-object -w ledger.db)
tree=$(printf '100644 blob %s\tledger.db\n' "$blob" | git mktree)
[[ "$1" = reserve || "$1" = publish ]]
[[ "$GITHUB_RUN_ID" =~ ^[1-9][0-9]*$ ]]
[[ "$1" != publish || -n "$PARENT" ]]
label=$(jq -er '"b\(.build_seq)-r\(.recipe) \(.sha)"' <<<"$BUNDLE")
binding=$(git hash-object --stdin <<<"$BUNDLE")
identity="$label run=$GITHUB_RUN_ID bundle=$binding"
message="$1 $identity"
if [[ "$1" = publish ]]; then
  owner=$(git show -s --format='%B' "$PARENT")
  [[ "$owner" = "reserve $identity" ]]
fi
ref=refs/heads/release-ledger
current=$(git ls-remote --refs origin "$ref")
tip=${current%%$'\t'*}
if [[ "$tip" = "$PARENT" ]]; then
  commit=$(git commit-tree "$tree" "${parent[@]}" -m "$message")
else
  # A GitHub failed-job rerun retains the original reservation artifact and
  # run ID. Never rebase an old lease onto another run's (or published) tip.
  [[ "$1" = reserve && -n "$tip" ]]
  saved=$(git show -s --format='%P:%T:%B' "$tip")
  if [[ "$saved" != "$PARENT:$tree:$message" ]]; then
    echo 'Release ledger changed; refusing a stale reservation' >&2
    exit 1
  fi
  commit=$tip
fi
git push origin "$commit:$ref"
echo "PARENT=$commit" >> "$GITHUB_ENV"
