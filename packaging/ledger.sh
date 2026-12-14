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
commit=$(git commit-tree "$tree" "${parent[@]}" -m "$1 $(jq -r '"b\(.build_seq)-r\(.recipe) \(.sha)"' <<<"$BUNDLE")")
git push origin "$commit:refs/heads/release-ledger"
echo "PARENT=$commit" >> "$GITHUB_ENV"
