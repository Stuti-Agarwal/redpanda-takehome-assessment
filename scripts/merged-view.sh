#!/bin/sh
# The merged view: every open PR into the base, merged in PR-number order onto the base in a throwaway worktree, then gofmt, go vet and make test (go test -race and the Connect tests) on the result.
# `make merged-view` locally; the merged-view job in .github/workflows/ci.yml runs the same script. Needs git, gh (signed in, or GH_TOKEN) and, for the Connect tests, docker.
# A conflict is reported as the PR pair and the files, the merge is aborted and the next PR tried; any conflict fails the run before the tests.
# The merges use a throwaway identity on the command line only; no git config is written. The worktree is removed on exit.

set -eu
cd "$(dirname "$0")/.."
base=feature/merge-reach-confidence

# Under .tmp/ (gitignored) because docker on colima only mounts the home directory, and make test-connect mounts the tree.
mkdir -p .tmp
wt=$(mktemp -d "$PWD/.tmp/merged-view.XXXXXX")
trap 'git worktree remove --force "$wt" 2>/dev/null || rmdir "$wt"' EXIT

git fetch -q origin "$base"
base_sha=$(git rev-parse FETCH_HEAD)
git worktree add -q --detach "$wt" "$base_sha"

# 100 is the largest page GitHub returns; a full page fails below, so no open PR is silently left out.
prs=$(gh pr list --base "$base" --state open --limit 100 --json number,headRefName --jq 'sort_by(.number)[] | "\(.number) \(.headRefName)"')
[ "$(printf '%s\n' "$prs" | grep -c .)" -lt 100 ] || { echo "100 or more open PRs: raise --limit"; exit 1; }
echo "base $base at $base_sha"

merged=""   # "<number>:<sha>" of each PR merged so far
failed=0
while read -r n head; do
  [ -n "$n" ] || continue
  case "$n" in *[!0-9]*) echo "bad PR number from gh: $n"; exit 1 ;; esac
  # refs/pull/<n>/head also holds PRs from forks, and needs no trust in the branch name.
  git -C "$wt" fetch -q origin "refs/pull/$n/head"
  sha=$(git -C "$wt" rev-parse FETCH_HEAD)
  if out=$(git -C "$wt" -c user.name=ci -c user.email=ci@invalid merge -q --no-edit "$sha" 2>&1); then
    echo "merged #$n $head"
    merged="$merged $n:$sha"
    continue
  fi
  files=$(git -C "$wt" diff --name-only --diff-filter=U)
  # A merge that stopped for any other reason (a hook, unrelated histories) leaves nothing to abort: show git's own message.
  [ -n "$files" ] || { echo "merging #$n $head failed:"; echo "$out"; exit 1; }
  git -C "$wt" merge --abort
  failed=1
  # The other side of the pair: each PR merged earlier that changed one of the conflicted files; none means the base itself.
  with=""
  for m in $merged; do
    # shellcheck disable=SC2086 # $files is a newline list of paths, split on purpose
    [ -z "$(git -C "$wt" diff --name-only "$base_sha...${m#*:}" -- $files)" ] || with="$with #${m%%:*}"
  done
  echo "CONFLICT #$n $head with${with:- the base}:"
  printf '  %s\n' $files
done <<EOF
$prs
EOF

[ "$failed" = 0 ] || { echo "merged view failed: resolve the conflicts above"; exit 1; }

# A subshell, so the exit trap removes the worktree from outside it.
(
  cd "$wt"
  test -z "$(gofmt -l .)" || { gofmt -l .; exit 1; }
  go vet ./...
  make test
)
echo "merged view ok"
