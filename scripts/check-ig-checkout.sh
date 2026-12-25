#!/usr/bin/env bash
# check-ig-checkout.sh DIR COMMIT: fail unless the git checkout DIR is at
# COMMIT (a full or abbreviated commit id) with no tracked change. The
# Makefile runs it after each build step that reads the inspektor-gadget
# checkout and before the result is cached or exported, so the result never
# carries the name of a revision it was not built from.
set -euo pipefail
# Only DIR selects the repository, never an inherited git environment.
unset GIT_DIR GIT_WORK_TREE GIT_COMMON_DIR GIT_INDEX_FILE GIT_OBJECT_DIRECTORY GIT_ALTERNATE_OBJECT_DIRECTORIES GIT_PREFIX
[[ $# == 2 && -n $1 && -n $2 ]] || { echo "usage: $0 DIR COMMIT" >&2; exit 2; }
dir=$1 commit=$2
head=$(git -C "$dir" rev-parse --verify "HEAD^{commit}") || { echo "check-ig-checkout: $dir: no HEAD" >&2; exit 1; }
want=$(git -C "$dir" rev-parse --verify --quiet "$commit^{commit}") || { echo "check-ig-checkout: $dir: unknown commit $commit" >&2; exit 1; }
if [[ $head != "$want" ]]; then
	echo "check-ig-checkout: $dir is at $head, not $want" >&2
	exit 1
fi
# A path marked assume-unchanged (h) or skip-worktree (S) hides its changes
# from git diff: every tracked path must have the plain tag H.
tags=$(git -C "$dir" ls-files -v) || { echo "check-ig-checkout: $dir: cannot list the index" >&2; exit 1; }
flagged=$(grep -v '^H ' <<<"$tags" | head -n 3 || true)
if [[ -n $flagged ]]; then
	echo "check-ig-checkout: $dir has index flags that hide changes: $flagged" >&2
	exit 1
fi
if ! git -C "$dir" diff --quiet HEAD --; then
	echo "check-ig-checkout: $dir has tracked changes against $want" >&2
	exit 1
fi
