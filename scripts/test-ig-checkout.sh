#!/usr/bin/env bash
# test-ig-checkout.sh: the Makefile's inspektor-gadget checkout on a local
# two-commit repository. Each commit gets its own worktree of one shared
# clone; a checkout that is not at its commit, or has a tracked change, fails
# ig-checkout-verify, the check the product image and gadget builds run before
# their result is cached or exported.
set -euo pipefail
# The fixture never touches the caller's repository.
unset GIT_DIR GIT_WORK_TREE GIT_COMMON_DIR GIT_INDEX_FILE GIT_OBJECT_DIRECTORY GIT_ALTERNATE_OBJECT_DIRECTORIES GIT_PREFIX
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
fail() { echo "FAIL: $*" >&2; exit 1; }
src=$tmp/src dir=$tmp/product-images
git init -q "$src"
git -C "$src" -c user.name=t -c user.email=t@t commit -q --allow-empty -m a
echo b >"$src/f"
git -C "$src" add f
git -C "$src" -c user.name=t -c user.email=t@t commit -q -m b
a=$(git -C "$src" rev-parse --short=12 HEAD~1) b=$(git -C "$src" rev-parse --short=12 HEAD)
mk() { make -s --no-print-directory PRODUCT_IMAGES_DIR="$dir" IG_PRODUCT_REPO="file://$src" "$@"; }

mk ig-checkout IG_PRODUCT_COMMIT="$a" >/dev/null || fail "ig-checkout $a"
mk ig-checkout IG_PRODUCT_COMMIT="$b" >/dev/null || fail "ig-checkout $b"
[[ $(git -C "$dir/ig-$a" rev-parse --short=12 HEAD) == "$a" ]] || fail "the $a checkout moved when $b was checked out"
[[ $(git -C "$dir/ig-$b" rev-parse --short=12 HEAD) == "$b" ]] || fail "the $b checkout is not at $b"
mk ig-checkout-verify IG_PRODUCT_COMMIT="$a" >/dev/null || fail "verify of a checkout at its commit"

# A checkout moved to another commit, even by its own worktree, fails.
git -C "$dir/ig-$a" -c advice.detachedHead=false checkout -q "$b"
if mk ig-checkout-verify IG_PRODUCT_COMMIT="$a" 2>"$tmp/err"; then fail "verify passed with HEAD at $b"; fi
grep -q "is at" "$tmp/err" || fail "unexpected refusal: $(cat "$tmp/err")"
git -C "$dir/ig-$a" checkout -q "$a"

# A tracked change fails.
echo x >"$dir/ig-$b/f"
if mk ig-checkout-verify IG_PRODUCT_COMMIT="$b" 2>"$tmp/err"; then fail "verify passed with a tracked change"; fi
grep -q "tracked changes" "$tmp/err" || fail "unexpected refusal: $(cat "$tmp/err")"

# An inherited git environment that names another, clean repository does not
# change the verdict.
git init -q "$tmp/other"
git -C "$tmp/other" -c user.name=t -c user.email=t@t commit -q --allow-empty -m other
if GIT_DIR=$tmp/other/.git GIT_WORK_TREE=$tmp/other mk ig-checkout-verify IG_PRODUCT_COMMIT="$b" 2>"$tmp/err"; then fail "verify passed with GIT_DIR set to another repository"; fi
grep -q "tracked changes" "$tmp/err" || fail "unexpected refusal with GIT_DIR set: $(cat "$tmp/err")"
git -C "$dir/ig-$b" checkout -q -- f

# A change hidden by assume-unchanged or skip-worktree fails.
for flag in --assume-unchanged --skip-worktree; do
	git -C "$dir/ig-$b" update-index "$flag" f
	echo x >"$dir/ig-$b/f"
	if mk ig-checkout-verify IG_PRODUCT_COMMIT="$b" 2>"$tmp/err"; then fail "verify passed with a $flag edit"; fi
	grep -q "index flags" "$tmp/err" || fail "unexpected refusal with $flag: $(cat "$tmp/err")"
	git -C "$dir/ig-$b" update-index "--no-${flag#--}" f
	git -C "$dir/ig-$b" checkout -q -- f
done
mk ig-checkout-verify IG_PRODUCT_COMMIT="$b" >/dev/null || fail "verify of the restored checkout"
echo "test-ig-checkout: ok"
