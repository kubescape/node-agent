#!/usr/bin/env bash
#
# check-startgate-release.sh
#
# Release gate for the NRI start gate (pkg/sandboxpolicy/startgate). Since
# S9 the start gate is in release builds (the Go constant startGateBuildable
# is true) and is opt-in: node-agent runs it only with the configuration key
# sandboxPolicyStartGateEnabled, which defaults to false. This script is the
# pipeline half of that rule. build/Dockerfile runs it on the binaries the
# image ships, in the builder stage, before they are copied into the image.
# A release build must still never carry the test-only build tag
# startgate_vmtest: the tag selected the S5/S6 VM test builds, and a build
# that names it is a test recipe, not a release.
#
# Usage:
#   scripts/check-startgate-release.sh [--binaries-only]
#       --tags <tags|none> <binary>... [--without-startgate <binary>]...
#       [--tags <tags|none> ...]...
#
#   --tags               the exact -tags the release build used ("none" for
#                        no tags) for the binaries after it, up to the next
#                        --tags (e.g. node-agent is built with
#                        fence_retirement_helper, sbom-scanner with none).
#                        Required before the first binary.
#   <binary>             a release binary that links the start gate (e.g.
#                        node-agent). At least one is required.
#   --without-startgate  a release binary that does not link the start gate
#                        (e.g. sbom-scanner).
#   --binaries-only      skip the source-tree checks (rules 4 and 5); the
#                        binary checks (rules 1 to 3) always run.
#
# It fails (exit 1) when:
#   1. --tags, or every start-gate binary, is missing;
#   2. the declared tags, or GOFLAGS, carry startgate_vmtest;
#   3. a binary's own content does not match the source tree:
#      - pkg/sandboxpolicy/startgate/buildable.go does not declare exactly
#        one `const startGateBuildable = true|false` (the expected marker), or
#      - a start-gate binary lacks the marker
#        kubescape-startgate-buildable=<that value>, or carries the other one
#        (pkg/sandboxpolicy/startgate buildMarker, derived at compile time
#        from startGateBuildable; it survives -ldflags='-s -w' and cross
#        builds), or
#      - a --without-startgate binary carries either marker, or
#      - its recorded -tags (go version -m) differ from the ones declared
#        for it or carry startgate_vmtest, or its build info cannot be read;
#   4. (tree) under each start-gate binary's declared tags,
#      pkg/sandboxpolicy/startgate does not compile buildable.go, buildable.go
#      has a build constraint, or another file declares startGateBuildable
#      (no tag may swap the constant);
#   5. (tree) under each start-gate binary's declared tags, the start gate is
#      not proven off by default: the config tests
#      (TestSandboxStartGateDefaultOff, TestSandboxStartGateRequiresSandboxPolicy)
#      and the key-off tests (TestS5GateOffEnableChangesNothing,
#      TestS6DefaultBuildBehavesAsMain, TestS9RecordNeverRan) must run and
#      pass.
set -u
cd "$(dirname "$0")/.." || exit 1
fail=0
bad() { echo "FAIL: $*"; fail=1; }
# norm turns a --tags value into the sorted comma list go version -m
# records ("none" is empty).
norm() {
	local t=$1
	[ "$t" = none ] && t=""
	echo "${t//,/ }" | tr ' ' '\n' | sed '/^$/d' | sort | paste -sd, -
}
want="" tagsSet=0 treeChecks=1
bins=() binTags=() without=() withoutTags=() declared=()
while [ $# -gt 0 ]; do
	case "$1" in
	--tags)
		[ $# -ge 2 ] || { echo "FAIL: --tags needs a value"; exit 1; }
		want=$(norm "$2") tagsSet=1
		declared+=("$want")
		shift 2
		;;
	--without-startgate)
		[ $# -ge 2 ] || { echo "FAIL: --without-startgate needs a binary"; exit 1; }
		[ $tagsSet -eq 1 ] || { echo "FAIL: --tags <tags|none> is required before $2"; exit 1; }
		without+=("$2") withoutTags+=("$want")
		shift 2
		;;
	--binaries-only)
		treeChecks=0
		shift
		;;
	*)
		[ $tagsSet -eq 1 ] || { echo "FAIL: --tags <tags|none> is required before $1"; exit 1; }
		bins+=("$1") binTags+=("$want")
		shift
		;;
	esac
done
[ $tagsSet -eq 1 ] || { echo "FAIL: --tags <tags|none> is required"; exit 1; }
[ ${#bins[@]} -gt 0 ] || { echo "FAIL: at least one release binary that links the start gate is required"; exit 1; }
for t in "${declared[@]}"; do
	case ",$t,$(go env GOFLAGS)," in
	*startgate_vmtest*) bad "the release build carries the test-only tag startgate_vmtest (tags [$t], GOFLAGS [$(go env GOFLAGS)])" ;;
	esac
done
SRC=pkg/sandboxpolicy/startgate/buildable.go
expect=$(sed -nE 's/^const startGateBuildable = (true|false)$/\1/p' "$SRC" 2>/dev/null)
case "$expect" in
true) other=false ;;
false) other=true ;;
*) bad "$SRC does not declare exactly one const startGateBuildable = true|false [$expect]"; expect=unknown other=unknown ;;
esac
MARK=kubescape-startgate-buildable=$expect
OTHER=kubescape-startgate-buildable=$other
echo "expected start-gate marker: $MARK"
checkbin() { # binary, links the start gate (1) or not (0), declared tags
	local bin=$1 links=$2 want=$3 info got
	[ -f "$bin" ] || { bad "$bin: no such binary"; return; }
	if [ "$links" = 1 ]; then
		grep -q -a -F "$MARK" "$bin" || bad "$bin lacks $MARK: it was not built from this tree's start gate constant"
		if grep -q -a -F "$OTHER" "$bin"; then bad "$bin carries $OTHER: it does not match this tree's start gate constant"; fi
	else
		if grep -q -a -F "kubescape-startgate-buildable=" "$bin"; then bad "$bin was declared without the start gate but links it"; fi
	fi
	if ! info=$(go version -m "$bin" 2>&1); then
		bad "$bin: cannot read its build info: $info"
		return
	fi
	got=$(echo "$info" | sed -nE 's/^[[:space:]]+build[[:space:]]+-tags=(.*)$/\1/p' | tr ',' '\n' | sed '/^$/d' | sort | paste -sd, -)
	echo "$bin: recorded tags [$got]"
	[ "$got" = "$want" ] || bad "$bin was built with tags [$got], not the declared [$want]"
	case ",$got," in *startgate_vmtest*) bad "$bin was built with startgate_vmtest" ;; esac
}
for i in "${!bins[@]}"; do checkbin "${bins[$i]}" 1 "${binTags[$i]}"; done
for i in "${!without[@]}"; do checkbin "${without[$i]}" 0 "${withoutTags[$i]}"; done
[ $treeChecks -eq 1 ] && while read -r want; do
	files=$(go list -tags "$want" -f '{{join .GoFiles " "}}' ./pkg/sandboxpolicy/startgate) || bad "go list failed"
	echo "startgate files under tags [$want]: $files"
	case " $files " in *" buildable.go "*) ;; *) bad "buildable.go is not compiled" ;; esac
	if grep -q '^//go:build' "$SRC"; then bad "$SRC has a build constraint"; fi
	decl=$(grep -l -E '^const startGateBuildable[[:space:]]*=' pkg/sandboxpolicy/startgate/*.go)
	[ "$decl" = "$SRC" ] || bad "startGateBuildable is declared in [${decl//$'\n'/ }], not only in $SRC"
	for run in './pkg/config/ ^(TestSandboxStartGateDefaultOff|TestSandboxStartGateRequiresSandboxPolicy)$' \
		'./pkg/sandboxpolicy/integration/ ^(TestS5GateOffEnableChangesNothing|TestS6DefaultBuildBehavesAsMain|TestS9RecordNeverRan)$'; do
		pkg=${run%% *} re=${run#* }
		out=$(go test -count=1 -tags "$want" -v -run "$re" "$pkg" 2>&1) || bad "go test $pkg failed under tags [$want]"
		echo "$out" | grep -E -- '^(--- |ok|FAIL)' || true
		# shellcheck disable=SC2016 # the characters to delete, not an expansion
		for name in $(echo "$re" | tr -d '^$()' | tr '|' ' '); do
			echo "$out" | grep -q -- "^--- PASS: $name " || bad "the start gate is not proven off by default under tags [$want]: $name did not pass"
		done
	done
done < <(printf '%s\n' "${binTags[@]}" | sort -u)
[ $fail -eq 0 ] && echo "PASS: the release binaries match the start gate constant, and the gate is off by default"
exit $fail
