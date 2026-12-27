#!/bin/bash
# test.sh: checks of vm-run.sh and the fake docker that need no VM and no
# root. Run from the repository root: scripts/kernel-tests/test.sh
set -u
here=$(cd "$(dirname "$0")" && pwd)
t=$(mktemp -d)
trap 'rm -rf "$t"' EXIT
fail=0
check() { if eval "$2"; then echo "ok   $1"; else echo "FAIL $1"; fail=1; fi; }

# vm-run.sh with a docker whose first run fails and second run works: the
# suite stops at once, and cleanup gets no empty ID.
mkdir -p "$t/repo/scripts/kernel-tests/bin" "$t/repo/pkg/ebpf/gadgets/enforce_file/runtime" "$t/dir"
cp "$here/vm-run.sh" "$t/repo/scripts/kernel-tests/"
cat >"$t/repo/scripts/kernel-tests/bin/docker" <<EOF
#!/bin/bash
case \$1 in
run) n=\$(cat "$t/runs" 2>/dev/null || echo 0); echo \$((n + 1)) >"$t/runs"
	[ "\$n" = 0 ] && exit 1
	printf '%064d\n' 2 ;;
rm) for a in "\${@:2}"; do printf '[%s]\n' "\$a"; done >>"$t/rm" ;;
esac
EOF
printf '#!/bin/sh\ntouch %s/ran\n' "$t" >"$t/dir/file.test"
chmod +x "$t/repo/scripts/kernel-tests/bin/docker" "$t/dir/file.test"
(cd "$t/repo" && KERNEL_TEST_ROOT=1 scripts/kernel-tests/vm-run.sh "$t/dir" ci file) >"$t/out" 2>&1
rc=$?
check "vm-run.sh fails when a container does not start" '[ $rc != 0 ]'
check "vm-run.sh starts no second container after a failed one" '[ "$(cat "$t/runs")" = 1 ]'
check "vm-run.sh does not run the suite" '[ ! -e "$t/ran" ]'
check "vm-run.sh passes no empty ID to docker rm" '! grep -q "^\[\]$" "$t/rm" 2>/dev/null'

# The fake docker refuses an empty or malformed ID before any cleanup.
for id in "" . .. ../x "$(printf '%063d' 0)" "$(printf '%064d' 0)/x"; do
	"$here/bin/docker" rm -f "$id" >/dev/null 2>&1
	rc=$?
	check "docker rm -f '$id' is refused" '[ $rc != 0 ]'
done
exit $fail
