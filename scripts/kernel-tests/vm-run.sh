#!/bin/bash
# vm-run.sh DIR TAG SUITE [test flags...]: runs one enforcement kernel test
# suite (file, network or privilege) inside a vimto VM, as root, from the
# repository root. DIR holds what build.sh made with TAG. Example:
#
#   sudo vimto -kernel <image> -memory 4096M exec -- \
#     scripts/kernel-tests/vm-run.sh "$PWD/.kernel-tests" local file
#
# vimto runs the command in a chroot. The kernel refuses CLONE_NEWUSER in a
# chroot, and the root barrier self-test needs it, so the script first moves
# into a mount namespace whose root is a bind mount of the VM root, with
# /dev, /proc, /sys and the shared directories (the repository and DIR)
# bound in. (A recursive bind of / would also take the share vimto mounts
# over it.)
set -eu -o pipefail
[ $# -ge 3 ] || { echo "usage: $0 DIR TAG SUITE [test flags...]" >&2; exit 2; }
dir=$(cd "$1" && pwd) tag=$2 suite=$3
shift 3
repo=$(pwd)

if [ -z "${KERNEL_TEST_ROOT:-}" ]; then
	mountpoint -q /sys/fs/cgroup || mount -t cgroup2 none /sys/fs/cgroup
	mkdir -p /dev/shm
	mountpoint -q /dev/shm || mount -t tmpfs -o mode=1777 shm /dev/shm
	exec unshare -m bash -c '
		set -e
		mount --make-rprivate /
		n=/tmp/kernel-test-root
		mkdir -p "$n"
		mount --bind / "$n"
		for m in /dev /proc /sys "$1" "$2"; do
			mkdir -p "$n$m"
			mount --rbind "$m" "$n$m"
		done
		cd "$n"
		mkdir -p .old
		pivot_root . .old
		umount -l /.old
		cd "$1"
		shift 2
		KERNEL_TEST_ROOT=1 exec "$@"' vm-run "$repo" "$dir" "$0" "$dir" "$tag" "$suite" "$@"
fi

export PATH=$repo/scripts/kernel-tests/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
export FAKEDOCKER_BINDS=$dir
echo "vm-run: $suite on $(uname -r), $(nproc) CPUs, CI=${CI:-unset}"
cd "$repo/pkg/ebpf/gadgets/enforce_${suite%%-*}/runtime"
ids=()
trap 'docker rm -f "${ids[@]}" >/dev/null 2>&1 || true' EXIT
# start [run flags...]: starts a container and adds its ID to ids, or stops
# the suite. Only IDs of started containers reach the cleanup.
start() {
	local id
	id=$(docker run -d "$@") && [ -n "$id" ] || { echo "vm-run: docker run -d $* failed" >&2; exit 1; }
	ids+=("$id")
}
case $suite in
file | file-default-caps)
	# The bound container needs CAP_SYS_ADMIN (mounts, the barrier syscalls)
	# and CAP_SYS_PTRACE; TestGadgetWithInspektorGadgetAlone's security
	# attributes case needs it without CAP_SYS_ADMIN, so file-default-caps
	# runs that case with Docker's default capabilities.
	# Excluded: the healthcheck case needs Docker's healthcheck runner.
	if [ "$suite" = file ]; then
		caps=(--cap-add SYS_ADMIN --cap-add SYS_PTRACE)
		sel=(-test.skip 'TestGadgetWithInspektorGadgetAlone/^(exec_and_healthcheck_under_write_default_deny|security_attributes_keep_the_capability_check)$')
		want=
	else
		caps=()
		sel=(-test.run 'TestGadgetWithInspektorGadgetAlone/^security_attributes_keep_the_capability_check$')
		# A selection that matches no subtest still passes: require the case.
		# Not with test flags of the caller, which may select other tests.
		want=
		[ $# -gt 0 ] || want='--- PASS: TestGadgetWithInspektorGadgetAlone/security_attributes_keep_the_capability_check '
	fi
	start "${caps[@]}"
	start
	env FILE_KERNEL_TEST=1 FILE_IMAGE_ARCHIVE="$dir/file.tar" FILE_IMAGE="enforce_file:$tag" \
		FILE_CONTAINER_ID="${ids[0]}" FILE_CGROUP_PATH="/kernel-test/${ids[0]}" \
		FILE_OTHER_CONTAINER_ID="${ids[1]}" FILE_HELPER_BINARY="$dir/file-helper" FILE_MEMORY_HELPER="$dir/memread" \
		"$dir/file.test" -test.v -test.count=1 -test.timeout=10m "${sel[@]}" "$@" |
		awk -v want="$want" '{ print; fflush() } want != "" && index($0, want) { seen = 1 }
			END { if (want != "" && !seen) { print "vm-run: no \"" want "\" line" >"/dev/stderr"; exit 1 } }' ;;
privilege)
	# Excluded: TestTaskAllocCoexistence needs a container whose /bin/sh is
	# busybox; the runtime hook tests need runc and a busybox root file
	# system (PRIVILEGE_ROOTFS).
	sel=(-test.skip '^(TestTaskAllocCoexistence|TestRuntimeHooksJudgedWithoutExemption|TestRuntimeHooksAreNotArmed|TestExactStrictParentDeniesDescendants|TestWrongRuntimeNamespaceStillJudgesWorkload)$')
	start --cap-add SYS_ADMIN
	env PRIVILEGE_KERNEL_TEST=1 PRIVILEGE_IMAGE_ARCHIVE="$dir/privilege.tar" PRIVILEGE_IMAGE="enforce_privilege:$tag" \
		PRIVILEGE_CONTAINER_ID="${ids[0]}" PRIVILEGE_CGROUP_PATH="/kernel-test/${ids[0]}" \
		"$dir/privilege.test" -test.v -test.count=1 -test.timeout=10m "${sel[@]}" "$@" ;;
network)
	# The VM has no network device but lo: sit0 is the route that the
	# egress probes leave by.
	ip link set sit0 up
	ip addr add 10.99.0.1/32 dev sit0
	ip route add default dev sit0
	ip -6 addr add 2001:db8:ffff::1/128 dev sit0
	ip -6 route add default dev sit0
	# Excluded: the docker run case needs a container runtime that starts a
	# container in a bound parent cgroup (NETWORK_PARENT_CGROUP).
	sel=(-test.skip 'TestGadgetWithInspektorGadgetAlone/^docker_run_under_default_deny$')
	env NETWORK_KERNEL_TEST=1 NETWORK_LOCAL_CGROUPS=1 NETWORK_IMAGE_ARCHIVE="$dir/network.tar" NETWORK_IMAGE="enforce_network:$tag" \
		"$dir/network.test" -test.v -test.count=1 -test.timeout=10m "${sel[@]}" "$@" ;;
*) echo "vm-run: unknown suite $suite" >&2; exit 2 ;;
esac
