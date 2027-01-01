#!/usr/bin/env bash
#
# pods.sh: CRI pods for the exec kernel e2e tests (IG_EXEC_E2E_PODS), on a
# disposable containerd guest with crictl. See
# docs/features/sandbox-policy-kernel-e2e.md.
#
#   pods.sh create <name> <kind>   start pod slot-<name> (UID uid-slot-<name>),
#                                  wait for its init's starting state, print
#                                  its container ID
#   pods.sh remove <name>          remove pod slot-<name> (absent is success)
#   pods.sh remove-pod <pod name>  remove a pod by its full name
#   pods.sh remove-container <id>  remove the pod of container <id> (absent,
#                                  as listed by crictl ps, is success; a
#                                  crictl failure is not; never another
#                                  run's pod)
#
# Kinds (busybox, host network, container PID namespace):
#   serve       the init serves the FIFO /tmp/ctl and appends to /tmp/result:
#               "go"     runs /tmp/x/true (denied by the tests' policy) and
#                        /tmp/y/true: "deny rc=N", "allow rc=N"
#               "mnt"    a child unshares a user and mount namespace and runs
#                        /tmp/x/true there: "mnt deny rc=N" if it got in, then
#                        "mnt rc=N <unshare error>"
#               "chroot" a child chroots into /w/fake (a copy of /bin, /lib,
#                        /usr and /tmp/x/true) and runs /tmp/x/true there:
#                        "chroot deny rc=N" if it got in, then
#                        "chroot rc=N <chroot error>"
#               "race"   runs the kind's race command (none for serve)
#               "hold"   a child waits on the FIFO /tmp/hold, then execs
#                        /tmp/y/true (exec, no fork); its PID in the
#                        container is in /tmp/hold.pid (ptrace drain test)
#               "fuse"   a child runs /tmp/f/true (a FUSE mount the test
#                        provides), then appends "fuse rc=N"
#               "k2"     a collector forks a child and a waiter that forks
#                        a grandchild; the child and the grandchild wait on
#                        a FIFO (/tmp/k2, /tmp/k2g) with no exec, then exec
#                        /tmp/x/true in place (born before, exec after the
#                        switch); their parents append "k2 deny rc=N",
#                        "k2g deny rc=N"
#               "births <loops> <sleep>"  starts <loops> background loops,
#                        each forking /tmp/y/true then waiting <sleep> s
#                        (read -t, no exec), and running /tmp/x/true every
#                        100th turn; loop i writes "<turns> <allowed path
#                        failures> <denied path refused> <denied path ran>"
#                        to /tmp/births.<i>, with " done" once stopped
#               "stop"   stops the births loops
#               "taint"  starts /tmp/x/sleep 3600 in the background (denied
#                        by the tests' policy): under Audit it is a live
#                        process started by a would-deny exec (Audit
#                        history for IG's class-change census): "taint rc=N"
#                        (0 once the process runs it, 1 if not within 3 s)
#               "untaint" kills those sleeps: "untaint rc=N"
#               "unknown" runs two execs whose target path the engine
#                        cannot know: a copy of busybox under a path past
#                        255 bytes ("long rc=N"), and a deleted copy run
#                        through a symlink to its open fd ("deleted rc=N")
#   blind       serve, Unconfined (seccomp and AppArmor), for root-blind
#   fork        the init forks before it is bound (AdoptionIdentity)
#   fork-serve  serve, after the init first forks a background sleep
#   userns      serve; "race" enters a new user namespace (unshare -U)
#   chroot      serve; "race" chroots into /w/fake
#   userns-pre  the init enters a new user and mount namespace at once
#   chroot-pre  the init chroots into /w/fake at once
# blind, userns and userns-pre run Unconfined: RuntimeDefault refuses
# unshare(CLONE_NEWUSER) without CAP_SYS_ADMIN. POD_UID (canonical) sets the
# pod UID and a kubelet pod cgroup parent (exec restart fence tests).
# CGROUP_DRIVER=systemd (containerd with SystemdCgroup, as on an EKS node)
# uses the kubelet's slice names; stop the kubelet first, it removes pods it
# does not know. SECCOMP overrides the seccomp
# profile of the other kinds (CRI JSON, default RuntimeDefault).
# POD_NS sets the pod namespace (default rc; remove matches it too).
# CREATE_RETRY=<s> retries a refused container create every 0.5 s for up to
# <s> seconds, as the kubelet does, and logs each refusal to stderr
# ("create refused at <epoch ms>: <error>"); the start gate tests use it
# while the gate is away. TIMING=1 prints "timing runp_ms=N create_ms=N
# start_ms=N" to stderr (the crictl calls only, not the readiness wait).
set -uo pipefail
IMG=${IMG:-docker.io/library/busybox:1.36}

# The init holds its FIFO open (fd 3, read-write) and retries a failed
# read: reopening it per command loses a command when the exit of a
# background child (SIGCHLD) interrupts the open, which busybox does not
# restart.
serve() { # race command
	cat <<S
mkdir -p /tmp/x /tmp/y /w/fake/tmp/x && cp /bin/busybox /tmp/x/true && cp /bin/busybox /tmp/x/sleep && cp /bin/busybox /tmp/y/true && for d in bin lib lib64 usr; do [ -e /\$d ] && cp -a /\$d /w/fake/; done; cp /bin/busybox /w/fake/tmp/x/true && rm -f /tmp/ctl && mkfifo -m 666 /tmp/ctl && exec 3<> /tmp/ctl || exit 1
while :; do read c <&3 || continue; case "\$c" in
go) /tmp/x/true 2>/tmp/deny.err; echo "deny rc=\$?" >> /tmp/result; /tmp/y/true; echo "allow rc=\$?" >> /tmp/result;;
mnt) o=\$(unshare -U -r -m sh -c '/tmp/x/true; echo "mnt deny rc=\$?"' 2>/tmp/mnt.err); r=\$?; [ -n "\$o" ] && echo "\$o" >> /tmp/result; echo "mnt rc=\$r \$(head -c 200 /tmp/mnt.err | tr '\n' ' ')" >> /tmp/result;;
chroot) o=\$(chroot /w/fake /bin/sh -c '/tmp/x/true; echo "chroot deny rc=\$?"' 2>/tmp/chroot.err); r=\$?; [ -n "\$o" ] && echo "\$o" >> /tmp/result; echo "chroot rc=\$r \$(head -c 200 /tmp/chroot.err | tr '\n' ' ')" >> /tmp/result;;
taint) /tmp/x/sleep 3600 2>/tmp/taint.err 3>&- & i=0; until [ "\$(readlink /proc/\$!/exe)" = /tmp/x/sleep ] || [ \$i -ge 30 ]; do i=\$((i+1)); sleep 0.1; done; [ "\$(readlink /proc/\$!/exe)" = /tmp/x/sleep ]; echo "taint rc=\$?" >> /tmp/result;;
untaint) pkill -f '^/tmp/x/sleep' ; echo "untaint rc=\$?" >> /tmp/result;;
unknown) l=/tmp/l/\$(printf 'a%.0s' \$(seq 200))/\$(printf 'b%.0s' \$(seq 100)); mkdir -p \$l /tmp/del && cp /bin/busybox \$l/true && cp /bin/busybox /tmp/del/b && \$l/true 2>/tmp/unknown.err; echo "long rc=\$? \$(head -c 200 /tmp/unknown.err | tr '\n' ' ')" >> /tmp/result; ( exec 4< /tmp/del/b; rm -f /tmp/del/b /tmp/del/true; ln -s /proc/self/fd/4 /tmp/del/true; /tmp/del/true 2>/tmp/unknown.err; echo "deleted rc=\$? \$(head -c 200 /tmp/unknown.err | tr '\n' ' ')" >> /tmp/result );;
race) $1;;
hold) rm -f /tmp/hold && mkfifo /tmp/hold && { ( read x < /tmp/hold; exec /tmp/y/true ) & echo \$! > /tmp/hold.pid; };;
fuse) ( /tmp/f/true; echo "fuse rc=\$?" >> /tmp/result ) &;;
k2) rm -f /tmp/k2 /tmp/k2g && mkfifo /tmp/k2 /tmp/k2g && ( ( ( read x < /tmp/k2g; exec /tmp/x/true ) & wait \$!; echo "k2g deny rc=\$?" >> /tmp/result ) & ( read x < /tmp/k2; exec /tmp/x/true ) & wait \$!; echo "k2 deny rc=\$?" >> /tmp/result; wait ) &;;
births*) set -- \$c; rm -f /tmp/stop /tmp/births.*; [ -p /tmp/tick ] || mkfifo /tmp/tick; i=0; while [ \$i -lt \$2 ]; do i=\$((i+1)); ( n=0 f=0 d=0 a=0; while [ ! -e /tmp/stop ]; do /tmp/y/true || f=\$((f+1)); n=\$((n+1)); if [ \$((n % 100)) = 0 ]; then if /tmp/x/true 2>/dev/null; then a=\$((a+1)); else d=\$((d+1)); fi; echo "\$n \$f \$d \$a" > /tmp/births.\$i; fi; read -t \$3 x <> /tmp/tick; done; echo "\$n \$f \$d \$a done" > /tmp/births.\$i ) & done;;
stop) : > /tmp/stop;;
esac; done
S
}

# ready <container ID> <kind>: wait up to 60 s for the init's starting state:
# the FIFO for serve kinds, else the final "sleep" (after the fork, the
# namespace change or the chroot).
ready() {
	local pid=""
	for _ in $(seq 1 300); do
		[ -n "$pid" ] && [ "$pid" != 0 ] || pid=$(crictl inspect -o go-template --template '{{.info.pid}}' "$1" 2>/dev/null)
		if [ -n "$pid" ] && [ "$pid" != 0 ]; then
			case "$2" in
			fork | userns-pre | chroot-pre) [ "$(cat "/proc/$pid/comm" 2>/dev/null)" = sleep ] && return 0 ;;
			*) [ -p "/proc/$pid/root/tmp/ctl" ] && return 0 ;;
			esac
		fi
		sleep 0.2
	done
	echo "init of $1 ($2) not ready after 60 s (pid ${pid:-unknown})" >&2
	return 1
}

case "${1:-}" in
create)
	name=$2 kind=$3
	sec=${SECCOMP:-'{"profile_type":0}'} extra=""
	unconfined=',"apparmor":{"profile_type":1},"apparmor_profile":"unconfined"'
	case "$kind" in
	serve) cmd=$(serve true) ;;
	blind) cmd=$(serve true) sec='{"profile_type":1}' extra=$unconfined ;;
	fork) cmd='sleep 3600 & exec sleep 3600' ;;
	fork-serve) cmd="sleep 3600 &
$(serve true)" ;;
	userns) cmd=$(serve 'exec unshare -U sh -c "exec sleep 3600"') sec='{"profile_type":1}' extra=$unconfined ;;
	chroot) cmd=$(serve 'exec chroot /w/fake /bin/sleep 3600') ;;
	userns-pre) cmd='mkdir -p /usr/bin && exec unshare -U -r -m sh -c "mount -t tmpfs none /usr/bin && exec sleep 3600"' sec='{"profile_type":1}' extra=$unconfined ;;
	chroot-pre) cmd='mkdir -p /w/fake && for d in bin lib lib64 usr; do [ -e /$d ] && cp -a /$d /w/fake/; done; exec chroot /w/fake /bin/sleep 3600' ;;
	*) echo "unknown kind $kind" >&2; exit 2 ;;
	esac
	ns='"network":2,"pid":1'
	dir=$(mktemp -d) || exit 1
	pod=""
	# Until the pod is ready, any exit removes the temporary directory and
	# the sandbox (with its container).
	trap 'rm -rf "$dir"; [ -n "$pod" ] && { crictl stopp "$pod" >/dev/null; crictl rmp "$pod" >/dev/null; }' EXIT
	mkdir -p "/tmp/rc-logs/$name"
	# POD_UID (a canonical UID) places the pod under a kubelet pod cgroup
	# (/kubepods/besteffort/pod<uid>, or its slice with the systemd driver), as
	# the exec restart fence requires. runc's systemd driver needs a slice for
	# every pod.
	uid="uid-slot-$name" parent=""
	if [ -n "${POD_UID:-}" ]; then
		uid=$POD_UID parent=/kubepods/besteffort/pod$POD_UID
	fi
	if [ "${CGROUP_DRIVER:-}" = systemd ]; then
		parent=/kubepods.slice/kubepods-besteffort.slice
		[ -n "${POD_UID:-}" ] && parent=$parent/kubepods-besteffort-pod${POD_UID//-/_}.slice
	fi
	[ -n "$parent" ] && parent=",\"cgroup_parent\":\"$parent\""
	cat > "$dir/pod.json" <<J
{"metadata":{"name":"slot-$name","namespace":"${POD_NS:-rc}","uid":"$uid","attempt":0},"log_directory":"/tmp/rc-logs/$name","linux":{"security_context":{"namespace_options":{$ns}}$parent}}
J
	cat > "$dir/ctr.json" <<J
{"metadata":{"name":"c"},"image":{"image":"$IMG"},"command":["sh","-c",$(printf '%s' "$cmd" | python3 -c 'import json,sys;print(json.dumps(sys.stdin.read()))')],"log_path":"c.log","linux":{"security_context":{"namespace_options":{$ns},"seccomp":$sec$extra}}}
J
	ms() { echo $(($(date +%s%N) / 1000000)); }
	t0=$(ms)
	pod=$(crictl runp "$dir/pod.json") || exit 1
	t1=$(ms)
	until cid=$(crictl create "$pod" "$dir/ctr.json" "$dir/pod.json" 2>"$dir/create.err"); do
		echo "create refused at $(ms): $(tr '\n' ' ' < "$dir/create.err")" >&2
		[ -n "${CREATE_RETRY:-}" ] && [ $(($(ms) - t1)) -lt $((CREATE_RETRY * 1000)) ] || exit 1
		sleep 0.5
	done
	t2=$(ms)
	crictl start "$cid" >/dev/null || exit 1
	t3=$(ms)
	[ -n "${TIMING:-}" ] && echo "timing runp_ms=$((t1 - t0)) create_ms=$((t2 - t1)) start_ms=$((t3 - t2))" >&2
	ready "$cid" "$kind" || exit 1
	pod="" # keep the running pod
	echo "$cid"
	;;
remove-container)
	sandbox=$(crictl inspect -o go-template --template '{{.info.sandboxID}}' "$2" 2>/dev/null)
	if [ -z "$sandbox" ]; then
		# Absent only when crictl ps succeeds and lists nothing: a CRI
		# failure must not pass for a removed pod.
		listed=$(crictl ps -a -q --id "$2") || { echo "listing container $2 failed" >&2; exit 1; }
		[ -n "$listed" ] && { echo "lookup of container $2 failed" >&2; exit 1; }
		echo "absent container $2"
		exit 0
	fi
	{ crictl stopp "$sandbox" >/dev/null && crictl rmp "$sandbox" >/dev/null; } || { echo "removing pod $sandbox of container $2 failed" >&2; exit 1; }
	echo "removed pod $sandbox of container $2"
	;;
remove | remove-pod)
	podname=$2
	[ "$1" = remove ] && podname=slot-$2
	# --name is a regular expression: keep exact name and namespace matches.
	exact='import json,sys
for p in json.load(sys.stdin).get("items") or []:
    if p["metadata"]["name"] == sys.argv[1] and p["metadata"]["namespace"] == sys.argv[2]:
        print(p["id"])'
	ids=$(crictl pods --name "$podname" -o json | python3 -c "$exact" "$podname" "${POD_NS:-rc}") || { echo "lookup of pod $podname failed" >&2; exit 1; }
	n=$(printf '%s' "$ids" | grep -c .)
	case "$n" in
	0) echo "absent $podname" ;;
	1) { crictl stopp "$ids" >/dev/null && crictl rmp "$ids" >/dev/null; } || { echo "removing pod $podname $ids failed" >&2; exit 1; }
		echo "removed $podname $ids" ;;
	*) echo "$n pods named $podname in namespace ${POD_NS:-rc}: $(echo "$ids" | tr "\n" " ")" >&2; exit 1 ;;
	esac
	;;
*)
	sed -n '3,76p' "$0"
	exit 2
	;;
esac
