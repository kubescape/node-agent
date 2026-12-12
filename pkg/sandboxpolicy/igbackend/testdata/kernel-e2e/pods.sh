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
#   blind       serve, Unconfined (seccomp and AppArmor), for root-blind
#   fork        the init forks before it is bound (AdoptionIdentity)
#   userns      serve; "race" enters a new user namespace (unshare -U)
#   chroot      serve; "race" chroots into /w/fake
#   userns-pre  the init enters a new user and mount namespace at once
#   chroot-pre  the init chroots into /w/fake at once
# blind, userns and userns-pre run Unconfined: RuntimeDefault refuses
# unshare(CLONE_NEWUSER) without CAP_SYS_ADMIN. POD_UID (canonical) sets the
# pod UID and a kubelet pod cgroup parent (exec restart fence tests).
# SECCOMP overrides the seccomp
# profile of the other kinds (CRI JSON, default RuntimeDefault).
set -uo pipefail
IMG=${IMG:-docker.io/library/busybox:1.36}

serve() { # race command
	cat <<S
mkdir -p /tmp/x /tmp/y /w/fake/tmp/x && cp /bin/busybox /tmp/x/true && cp /bin/busybox /tmp/y/true && for d in bin lib lib64 usr; do [ -e /\$d ] && cp -a /\$d /w/fake/; done; cp /bin/busybox /w/fake/tmp/x/true && rm -f /tmp/ctl && mkfifo -m 666 /tmp/ctl || exit 1
while read c < /tmp/ctl; do case "\$c" in
go) /tmp/x/true 2>/tmp/deny.err; echo "deny rc=\$?" >> /tmp/result; /tmp/y/true; echo "allow rc=\$?" >> /tmp/result;;
mnt) o=\$(unshare -U -r -m sh -c '/tmp/x/true; echo "mnt deny rc=\$?"' 2>/tmp/mnt.err); r=\$?; [ -n "\$o" ] && echo "\$o" >> /tmp/result; echo "mnt rc=\$r \$(head -c 200 /tmp/mnt.err | tr '\n' ' ')" >> /tmp/result;;
chroot) o=\$(chroot /w/fake /bin/sh -c '/tmp/x/true; echo "chroot deny rc=\$?"' 2>/tmp/chroot.err); r=\$?; [ -n "\$o" ] && echo "\$o" >> /tmp/result; echo "chroot rc=\$r \$(head -c 200 /tmp/chroot.err | tr '\n' ' ')" >> /tmp/result;;
race) $1;;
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
	# (/kubepods/besteffort/pod<uid>, cgroupfs driver), as the exec restart
	# fence requires.
	uid="uid-slot-$name" parent=""
	if [ -n "${POD_UID:-}" ]; then
		uid=$POD_UID parent=",\"cgroup_parent\":\"/kubepods/besteffort/pod$POD_UID\""
	fi
	cat > "$dir/pod.json" <<J
{"metadata":{"name":"slot-$name","namespace":"rc","uid":"$uid","attempt":0},"log_directory":"/tmp/rc-logs/$name","linux":{"security_context":{"namespace_options":{$ns}}$parent}}
J
	cat > "$dir/ctr.json" <<J
{"metadata":{"name":"c"},"image":{"image":"$IMG"},"command":["sh","-c",$(printf '%s' "$cmd" | python3 -c 'import json,sys;print(json.dumps(sys.stdin.read()))')],"log_path":"c.log","linux":{"security_context":{"namespace_options":{$ns},"seccomp":$sec$extra}}}
J
	pod=$(crictl runp "$dir/pod.json") || exit 1
	cid=$(crictl create "$pod" "$dir/ctr.json" "$dir/pod.json") || exit 1
	crictl start "$cid" >/dev/null || exit 1
	ready "$cid" "$kind" || exit 1
	pod="" # keep the running pod
	echo "$cid"
	;;
remove | remove-pod)
	podname=$2
	[ "$1" = remove ] && podname=slot-$2
	# --name is a regular expression: keep exact name and namespace matches.
	exact='import json,sys
for p in json.load(sys.stdin).get("items") or []:
    if p["metadata"]["name"] == sys.argv[1] and p["metadata"]["namespace"] == "rc":
        print(p["id"])'
	ids=$(crictl pods --name "$podname" -o json | python3 -c "$exact" "$podname") || { echo "lookup of pod $podname failed" >&2; exit 1; }
	n=$(printf '%s' "$ids" | grep -c .)
	case "$n" in
	0) echo "absent $podname" ;;
	1) { crictl stopp "$ids" >/dev/null && crictl rmp "$ids" >/dev/null; } || { echo "removing pod $podname $ids failed" >&2; exit 1; }
		echo "removed $podname $ids" ;;
	*) echo "$n pods named $podname in namespace rc: $(echo "$ids" | tr "\n" " ")" >&2; exit 1 ;;
	esac
	;;
*)
	sed -n '3,32p' "$0"
	exit 2
	;;
esac
