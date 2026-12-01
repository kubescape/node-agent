#!/usr/bin/env bash
#
# pods.sh: CRI pods for the exec kernel e2e tests (IG_EXEC_E2E_PODS), on a
# disposable containerd guest with crictl. See
# docs/features/sandbox-policy-kernel-e2e.md.
#
#   pods.sh create <name> <kind>   start pod slot-<name> (UID uid-slot-<name>),
#                                  print its container ID
#   pods.sh remove <name>          remove pod slot-<name>
#   pods.sh remove-pod <pod name>  remove a pod by its full name
#
# Kinds (busybox, host network, container PID namespace):
#   serve       the init serves /tmp/ctl: "go" runs /tmp/x/true (denied by
#               the tests' policy) and /tmp/y/true, appending "deny rc=N" and
#               "allow rc=N" to /tmp/result; "race" runs the kind's race
#               command (none for serve)
#   fork        the init forks before it is bound (AdoptionCloneRefused)
#   userns      serve; "race" enters a new user namespace (unshare -U)
#   chroot      serve; "race" chroots into /w/fake
#   userns-pre  the init enters a new user and mount namespace at once
#   chroot-pre  the init chroots into /w/fake at once
# userns and userns-pre run Unconfined (seccomp and AppArmor): RuntimeDefault
# refuses unshare(CLONE_NEWUSER) without CAP_SYS_ADMIN. SECCOMP overrides the
# seccomp profile of the other kinds (CRI JSON, default RuntimeDefault).
set -uo pipefail
IMG=${IMG:-docker.io/library/busybox:1.36}

serve() { # race command
	cat <<S
mkdir -p /tmp/x /tmp/y /w/fake && cp /bin/busybox /tmp/x/true && cp /bin/busybox /tmp/y/true && for d in bin lib lib64 usr; do [ -e /\$d ] && cp -a /\$d /w/fake/; done; rm -f /tmp/ctl && mkfifo -m 666 /tmp/ctl || exit 1
while read c < /tmp/ctl; do case "\$c" in
go) /tmp/x/true 2>/tmp/deny.err; echo "deny rc=\$?" >> /tmp/result; /tmp/y/true; echo "allow rc=\$?" >> /tmp/result;;
race) $1;;
esac; done
S
}

case "${1:-}" in
create)
	name=$2 kind=$3
	sec=${SECCOMP:-'{"profile_type":0}'} extra=""
	unconfined=',"apparmor":{"profile_type":1},"apparmor_profile":"unconfined"'
	case "$kind" in
	serve) cmd=$(serve true) ;;
	fork) cmd='sleep 3600 & exec sleep 3600' ;;
	userns) cmd=$(serve 'exec unshare -U sh -c "exec sleep 3600"') sec='{"profile_type":1}' extra=$unconfined ;;
	chroot) cmd=$(serve 'exec chroot /w/fake /bin/sleep 3600') ;;
	userns-pre) cmd='mkdir -p /usr/bin && exec unshare -U -r -m sh -c "mount -t tmpfs none /usr/bin && exec sleep 3600"' sec='{"profile_type":1}' extra=$unconfined ;;
	chroot-pre) cmd='mkdir -p /w/fake && for d in bin lib lib64 usr; do [ -e /$d ] && cp -a /$d /w/fake/; done; exec chroot /w/fake /bin/sleep 3600' ;;
	*) echo "unknown kind $kind" >&2; exit 2 ;;
	esac
	ns='"network":2,"pid":1'
	dir=$(mktemp -d)
	mkdir -p "/tmp/rc-logs/$name"
	cat > "$dir/pod.json" <<J
{"metadata":{"name":"slot-$name","namespace":"rc","uid":"uid-slot-$name","attempt":0},"log_directory":"/tmp/rc-logs/$name","linux":{"security_context":{"namespace_options":{$ns}}}}
J
	cat > "$dir/ctr.json" <<J
{"metadata":{"name":"c"},"image":{"image":"$IMG"},"command":["sh","-c",$(printf '%s' "$cmd" | python3 -c 'import json,sys;print(json.dumps(sys.stdin.read()))')],"log_path":"c.log","linux":{"security_context":{"namespace_options":{$ns},"seccomp":$sec$extra}}}
J
	pod=$(crictl runp "$dir/pod.json") || exit 1
	cid=$(crictl create "$pod" "$dir/ctr.json" "$dir/pod.json") || exit 1
	crictl start "$cid" >/dev/null || exit 1
	rm -rf "$dir"
	sleep 3
	echo "$cid"
	;;
remove | remove-pod)
	podname=$2
	[ "$1" = remove ] && podname=slot-$2
	pod=$(crictl pods --name "$podname" -q | head -1)
	[ -n "$pod" ] && { crictl stopp "$pod" >/dev/null; crictl rmp "$pod" >/dev/null; }
	echo "removed $podname $pod"
	;;
*)
	sed -n '3,24p' "$0"
	exit 2
	;;
esac
