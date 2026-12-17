#!/usr/bin/env bash
set -euo pipefail
# Run from the module root. The guest has no disks, host mounts or external network.
kernel=${KERNEL:-/boot/vmlinuz-$(uname -r)}
seconds=${SECONDS_PER_RUN:-12}
rate=${OPEN_RATE:-50000}
rounds=${ROUNDS:-1}
if ! [[ $seconds =~ ^[1-9][0-9]?$ ]] || ((seconds > 60)); then
    echo 'SECONDS_PER_RUN must be an integer from 1 to 60' >&2
    exit 1
fi
if ! [[ $rate =~ ^[1-9][0-9]{3,6}$ ]] || ((rate > 1000000 || rate % 1000 != 0)); then
    echo 'OPEN_RATE must be a multiple of 1000 from 1000 to 1000000' >&2
    exit 1
fi
if ! [[ $rounds =~ ^[1-9][0-9]{0,2}$ ]]; then
    echo 'ROUNDS must be an integer from 1 to 999' >&2
    exit 1
fi
[[ -r "$kernel" && -r tracers.tar && -w /dev/kvm ]] || {
    echo 'Need a readable KERNEL, tracers.tar and access to /dev/kvm' >&2
    exit 1
}
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
root=$tmp/root
mkdir -p "$root"/{bin,dev,proc,sys,tmp,run/containerd,usr/bin,etc/config,root/.kube}
mkdir -p "$root/var"
ln -s /run "$root/var/run"
cp tracers.tar "$root"
cp "$(command -v busybox)" "$root/bin/busybox"
cp "$(command -v runc)" "$root/usr/bin/runc"
while read -r lib; do
    mkdir -p "$root$(dirname "$lib")"
    cp -L "$lib" "$root$lib"
done < <(ldd "$root/bin/busybox" "$root/usr/bin/runc" 2>/dev/null | awk '{for(i=1;i<=NF;i++) if ($i ~ /^\// && $i !~ /:$/) print $i}')
cc -Wall -Wextra -Werror -O2 -static -s benchmark/subscriber-load/workload.c -o "$root/openload"
cp "$root/openload" "$root/execprobe"
CGO_ENABLED=0 go build -mod=readonly -ldflags '-s -w' -o "$root/node-agent" ./cmd
CGO_ENABLED=0 go build -mod=readonly -tags subscriber_load -ldflags '-s -w' -o "$root/runner" ./benchmark/agent-load
echo '{"clusterName":"guest","namespace":"kubescape"}' >"$root/etc/config/clusterData.json"
cat >"$root/root/.kube/config" <<'CONFIG'
apiVersion: v1
kind: Config
clusters:
- name: guest
  cluster:
    server: http://127.0.0.1:8081
contexts:
- name: guest
  context:
    cluster: guest
    user: guest
current-context: guest
users:
- name: guest
  user: {}
CONFIG
cat >"$root/init" <<'GUEST'
#!/bin/busybox sh
/bin/busybox mount -t devtmpfs devtmpfs /dev
exec </dev/console >/dev/console 2>&1
trap '/bin/busybox reboot -f' EXIT
set -eu
/bin/busybox mount -t proc proc /proc
/bin/busybox mount -t sysfs sysfs /sys
/bin/busybox mount -t debugfs debugfs /sys/kernel/debug
/bin/busybox mount -t cgroup2 cgroup2 /sys/fs/cgroup
/bin/busybox mkdir /sys/fs/cgroup/guest
echo $$ >/sys/fs/cgroup/guest/cgroup.procs
/bin/busybox mount -t tracefs tracefs /sys/kernel/tracing
/bin/busybox mount -t bpf bpf /sys/fs/bpf
/bin/busybox ip link set lo up
export KUBERNETES_SERVICE_HOST=127.0.0.1
export GOMAXPROCS=4 HOME=/root KUBECONFIG=/root/.kube/config NODE_NAME=guest POD_NAME=node-agent-load NAMESPACE_NAME=kubescape
export OTEL_METRICS_EXPORTER=prometheus SKIP_KERNEL_VERSION_CHECK=1 HOST_ROOT=/
/runner
echo LOAD_OK
GUEST
chmod +x "$root/init"
(cd "$root" && find . -print0 | cpio --null --quiet -o -H newc >"$tmp/initramfs")
# Rotate the starting configuration to spread host load across cases.
cases=(direct:262144 shared:262144 shared:1048576 direct:1048576)
for ((round=1; round<=rounds; round++)); do
    for ((i=0; i<${#cases[@]}; i++)); do
        trial=${cases[(i+round-1)%${#cases[@]}]}
        mode=${trial%:*}
        ring=${trial#*:}
        echo "Round $round/$rounds, $mode, $ring bytes, $rate opens/s for ${seconds}s"
        timeout "$((seconds+90))" qemu-system-x86_64 -enable-kvm -cpu host -m 4096 -smp 6 \
            -nodefaults -display none -nic none -serial stdio -no-reboot \
            -kernel "$kernel" -initrd "$tmp/initramfs" \
            -append "console=ttyS0 quiet panic=1 agent_load=1 LOAD_MODE=$mode LOAD_RING=$ring LOAD_RATE=$rate LOAD_SECONDS=$seconds" \
            | tr -d '\r' >"$tmp/guest.log" || { cat "$tmp/guest.log" >&2; exit 1; }
        # A cached CEL compile failure can return false on later events.
        if grep -q 'CEL expression disabled' "$tmp/guest.log" ||
            ! grep -qx LOAD_OK "$tmp/guest.log" || [[ $(grep -c '^AGENT_RESULT ' "$tmp/guest.log") != 1 ]]; then
            cat "$tmp/guest.log" >&2
            exit 1
        fi
        grep '^AGENT_RESULT ' "$tmp/guest.log"
    done
done
