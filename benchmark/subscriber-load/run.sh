#!/usr/bin/env bash
# Run from the module root. The guest has no disks, network or host mounts.
set -euo pipefail
kernel=${KERNEL:-/boot/vmlinuz-$(uname -r)}
seconds=${SECONDS_PER_RUN:-12}
rates=${OPEN_RATES:-"50000 200000"}
rounds=${ROUNDS:-1}
if ! [[ $seconds =~ ^[1-9][0-9]{0,2}$ ]] || ((seconds > 300)); then
    echo 'SECONDS_PER_RUN must be an integer from 1 to 300' >&2
    exit 1
fi
if ! [[ $rounds =~ ^[1-9][0-9]*$ ]]; then
    echo 'ROUNDS must be a positive integer' >&2
    exit 1
fi
read -ra targets <<<"${rates//$'\n'/ }"
if ((${#targets[@]} == 0)); then
    echo 'OPEN_RATES must contain at least one rate' >&2
    exit 1
fi
for rate in "${targets[@]}"; do
    if ! [[ $rate =~ ^[1-9][0-9]{3,6}$ ]] || ((rate > 1000000 || rate % 1000 != 0)); then
        echo "Invalid OPEN_RATES value '$rate'. Use multiples of 1000 from 1000 to 1000000" >&2
        exit 1
    fi
done
# Allow warmup, drain and teardown, then leave time for guest diagnostics.
guest_timeout=$((seconds + 90))
vm_timeout=$((guest_timeout + 15))
[[ -r "$kernel" && -r tracers.tar && -w /dev/kvm ]] || {
    echo 'Need a readable KERNEL, tracers.tar and access to /dev/kvm' >&2
    exit 1
}
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
root=$tmp/root
mkdir -p "$root"/{bin,dev,proc,sys,tmp}
cp tracers.tar "$root"
cp "$(command -v busybox)" "$root/bin/busybox"
while read -r lib; do
    mkdir -p "$root$(dirname "$lib")"
    cp -L "$lib" "$root$lib"
done < <(ldd "$root/bin/busybox" 2>/dev/null | awk '{for(i=1;i<=NF;i++) if ($i ~ /^\//) print $i}')
cc -Wall -Wextra -Werror -O2 -static -s benchmark/subscriber-load/workload.c -o "$root/openload"
cp "$root/openload" "$root/execprobe"
cp "$root/openload" "$root/loadmarker"
CGO_ENABLED=0 go test -mod=readonly -tags subscriber_load -c -ldflags '-s -w' \
    -o "$root/load.test" ./pkg/containerwatcher/v2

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
/bin/busybox mount -t tracefs tracefs /sys/kernel/tracing
/bin/busybox mount -t bpf bpf /sys/fs/bpf
export GOMAXPROCS=4
/load.test -test.v -test.run '^TestSubscriberLoad$' -test.timeout "${LOAD_TIMEOUT}s"
echo LOAD_OK
GUEST
chmod +x "$root/init"
(cd "$root" && find . -print0 | cpio --null --quiet -o -H newc >"$tmp/initramfs")
modes=(direct shared perTracer)
for ((r=0; r<rounds; r++)); do
    for rate in "${targets[@]}"; do
        for i in 0 1 2; do
            mode=${modes[(r+i)%3]}
            echo "round=$((r+1)) mode=$mode opens/s=$rate seconds=$seconds"
            timeout "$vm_timeout" qemu-system-x86_64 -enable-kvm -cpu host \
                -m 3072 -smp 6 -nodefaults -display none -nic none -serial stdio \
                -no-reboot -kernel "$kernel" -initrd "$tmp/initramfs" \
                -append "console=ttyS0 quiet panic=1 subscriber_load=1 LOAD_MODE=$mode LOAD_SECONDS=$seconds LOAD_OPENS=$rate LOAD_TIMEOUT=$guest_timeout" \
                | tr -d '\r' | tee "$tmp/guest.log"
            grep -qx LOAD_OK "$tmp/guest.log"
            [[ $(grep -c '^LOAD_RESULT ' "$tmp/guest.log") == 1 ]]
        done
    done
done
