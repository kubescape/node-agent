#!/bin/bash
# build.sh DIR TAG: builds what vm-run.sh needs into DIR, from the repository
# root: the enforce_file, enforce_network and enforce_privilege gadget images
# (tagged TAG in the local ig store, exported to DIR/<suite>.tar), their
# kernel test binaries (DIR/<suite>.test) and the static file test helpers.
# DIR must be outside /tmp: the VM has its own /tmp.
set -eu
[ $# -eq 2 ] || { echo "usage: $0 DIR TAG" >&2; exit 2; }
dir=$1 tag=$2
mkdir -p "$dir"
for suite in file network privilege; do
	make -C "pkg/ebpf/gadgets/enforce_$suite" build IMAGE="enforce_$suite" TAG="$tag"
	sudo ig image export "enforce_$suite:$tag" "$dir/$suite.tar"
	sudo chown "$(id -u):$(id -g)" "$dir/$suite.tar"
	CGO_ENABLED=0 go test -c -tags "${suite}_kernel" -o "$dir/$suite.test" "./pkg/ebpf/gadgets/enforce_$suite/runtime/"
done
cc -O2 -static -o "$dir/file-helper" pkg/ebpf/gadgets/enforce_file/runtime/testdata/file-helper.c
cc -O2 -static -o "$dir/memread" pkg/ebpf/gadgets/enforce_file/runtime/testdata/memread.c
