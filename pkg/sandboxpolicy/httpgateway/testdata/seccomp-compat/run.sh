#!/usr/bin/env bash
# Checks the gateway pod's seccomp profiles on a kind cluster: the profiles node-agent writes are
# installed in the node, Envoy (the chart's image, uid 101, no capability) starts and serves under
# them, and on an x86_64 node a 32-bit (int 0x80) setsockopt is refused, while the same pod on
# RuntimeDefault succeeds (the negative control).
# Needs docker, kind, kubectl, curl and go (linux); on x86_64 also a C compiler with a static libc
# (CC, default gcc). Run from the repository root. KEEP=1 keeps the cluster.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
cluster=${CLUSTER:-seccomp-compat}
image=${ENVOY_IMAGE:-envoyproxy/envoy:v1.40.2}
# Below the repository, so a Docker VM that shares only the home directory sees it.
work=$(mktemp -d "$PWD/.seccomp-compat.XXXXXX")
k() { kubectl --context "kind-$cluster" "$@"; }
created=
cleanup() {
	# Only a cluster this run created, and not with KEEP=1.
	if [ -n "$created" ] && [ "${KEEP:-}" != 1 ]; then
		kind delete cluster --name "$cluster" >/dev/null 2>&1 || true
	fi
	rm -rf "$work"
}
trap cleanup EXIT

echo "== profiles"
export_profiles=(go test ./pkg/sandboxpolicy/httpgateway -run '^TestExportSeccompProfiles$' -count=1)
if [ "$(uname -s)" = Linux ]; then
	HTTPGW_SECCOMP_OUT="$work/seccomp" "${export_profiles[@]}"
else
	# Generated on the Docker VM's kernel, the one the kind node runs on.
	docker run --rm -v "$PWD:/src" -w /src -v "$(go env GOMODCACHE):/go/pkg/mod" -e HTTPGW_SECCOMP_OUT="/src/${work#"$PWD"/}/seccomp" \
		-e GOFLAGS=-buildvcs=false "${GO_IMAGE:-golang:1.27.4-trixie}" "${export_profiles[@]}"
fi
ls "$work/seccomp/kubescape.io"

kind create cluster --name "$cluster" --wait 120s
created=1
node="$cluster-control-plane"
docker exec "$node" uname -srm
arch=$(docker exec "$node" uname -m)
docker exec "$node" mkdir -p /var/lib/kubelet/seccomp/kubescape.io
for f in "$work"/seccomp/kubescape.io/*.json; do
	docker cp "$f" "$node:/var/lib/kubelet/seccomp/kubescape.io/"
done
k create configmap envoy-test --from-file=envoy.yaml="$here/envoy.yaml"

# pod NAME PROFILE: Envoy with the chart's container security context and a pod-level seccomp profile.
pod() {
	cat <<YAML
apiVersion: v1
kind: Pod
metadata:
  name: $1
spec:
  securityContext:
    seccompProfile: $2
  containers:
    - name: envoy
      image: $image
      command: ["envoy", "-c", "/etc/envoy-test/envoy.yaml", "--disable-hot-restart", "--log-level", "warn"]
      securityContext:
        runAsUser: 101
        runAsGroup: 101
        allowPrivilegeEscalation: false
        readOnlyRootFilesystem: true
        capabilities:
          drop: ["ALL"]
      readinessProbe:
        httpGet: {path: /, port: 10000}
        periodSeconds: 2
      volumeMounts:
        - {name: config, mountPath: /etc/envoy-test, readOnly: true}
        - {name: tmp, mountPath: /tmp}
  volumes:
    - name: config
      configMap: {name: envoy-test}
    - name: tmp
      emptyDir: {}
YAML
}
{
	pod native-only '{type: Localhost, localhostProfile: kubescape.io/sandbox-gateway.json}'
	echo ---
	pod runtime-default '{type: RuntimeDefault}'
	echo ---
	# The processor's profile, with BPF in the bounding set as the chart sets it.
	cat <<YAML
apiVersion: v1
kind: Pod
metadata:
  name: bpf-profile
spec:
  securityContext:
    seccompProfile: {type: Localhost, localhostProfile: kubescape.io/sandbox-gateway-bpf.json}
  containers:
    - name: processor
      image: $image
      command: ["sleep", "infinity"]
      securityContext:
        runAsUser: 65532
        allowPrivilegeEscalation: false
        readOnlyRootFilesystem: true
        capabilities:
          drop: ["ALL"]
          add: ["BPF"]
YAML
} | k apply -f -
k wait --for=condition=Ready pod/native-only pod/runtime-default pod/bpf-profile --timeout=180s
k get pods -o custom-columns='POD:.metadata.name,SECCOMP:.spec.securityContext.seccompProfile.localhostProfile,READY:.status.containerStatuses[0].ready'

# The readiness probe went through both listeners; once more by hand.
k port-forward pod/native-only 18080:10000 >/dev/null 2>&1 &
pf=$!
sleep 3
body=$(curl -fsS http://127.0.0.1:18080/ || true)
kill "$pf" 2>/dev/null || true
[ "$body" = ok ] || { echo "FAIL: Envoy under the native-only profile answered '$body'"; exit 1; }
echo "PASS: Envoy starts and serves under kubescape.io/sandbox-gateway.json"

if [ "$arch" != x86_64 ]; then
	echo "SKIP: the int 0x80 check needs an x86_64 node (this one is $arch)"
	exit 0
fi
"${CC:-gcc}" -static -O2 -o "$work/compat_setsockopt" "$here/compat_setsockopt.c"
# run POD: runs the binary in Envoy's container, as Envoy's uid. Prints its RESULT= line; anything else
# (upload, chmod or exec failed, the probe errored) fails the check.
run() {
	local out
	out=$(k exec -i "$1" -c envoy -- sh -c 'cat > /tmp/compat_setsockopt && chmod 0755 /tmp/compat_setsockopt && /tmp/compat_setsockopt' <"$work/compat_setsockopt") ||
		{ echo "$out" >&2; echo "FAIL: the probe did not run to completion in $1" >&2; exit 1; }
	echo "$out" >&2
	echo "$out" | grep -x 'RESULT=[a-z]*' || { echo "FAIL: no result from the probe in $1" >&2; exit 1; }
}
echo "== native-only profile"
[ "$(run native-only)" = RESULT=blocked ] || { echo "FAIL: the 32-bit setsockopt was not refused under the native-only profile"; exit 1; }
echo "== RuntimeDefault (negative control)"
[ "$(run runtime-default)" = RESULT=allowed ] || { echo "FAIL: the negative control did not set the option through int 0x80"; exit 1; }
echo "PASS: int 0x80 setsockopt refused under the native-only profile, allowed under RuntimeDefault"
