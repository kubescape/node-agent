#!/usr/bin/env bash
set -euo pipefail

# =============================================================
#  eBPF Dedup Benchmark — Kind Cluster Performance Test
#
#  Usage: ./dedup-bench.sh <before-image> <after-image>
#  Example: ./dedup-bench.sh quay.io/kubescape/node-agent:baseline quay.io/kubescape/node-agent:dedup
#
#  Environment variable alternatives (for CI):
#    BEFORE_IMAGE=quay.io/kubescape/node-agent:v1 \
#    AFTER_IMAGE=quay.io/kubescape/node-agent:v2 \
#    ./dedup-bench.sh
#
#  For private (armo) chart:
#  HELM_MODE=armo ARMO_ACCOUNT=... ARMO_ACCESS_KEY=... \
#  ARMO_IMAGE_PULL_SECRET=... ARMO_SERVER=api-dev.armosec.io \
#  ./dedup-bench.sh quay.io/armosec/node-agent:v0.0.240 quay.io/armosec/node-agent:test
#
#  Estimated runtime: ~35 minutes
# =============================================================

CLUSTER_NAME="dedup-bench"
KUBESCAPE_NS="kubescape"
MONITORING_NS="monitoring"
HELM_MODE="${HELM_MODE:-kubescape}"  # "kubescape" (default) or "armo" (private chart)
WARMUP_SECONDS=120         # 2 minutes
METRICS_DURATION=10        # minutes of load after warmup
LOAD_DURATION=$((METRICS_DURATION * 60))
HTTP_RATE=100              # requests per second per simulator
PROM_LOCAL_PORT=9090
PPROF_LOCAL_PORT=6061
PPROF_CPU_SECONDS=20       # on-CPU sampling window for the cpu.pprof capture
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LOAD_SIM_IMAGE="quay.io/armosec/load-simulator:v2"
OUTPUT_BASE="${OUTPUT_DIR:-${SCRIPT_DIR}/dedup-bench-output}"

PORT_FORWARD_PID=""
PHASE_OUTPUT=""
SIMULATOR_CONTAINERS=""

# ---------------------------------------------------------------
#  Helpers
# ---------------------------------------------------------------

log() { echo "==> [$(date +%H:%M:%S)] $*"; }
die() { echo "ERROR: $*" >&2; exit 1; }

split_image() {
    # Split image into repo and tag. Default tag to "latest".
    local image="$1"
    if [[ "$image" == *:* ]]; then
        echo "${image%:*}" "${image##*:}"
    else
        echo "$image" "latest"
    fi
}

# ---------------------------------------------------------------
#  check_prerequisites
# ---------------------------------------------------------------
check_prerequisites() {
    log "Checking prerequisites..."
    local missing=()
    for cmd in kind helm kubectl docker python3 jq; do
        command -v "$cmd" &>/dev/null || missing+=("$cmd")
    done
    [[ ${#missing[@]} -eq 0 ]] || die "Missing required tools: ${missing[*]}"

    # Set up Python venv with deps
    local venv_dir="${SCRIPT_DIR}/.venv"
    if [[ ! -d "$venv_dir" ]]; then
        log "Creating Python venv and installing dependencies..."
        python3 -m venv "$venv_dir"
        "$venv_dir/bin/pip" install -r "$SCRIPT_DIR/requirements.txt"
    fi
    # Use the venv python for the rest of the script
    export PATH="${venv_dir}/bin:${PATH}"

    local cpus
    cpus=$(nproc)
    if (( cpus < 8 )); then
        echo "WARNING: Host has $cpus CPUs (recommended >= 8). Results may be noisy."
    fi

    local mem_gb
    mem_gb=$(free -g | awk '/^Mem:/{print $2}')
    if (( mem_gb < 16 )); then
        echo "WARNING: Host has ${mem_gb}GB RAM (recommended >= 16). Results may be noisy."
    fi
}

# ---------------------------------------------------------------
#  create_kind_cluster (idempotent)
# ---------------------------------------------------------------
create_kind_cluster() {
    log "Creating kind cluster '$CLUSTER_NAME'..."
    kind delete cluster --name "$CLUSTER_NAME" 2>/dev/null || true

    local tmpfile
    tmpfile=$(mktemp /tmp/kind-config-XXXX.yaml)
    cat > "$tmpfile" <<'EOF'
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
nodes:
- role: control-plane
  labels:
    node.kubernetes.io/instance-type: control-plane
  kubeadmConfigPatches:
  - |
    kind: InitConfiguration
    nodeRegistration:
      kubeletExtraArgs:
        system-reserved: cpu=500m,memory=512Mi
- role: worker
  labels:
    node.kubernetes.io/instance-type: worker
EOF
    kind create cluster --name "$CLUSTER_NAME" --wait 5m --config "$tmpfile"
    rm -f "$tmpfile"
    log "Kind cluster ready."
}

# ---------------------------------------------------------------
#  install_prometheus
# ---------------------------------------------------------------
install_prometheus() {
    log "Installing Prometheus..."
    helm repo add --force-update prometheus-community https://prometheus-community.github.io/helm-charts
    helm repo update
    helm upgrade --install prometheus prometheus-community/kube-prometheus-stack \
        --namespace "$MONITORING_NS" --create-namespace --wait --timeout 5m \
        --set grafana.enabled=false \
        --set alertmanager.enabled=false \
        --set prometheus.prometheusSpec.scrapeInterval=10s \
        --set prometheus.prometheusSpec.podMonitorSelectorNilUsesHelmValues=false \
        --set prometheus.prometheusSpec.serviceMonitorSelectorNilUsesHelmValues=false

    kubectl wait --for=condition=Ready pod -l app.kubernetes.io/name=prometheus \
        -n "$MONITORING_NS" --timeout=300s
    log "Prometheus ready."
}

# ---------------------------------------------------------------
#  install_kubescape / swap_image
# ---------------------------------------------------------------
_helm_install_kubescape() {
    local repo="$1" tag="$2"

    if [[ "$HELM_MODE" == "armo" ]]; then
        _helm_install_armo "$repo" "$tag"
    else
        _helm_install_kubescape_oss "$repo" "$tag"
    fi
}

_helm_install_kubescape_oss() {
    local repo="$1" tag="$2"
    helm repo add --force-update kubescape https://kubescape.github.io/helm-charts
    helm repo update
    helm upgrade --install kubescape kubescape/kubescape-operator \
        -n "$KUBESCAPE_NS" --create-namespace --wait --timeout 5m \
        --set clusterName="kind-${CLUSTER_NAME}" \
        --set capabilities.runtimeDetection=enable \
        --set capabilities.runtimeObservability=enable \
        --set capabilities.malwareDetection=disable \
        --set capabilities.prometheusExporter=enable \
        --set nodeAgent.config.prometheusExporter=enable \
        --set nodeAgent.serviceMonitor.enabled=true \
        --set nodeAgent.config.stdoutExporter=true \
        --set nodeAgent.config.httpExporterConfig=null \
        --set alertCRD.scopeClustered=true \
        --set nodeAgent.image.repository="$repo" \
        --set nodeAgent.image.tag="$tag" \
        --set nodeAgent.image.pullPolicy=IfNotPresent \
        --set nodeAgent.env[0].name=ENABLE_PROFILER \
        --set nodeAgent.env[0].value=1
}

_helm_install_armo() {
    local repo="$1" tag="$2"

    # Validate required env vars for armo mode
    : "${ARMO_ACCOUNT:?ARMO_ACCOUNT required for HELM_MODE=armo}"
    : "${ARMO_ACCESS_KEY:?ARMO_ACCESS_KEY required for HELM_MODE=armo}"
    : "${ARMO_IMAGE_PULL_SECRET:?ARMO_IMAGE_PULL_SECRET required for HELM_MODE=armo}"
    : "${ARMO_SERVER:?ARMO_SERVER required for HELM_MODE=armo}"

    helm repo add --force-update armosec https://armosec.github.io/helm-charts/
    helm repo update
    # Use IfNotPresent only when the image is pre-loaded into kind; otherwise Always
    local pull_policy="Always"
    if docker image inspect "${repo}:${tag}" &>/dev/null; then
        pull_policy="IfNotPresent"
    fi

    helm upgrade --install kubescape armosec/armosec-kubescape-operator \
        -n "$KUBESCAPE_NS" --create-namespace --wait --timeout 10m \
        --set kubescape-operator.account="${ARMO_ACCOUNT}" \
        --set kubescape-operator.accessKey="${ARMO_ACCESS_KEY}" \
        --set kubescape-operator.imagePullSecret.password="${ARMO_IMAGE_PULL_SECRET}" \
        --set kubescape-operator.server="${ARMO_SERVER}" \
        --set kubescape-operator.clusterName="kind-${CLUSTER_NAME}" \
        --set kubescape-operator.capabilities.runtimeDetection=enable \
        --set kubescape-operator.capabilities.runtimeObservability=enable \
        --set kubescape-operator.capabilities.malwareDetection=disable \
        --set kubescape-operator.capabilities.prometheusExporter=enable \
        --set kubescape-operator.nodeAgent.config.prometheusExporter=enable \
        --set kubescape-operator.nodeAgent.serviceMonitor.enabled=true \
        --set kubescape-operator.nodeAgent.config.stdoutExporter=true \
        --set kubescape-operator.nodeAgent.config.httpExporterConfig=null \
        --set kubescape-operator.alertCRD.scopeClustered=true \
        --set kubescape-operator.nodeAgent.image.repository="$repo" \
        --set kubescape-operator.nodeAgent.image.tag="$tag" \
        --set kubescape-operator.nodeAgent.image.pullPolicy="$pull_policy" \
        --set kubescape-operator.nodeAgent.env[0].name=ENABLE_PROFILER \
        --set kubescape-operator.nodeAgent.env[0].value=1
}

install_kubescape() {
    log "Installing Kubescape with node-agent $1:$2..."
    _helm_install_kubescape "$1" "$2"

    # Wait for the operator to reconcile and create the daemonsets before waiting for pods
    local ds_names=""
    local retries=30
    while (( retries > 0 )); do
        ds_names=$(kubectl get daemonset -l app.kubernetes.io/component=node-agent -n "$KUBESCAPE_NS" -o jsonpath='{.items[*].metadata.name}')
        if [[ -n "$ds_names" ]]; then
            break
        fi
        sleep 2
        (( retries-- ))
    done
    if [[ -z "$ds_names" ]]; then
        die "No node-agent daemonsets found."
    fi

    # Wait for pods to be created before calling kubectl wait (which errors on 0 matches)
    local pod_names=""
    retries=30
    while (( retries > 0 )); do
        pod_names=$(kubectl get pod -l app.kubernetes.io/component=node-agent -n "$KUBESCAPE_NS" -o jsonpath='{.items[*].metadata.name}')
        if [[ -n "$pod_names" ]]; then
            break
        fi
        sleep 2
        (( retries-- ))
    done
    if [[ -z "$pod_names" ]]; then
        die "No node-agent pods found."
    fi

    if ! kubectl wait --for=condition=Ready pod -l app.kubernetes.io/component=node-agent \
        -n "$KUBESCAPE_NS" --timeout=600s; then
        log "ERROR: node-agent pod did not become ready. Diagnostics:"
        kubectl get pods -n "$KUBESCAPE_NS" -o wide
        kubectl describe pod -l app.kubernetes.io/component=node-agent -n "$KUBESCAPE_NS" | tail -60
        kubectl logs -l app.kubernetes.io/component=node-agent -n "$KUBESCAPE_NS" --tail=40 2>/dev/null || true
        die "node-agent pod failed to become ready"
    fi
    log "Kubescape ready."
}

swap_image() {
    local repo="$1" tag="$2" previous_image="$3"
    log "Swapping node-agent image to $repo:$tag..."
    _helm_install_kubescape "$repo" "$tag"
    
    # Wait for the operator to reconcile and create/update the daemonsets
    local ds_names=""
    local retries=30
    while (( retries > 0 )); do
        ds_names=$(kubectl get daemonset -l app.kubernetes.io/component=node-agent -n "$KUBESCAPE_NS" -o jsonpath='{.items[*].metadata.name}')
        if [[ -n "$ds_names" ]]; then
            break
        fi
        sleep 2
        (( retries-- ))
    done
    if [[ -z "$ds_names" ]]; then
        die "No node-agent daemonsets found."
    fi

    for ds in $ds_names; do
        if [[ "$previous_image" == "$repo:$tag" ]]; then
            # Helm leaves the old process running for a same-image comparison.
            kubectl rollout restart daemonset/"$ds" -n "$KUBESCAPE_NS"
        fi
        kubectl rollout status daemonset/"$ds" -n "$KUBESCAPE_NS" --timeout=600s
    done
    log "Node-agent rollout complete."
}

# ---------------------------------------------------------------
#  load_image — preload into kind if available locally
# ---------------------------------------------------------------
load_image() {
    local image="$1"
    if docker image inspect "$image" &>/dev/null; then
        log "Loading $image into kind cluster..."
        kind load docker-image "$image" --name "$CLUSTER_NAME"
    else
        log "Image $image not found locally, assuming registry-pullable."
    fi
}

# ---------------------------------------------------------------
#  deploy / remove load simulator
# ---------------------------------------------------------------
deploy_load_simulator() {
    log "Deploying load simulator..."
    kubectl create namespace load-simulator --dry-run=client -o yaml | kubectl apply -f -

    cat <<EOF > /tmp/load-sim-config.yaml
cpuLoadMs: 500
numberParallelCPUs: 2
dnsRate: 2
execRate: 10
hardlinkRate: 10
httpRate: $HTTP_RATE
networkRate: 10
openRate: 1000
symlinkRate: 10
EOF
    kubectl create configmap config --from-file=config.yaml=/tmp/load-sim-config.yaml \
        -n load-simulator --dry-run=client -o yaml | kubectl apply -f -

    kubectl apply -f "$SCRIPT_DIR/load-simulator/daemonset.yaml" -n load-simulator
    kubectl rollout status daemonset/load-simulator -n load-simulator --timeout=300s
    log "Load simulator running."
}

simulator_containers() {
    kubectl get pods -n load-simulator -l app=load-simulator \
        -o jsonpath='{range .items[*]}{.spec.nodeName}{" "}{.metadata.name}{" "}{.status.containerStatuses[?(@.name=="load-simulator")].containerID}{"\n"}{end}' | sort
}

workload_failed() {
    echo "$*" > "$PHASE_OUTPUT/workload-error.txt"
    die "$*"
}

check_simulator_identity() {
    local current
    current=$(simulator_containers)
    [[ -n "$current" && "$current" == "$SIMULATOR_CONTAINERS" ]] \
        || workload_failed "The load simulator was replaced or restarted during the benchmark."
}

verify_simulator_tracking() {
    local checkpoint="$1" node pod runtime_id agent agent_id observer output
    local observers=()
    check_simulator_identity
    while read -r node pod runtime_id; do
        [[ "$runtime_id" == *://?* ]] || workload_failed "Missing runtime container ID for $pod."
        observer=$(kubectl get pods -n "$KUBESCAPE_NS" -l app.kubernetes.io/component=node-agent \
            --field-selector "spec.nodeName=$node,status.phase=Running" \
            -o jsonpath='{range .items[*]}{.metadata.name}{" "}{.status.containerStatuses[?(@.name=="node-agent")].containerID}{"\n"}{end}')
        read -r agent agent_id <<< "$observer"
        [[ "$observer" != *$'\n'* && "$agent_id" == *://?* ]] || workload_failed "Expected one running node-agent on $node."
        observers+=("$observer")
        output="$PHASE_OUTPUT/$agent-$checkpoint.log"
        kubectl logs -n "$KUBESCAPE_NS" "$agent" -c node-agent > "$output"
        # A rotated log could hide a removal during sampling. Require the initial
        # snapshot to be a prefix of the end log before using it as evidence.
        if [[ "$checkpoint" == end ]]; then
            local startup="$PHASE_OUTPUT/$agent-startup.log"
            [[ -f "$startup" ]] || workload_failed "Node-agent changed on $node during measurement."
            cmp -s -n "$(wc -c < "$startup")" "$startup" "$output" \
                || workload_failed "Incomplete node-agent log for $pod during measurement."
        fi
        jq -Rne --arg id "${runtime_id#*://}" '
            reduce (inputs | fromjson? | objects | select(.containerID == $id) | .msg) as $msg
                ({added:false, removed:false};
                 if $msg == "ContainerProcessTree.ContainerCallback - added container" then .added = true
                 elif $msg == "ContainerProcessTree.ContainerCallback - removed container" then .removed = true
                 else . end)
            | .added and (.removed | not)
        ' "$output" >/dev/null || workload_failed "$agent did not track $pod ($runtime_id) on $node at $checkpoint."
    done <<< "$SIMULATOR_CONTAINERS"

    if [[ "$checkpoint" == startup ]]; then
        printf '%s\n' "${observers[@]}" > "$PHASE_OUTPUT/agent-containers.txt"
        printf '%s\n' "$SIMULATOR_CONTAINERS" > "$PHASE_OUTPUT/tracked-simulators.txt"
    elif ! cmp -s "$PHASE_OUTPUT/agent-containers.txt" <(printf '%s\n' "${observers[@]}"); then
        workload_failed "Node-agent restarted during the measurement."
    fi
}

remove_load_simulator() {
    log "Removing load simulator..."
    kubectl delete namespace load-simulator --wait=true --timeout=120s 2>/dev/null || true
}

# ---------------------------------------------------------------
#  port-forward helpers
# ---------------------------------------------------------------
start_port_forward() {
    log "Starting Prometheus port-forward on :$PROM_LOCAL_PORT..."
    kubectl port-forward svc/prometheus-kube-prometheus-prometheus \
        "$PROM_LOCAL_PORT":9090 -n "$MONITORING_NS" &
    PORT_FORWARD_PID=$!

    # Wait for readiness
    local retries=30
    while (( retries > 0 )); do
        if curl -sf "http://localhost:$PROM_LOCAL_PORT/-/ready" &>/dev/null; then
            log "Prometheus port-forward ready."
            return 0
        fi
        sleep 1
        (( retries-- ))
    done
    die "Prometheus port-forward failed to become ready."
}

stop_port_forward() {
    if [[ -n "$PORT_FORWARD_PID" ]]; then
        kill "$PORT_FORWARD_PID" 2>/dev/null || true
        wait "$PORT_FORWARD_PID" 2>/dev/null || true
        PORT_FORWARD_PID=""
        log "Port-forward stopped."
    fi
}

# ---------------------------------------------------------------
#  collect_pprof_profiles — heap/allocs/cpu, one per node-agent pod
# ---------------------------------------------------------------
# Requires ENABLE_PROFILER (set by _helm_install_*), which binds node-agent's
# pprof server to localhost:6060 inside the container. kubectl port-forward
# reaches it the same way it already reaches the Prometheus/OTLP-sink
# loopback listeners elsewhere in this repo's test tooling: it operates
# inside the pod's network namespace, so a loopback-only bind is not a
# problem. Best-effort throughout — a profile capture failing (older
# before-image without ENABLE_PROFILER support, a pod that rolled mid-call)
# must never fail the benchmark itself, only skip that file.
collect_pprof_profiles() {
    local output_dir="$1"
    mkdir -p "$output_dir"

    local pods
    pods=$(kubectl get pods -l app.kubernetes.io/component=node-agent -n "$KUBESCAPE_NS" \
        -o jsonpath='{.items[*].metadata.name}' 2>/dev/null || true)
    if [[ -z "$pods" ]]; then
        log "WARNING: no node-agent pod found, skipping pprof capture"
        return 0
    fi

    local pod
    for pod in $pods; do
        log "Capturing pprof profiles from $pod..."
        kubectl port-forward "pod/$pod" "${PPROF_LOCAL_PORT}:6060" -n "$KUBESCAPE_NS" &>/dev/null &
        local pf_pid=$!

        local retries=15 ready=0
        while (( retries > 0 )); do
            if curl -sf "http://localhost:${PPROF_LOCAL_PORT}/debug/pprof/" &>/dev/null; then
                ready=1
                break
            fi
            sleep 1
            (( retries-- ))
        done

        if (( ! ready )); then
            log "WARNING: pprof endpoint not reachable on $pod (older image without ENABLE_PROFILER support?), skipping"
            kill "$pf_pid" 2>/dev/null || true
            wait "$pf_pid" 2>/dev/null || true
            continue
        fi

        local prefix="$output_dir/${pod}"
        curl -sf "http://localhost:${PPROF_LOCAL_PORT}/debug/pprof/heap" -o "${prefix}_heap.pprof" \
            || log "WARNING: failed to capture heap profile for $pod"
        curl -sf "http://localhost:${PPROF_LOCAL_PORT}/debug/pprof/allocs" -o "${prefix}_allocs.pprof" \
            || log "WARNING: failed to capture allocs profile for $pod"
        # Blocks for PPROF_CPU_SECONDS while node-agent samples its own on-CPU stacks.
        curl -sf "http://localhost:${PPROF_LOCAL_PORT}/debug/pprof/profile?seconds=${PPROF_CPU_SECONDS}" \
            -o "${prefix}_cpu.pprof" \
            || log "WARNING: failed to capture cpu profile for $pod"

        kill "$pf_pid" 2>/dev/null || true
        wait "$pf_pid" 2>/dev/null || true
    done

    log "pprof profiles saved to $output_dir"
}

# ---------------------------------------------------------------
#  collect_metrics
# ---------------------------------------------------------------
collect_metrics() {
    local output_dir="$1"
    mkdir -p "$output_dir"

    log "Collecting Prometheus metrics into $output_dir..."

    # Evaluate all queries over the same window, including the event counters.
    local simulators
    simulators=$(kubectl get daemonset/load-simulator -n load-simulator -o jsonpath='{.status.desiredNumberScheduled}')
    [[ "$simulators" =~ ^[1-9][0-9]*$ ]] || die "No scheduled load simulator"
    echo "$((simulators * HTTP_RATE * LOAD_DURATION))" > "$output_dir/expected_http_requests"

    OUTPUT_DIR="$output_dir" DURATION_TIME="$METRICS_DURATION" PYTHONPATH="$SCRIPT_DIR" python3 - "$PROM_LOCAL_PORT" <<'PYTHON'
import sys
from get_data_from_prometheus import PrometheusConfig, PrometheusMetricsCollector

config = PrometheusConfig(url=f"http://localhost:{sys.argv[1]}", rate_window="1m")
collector = PrometheusMetricsCollector(config)
collector.collect_event_counters()
collector.run()
PYTHON

    log "Metrics collection complete."
}

collect_node_agent_log() {
    kubectl logs -n "$KUBESCAPE_NS" -l app.kubernetes.io/component=node-agent -c node-agent \
        --prefix --timestamps --tail=-1 > "$PHASE_OUTPUT/node-agent.log" \
        || log "WARNING: could not collect the node-agent log for $PHASE_OUTPUT"
}

measure_phase() {
    log "Warming up (${WARMUP_SECONDS}s)..."
    sleep "$WARMUP_SECONDS"
    verify_simulator_tracking startup
    log "Load running for ${LOAD_DURATION}s..."
    sleep "$LOAD_DURATION"

    start_port_forward
    collect_metrics "$PHASE_OUTPUT"
    verify_simulator_tracking end
    collect_pprof_profiles "$PHASE_OUTPUT"
    stop_port_forward
    PHASE_OUTPUT=""
}

# ---------------------------------------------------------------
#  cleanup (trap EXIT)
# ---------------------------------------------------------------
cleanup() {
    log "Cleaning up..."
    if [[ -n "$PHASE_OUTPUT" ]]; then
        collect_node_agent_log
    fi
    stop_port_forward
    remove_load_simulator
    kind delete cluster --name "$CLUSTER_NAME" 2>/dev/null || true
    log "Done."
}

# ---------------------------------------------------------------
#  Main
# ---------------------------------------------------------------
main() {
    # Support both positional args and environment variables
    local before_image="${1:-${BEFORE_IMAGE:-}}"
    local after_image="${2:-${AFTER_IMAGE:-}}"

    if [[ -z "$before_image" || -z "$after_image" ]]; then
        echo "Usage: $0 <before-image> <after-image>"
        echo "  or:  BEFORE_IMAGE=... AFTER_IMAGE=... $0"
        echo ""
        echo "  e.g. $0 quay.io/kubescape/node-agent:baseline quay.io/kubescape/node-agent:dedup"
        exit 1
    fi

    local before_repo before_tag after_repo after_tag

    read -r before_repo before_tag <<< "$(split_image "$before_image")"
    read -r after_repo after_tag <<< "$(split_image "$after_image")"

    trap cleanup EXIT

    check_prerequisites

    rm -rf "$OUTPUT_BASE"
    mkdir -p "$OUTPUT_BASE/before" "$OUTPUT_BASE/after"
    uname -r | tee "$OUTPUT_BASE/kernel-release.txt"

    # --- Cluster & infrastructure ---
    create_kind_cluster

    # Pre-pull load simulator image and load into kind to avoid pull timeouts
    if ! docker image inspect "$LOAD_SIM_IMAGE" &>/dev/null; then
        log "Pulling load simulator image..."
        docker pull "$LOAD_SIM_IMAGE"
    fi
    load_image "$LOAD_SIM_IMAGE"

    install_prometheus

    # Both agents discover the same running simulator during their startup scan.
    deploy_load_simulator
    SIMULATOR_CONTAINERS=$(simulator_containers)

    # --- BEFORE run ---
    log "===== BEFORE run: $before_image ====="
    PHASE_OUTPUT="$OUTPUT_BASE/before"
    load_image "$before_image"
    install_kubescape "$before_repo" "$before_tag"
    measure_phase

    # --- AFTER run ---
    log "===== AFTER run: $after_image ====="
    PHASE_OUTPUT="$OUTPUT_BASE/after"
    load_image "$after_image"
    swap_image "$after_repo" "$after_tag" "$before_repo:$before_tag"
    measure_phase

    # --- Compare ---
    log "===== Comparison ====="
    python3 "$SCRIPT_DIR/compare-metrics.py" --check "$OUTPUT_BASE/before" "$OUTPUT_BASE/after"

    log "Results saved in $OUTPUT_BASE/"
    # cleanup via trap EXIT
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    main "$@"
fi
