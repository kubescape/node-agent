#!/usr/bin/env bash
set -euo pipefail

# Exercise the collection evidence used by the benchmark against container restarts
# and removals without starting a cluster.
# shellcheck source=dedup-bench.sh
source "$(dirname "$0")/dedup-bench.sh"
PHASE_OUTPUT=$(mktemp -d)
trap 'rm -rf "$PHASE_OUTPUT"' EXIT

SIMULATOR_CONTAINERS="worker load-pod containerd://abc"
live_simulators=$SIMULATOR_CONTAINERS
agent_runtime_id="containerd://agent1"
log_records='{"msg":"ContainerProcessTree.ContainerCallback - added container","containerID":"abc"}'

simulator_containers() { printf '%s\n' "$live_simulators"; }
kubectl() {
    case "$1" in
        get) printf '%s %s\n' "node-agent-worker" "$agent_runtime_id" ;;
        logs) printf '%s\n' "$log_records" ;;
        *) return 1 ;;
    esac
}

expect_failure() {
    local message="$1"
    shift
    if ("$@") 2>"$PHASE_OUTPUT/test-stderr"; then
        echo "Expected failure: $message" >&2
        exit 1
    fi
    if ! grep -Fq "$message" "$PHASE_OUTPUT/workload-error.txt"; then
        cat "$PHASE_OUTPUT/test-stderr" >&2
        exit 1
    fi
}

verify_simulator_tracking startup
verify_simulator_tracking end

log_records='{"msg":"ContainerWatcher.containerCallback - processing container","containerID":"abc"}
{"msg":"ContainerProcessTree.ContainerCallback - added container","containerID":"different"}'
expect_failure "did not track load-pod" verify_simulator_tracking startup

log_records='{"msg":"ContainerProcessTree.ContainerCallback - added container","containerID":"abc"}'
verify_simulator_tracking startup
log_records+='
{"msg":"ContainerProcessTree.ContainerCallback - removed container","containerID":"abc"}'
expect_failure "did not track load-pod" verify_simulator_tracking end

log_records='{"msg":"unrelated log after rotation"}'
expect_failure "Incomplete node-agent log" verify_simulator_tracking end

log_records='{"msg":"ContainerProcessTree.ContainerCallback - added container","containerID":"abc"}'
agent_runtime_id="containerd://agent2"
expect_failure "Node-agent restarted" verify_simulator_tracking end
live_simulators="worker load-pod containerd://replacement"
expect_failure "replaced or restarted" verify_simulator_tracking end
