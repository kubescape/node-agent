#!/usr/bin/env bash
# Start the local monitoring forwards used by system tests.
set -euo pipefail

namespace=monitoring
log_dir=$(mktemp -d)
forward_pids=()
cleanup() {
  if (( $? != 0 )); then
    for pid in "${forward_pids[@]}"; do
      kill "$pid" 2>/dev/null || true
    done
  fi
  rm -rf -- "$log_dir"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

start_forward() {
  local service=$1 port=$2 path=$3
  local log="$log_dir/$port.log" url="http://127.0.0.1:$port$path"
  local pid attempt status detail='waiting for kubectl to bind'
  kubectl --namespace "$namespace" port-forward --address 127.0.0.1 "svc/$service" "$port:$port" >"$log" 2>&1 &
  pid=$!
  forward_pids+=("$pid")

  # Bound each probe and the number of probes. Do not accept an HTTP reply
  # from an unrelated listener before this kubectl process binds the port.
  for ((attempt = 1; attempt <= 15; attempt++)); do
    if ! kill -0 "$pid" 2>/dev/null; then
      detail='kubectl exited before the endpoint was ready'
      break
    fi
    if grep -Fq "Forwarding from 127.0.0.1:$port -> " "$log"; then
      if status=$(curl --noproxy '*' --silent --show-error --max-time 2 \
        --output /dev/null --write-out '%{http_code}' "$url" 2>"$log_dir/$port.curl"); then
        if [[ "$status" == 200 ]] && kill -0 "$pid" 2>/dev/null; then
          echo "$service is ready at $url (attempt $attempt)"
          return 0
        fi
        detail="HTTP $status"
      else
        detail=$(<"$log_dir/$port.curl")
      fi
    fi
    if (( attempt < 15 )); then
      sleep 2
    fi
  done

  printf '%s did not become ready at %s: %s\n' "$service" "$url" "$detail" >&2
  tail -n 20 "$log" >&2
  timeout 6s kubectl --namespace "$namespace" --request-timeout=5s \
    get service,endpointslice,pods -o wide >&2 || true
  return 1
}

start_forward alertmanager-operated 9093 /api/v2/alerts
start_forward prometheus-kube-prometheus-prometheus 9090 '/api/v1/query?query=up'

# Successful forwards stay up for the following component-test step.
