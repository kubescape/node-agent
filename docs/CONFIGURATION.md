# Configuration Reference

This document provides a comprehensive reference for all NodeAgent configuration options.

## Table of Contents

- [Overview](#overview)
- [Configuration Methods](#configuration-methods)
- [Environment Variables](#environment-variables)
- [Upgrading NodeAgent: Environment Variables](#upgrading-nodeagent-environment-variables)
- [Configuration File Options](#configuration-file-options)
  - [Core Settings](#core-settings)
  - [Feature Toggles](#feature-toggles)
  - [Host Sensors](#host-sensors)
  - [Orphan Cleanup](#orphan-cleanup)
  - [Timing & Performance](#timing--performance)
  - [Filtering Options](#filtering-options)
  - [Exporter Configuration](#exporter-configuration)
  - [Rule Cooldown](#rule-cooldown)
  - [File Integrity Monitoring (FIM)](#file-integrity-monitoring-fim)
  - [Alert Bulking](#alert-bulking)
  - [Advanced Settings](#advanced-settings)
- [Example Configurations](#example-configurations)
- [Validation](#validation)

## Overview

NodeAgent uses [Viper](https://github.com/spf13/viper) for configuration management, supporting:

- JSON configuration files
- Environment variables (auto-mapped)
- Sensible defaults for all options

Configuration is loaded from `/etc/config/config.json` by default, or from the path specified by the `CONFIG_DIR` environment variable.

## Configuration Methods

### 1. Configuration File (Recommended for Kubernetes)

Create a ConfigMap with your configuration:

```yaml
apiVersion: v1
kind: ConfigMap
metadata:
  name: node-agent-config
  namespace: kubescape
data:
  config.json: |
    {
      "applicationProfileServiceEnabled": true,
      "runtimeDetectionEnabled": true
    }
```

### 2. Environment Variables

Every top-level option except the maps (`excludeLabels`) can be set with an environment variable: its name in upper case. A list is comma-separated, and spaces around the entries of `excludeNamespaces`, `includeNamespaces` and `excludeJsonPaths` are ignored. Viper automatically maps them:

```bash
# Example: Set max image size to 10GB
export MAXIMAGESIZE=10737418240

# Example: Enable runtime detection
export RUNTIMEDETECTIONENABLED=true
```

### 3. Helm Values (Kubernetes)

When deploying via Helm, use the `nodeAgent.config` values:

```bash
helm upgrade --install kubescape kubescape/kubescape-operator \
  --set nodeAgent.config.maxLearningPeriod=15m \
  --set nodeAgent.config.learningPeriod=2m
```

## Environment Variables

These environment variables are read directly (not through config file):

| Variable | Description | Required |
|----------|-------------|----------|
| `NODE_NAME` | Kubernetes node name | Yes (K8s mode) |
| `POD_NAME` | NodeAgent pod name | Yes (K8s mode) |
| `NAMESPACE_NAME` | NodeAgent namespace | Yes (K8s mode) |
| `KUBECONFIG` | Path to kubeconfig file | Standalone only |
| `CONFIG_DIR` | Configuration directory path | No (default: `/etc/config`) |
| `SKIP_KERNEL_VERSION_CHECK` | Skip kernel validation | No |
| `ENABLE_PROFILER` | Enable pprof on port 6060 | No |
| `OTEL_EXPORTER_OTLP_ENDPOINT` | OTLP collector endpoint (e.g., `otel.armosec.io:4317`). When unset, all telemetry is silently discarded (no-op). | No |
| `OTEL_METRICS_EXPORTER` | Metrics exporter: `otlp` (push to collector) or `prometheus` (expose `:8080/metrics`). Defaults to `otlp` when endpoint is set, `none` otherwise. | No |
| `OTEL_TRACES_EXPORTER` | Traces exporter: `otlp` or `none`. Defaults to `otlp` when endpoint is set, `none` otherwise. | No |
| `OTEL_SLOW_EVAL_THRESHOLD_MS` | Rule evaluations exceeding this threshold (ms) emit a trace span. Default: `5`. | No |
| `OTEL_DEBUG_PORT` | Port for the debug listener when `KS_LOGGER_LEVEL=debug`. Default: `6062`. | No |
| `OTEL_COLLECTOR_SVC` | **Deprecated** — alias for `OTEL_EXPORTER_OTLP_ENDPOINT`. Will be removed in a future release. | No |
| `PYROSCOPE_SERVER_SVC` | Pyroscope server address | No |
| `APPLICATION_NAME` | Application name for Pyroscope | No (default: `node-agent`) |
| `RELEASE` | Release version for telemetry | No |
| `KS_LOGGER_LEVEL` | Log level: `debug`, `info`, `warning`, `error`. Default: `info`. When `debug`, enables the ring-buffer flush endpoint. | No |
| `KS_LOGGER_NAME` | Logger output format: `zap` (structured JSON) or `pretty` (human-readable). Default: `zap`. | No |
| `MULTIPLY` | Enable pod multiplication (testing) | No |
| `QUEUE_DIR` | Directory for persistent queue | No |
| `MAX_QUEUE_SIZE` | Maximum queue size | No |
| `TEST_NAMESPACE` | Override namespace in tests | No |

### OTEL Notes

**Authentication headers:** When credentials are present in `/etc/credentials` (or via `ACCOUNT_ID` /
`ACCESS_KEY` env vars), `X-API-Key` and `X-Customer-GUID` gRPC metadata headers are injected for every
outbound OTLP RPC, regardless of endpoint hostname. This applies to any collector — ARMO back office,
self-hosted, or otherwise. Credentials are read once at startup; agent restart is required if credentials
are rotated at runtime (known v1 limitation).

**Ring buffer (retroactive log export):** When `KS_LOGGER_LEVEL=debug`, the agent keeps the last
7,500 log records in memory and activates a flush endpoint at `localhost:6062/debug/flush-ring-buffer`
(port configurable via `OTEL_DEBUG_PORT`). A `POST` to that endpoint re-emits all buffered records
through the OTLP log pipeline — useful for recovering startup logs that were emitted before the OTLP
exporter finished connecting. The ring buffer is cleared after flushing; a second call emits nothing.

**Kubernetes event correlation — cross-repo dependency (operator PR, not yet implemented)**

K8s events (OOMKilled, Evicted, CrashLoopBackOff, NodeMemoryPressure, pod rescheduling) are collected
by the **operator**, which runs once per cluster and pushes OTLP logs to `otel.armosec.io:4317` using
the same API credentials. Correlation is automatic via shared `k8s.node.name`, `k8s.pod.name`,
`k8s.namespace.name` resource attributes — no node-agent configuration change required.

Until the operator PR ships, node-agent ACs 1–9 are independent and all pass without K8s event
correlation. The ARMO back office dashboard renders correctly using node-agent signals only; K8s event
correlation is an upgrade, not a dependency.

---

## Upgrading NodeAgent: Environment Variables

Earlier releases had options with no default value. When such a key was omitted from `config.json`,
Viper did not know it and ignored an environment variable with that name. NodeAgent now binds these
options to their environment variables, so a variable that was already present in a deployment and
ignored until now takes effect after the upgrade.

The affected keys (the options without a default) are:
`applicationProfileServiceEnabled`, `runtimeDetectionEnabled`, `malwareDetectionEnabled`,
`networkServiceEnabled`, `nodeProfileServiceEnabled`, `sbomGenerationEnabled`,
`seccompServiceEnabled`, `httpDetectionEnabled`, `prometheusExporterEnabled`, `excludeJsonPaths`,
`excludeNamespaces`, `includeNamespaces`, `storageRPCBudget`, and the tracer switches `dBpf`,
`dCapSys`, `dDns`, `dExec`, `dExit`, `dFork`, `dHardlink`, `dHttp`, `dIouring`, `dKmod`, `dNetwork`,
`dOpen`, `dPtrace`, `dRandomx`, `dSeccomp`, `dSsh`, `dSymlink`, `dTop`, `dUnshare`.

A variable is the option name in upper case: `DEXEC` sets `dExec`, `EXCLUDEJSONPATHS` sets
`excludeJsonPaths`, `EXCLUDENAMESPACES` sets `excludeNamespaces`, and so on. Non-empty environment
variables take precedence over the config file, so setting the key in `config.json` does not
neutralize a non-empty variable; remove or correct the variable. A set-but-empty environment
variable is ignored and leaves the `config.json` value or default in effect. An invalid non-empty
value for a now-bound variable (for example `RUNTIMEDETECTIONENABLED=yes`) fails startup with
`load config error` instead of being ignored.

Two settings need extra care during an upgrade:

- `DEXEC=true` sets `dExec` and disables the exec tracer (`trace_exec`). The agent keeps running,
  but profiles and rules that rely on exec events no longer receive them.
- `EXCLUDEJSONPATHS` sets `excludeJsonPaths`. The entries are dropped from the pod spec before its
  hash is computed for CronJob-owned pod instance IDs. Changing the list changes the workload
  profile identity: the `ContainerProfile` name changes and profile-dependent rules no longer see
  the previous baseline until learning finishes for the new identity.

The namespace variables (`EXCLUDENAMESPACES`, `INCLUDENAMESPACES`) also strip spaces around entries,
warn when `includeNamespaces` has only blank entries or a name is not a valid namespace, and treat
an empty entry such as `kube-system,` as matching containers without a Kubernetes namespace. An
`includeNamespaces` list takes precedence over `excludeNamespaces`, and a configured
`namespaceFilterFile` (`NAMESPACEFILTERFILE`) overrides both startup lists with the mounted JSON
file.

### Before the upgrade

1. Inspect the rendered environment of the node-agent DaemonSet, including `envFrom` sources and
   the Helm/operator values that render `nodeAgent.env`. List every affected variable with its
   literal value, plus any environment variables referenced by those values as `$(NAME)`, while
   hiding unrelated literal values:

   ```bash
   kubectl get daemonset -n kubescape node-agent -o json \
     | jq --arg re '^(APPLICATIONPROFILESERVICEENABLED|RUNTIMEDETECTIONENABLED|MALWAREDETECTIONENABLED|NETWORKSERVICEENABLED|NODEPROFILESERVICEENABLED|SBOMGENERATIONENABLED|SECCOMPSERVICEENABLED|HTTPDETECTIONENABLED|PROMETHEUSEXPORTERENABLED|EXCLUDEJSONPATHS|EXCLUDENAMESPACES|INCLUDENAMESPACES|STORAGERPCBUDGET|D(?:BPF|CAPSYS|DNS|EXEC|EXIT|FORK|HARDLINK|HTTP|IOURING|KMOD|NETWORK|OPEN|PTRACE|RANDOMX|SECCOMP|SSH|SYMLINK|TOP|UNSHARE))$' '
       .spec.template.spec.containers[] | select(.name == "node-agent")
       | .env as $env
       | ([$env[]? | select(.name | test($re)) | .value? // ""
           | scan("\\$\\(([A-Za-z_][A-Za-z0-9_]*)\\)") | .[0]]) as $refs
       | {
           env: [$env[]?
             | select((.name | test($re)) or (.name as $name | $refs | index($name)))
             | {name, valueFrom, value: (.value // null)}],
           envFrom: [.envFrom[]? | {prefix, configMapRef, secretRef}]
         }'
   ```

   Kubernetes expands `$(NAME)` references in an environment value using entries defined earlier
   in the same container. The filter above surfaces an `env` entry that an affected value
   references; if a referenced `NAME` comes from an `envFrom` ConfigMap or Secret instead, check
   that source for `NAME` using the prefix and key commands below.

   For each referenced `envFrom` ConfigMap or Secret, inspect the keys and add the entry's
   `prefix` before comparing them with the affected keys above:

   ```bash
   kubectl get configmap -n kubescape <configmap> -o json \
     | jq -r --arg prefix '<prefix>' '.data | keys[] | ($prefix + .)'
   kubectl get secret -n kubescape <secret> -o json \
     | jq -r --arg prefix '<prefix>' '.data | keys[] | ($prefix + .)'
   ```

   A prefixed key can resolve to an affected variable: prefix `D` with key `EXEC` sets `DEXEC`.
   Read only the matching key value, without printing unrelated secret entries:

   ```bash
   kubectl get configmap -n kubescape <configmap> -o json \
     | jq --arg key '<key-without-prefix>' '.data[$key]'
   kubectl get secret -n kubescape <secret> -o json \
     | jq -r --arg key '<key-without-prefix>' '.data[$key]' | base64 -d
   ```

   Resolve direct `valueFrom.configMapKeyRef` and `valueFrom.secretKeyRef` entries the same way
   using their referenced name and key (direct references have no `envFrom` prefix). Note any
   variable whose resolved name matches one of the affected keys above, especially `DEXEC`,
   `EXCLUDEJSONPATHS`, `EXCLUDENAMESPACES` and `INCLUDENAMESPACES`.

2. Read the live `config.json` and compare it with those variables (a non-empty environment
   variable wins over the file). The DaemonSet may mount a ConfigMap other than `node-agent`, and
   `CONFIG_DIR` may change the config directory from the default `/etc/config`. Resolve the
   effective `CONFIG_DIR` as the container does (`envFrom` sources in order, then an explicit
   `env` entry, with an unset or empty value falling back to `/etc/config`), then find the
   ConfigMap volume that backs `$CONFIG_DIR/config.json`:

   ```bash
   ds=$(kubectl get daemonset -n kubescape node-agent -o json)

   read_kube_env() { # kind name key -> 0 found, 1 missing, 2 read error
     local kind=$1 name=$2 key=$3 json value
     if ! json=$(kubectl get "$kind" -n kubescape "$name" -o json); then
       return 2
     fi
     if ! value=$(jq -r -e --arg key "$key" '.data[$key] // empty' <<<"$json"); then
       return 1
     fi
     case "$kind" in
       configmap)
         printf '%s' "$value"
         ;;
       secret)
         if ! value=$(printf '%s' "$value" | base64 -d); then
           return 2
         fi
         printf '%s' "$value"
         ;;
     esac
   }

   config_dir=""
   config_read_failed=0
   while IFS='|' read -r kind name prefix; do
     [ "$kind" = "-" ] && continue
     key=CONFIG_DIR
     if [ -n "$prefix" ]; then
       case "$key" in
         "$prefix"*) key=${key#"$prefix"} ;;
         *) continue ;;
       esac
       [ -n "$key" ] || continue
     fi
     if value=$(read_kube_env "$kind" "$name" "$key"); then
       config_dir=$value
     else
       status=$?
       if [ "$status" -eq 2 ]; then
         config_read_failed=1
         break
       fi
     fi
   done < <(jq -r '
     .spec.template.spec.containers[] | select(.name == "node-agent")
     | .envFrom[]? | select(.configMapRef or .secretRef)
     | [if .configMapRef then "configmap" else "secret" end,
        (.configMapRef.name // .secretRef.name),
        (.prefix // "")] | join("|")' <<<"$ds")

   if [ "$config_read_failed" -eq 0 ]; then
     env_kind=$(jq -r '
       .spec.template.spec.containers[] | select(.name == "node-agent")
       | [.env[]? | select(.name == "CONFIG_DIR")] | last
       | if . == null then "-"
         elif .valueFrom.configMapKeyRef then "configmap"
         elif .valueFrom.secretKeyRef then "secret"
         else "value" end' <<<"$ds")
     case "$env_kind" in
       configmap|secret)
         IFS='|' read -r env_name env_key < <(jq -r '
           .spec.template.spec.containers[] | select(.name == "node-agent")
           | [.env[]? | select(.name == "CONFIG_DIR")] | last
           | (.valueFrom.configMapKeyRef // .valueFrom.secretKeyRef)
           | "\(.name)|\(.key)"' <<<"$ds")
         if value=$(read_kube_env "$env_kind" "$env_name" "$env_key"); then
           config_dir=$value
         else
           status=$?
           if [ "$status" -eq 2 ]; then
             config_read_failed=1
           fi
         fi
         ;;
       value)
         config_dir=$(jq -r '
           .spec.template.spec.containers[] | select(.name == "node-agent")
           | [.env[]? | select(.name == "CONFIG_DIR")] | last | .value // ""' <<<"$ds")
         ;;
     esac
   fi

   if [ "$config_read_failed" -ne 0 ]; then
     echo "failed to read a CONFIG_DIR source; check permissions and retry" >&2
   else
     config_dir=${config_dir:-/etc/config}
     if ! config_target=$(jq -r --arg dir "$config_dir" '
       .spec.template.spec as $pod
       | ($dir | if . == "/" then "/" else sub("/+$"; "") end) as $dir
       | (if $dir == "/" then "/config.json" else $dir + "/config.json" end) as $configFile
       | ($pod.volumes // []) as $volumes
       | [
           ($pod.containers[] | select(.name == "node-agent") | .volumeMounts[]?) as $m
           | ($m.mountPath | if . == "/" then "/" else sub("/+$"; "") end) as $mount
           | ($m.subPath // "") as $subPath
           | ($m.subPathExpr // "") as $subPathExpr
           | if ($subPath != "" or $subPathExpr != "") then
               select($mount == $configFile)
             else
               select($mount == "/" or ($configFile | startswith($mount + "/")))
             end
           | (
               $volumes[] | select(.name == $m.name)
               | {name, configMap, secret}
             ) as $v
           | if $v.configMap != null and $subPathExpr == "" then
               ($v.configMap) as $cm
               | (if $subPath != "" then
                    ($subPath | ltrimstr("/")) as $rel
                    | (if (($cm.items // []) | length) > 0
                       then ([$cm.items[]? | select(.path == $rel) | .key] | first)
                       elif ($rel | contains("/")) then null
                       else $rel end)
                  else
                    (if $mount == "/" then ($configFile | ltrimstr("/"))
                     else ($configFile | ltrimstr($mount + "/")) end) as $rel
                    | (if (($cm.items // []) | length) > 0
                       then ([$cm.items[]? | select(.path == $rel) | .key] | first)
                       elif $rel == "config.json" then "config.json"
                       else null end)
                  end) as $key
               | select($key != null)
               | {kind: "configmap", name: $cm.name, detail: $key, priority: ($mount | length)}
             else
               {kind: "file", name: $configFile, detail: $v.name, priority: ($mount | length)}
             end
         ]
       | sort_by(.priority) | last
       | if . == null then error("no volume mount covers " + $configFile)
         elif .kind == "configmap" then "configmap|\(.name)|\(.detail)"
         else "file|\(.name)|\(.detail)" end' <<<"$ds"); then
       echo "could not resolve the file backing ${config_dir%/}/config.json; inspect the pod mounts directly" >&2
     else
       IFS='|' read -r config_kind config_name config_detail <<<"$config_target"
       if [ "$config_kind" = "file" ]; then
         echo "configuration is mounted from volume $config_detail at $config_name; inspect that mounted file inside the running pod instead of querying a ConfigMap" >&2
       else
         kubectl get configmap -n kubescape "$config_name" -o json \
           | jq -r --arg key "$config_detail" '.data[$key] // empty' | jq .
       fi
     fi
   fi
   ```

   The mount selector matches a directory mount under `$CONFIG_DIR`, a parent-directory mount,
   or a file mounted at `$CONFIG_DIR/config.json` with `subPath`, and reads the ConfigMap key
   mapped to that path (not necessarily `config.json`). It checks every mount that covers the
   target path; if a Secret or another volume takes precedence, it directs you to that mounted
   file instead. If it reports no match or the mount uses `subPathExpr` or another dynamic
   mapping, inspect the pod spec and mounted file directly.

   The ConfigMap query reads the ConfigMap's current value, not necessarily the file a running
   pod loaded. A `subPath` mount (as used by the Helm chart) is not updated when the ConfigMap
   changes after pod start. To inspect the live configuration a running pod actually read, read
   the mounted file from each pod instead:

   ```bash
   for pod in $(kubectl get pods -n kubescape -l app.kubernetes.io/name=node-agent -o name); do
     name=${pod#pod/}
     echo "== $name =="
     kubectl exec -n kubescape "$name" -c node-agent -- cat "${config_dir%/}/config.json"
   done
   ```


3. Assess profile identity before rolling out. List the profiles and their instance IDs for the
   workloads that use excluded JSON paths:

   ```bash
   kubectl get containerprofiles -A -o json \
     | jq -r '.items[] | [.metadata.namespace, .metadata.name, .metadata.annotations["kubescape.io/instance-id"]] | @tsv'
   ```

   If `EXCLUDEJSONPATHS` changes or is newly applied, expect new profile names and a fresh
   learning period for affected workloads.

### After the upgrade

1. Confirm the rollout and check startup logs from every node-agent pod. A tracer can fail on one
   node while startup continues and another pod still logs `Started tracer`:

   ```bash
   kubectl rollout status daemonset/node-agent -n kubescape --timeout=5m \
     || echo "rollout did not complete within 5m; collecting pod logs anyway" >&2
   for pod in $(kubectl get pods -n kubescape -l app.kubernetes.io/name=node-agent -o name); do
     name=${pod#pod/}
     echo "== $name =="
     if ! output=$(kubectl logs -n kubescape "$name" -c node-agent --prefix=true --tail=-1 2>&1); then
       echo "$name: logs unavailable; check this pod separately" >&2
       continue
     fi
     printf '%s\n' "$output" \
       | grep -E 'load config error|not a valid namespace name|includeNamespaces has only blank|error starting tracer|Started tracer' \
       || echo "$name: no matching log lines"
   done
   ```

2. Check tracer activation. Each enabled tracer logs `Started tracer` with its `tracer` field at
   info level; the exec tracer is `trace_exec`. `Started tracer` is not emitted when
   `KS_LOGGER_LEVEL` is `warning` or `error`; verify the configured log level and restart with
   `KS_LOGGER_LEVEL=info` before treating a missing line as evidence that the tracer did not start.
   Inspect the output for every pod and look for `error starting tracer` as well as missing
   `Started tracer` lines. If the exec tracer is missing while exec-dependent profiles or rules are
   expected, look for `DEXEC` in the environment or `dExec` in the effective configuration.

3. Check namespace scope. Confirm the rendered namespace variables or live filter file match the
   namespaces you expect to monitor. Profiles and alerts for a workload in an included namespace
   should appear and those in an excluded namespace should stop. At `KS_LOGGER_LEVEL=debug`,
   rule-binding handling also logs `ContainerWatcher - skipping pod` for pods ignored by the
   startup namespace lists.

4. Check profile identity. Existing `ContainerProfile` names should stay the same unless the
   instance ID changed (for example through `EXCLUDEJSONPATHS`). If new names appear for the same
   workload, check whether a previously ignored variable changed the hash before concluding the
   baseline was lost.

### Rollback

To stop a variable from taking effect without downgrading, remove it from the DaemonSet/Helm values
(or correct it) and restart the node-agent pods. Editing `config.json` alone is not enough while a
non-empty variable remains set. For namespace scope with a live `namespaceFilterFile`, update the
mounted file; the agent reloads it and logs `Namespace filter updated`.

To return to the previous behavior, roll back the node-agent DaemonSet/Helm release:

```bash
helm rollback <release> <previous-revision> -n kubescape
# or, if the deployment is not managed by Helm:
kubectl rollout undo daemonset/node-agent -n kubescape
```

A rollback restores the earlier loader, which ignores an affected variable only when its key is
absent from `config.json`. If the file contains the corresponding key, for example `dExec`, the
older loader also reads `DEXEC` and gives it precedence. A rollback therefore does not make such a
variable ineffective; remove or correct it when it must not take effect. Profiles already written
under a temporary identity stay in the cluster; remove them only after confirming no workload still
uses them. Restoring the old identity makes the older profiles active again if they still exist.

---

## Configuration File Options

### Core Settings

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| `nodeName` | string | `$NODE_NAME` | Node name (usually from env) |
| `podName` | string | `$POD_NAME` | Pod name (usually from env) |
| `namespaceName` | string | `$NAMESPACE_NAME` | Namespace (usually from env) |
| `kubernetesMode` | bool | `true` | Enable Kubernetes integration |

### Feature Toggles

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| `applicationProfileServiceEnabled` | bool | `false` | Enable application profiling |
| `runtimeDetectionEnabled` | bool | `false` | Enable runtime threat detection |
| `malwareDetectionEnabled` | bool | `false` | Start the malware manager (needs an out-of-tree scanner) |
| `networkServiceEnabled` | bool | `false` | Enable network connection tracking |
| `networkStreamingEnabled` | bool | `false` | Enable network event streaming |
| `sbomGenerationEnabled` | bool | `false` | Enable SBOM generation |
| `sbomFailureReportingEnabled` | bool | `false` | Report SBOM generation failures; service discovery runs only when this and SBOM generation are enabled |
| `seccompServiceEnabled` | bool | `false` | Enable seccomp profile generation |
| `nodeProfileServiceEnabled` | bool | `false` | Enable node profiling |
| `fimEnabled` | bool | `false` | Enable File Integrity Monitoring |
| `httpDetectionEnabled` | bool | `false` | Enable HTTP traffic parsing |
| `hostMonitoringEnabled` | bool | `false` | Monitor the host's own namespace as a synthetic container |
| `nestedContainersEnabled` | bool | `true` | Keep the events of containers started inside a monitored container (Docker-in-Docker), as events of that container. See [nested-containers.md](features/nested-containers.md) |
| `prometheusExporterEnabled` | bool | `false` | Enable Prometheus metrics |
| `alertMetricLabels` | []string | `[]` | Optional workload labels exported via dedicated breakdown counters `node_agent_alert_workload_total` and `node_agent_alert_suppressed_workload_total` while keeping existing `node_agent_alert_total` (`rule_id`) and `node_agent_alert_suppressed_total` (`rule_id`, `reason`) streams independent. Supported values: `target_namespace`, `target_container`. Disabled by default (`[]`, workload counters omitted); when enabled, workload streams remain bounded by the OTEL SDK per-instrument cardinality limit (default `2000`, configurable via `OTEL_GO_X_CARDINALITY_LIMIT`) and spill excess tuples to `otel_metric_overflow="true"` on the workload counters without affecting rule/reason attribution |
| `fullPathTracingEnabled` | bool | `true` | Include full executable paths |
| `openEventsBufferBytes` | int64 | `0` | Size of the open event ring buffer in bytes. 0 keeps the gadget default (256 KiB). Otherwise a power of two from one page to 2 GiB. See `docs/features/trace-open-ring-buffer.md` |
| `enableEmbeddedSBOMs` | bool | `false` | Use embedded SBOMs from images |
| `partialProfileGenerationEnabled` | bool | `true` | Allow partial profile generation |
| `ignoreRuleBindings` | bool | `false` | Apply all rules to all pods regardless of bindings. When enabled, RuntimeAlertRuleBinding objects are not watched, every monitored container is kept for runtime detection, and per-pod binding bookkeeping is skipped (rules are resolved directly from the rule creator). |

SBOM failure reporting is opt-in. Setting `API_URL` or mounting `services.json` does not enable it. Once both SBOM generation and failure reporting are enabled, service discovery retains its existing local-file-first behavior and uses `API_URL` (or `api.armosec.io` when unset) only when no services file exists.

### Host Sensors

Host sensing is disabled by default (`hostSensorEnabled: false`). When enabled,
`hostSensorInterval` defaults to `5m` and `hostSensorExcludedSensors` defaults to
an empty list, so all host sensors run.

For a cluster that intentionally replaces kube-proxy, exclude only its sensor:

```json
{
  "hostSensorEnabled": true,
  "hostSensorExcludedSensors": ["KubeProxyInfo"]
}
```

Exclusions use exact, case-sensitive sensor kind names:
`OsReleaseFile`, `KernelVersion`, `LinuxSecurityHardeningStatus`, `OpenPortsList`,
`LinuxKernelVariables`, `KubeletInfo`, `KubeProxyInfo`, `ControlPlaneInfo`,
`CloudProviderInfo`, and `CNIInfo`.

Duplicate names are harmless. Unknown names (including empty entries) cause a
startup configuration error listing valid names when host sensing is enabled.
When host sensing is disabled, exclusion-name validation is skipped. Excluding
all sensors is allowed: the manager starts normally but performs no sensing.

Nonempty environment variables can also configure exclusions and override the JSON list:

```bash
HOSTSENSOREXCLUDEDSENSORS=KubeProxyInfo
# Or exclude multiple sensors (comma-separated, without spaces):
HOSTSENSOREXCLUDEDSENSORS=KubeProxyInfo,CNIInfo
```

An empty `HOSTSENSOREXCLUDEDSENSORS=` value is treated as unset and does not
override exclusions from JSON. To clear exclusions, set the JSON
`hostSensorExcludedSensors` list to `[]` and remove any nonempty environment
override. Restart node-agent to apply the change.

For Helm chart versions supporting the `nodeAgent.config.extra` passthrough, use:

```yaml
nodeAgent:
  config:
    hostSensor:
      enabled: true
    extra:
      hostSensorExcludedSensors:
        - KubeProxyInfo
```

Check that your chart renders `hostSensorExcludedSensors` into the node-agent
ConfigMap's `config.json`; older chart versions may not support this passthrough.
The node-agent image must also include support for this setting.

Restart node-agent after enabling host sensing or changing exclusions. Exclusion
prevents future sensing and status updates; existing host-data objects for present
Nodes are neither deleted nor cleared by exclusion and may contain stale data or
error status. Orphan cleanup still removes records for missing Nodes, including
excluded kinds. Other sensors continue running and reporting failures normally. Without an explicit exclusion,
a missing kube-proxy process still produces a sensor failure.

### Orphan Cleanup

When `hostSensorEnabled` is enabled, each agent senses its own Node. One agent,
selected using the `kubescape-hostdata-gc` Lease in `namespaceName` (normally
provided by `NAMESPACE_NAME`), also removes orphaned resources from all ten
supported host-data types. It sweeps immediately on becoming leader and every
`hostSensorInterval` (default `5m`), independently of sensing.

Cleanup deletes nothing if the complete Node list fails or is empty. It keeps
records for present Nodes, including terminating Nodes, and checks a missing
Node again before deleting its records with UID/resource-version preconditions.
API failures preserve the affected records for a later sweep. Cleanup stops when
leadership is lost or the manager shuts down; failure to obtain a Lease does not
stop sensing. A missing namespace disables cleanup with a warning.

Install the companion Helm RBAC update before or alongside the updated agent:
Node reads, deletion of the ten host-data types, and namespaced Lease creation
plus get/update of `kubescape-hostdata-gc` are required. Election coordinates
agents in one installation namespace; separate namespaces elect independently.
All agents share these permissions. Lease election is not strict fencing, and
checking a Node and deleting a different resource cannot be atomic, so request
cancellation and conditional deletion remain necessary. No cleanup runs while
there is no surviving enabled agent; an empty cluster is cleaned after Nodes and
an enabled agent return.

### Timing & Performance

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| `initialDelay` | duration | `2m` | Delay before starting monitors |
| `maxSniffingTimePerContainer` | duration | `24h` | Max time to monitor a container |
| `updateDataPeriod` | duration | `10m` | How often to update storage |
| `nodeProfileInterval` | duration | `10m` | Node profile update interval |
| `networkStreamingInterval` | duration | `2m` | Network streaming batch interval |
| `profilesCacheRefreshRate` | duration | `1m` | Profile cache refresh rate |
| `procfsScanInterval` | duration | `30s` | Procfs scan interval |
| `procfsPidScanInterval` | duration | `5s` | Per-PID procfs scan interval |
| `syscallPollInterval` | duration | `5s` | How often the seccomp syscall tracer fetches its eBPF map for live event delivery (profile-building and rule-based alerting). Termination-time capture is handled separately and doesn't depend on this value — see [docs/features/syscall-poll-interval.md](features/syscall-poll-interval.md). |
| `maxDelaySeconds` | int | `30` | Max random delay for jitter |
| `maxJitterPercentage` | int | `5` | Adds a random 0 to N% of the duration to the profile update intervals and startup delays, so nodes and containers do not act in lockstep. The learning period (`maxSniffingTimePerContainer`) is never jittered |
| `hostSBOMRescanInterval` | duration | `24h` | How often the host's root-filesystem SBOM is rescanned (only applies when `hostMonitoringEnabled` and `sbomGenerationEnabled` are both set — see [docs/features/host-monitoring-completion.md](features/host-monitoring-completion.md)) |
| `hostSbomScanParallelism` | int | `0` (computed) | Syft cataloger parallelism for the host root-filesystem scan **inside node-agent only** (offload disabled or unavailable). The sidecar independently uses its own `CPU_LIMIT_MILLIS` or serial fallback; this override is not sent to it. A positive value forces that parallelism. Otherwise, derive it from this container's own CPU limit, read from the `CPU_LIMIT_MILLIS` env var the chart supplies via the Kubernetes downward API (`n = max(1, millis / 1000)`). If that variable is absent, unparseable, or nonpositive, use conservative serial parallelism (`1`) and log the fallback at `WARN` when host SBOM generation is enabled. See [docs/features/host-monitoring-completion.md](features/host-monitoring-completion.md) |
| `hostSbomOffloadEnabled` | bool | `true` | Route the host root-filesystem SBOM scan through the `sbom-scanner` sidecar when one is configured and ready, instead of scanning inside `node-agent`. Falls back to the in-process scan (which keeps its own parallelism cap) whenever the sidecar is absent, unready, or this is `false`. It is a separate switch from `SBOM_SCANNER_SOCKET` on purpose: that socket also gates the container image path, so unsetting it to isolate a host-scan problem would take container SBOM offload down with it. See [docs/features/host-monitoring-completion.md](features/host-monitoring-completion.md) |

> **Interaction between `maxSBOMSize` and the sidecar's gRPC transfer budget.** When the host scan runs in the sidecar, the resulting document must cross a Unix socket bounded by `MaxgRPCMessageSize` (128MB). The sidecar measures the serialized document before sending it and, if it would not fit, reports that instead of attempting the transfer; `node-agent` maps that into the same `TooLarge`/`Incomplete` handling an oversized in-process scan reaches. With the default `maxSBOMSize` (20MB) this is always correct, since the transfer budget is far above the size limit. If you configure `maxSBOMSize` **above 128MB**, a host document between the transfer budget and your limit would be reported `TooLarge` via the sidecar although the in-process path would have accepted it as `Learning`. Set `hostSbomOffloadEnabled: false` if you genuinely need host SBOMs that large. On that one path, `kubescape.io/resource-size` also records the serialized byte count rather than the in-memory deep-object size every other write to that annotation uses; the two track the same quantity to within a constant factor.

### Size Limits

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| `maxImageSize` | int64 | `5368709120` (5GB) | Max image size to scan |
| `maxSBOMSize` | int | `20971520` (20MB) | Max SBOM size |
| `maxTsProfileSize` | int64 | `2097152` (2MB) | Max TypeScript profile size |

### Worker Pool Settings

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| `workerPoolSize` | int | `3000` | Number of worker goroutines |
| `workerChannelSize` | int | `750000` | Worker channel buffer size |
| `eventBatchSize` | int | `15000` | Events processed per batch |
| `blockEvents` | bool | `false` | Block when channel full vs drop |
| `dnsCacheSize` | int | `50000` | DNS cache entry limit |
| `containerEolNotificationBuffer` | int | `100` | Container EOL channel buffer |

### Filtering Options

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| `excludeNamespaces` | []string | `[]` | Namespaces to ignore. An empty entry, such as `[""]`, ignores containers without a Kubernetes namespace, but not the host. The environment variable works the same way, so `kube-system,` has an empty entry too |
| `includeNamespaces` | []string | `[]` | Only monitor these namespaces. A list with only blank entries, such as `[""]` or `","`, monitors no named namespace. An empty entry still matches containers without a Kubernetes namespace |
| `namespaceFilterFile` | string | `""` | Optional mounted JSON file for live namespace filtering; overrides the two static namespace lists |
| `excludeLabels` | map[string][]string | `{}` | Pod labels to exclude |
| `excludeJsonPaths` | []string | `[]` | JSON paths to exclude from profiles |

#### Live namespace filtering

By default, namespace filters are read only at startup. To enable live updates,
set `namespaceFilterFile` in node-agent's startup configuration (or set
`NAMESPACEFILTERFILE`):

```json
{
  "namespaceFilterFile": "/etc/namespace-filter/filter.json"
}
```

Mount a ConfigMap as a **directory volume**, without `subPath`, at
`/etc/namespace-filter`. Its `filter.json` entry must contain both arrays:

```yaml
apiVersion: v1
kind: ConfigMap
metadata:
  name: namespace-filter
  namespace: kubescape
data:
  filter.json: |
    {
      "includeNamespaces": [],
      "excludeNamespaces": ["kube-system", "payments"]
    }
```

For example, removing `payments` from `excludeNamespaces` starts monitoring
already-running containers in that namespace. Adding it back stops their
monitoring and initiates normal manager cleanup, without restarting node-agent
or those workloads. Existing reports are retained, and work already in flight
may finish. Unrelated namespaces do not restart completed profiling sessions.
With runtime detection and rule bindings, a container that finished profiling
before its namespace was excluded is monitored again after re-inclusion only
while a rule binding selects its pod. If the notification of a new binding is
lost, node-agent finds the binding itself: it checks its finished containers
every five seconds. It remembers the last 4,096 of them; an older one is
profiled again until it finishes.
Host monitoring and pod-label exclusions keep their existing behavior.

The file is polled every five seconds **after Kubernetes propagates the ConfigMap
volume update**. This is eventual, not immediate. Node-agent reopens the path to
handle projected-volume symlink replacements. Discovery failures are retried;
newer valid exclusions still take effect during retries. Runtime discovery has a
30-second deadline and runs independently of filter polling, so a stalled runtime
cannot block newer exclusions or shutdown. Containers admitted after namespace
inclusion produce partial profiles because their earlier activity was not observed;
this also respects the existing partial-profile generation setting.

Both fields must be arrays of exact Kubernetes namespace names. A non-empty
`includeNamespaces` list takes precedence over `excludeNamespaces`, matching
static filtering. Use two empty arrays to monitor all otherwise eligible
namespaces. Regexes, null/missing arrays, and unknown fields are rejected. An
unreadable or invalid file prevents startup when the option is enabled; later
invalid or missing files log a warning and retain the last valid settings.

The option and file path are startup settings. Only the two lists in the
referenced file reload. With this feature enabled, node-agent keeps Kubernetes
metadata and rule bindings for excluded namespaces available so later admission
does not depend on a pod update. Monitoring still respects the active filter.

This implements the node-agent portion of `kubescape/helm-charts#664`. Creating
and mounting the ConfigMap requires deployment configuration; this repository
change does not configure other Kubescape components or modify the Helm chart.

**Example filtering:**
```json
{
  "excludeNamespaces": ["kube-system", "monitoring"],
  "includeNamespaces": ["production", "staging"],
  "excludeLabels": {
    "app": ["debug-pod", "test-runner"],
    "environment": ["development"]
  }
}
```

### Exporter Configuration

#### HTTP Exporter

```json
{
  "exporters": {
    "httpExporterConfig": {
      "url": "https://api.example.com",
      "headers": [
        {"key": "Authorization", "value": "Bearer <token>"}
      ],
      "timeoutSeconds": 5,
      "method": "POST"
    }
  }
}
```

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| `exporters::httpExporterConfig::url` | string | - | Base URL of the endpoint |
| `exporters::httpExporterConfig::path` | string | `/v1/runtimealerts` | Path that is added to `url` for alerts |
| `exporters::httpExporterConfig::headers` | list | `[]` | HTTP headers, each with a `key` and a `value` |
| `exporters::httpExporterConfig::timeoutSeconds` | int | `5` | Request timeout |
| `exporters::httpExporterConfig::method` | string | `POST` | HTTP method |
| `exporters::httpExporterConfig::tokenFile` | string | - | Path to a projected service-account token. When set, it is sent as `Authorization: Bearer <token>` to the `url` host on every synchronizer-bound post: runtime alerts, node profiles and network streams. The file is re-read when its mtime changes. While it is set, redirects from `https` to `http` are refused |

#### AlertManager Exporter

```json
{
  "exporters": {
    "alertManagerExporterUrls": [
      "alertmanager-operated.monitoring.svc.cluster.local:9093"
    ]
  }
}
```

Each entry is `host:port` or a URL with the scheme `http` or `https` and an optional path prefix, for example `https://monitoring.example.com/alertmanager`. Without a scheme, `http` is used.

The exporter collapses repeated slashes and resolves `.` and `..` in the prefix before appending `/api/v2/alerts`. For example, `/team//alerts` sends alerts to `/team/alerts/api/v2/alerts`. If you use a reverse proxy, configure it to route the normalized path.

#### Syslog Exporter

```json
{
  "exporters": {
    "syslogExporterURL": "syslog.example.com:514"
  }
}
```

The scheme is `tcp` or `udp`. Without a scheme (`syslog.example.com:514`), the `SYSLOG_PROTOCOL` environment variable selects the protocol, `udp` by default. If the address has another scheme or the host cannot be resolved, node-agent stops at the start.

#### Stdout Exporter

```json
{
  "exporters": {
    "stdoutExporter": true
  }
}
```

### Rule Cooldown

Prevents alert fatigue by limiting how often the same rule fires:

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| `ruleCooldown::ruleCooldownDuration` | duration | `1h` | Cooldown period |
| `ruleCooldown::ruleCooldownAfterCount` | int | `1` | Fire count before cooldown |
| `ruleCooldown::ruleCooldownMaxSize` | int | `10000` | Max cooldown entries |

**Example:**
```json
{
  "ruleCooldown": {
    "ruleCooldownDuration": "30m",
    "ruleCooldownAfterCount": 3,
    "ruleCooldownMaxSize": 5000
  }
}
```

### File Integrity Monitoring (FIM)

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| `fim::backendConfig::backendType` | string | `fanotify` | FIM backend type: `fanotify` or `periodic`. When fanotify cannot be used, the periodic backend is used instead |
| `fim::batchConfig::maxBatchSize` | int | `1000` | Max events per batch |
| `fim::batchConfig::batchTimeout` | duration | `1m` | Batch flush timeout |
| `fim::dedupConfig::dedupEnabled` | bool | `true` | Enable deduplication |
| `fim::dedupConfig::dedupTimeWindow` | duration | `5m` | Dedup time window |
| `fim::dedupConfig::maxCacheSize` | int | `1000` | Dedup cache size |
| `fim::periodicConfig::scanInterval` | duration | `5m` | Periodic scan interval |
| `fim::periodicConfig::maxScanDepth` | int | `10` | Max directory depth |
| `fim::periodicConfig::maxSnapshotNodes` | int | `100000` | Max snapshot nodes |
| `fim::periodicConfig::maxFileSize` | int64 | `104857600` (100MB) | Larger files are left out of the scan |
| `fim::periodicConfig::includeHidden` | bool | `false` | Include hidden files |
| `fim::periodicConfig::followSymlinks` | bool | `false` | Follow symlinks |

`fimEnabled` also needs at least one entry in `fim::directories` and one exporter in `fim::exporters`, or node-agent stops at the start. The events of an option that is not set for a directory are dropped.

- `fanotify` sees a change at once, with the ID of the process that made it. It sees only the files directly in each `path`, not the subdirectories.
- `periodic` also scans the subdirectories, but it compares two scans, so a file that is created and removed between them gives no event. By default it also leaves out hidden files and directories, symlinks, files over 100 MiB and entries more than 10 levels below the `path`.

The FIM guide shows [which change gives which event](../pkg/fimmanager/FIM_CONFIGURATION.md#events-of-the-two-backends) and [what each backend does not report](../pkg/fimmanager/FIM_CONFIGURATION.md#limits-of-the-fanotify-backend).

**Example FIM configuration:**
```json
{
  "fimEnabled": true,
  "fim": {
    "directories": [
      {
        "path": "/etc",
        "onCreate": true,
        "onChange": true,
        "onRemove": true,
        "onRename": true,
        "onChmod": true,
        "onMove": true
      },
      {
        "path": "/usr/bin",
        "onChange": true,
        "onCreate": true,
        "onRename": true,
        "onMove": true
      }
    ],
    "backendConfig": {
      "backendType": "fanotify"
    },
    "batchConfig": {
      "maxBatchSize": 500,
      "batchTimeout": "30s"
    },
    "exporters": {
      "stdoutExporter": true,
      "httpExporterConfig": {
        "url": "https://fim-collector.example.com/events"
      }
    }
  }
}
```

### Alert Bulking

Batches alerts for efficient transmission:

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| `exporters::httpExporterConfig::enableAlertBulking` | bool | `false` | Enable alert bulking |
| `exporters::httpExporterConfig::bulkMaxAlerts` | int | `50` | Max alerts per bulk |
| `exporters::httpExporterConfig::bulkTimeoutSeconds` | int | `10` | Bulk flush timeout |
| `exporters::httpExporterConfig::bulkSendQueueSize` | int | `1000` | Send queue capacity |
| `exporters::httpExporterConfig::bulkMaxRetries` | int | `3` | Max retry attempts |
| `exporters::httpExporterConfig::bulkRetryBaseDelayMs` | int | `1000` | Base retry delay |
| `exporters::httpExporterConfig::bulkRetryMaxDelayMs` | int | `30000` | Max retry delay |

See [ALERT_BULKING.md](ALERT_BULKING.md) for detailed documentation.

### Sandbox policy exec binding slots

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| `sandboxPolicyExecBindingSlots` | int | `32` | Number of exec binding slots the shared exec engine loads per node, from 1 to 32. At most that many containers per node are exec-enforced; the next exec binding is refused (`ExecBindingCapacityExhausted`). Fewer slots lock less kernel memory: about 2 MiB plus 2.4 MiB per slot, about 78 MiB at 32, whatever the number of bound containers. Each slot has a TASK share of 512 processes and threads. A value outside 1 to 32, a fraction, a boolean or a string that is not plain decimal (`010`, `0x10`) fails the configuration load; it is never clamped or read in another base. Read at engine start: a change needs an agent restart. See [sandbox-policy.md](features/sandbox-policy.md). |

### Sandbox policy exec binding hold

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| `sandboxPolicyExecHoldGrace` | duration | `5m` | How long a running container's exec route is held as an allow-all revision in its class (Audit or Strict) after its exec policy or exec section is removed, instead of being withdrawn. An exec policy of the same class added back within it is applied without a restart. A Strict hold still denies an exec it cannot evaluate. `0` withdraws the route at once (exec then returns only when the container restarts). See [sandbox-policy.md](features/sandbox-policy.md#exec-binding-hold). |

### Sandbox policy NRI start gate

The NRI start gate binds a Selected pod's exec section before its containers start (containerd NRI). It is opt-in and needs `sandboxPolicyEnabled`; a configuration that sets it without `sandboxPolicyEnabled` is refused at start:

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| `sandboxPolicyStartGateEnabled` | bool | `false` | Run the NRI start gate. When it is enabled, running Strict pods without exact bindings go from unjudged to `EPERM`, and only an authorized fence retirement removes the sections' pinned sets. Once the gate ran, a node record keeps that cleanup rule after the key or the feature is turned off, until that retirement or a reboot Supported on containerd 2.0 or later. containerd 1.7 is unsupported: builds that send no plugin request timeout (containerd/nri before v0.7.0, e.g. Debian's `1.7.24~ds1`) keep the gate `Unavailable`; upstream 1.7.26 and later send one and can connect, but are untested (see [sandbox-policy.md](features/sandbox-policy.md), "Runtime support"). |
| `sandboxPolicyStartGateStartupTaint` | string | `""` | Key of a `NoSchedule` startup taint that provisioning puts on new nodes. node-agent removes it from its own Node on the start gate's first `Connected` (kept while the gate is `Unavailable`), or at start with the gate off. Needs `sandboxPolicyEnabled`; must be a valid taint key. Recommended: `sandbox.kubescape.io/start-gate-not-ready` |

See [features/sandbox-policy.md](features/sandbox-policy.md#enabling-the-start-gate) for the rollout notes.

### Sandbox policy gateway redirect

Redirects every TCP connection of a bound pod, in-cluster destinations included, into the node's sandbox gateway. Only loopback, unspecified and link-local destinations, the gateway listener, the pod's bypass annotation (`docs/features/sandbox-gateway-bypass.md`) and mesh proxy containers go direct. It needs `sandboxPolicyEnabled` and a host bpffs:

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| `sandboxPolicyGatewayEnabled` | bool | `false` | Start the redirect. Turning it off removes its pinned programs and maps |
| `sandboxPolicyGatewayListenPort` | int | `18443` | The gateway's redirect listener on the node address |
| `sandboxPolicyGatewayHealthPort` | int | `18444` | The gateway's health listener on the node address |
| `sandboxPolicyGatewayHandoffPort` | int | `0` | Listener port of the gateway's second port pair, for the blue/green upgrade (0 with the health port 0: off) |
| `sandboxPolicyGatewayHandoffHealthPort` | int | `0` | Health port of that pair |
| `sandboxPolicyGatewayLookupSocket` | string | `/run/kubescape-sandbox/lookup.sock` | Unix socket for workload lookups; empty serves none |
| `sandboxPolicyGatewayActivePortFile` | string | `/run/kubescape-sandbox-handoff/active-port` | Where the blue/green handoff publishes the listener port in use for the gateway pods' readiness; in a directory of its own (not the lookup socket's), which node-agent creates root's 0755 at the default path |
| `sandboxPolicyGatewayProcessorGID` | int | `0` | Group of the gateway's processor (65532 in the kubescape-operator chart). It gets search on the redirect's pin directory, read on the `conns` and `bindings` pins, and the lookup socket; every other pin stays root's. 0: root only, so the processor cannot open the maps |
| `sandboxPolicyGatewayTrustNamespace` | string | node-agent's namespace | Namespace of the `sandbox-gateway-trust` ConfigMap |
| `sandboxPolicyGatewayProxyDeniedCIDRs` | []string | `[]` | Extra ranges the gateway's own pods may not reach, on top of the default deny set: loopback, `0.0.0.0/8`, link-local and the clouds' metadata addresses (`169.254.169.254`, `fd00:ec2::/32`, `fd20:ce::254`, `100.100.100.200`, `168.63.129.16`, `192.0.0.192`). Pod, service and node addresses are reachable by default, because the gateway forwards redirected in-cluster traffic; list a range here to refuse it through the gateway. Zoned addresses are refused |
| `sandboxPolicyGatewayExemptCIDRs` | []string | `[]` | Deprecated. Read as `sandboxPolicyGatewayProxyDeniedCIDRs` when that key is not configured, with a warning at start; ignored (and not validated) when it is, even as an empty list. It exempts nothing from the redirect |
| `sandboxPolicyGatewayIPv6` | bool | `false` | Redirect real IPv6 to the gateway's listener on the node's IPv6 address. Off, real IPv6 is refused, so clients fall back to IPv4 |
| `sandboxPolicyGatewayProbeInterval` | duration | `500ms` | Time between health probe rounds |
| `sandboxPolicyGatewayProbeTimeout` | duration | `400ms` | Timeout of one round |
| `sandboxPolicyGatewayHealthyFor` | duration | `10s` | How long the gateway must stay healthy before a fail-open window ends |
| `sandboxPolicyGatewayCertificateMargin` | duration | `5m` | The gate applies each pod's fail posture when the gateway's certificates expire sooner than this |
| `sandboxPolicyGatewayProxyNamespace` | string | node-agent's namespace | Namespace of the gateway's own pods |
| `sandboxPolicyGatewayProxyPodSelector` | string | `app.kubernetes.io/component=sandbox-gateway` | Label selector of the gateway's own pods (host-network DaemonSet pods), whose cgroups get the original destination answer and the outbound limit. Needs a `key=value` or `key in (...)` term |
| `sandboxPolicyGatewayProxyAllowedDestinations` | []string | `[]` | What the gateway pods may reach although the limit covers it: `ip:port`, `[ipv6]:port`, or a CIDR or IP for every port. List the gateway's resolver when it is on a fixed range (NodeLocal DNSCache, `169.254.20.10:53`); the API server address node-agent uses is added. A range over loopback or link-local, the metadata addresses (including GCP's `fd20:ce::254`) and zoned addresses are refused |
| `sandboxPolicyGatewayNetnsUpstream` | bool | `false` | Keep a link per bound pod IP in `sandboxPolicyGatewayNetnsLinkDir` naming the pod's network namespace, and guard the netns connector's cgroup, so the gateway's upstream connections leave from inside the source pod's namespace. Turn it on together with the gateway's matching setting and the connector container. Off, links an earlier run left are removed at start |
| `sandboxPolicyGatewayNetnsLinkDir` | string | `/run/kubescape-sandbox/netns` | The link directory: a hostPath only node-agent writes, read-only in the netns connector. A clean absolute path |
| `sandboxPolicyGatewayNetnsConnectorContainer` | string | `netns-connector` | The container of node-agent's own pod that runs `netns-connector`. With `sandboxPolicyGatewayNetnsUpstream`, its cgroup gets the guard, and the gateway counts as down once it has not run or not been guarded and pinned for 2 minutes since it last was (a connector never guarded gets no grace) |

See [features/sandbox-http-gateway-redirect.md](features/sandbox-http-gateway-redirect.md) for what the redirect does.

### Sandbox policy file-write activity

Caps of the hourly file-write counts. Counting is on only for containers that a
`SandboxPolicy` or `ClusterSandboxPolicy` with the annotation
`kubescape.io/file-write-activity: "true"` selects. It needs `sandboxPolicyEnabled` and the
open tracer (`applicationProfileServiceEnabled` or `runtimeDetectionEnabled`). A value out of
range is logged, and the defaults are used for all three keys, not only for the bad one. Memory
worst case is `maxPathsPerContainerHour` × `maxContainersPerHour` × 2 live hours × ~900 bytes:
about 90 MB at the defaults and about 1.8 GB at the maximums:

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| `sandboxPolicyFileWriteActivity::maxPathsPerContainerHour` | int | `200` | Most rows of one container in one hour (a folded directory is one row); more paths go to one overflow row. 1 to 2000 |
| `sandboxPolicyFileWriteActivity::maxFilesPerDirectory` | int | `20` | Distinct files of one directory kept by name; one more folds the directory to `dir/**`. 1 to 1000 |
| `sandboxPolicyFileWriteActivity::maxContainersPerHour` | int | `250` | Most containers counted in one hour on the node. 1 to 500 |

See [features/sandbox-file-write-activity.md](features/sandbox-file-write-activity.md).

### Advanced Settings

#### Ordered Event Queue

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| `orderedEventQueue::size` | int | `100000` | Queue capacity |
| `orderedEventQueue::collectionDelay` | duration | `50ms` | Event collection delay |

#### Exit Cleanup

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| `exitCleanup::maxPendingExits` | int | `1000` | Max pending exit events |
| `exitCleanup::cleanupInterval` | duration | `30s` | Cleanup check interval |
| `exitCleanup::cleanupDelay` | duration | `5m` | Delay before cleanup |

#### CEL Configuration Cache

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| `celConfigCache::maxSize` | int | `100000` | Cache entry limit |
| `celConfigCache::ttl` | duration | `1m` | Cache entry TTL |

For the interaction between cached exec helper results and the preStop hook
cache, see [runtime rule event processing](features/runtime-rule-event-processing.md#prestop-exec-cache).

#### DNS Rule Forwarding

Forwards DNS queries and error responses (NXDOMAIN, SERVFAIL, REFUSED) to rule
evaluation, as rule-only events that match `eventType: "dnsQuery"` expressions.
Off by default; see `docs/features/dns-query-rule-forwarding.md`.

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| `dnsRuleForwarding::enabled` | bool | `false` | Forward queries and error responses to the rule manager (requires `runtimeDetectionEnabled`) |
| `dnsRuleForwarding::excludedSuffixes` | list | `[]` | Extra name suffixes never forwarded, on top of `.cluster.local.`, `.in-addr.arpa.`, `.ip6.arpa.` |

**Example:**
```json
{
  "dnsRuleForwarding": {
    "enabled": true,
    "excludedSuffixes": ["ec2.internal"]
  }
}
```

#### Debug Flags

These flags disable specific tracers (useful for debugging):

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| `dCapSys` | bool | `false` | Disable capabilities tracer |
| `dDns` | bool | `false` | Disable DNS tracer |
| `dExec` | bool | `false` | Disable exec tracer |
| `dExit` | bool | `false` | Disable exit tracer |
| `dFork` | bool | `false` | Disable fork tracer |
| `dHardlink` | bool | `false` | Disable hardlink tracer |
| `dHttp` | bool | `false` | Disable HTTP tracer |
| `dIouring` | bool | `false` | Disable io_uring tracer |
| `dNetwork` | bool | `false` | Disable network tracer |
| `dOpen` | bool | `false` | Disable open tracer |
| `dPtrace` | bool | `false` | Disable ptrace tracer |
| `dRandomx` | bool | `false` | Disable RandomX tracer |
| `dSeccomp` | bool | `false` | Disable seccomp tracer |
| `dSsh` | bool | `false` | Disable SSH tracer |
| `dSymlink` | bool | `false` | Disable symlink tracer |
| `dKmod` | bool | `false` | Disable kmod tracer |
| `dUnshare` | bool | `false` | Disable unshare tracer |
| `dBpf` | bool | `false` | Disable BPF tracer |
| `dTop` | bool | `false` | Disable top tracer |
| `testMode` | bool | `false` | Enable test mode |

## Example Configurations

### Minimal Production Setup

```json
{
  "applicationProfileServiceEnabled": true,
  "runtimeDetectionEnabled": true,
  "networkServiceEnabled": true,
  "exporters": {
    "httpExporterConfig": {
      "url": "https://kubescape-backend.example.com"
    }
  }
}
```

### Full Security Suite

```json
{
  "applicationProfileServiceEnabled": true,
  "runtimeDetectionEnabled": true,
  "networkServiceEnabled": true,
  "sbomGenerationEnabled": true,
  "seccompServiceEnabled": true,
  "fimEnabled": true,
  "httpDetectionEnabled": true,
  "prometheusExporterEnabled": true,
  "fullPathTracingEnabled": true,
  "initialDelay": "1m",
  "maxImageSize": 10737418240,
  "workerPoolSize": 5000,
  "excludeNamespaces": ["kube-system"],
  "ruleCooldown": {
    "ruleCooldownDuration": "30m",
    "ruleCooldownAfterCount": 5
  },
  "exporters": {
    "httpExporterConfig": {
      "url": "https://api.example.com",
      "enableAlertBulking": true,
      "bulkMaxAlerts": 100,
      "bulkTimeoutSeconds": 5
    },
    "alertManagerExporterUrls": [
      "alertmanager.monitoring.svc.cluster.local:9093"
    ],
    "stdoutExporter": true
  },
  "fim": {
    "directories": [
      {
        "path": "/etc",
        "onCreate": true,
        "onChange": true,
        "onRemove": true,
        "onRename": true,
        "onChmod": true,
        "onMove": true
      }
    ],
    "exporters": {
      "stdoutExporter": true
    }
  }
}
```

### Development/Testing Setup

```json
{
  "applicationProfileServiceEnabled": true,
  "runtimeDetectionEnabled": true,
  "prometheusExporterEnabled": true,
  "testMode": true,
  "initialDelay": "10s",
  "workerPoolSize": 1000,
  "exporters": {
    "stdoutExporter": true
  },
  "ruleCooldown": {
    "ruleCooldownDuration": "1m",
    "ruleCooldownAfterCount": 1
  }
}
```

### High-Throughput Environment

```json
{
  "applicationProfileServiceEnabled": true,
  "runtimeDetectionEnabled": true,
  "workerPoolSize": 10000,
  "workerChannelSize": 1500000,
  "eventBatchSize": 30000,
  "blockEvents": false,
  "dnsCacheSize": 100000,
  "orderedEventQueue": {
    "size": 200000,
    "collectionDelay": "25ms"
  },
  "exporters": {
    "httpExporterConfig": {
      "url": "https://api.example.com",
      "enableAlertBulking": true,
      "bulkMaxAlerts": 200,
      "bulkTimeoutSeconds": 3,
      "bulkSendQueueSize": 5000
    }
  }
}
```

## Validation

NodeAgent validates configuration at startup. Common validation errors:

### Missing Required Environment Variables

```
FATAL: NODE_NAME environment variable not set
```

**Solution:** Ensure `NODE_NAME`, `POD_NAME`, and `NAMESPACE_NAME` are set in Kubernetes mode.

### Invalid Duration Format

```
ERROR: time: invalid duration "5minutes"
```

**Solution:** Use Go duration format: `5m`, `30s`, `1h`, etc.

### Configuration File Not Found

```
FATAL: load config error: Config File "config" Not Found
```

**Solution:** Ensure `/etc/config/config.json` exists or set `CONFIG_DIR` appropriately.

### Namespace Filtering Conflict

If both `includeNamespaces` and `excludeNamespaces` are set, `includeNamespaces` takes precedence.

---

For more information, see:
- [Main README](../README.md)
- [Alert Bulking](ALERT_BULKING.md)
- [Kubescape Documentation](https://kubescape.io/docs/)

## Experimental gVisor start source

`gVisorStart.enabled` is disabled by default. See the [source configuration and
identity/export contract](features/gvisor-start-source.md) before enabling it on
a self-managed Kubernetes test node. It requires a local CRI socket, a configured
runsc trace sink and an initialized OTLP log exporter.
