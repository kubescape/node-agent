---
type: reality
status: active
owner: armosec/node-agent
scope: repo
related_code:
  - pkg/validator/ebpf/syscall_enter_check.go
  - cmd/main.go
  - pkg/metricsmanager/otel/otel_metrics_manager.go
---

# Syscall enter tracepoint self-test

Some kernels run a BPF program attached to a `syscalls/sys_enter_*` tracepoint
only on the CPUs where that tracepoint has a perf event. cilium/ebpf opens that
perf event on CPU 0 only, so on such a kernel the program sees only the
syscalls that run on CPU 0.

## Affected kernels and syscalls

- linux-7.1.y from v7.1.6 (EOL upstream), and vendor kernels built on it.
- Ubuntu 7.0 kernels from `7.0.0-38`, including `7.0.0-1017-azure` and later
  on the GitHub Ubuntu 24.04/26.04 runners. Ubuntu is reverting the backport
  ([LP#2175058](https://bugs.launchpad.net/ubuntu/+source/linux/+bug/2175058)).

The cause is the stable backport `be94a3a77e7e` of mainline `2c2b322acdcc`
without `57918341dd19`. Only syscalls whose enter event copies user memory are
affected: path-based syscalls (`execve`, `open`, `openat`, `link`, `symlink`,
`init_module`, ...) and `write`/`pwrite64`.

On these kernels node-agent loses, on an N-CPU node, about (N−1)/N of the
events of the exec, open, hardlink, symlink and kmod tracers and of the HTTP
tracer's `write` path. The inspektor-gadget container hook also misses most
new containers, so their events are not traced at all
([#1249](https://github.com/kubescape/node-agent/issues/1249),
[inspektor-gadget#6037](https://github.com/inspektor-gadget/inspektor-gadget/issues/6037)).

## What the self-test does

`CheckSyscallEnterTracepoint` in `pkg/validator/ebpf` runs once at startup, from
`checkSyscallEnterTracepoint` in `cmd/main.go`, after the metrics provider is
created:

1. It loads two counter programs (a per-CPU array each) and attaches them with
   `link.Tracepoint` to `sys_enter_execve` and `sys_exit_execve`, the way the
   gadgets attach.
2. On a goroutine locked to a thread pinned to the highest allowed CPU other
   than 0, it calls `execve("/")` 20 times, and checks with `getcpu` that each
   call ran on that CPU. Executing a directory always fails with `EACCES`, so
   the process is never replaced and no binary is needed. It calls the execve
   syscall directly (`execveOnCPU`), not `syscall.Exec`: `syscall.Exec` sets
   `RLIMIT_NOFILE` back to the soft limit the process started with and does
   not raise it again when execve fails.
3. It compares the two counters of that CPU (`classifySyscallEnter`):
   - exit below 20: `unknown` (the setup did not see its own calls);
   - enter at least 20: `ok`;
   - enter 0: `broken`;
   - anything else: `unknown`.

The thread is never unlocked, so Go terminates it and the pinned affinity does
not leak to other goroutines.

## Reporting

The self-test never stops the agent and does not touch the health probes: a
restart does not fix the kernel.

| Verdict | Log | Metric `node_agent.kernel.syscall_enter_tracepoint.broken` |
|---|---|---|
| `broken` | Error naming the lost event types and the known kernels | 1 |
| `ok` | Debug | 0 |
| `unknown`, or the check failed | Warning | not recorded |
| the process may run only on CPU 0 on a node with more online CPUs (a cpuset) | Warning ("could not run") | not recorded |
| the node has one online CPU (`ErrNoProbeCPU`) | Debug | not recorded |

An unrecorded gauge means "not known", never "not broken".

Limits:

- The verdict holds for the moment of the check. If another tool holds a
  perf event on `sys_enter_execve` on the probe CPU at that moment, the enter
  program runs there and the verdict is `ok`, even though the gadgets lose
  events again once that tool exits.
- The gauge is recorded once, at startup. With cumulative temporality (the
  default, and Prometheus) it keeps its value. With OTLP delta temporality it
  is exported in one interval only.

## Tests

- `TestClassifySyscallEnter` covers the verdict table.
- `TestCheckSyscallEnterTracepoint` (root, two CPUs or more; it fails instead
  of skipping when `CI` is set) requires a probe CPU other than 0 and a known
  verdict. It then opens an extra perf event with no BPF program on
  `sys_enter_execve` on the probe CPU. That makes the enter program run there
  on any kernel, so the check must then return `ok`. On an affected kernel the
  first verdict is `broken`; the test does not assert it, because it cannot
  know whether the kernel it runs on is affected.
- `TestExecveOnCPUKeepsNofileLimit` (no root) runs `execveOnCPU` in a child
  process started with a soft `RLIMIT_NOFILE` below the hard limit, and checks
  that the limit is unchanged afterwards. It fails with `syscall.Exec`.
