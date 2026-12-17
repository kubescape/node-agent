# How many events reach the worker under sustained eBPF load?

The [callback replay](ebpf-subscriber-contention.md#bounded-subscriber-handoff)
showed how long a heap drain can stall a reader. Here two independent
processes keep opening files while a third launches short-lived processes.
They continue even when a reader stalls.

**Keep the handoff opt-in and test shared delivery next.** At 200,000
opens/s, shared delivery lost fewer kernel events than direct delivery in
each of the three rounds. Median loss was 2.58% shared, 4.77% direct and
3.71% per tracer. Shared delivery used about 6% more CPU than direct and
had a higher exec callback p99.9. At 50,000 opens/s the order varied by
round.

All 21,600 execs reached the worker. Missing opens matched the kernel loss
counter in every trial. There were zero subscriber, ordered queue or worker
channel drops. Three trials on a shared host leave substantial uncertainty.
The [full-agent follow-up](ebpf-full-agent-load.md) varied the open ring
size and ran the process tree and CEL rules. Direct delivery had lower
median loss at both ring sizes in that test. A dedicated node and slow
external enrichment remain untested.

## Loss and resource use

The [original 18 trials](https://github.com/kubescape/node-agent/commit/b5aaf80eb7689549ef1afa6388e27e9c78147402)
predate the explicit warmup markers described below. Each run offered
either 50,000 or 200,000 opens per second plus 100 execs
per second for 12 seconds. The loss percentage uses all offered events as
the denominator. Values are medians of three trials per cell. The range
shows the lowest and highest loss in those trials. Memory is in MiB.

| Opens/s | Delivery | Kernel lost | Loss | Range | CPU cores | Peak RSS | Live Go heap |
|---:|---|---:|---:|---:|---:|---:|---:|
| 50,000 | Direct | 5,782 | 0.96% | 0.29–1.79% | 0.168 | 199.4 | 13.5 |
| 50,000 | Shared | 4,647 | 0.77% | 0.54–0.85% | 0.191 | 202.5 | 14.5 |
| 50,000 | Per tracer | 7,996 | 1.33% | 0.65–1.89% | 0.202 | 203.3 | 14.5 |
| 200,000 | Direct | 114,443 | 4.77% | 2.76–4.85% | 0.605 | 286.8 | 14.7 |
| 200,000 | Shared | 62,009 | 2.58% | 2.55–3.25% | 0.640 | 293.9 | 15.8 |
| 200,000 | Per tracer | 89,148 | 3.71% | 2.11–3.99% | 0.648 | 293.4 | 15.8 |

CPU is user plus system time charged to the Go test process during traffic,
divided by elapsed time. The workload and the hypervisor run separately.
Peak RSS includes process startup and loading the gadget archive. Live heap
is sampled after the queues drain and two garbage collections, with the
gadgets still running. Neither number describes a full node-agent pod.

## Callback and delivery latency

Each callback column is in microseconds. Delivery is the p99 delay in
milliseconds from the kernel timestamp to a worker receiving the event.
Mutex wait is the total estimated time in milliseconds that goroutines in
the Go process spent waiting for locks during the run, across all locks.

| Opens/s | Delivery | Open p99 | Open p99.9 | Exec p99 | Exec p99.9 | Delivery p99 | Mutex wait |
|---:|---|---:|---:|---:|---:|---:|---:|
| 50,000 | Direct | 3.3 | 8.9 | 14.9 | 38.3 | 50.2 | 49.9 |
| 50,000 | Shared | 4.8 | 8.5 | 12.8 | 105.0 | 50.2 | 51.0 |
| 50,000 | Per tracer | 4.9 | 9.6 | 17.2 | 60.8 | 50.3 | 76.9 |
| 200,000 | Direct | 3.0 | 8.9 | 16.8 | 645.8 | 51.2 | 247.5 |
| 200,000 | Shared | 3.6 | 8.9 | 15.6 | 2288.8 | 51.5 | 286.9 |
| 200,000 | Per tracer | 3.9 | 9.5 | 12.8 | 2209.2 | 51.4 | 321.0 |

Two adjacent subscription priorities time the production callback, including
the owned copy. Fixed histograms round callback times down to 0.1 µs and
delivery times down to 0.1 ms. The final callback bucket covers all samples
of 6,553.5 µs or longer. Each run offers only 1,200 execs, so one or two
scheduler delays can dominate exec p99.9. Latency only describes events
that reached the corresponding stage.

## What ran

- Each trial booted a fresh Linux 7.1.13 guest in QEMU 10.0.13 with KVM,
  six vCPUs and 3 GiB of RAM. The Go 1.27.5 test used `GOMAXPROCS=4`.
  The Ryzen 9 7900 host was shared and vCPUs were unpinned. The delivery
  order rotated across rounds to reduce sensitivity to changes in host load.
- The [generator](../../benchmark/subscriber-load/workload.c) uses absolute
  monotonic deadlines. Two processes split each millisecond's opens of
  `/dev/null`. The third forks and executes a static probe every 10 ms.
  Failed system calls, child failures or a run more than 5% over its
  target duration fail the test. A late producer can catch up in bursts.
- The [live gadgets](../../pkg/containerwatcher/v2/tracers/subscriber_load.go)
  use the project's exec and open images and their normal ring sizes. The
  fixture filters by process name and supplies a fixed container ID.
  The gadgets share one runtime. Exec starts once the open tracer has
  produced events. The exec argument decoder runs before callback timing.
- The [test](../../pkg/containerwatcher/v2/subscriber_load_test.go) uses the
  subscriber, optional handoff, ordered heap, 50 ms processing loop and
  worker channel. The ordered queue holds 100,000 entries, with up to 15,000
  drained per batch. Both handoff modes have 45,000 slots and a 96 MiB
  byte budget across tracers. SSH's share stays idle in per-tracer mode.
- A single worker receives and releases copies from a 65,536-entry channel.
  The process tree is a mock. The test excludes Kubernetes resolution,
  third-party enrichment, profile building, rule evaluation and exporting.
- After the warmup producers exit, the current runner executes
  `/loadmarker`, which opens `/dev/null`. The two readers discard these
  markers before timing the subscribers. Measurement starts once both
  readers have seen their marker and the worker has drained warmup events.
  The test records the gadget loss counter before the measured workload
  and reconciles it again after gadget shutdown.
  Every offered event must appear as a kernel loss or a callback. Every
  callback must lead to a delivery or a reported subscriber, ordered queue
  or worker channel drop. The guest runs no unrelated workloads.

## Reproduce

Run from the module root on Linux amd64 with access to `/dev/kvm`, a
readable kernel with BTF, eBPF, tracefs and initramfs support, QEMU, Bash,
BusyBox, cpio, a C compiler with static libc, and the project's Go toolchain.
Build `tracers.tar` with `make gadgets` if needed.

```bash
set -o pipefail
ROUNDS=3 SECONDS_PER_RUN=12 OPEN_RATES="50000 200000" \
  benchmark/subscriber-load/run.sh | tee subscriber-load.log
grep '^LOAD_RESULT ' subscriber-load.log
```

The [runner](../../benchmark/subscriber-load/run.sh) defaults to one round.
Set `KERNEL` to override `/boot/vmlinuz-$(uname -r)`. The runner checks
all rates and the duration before building the guest. Use multiples of
1,000 from 1,000 to 1,000,000 opens/s and durations of 1 to 300 seconds.
The VM has no network interface, host mounts or attached disks.
The test requires the guest boot marker. It runs only with the
`subscriber_load` build tag. Each successful trial prints one JSON record
and a `LOAD_OK` marker. The [individual measurements](ebpf-subscriber-load.csv)
include the three rounds, counter totals and timings.
