# Does shared eBPF delivery help when the full agent evaluates rules?

**Keep direct delivery as the default.** At 200,000 opens/s the full agent
had lower median open loss and used less CPU per processed event with direct
delivery at both ring sizes. The lowest median loss at that rate was
**2.75% with direct delivery and a 1 MiB open ring**. Test that ring size
on a dedicated node before changing the buffer default.

The [worker-channel experiment](ebpf-subscriber-load.md) found lower loss
with shared delivery in all three high-rate rounds at 256 KiB. With the
full agent, shared delivery won one of the three high-rate rounds at each
size. At 256 KiB its losses ranged from 4.43% to 12.97%. The experiments
differ in several ways, including worker scheduling, enrichment and CEL.
They cannot isolate which change accounts for the different results.

## Open loss and cost

Each row summarizes three [individual trials](ebpf-full-agent-load.csv).
The loss columns show the median and the full range. CPU and memory
columns show medians.

| Opens/s | Ring (KiB) | Delivery | Open loss | Range | CPU cores | CPU µs/event | Peak RSS (MiB) |
| ---: | ---: | :--- | ---: | ---: | ---: | ---: | ---: |
| 50,000 | 256 | direct | 0.01% | 0.00–0.23% | 0.43 | 8.68 | 225.0 |
| 50,000 | 256 | shared | 0.12% | 0.00–0.75% | 0.46 | 9.26 | 226.8 |
| 50,000 | 1,024 | direct | 0.14% | 0.00–0.93% | 0.44 | 8.90 | 226.1 |
| 50,000 | 1,024 | shared | 0.34% | 0.33–1.38% | 0.50 | 10.02 | 232.4 |
| 200,000 | 256 | direct | 5.37% | 5.04–11.08% | 1.64 | 8.66 | 324.5 |
| 200,000 | 256 | shared | 7.61% | 4.43–12.97% | 1.94 | 11.12 | 333.5 |
| 200,000 | 1,024 | direct | 2.75% | 0.74–5.39% | 1.71 | 8.63 | 328.5 |
| 200,000 | 1,024 | shared | 4.52% | 3.18–5.34% | 1.78 | 9.42 | 337.3 |

Across the 24 trials, the two rules processed 34,332,282 of 36,000,000
opens and all 28,824 execs. Every missing open was accounted for by the
kernel loss counter. The subscriber queue, ordered queue and worker channel
reported zero drops. At 50,000 opens/s, increasing the ring size had no
consistent benefit.

At 200,000 opens/s, the median of per-trial mean CEL times ranged from
0.69 to 0.81 µs for the open rule and 5.42 to 8.16 µs for the exec rule
across the four configurations. These are elapsed times inside rule
evaluation. The CPU measurements cover the whole agent.

These are short trials on a shared host. They exercise the real agent
binary and its host process-tree lookups. They do not measure pod metadata
resolution under churn, complete ancestry for each event, slow external
enrichment, profile building, alert export or the cost of a deployed rule
set. The test uses two ordinary CEL rules. It does not include the separate
detection primitives branch or measure end-to-end alert latency.

## What ran

The [earlier load test](ebpf-subscriber-load.md) stopped at the worker
channel. This one builds the unmodified node-agent from `./cmd`. Each
trial boots a new Linux amd64 guest with six vCPUs, 4 GiB of RAM and
`GOMAXPROCS=4`. The guest uses KVM, loopback, an initramfs and no external
network, host mounts or persistent storage.

The recorded runs used Linux 7.1.13, QEMU 10.0.13 and Go 1.27.5.
The `tracers.tar` SHA-256 was
`fc1c963b2b1c89d09299bc53d6981efb48b27f417d13b60b4fc9e4795e3ddc8e`.

- The agent uses host monitoring. Its virtual host container selects PID 1's
  mount namespace. The load generator stays there. The agent runs in its own
  mount namespace so its internal file accesses stay out of the workload.
- [Local Kubernetes and CRI fixtures](../../benchmark/agent-load/fixtures.go)
  provide a node, no pods or containers, and two host rules over the normal
  watch and list path. The agent starts the open and exec gadgets, runs its
  [process tree and enrichment code](../../pkg/containerwatcher/v2/event_enricher.go),
  dispatches to workers and evaluates CEL. The two rules check paths and
  arguments without matching this workload. They require no profile. Event
  deduplication is off so repeated opens also exercise CEL.
- Both modes use a 100,000-entry ordered queue, a 50 ms collection delay,
  batches of up to 15,000, a 65,536-entry worker channel and 32 workers.
  Shared delivery adds one FIFO with 45,000 slots and a 96 MiB budget.
  Only the open ring size changes between the two buffer settings.
- The [same producers](../../benchmark/subscriber-load/workload.c) as the
  earlier test split opens of `/dev/null` across two processes in millisecond
  batches. A third launches a static binary 100 times per second. The host
  agent also observes the supervisor's exec, giving 1,201 execs per trial.
  Each round rotates the starting configuration.

## How to read the measurements

The [guest runner](../../benchmark/agent-load/main.go) sends warmup traffic
until both rules process events. It reads the agent's BPF map sizes from
`/proc` and checks the largest ring against the requested size. The other
rings in this guest are 256 KiB. Two unchanged scrapes one second apart
establish the baseline after warmup. During the timed interval the runner
avoids opening files in the monitored namespace.

The runner rejects any alert, including during warmup, because exporting
alerts would change the workload. The generator may overrun its target
duration by at most 5%. After it finishes, the runner polls every 100 ms
for up to 15 seconds. It requires the following
[counter deltas](../../benchmark/agent-load/metrics.go) to agree before
accepting a trial.

- For each event type, dispatched events must equal both CEL histogram
  observations and the matching rule's processed count.
- Kernel lost samples plus subscriber, ordered queue and worker drops must
  equal the agent's aggregate drop counter.
- Dispatched opens and execs plus all drops must equal the offered total.

Open loss is the fraction of generated opens missing from successful rule
processing. Kernel loss is node-wide. The separate exec counts let us see
whether execs are missing too. The CSV records each trial in execution
order, starting at 200,000 opens/s.

CPU covers the agent process from just before launching the
generator through reconciliation, including metrics collection. Divide this
CPU time by the generator duration for core equivalents, or by successful
opens plus execs for CPU per event. Peak RSS is the agent's lifetime high
water mark through that sample, including initialization. CEL times are
histogram sums divided by their counts for each rule. Drain time includes
metrics polling and kernel loss reporting. It cannot measure event latency.

## Reproduction

Run at the repository root on Linux amd64 with access to `/dev/kvm`, a
readable kernel with BTF, eBPF, tracefs and initramfs support, QEMU, Bash,
BusyBox, runc, cpio, a C compiler with static libc and the project's Go
toolchain. Build `tracers.tar` with `make gadgets` if needed. The runner
defaults to one round, 12 seconds and 50,000 opens/s. Set `KERNEL` to
override `/boot/vmlinuz-$(uname -r)`.

```bash
set -eo pipefail
go test -race -tags subscriber_load ./benchmark/agent-load
for rate in 200000 50000; do
    ROUNDS=3 SECONDS_PER_RUN=12 OPEN_RATE=$rate \
        benchmark/agent-load/run.sh | tee "agent-load-$rate.log"
done
grep -h '^AGENT_RESULT ' agent-load-*.log
```

The [script](../../benchmark/agent-load/run.sh) accepts multiples of 1,000
up to 1,000,000 opens/s and durations from 1 to 60 seconds. It requires
clean shutdown and prints one JSON record per successful trial.
