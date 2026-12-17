# How long does the ordered queue hold up eBPF subscribers?

The [exec](../../pkg/containerwatcher/v2/tracers/exec.go) and
[open](../../pkg/containerwatcher/v2/tracers/open.go) subscribers copy
each packet before returning to the reader. On the direct path,
[`AddEventDirect` and `PopBatch`](../../pkg/containerwatcher/v2/ordered_event_queue.go)
take the same mutex. A large drain can stall a reader even when queue
capacity is available.

With one exec producer and 15,000 events per batch, the median slowest
callback in a burst took **2.21 ms** during concurrent drains, up from
**8.27 µs** when draining after the burst. Callback p99.9 was only
**7.45 µs** with concurrent drains. A single stall in 15,000 calls affects
about 0.007% of the sample, so p99.9 can miss it.

A separate mutex profile for the concurrent case attributed 236 contentions
and 564 ms of cumulative waiting to `PopBatch` across 236 timed rounds.
The profile measures aggregate mutex delay. The callback timings below
include copying, field reads, queue work and scheduling.

## Baseline with direct delivery

The first two tables record the original direct replay. Use
[442b4e07](https://github.com/kubescape/node-agent/commit/442b4e07f7d3ff08c372e0fc71b96f0949822b37)
to reproduce the warning comparison with any configured logger. The
[handoff experiment](#bounded-subscriber-handoff) below uses the same
inputs and a fresh direct control.

### Concurrent producers and batch drains

The [replay](../../pkg/containerwatcher/v2/tracers/queue_contention_test.go)
captures the actual subscribed function through the tracer's event operator.
It calls that function with a real gadget datasource and reusable synthetic
packet per producer. The timer starts after writing the input timestamp and
ends when the subscriber returns. The input includes a process name, PID,
container ID, successful return code and 256 bytes of extra payload.

One producer emits exec events. Four producers split evenly between exec
and open. Each round starts with one batch of older events in a queue with
space for two batches. Producers submit another batch. The consumer removes
one batch either after all producers finish (serial) or when the first
producer signals at a quarter of its own burst (concurrent). In both cases
the consumer releases the removed copies after the producers finish.
The replay keeps the next batch queued. **No queue drops occurred in these
runs.**

Each producer emits increasing timestamps. With one producer, insertion
never needs to move an event up the heap. With four, arrivals can interleave
out of timestamp order. Real streams can also have timestamp inversions
within a producer, adding work under the same lock.

All times in the table are in microseconds. Peak is the median of the
slowest callback in each round. Overlap is the percentage of rounds where
a measured callback interval intersected the drain interval. Rate counts
completed callbacks in millions per second over the whole timed replay,
including goroutine startup, synchronization, input preparation, drains and
release. Producers can contend with each other even in the serial case.

| Batch | Producers | Drain | Overlap | p99 | p99.9 | Peak | Mean drain | Rate |
|---:|---:|---|---:|---:|---:|---:|---:|---:|
| 256 | 1 | Serial | 0% | 1.20 | 5.22 | 2.50 | 24.95 | 1.718 |
| 256 | 1 | Concurrent | 99.49% | 2.04 | 48.74 | 32.25 | 36.83 | 1.301 |
| 256 | 4 | Serial | 0% | 9.80 | 52.55 | 38.16 | 40.17 | 1.398 |
| 256 | 4 | Concurrent | 94.15% | 46.03 | 114.81 | 83.34 | 37.74 | 1.326 |
| 15,000 | 1 | Serial | 0% | 1.23 | 6.75 | 8.27 | 2,224.66 | 1.565 |
| 15,000 | 1 | Concurrent | 100% | 1.42 | 7.45 | 2,205.46 | 2,441.22 | 1.453 |
| 15,000 | 4 | Serial | 0% | 17.78 | 104.88 | 213.60 | 3,195.75 | 1.362 |
| 15,000 | 4 | Concurrent | 100% | 19.01 | 107.55 | 2,829.73 | 2,729.99 | 1.436 |

### Stalled consumer

Four producers submit 15,000 events per round to an already full queue.
Every timed call takes the overflow path. The replay verifies the cumulative
drop count, the sum of per-container and event-type counters, and the number
of events left in the queue. The unit test also checks the returned copy
counts, retained timestamps and attribution after input reuse.

| Overflow warning | Drops per round | p99 (µs) | p99.9 (µs) | Peak (µs) | Million rejected calls/s |
|---|---:|---:|---:|---:|---:|
| Filtered at error level | 15,000 | 11.47 | 93.54 | 198.11 | 2.501 |
| Pretty logger writing to /dev/null | 15,000 | 259.14 | 456.26 | 1,113.84 | 0.314 |

Even with a fast sink, emitting one synchronous warning per drop reduced
the rate at which the subscribers could return by about eightfold. A slow
log sink could amplify this cost.

### Reproduce the baseline

Run from the module root. The focused replay needs no kernel privileges or
gadget image archive. The measurements used Linux amd64, Ryzen 9 7900,
Go 1.27.5, eight Go scheduler threads and node-agent base `dd957cb2`.
Each table cell is the median of three runs. Each run retains the most
recent complete rounds fitting in 1,048,576 callback samples for quantiles
and peaks. Rates, overlap, mean drain time and drops cover all timed rounds.

```sh
pkg=./pkg/containerwatcher/v2/tracers
go test -race -run '^TestSubscriberQueueReplay$' -cpu=1,8 -count=20 "$pkg"
go test -run '^$' -bench '^BenchmarkSubscriberQueue$' \
  -benchtime=1s -count=3 -cpu=8 "$pkg"

# Keep profiling separate from the timing runs.
out=$(mktemp -d)
go test -run '^$' -cpu=8 -benchtime=2s \
  -bench '^BenchmarkSubscriberQueue$/^concurrent$/^producers=1$/^batch=15000$' \
  -mutexprofile="$out/queue.mutex" -mutexprofilefraction=1 -o "$out/queue.test" "$pkg"
go tool pprof -top "$out/queue.test" "$out/queue.mutex"
go tool pprof -top -sample_index=contentions "$out/queue.test" "$out/queue.mutex"
```

This controlled burst replay isolates the direct path. It excludes kernel
ring-buffer reads, earlier gadget operators, optional enrichment submission,
the watcher's timer and full-queue wakeups, and downstream workers. Producers
start the next call only after the previous one returns. A real kernel can
continue emitting events while the subscriber waits. Measure kernel loss
and end-to-end throughput under fixed offered load on a busy node before
choosing queue sizes or a rollout threshold.

## Bounded subscriber handoff

The experimental `subscriberQueue` setting moves filtering, enrichment
submission and heap insertion off the exec, open and SSH readers. Omit
the setting or leave `mode` empty to keep direct delivery. Other tracers
keep their existing paths. Only ordered queue overflow wakes the processing
loop for an early drain and coalesced warning. Subscriber drops are reported
by container and event type on the next drain or during shutdown.

For example, the large-batch experiment used the following total limits.

```json
{
  "subscriberQueue": {
    "mode": "perTracer",
    "slots": 45000,
    "maxBytes": 100663296
  }
}
```

- `shared` gives one FIFO and one worker the entire budget. A blocked
  enrichment submission can delay all three streams.
- `perTracer` divides both limits equally among three FIFOs, rounding down.
  Each has one worker. A stalled exec worker leaves capacity for SSH. A
  busy tracer cannot borrow space from an idle or disabled tracer.
- `slots` limits waiting copies. One more copy per worker can be in dispatch.
  `maxBytes` includes those in-flight copies. Each reservation covers a
  512-byte allowance for fixed structs, the node name, the payload slice
  headers and the full backing capacities of all pooled buffers. The limit
  excludes the channel allocation, transient reader copies, idle pools and
  copies transferred downstream. Process RSS can exceed this budget.
- The subscriber releases a rejected copy immediately. The worker transfers
  accepted copies to the existing callback, which releases filtered events
  and passes others to enrichment or the ordered queue. Cancellation rejects
  new copies and releases copies still waiting. Shutdown joins dispatches
  already in progress, so a third-party enrichment submission must return.
- Each FIFO preserves submission order through dispatch. The existing heap
  orders events by kernel timestamp among entries already present. A late
  event can miss a batch while waiting behind another event. There is no
  cross-stream barrier.

The [drop counters](../features/ebpf-drop-count.md) distinguish
`subscriber_queue_full` (including byte budget rejection),
`subscriber_queue_shutdown` and `ordered_queue_full`. Subscriber rejection
happens before the tracer can filter unsuccessful calls. Compare loss at
each stage alongside the kernel lost sample count.

### Four mixed producers with concurrent drains

The replay splits four producers equally between exec and open. Both queue
modes use three times the batch size in total waiting slots and 96 MiB of
byte budget. SSH stays idle. A FIFO barrier after each burst ensures all
copies reach the heap before the next round. The rate includes the barrier
and worker time. The callback timer ends as soon as the subscriber returns.
Every run checked the remaining batch size and recorded zero drops.

Times are in microseconds. Peak is the median slowest callback per burst.
Rate is in millions of callbacks per second. Each cell is the median of
three runs on the same machine and Go version as the baseline.

| Batch | Delivery | Overlap | p99 | p99.9 | Peak | Mean drain | Rate |
|---:|---|---:|---:|---:|---:|---:|---:|
| 256 | Direct | 94.86% | 27.05 | 75.15 | 60.59 | 27.31 | 1.850 |
| 256 | Shared | 58.93% | 4.15 | 10.21 | 4.89 | 25.23 | 1.831 |
| 256 | Per tracer | 59.66% | 2.82 | 6.67 | 3.89 | 30.71 | 1.664 |
| 15,000 | Direct | 100% | 3.86 | 81.23 | 2,272.15 | 2,162.86 | 2.047 |
| 15,000 | Shared | 100% | 6.29 | 13.70 | 21.97 | 2,689.41 | 2.001 |
| 15,000 | Per tracer | 100% | 2.09 | 8.96 | 16.25 | 2,795.33 | 2.125 |

With a 15,000-event drain, both handoffs reduced the median peak by over
99%. Shared delivery increased p99 in that run. Per-tracer delivery had
the lowest peaks and a roughly 10% lower rate than direct delivery at 256
events. The stalled direct control rejected 15,000 events per round at
4.123 million calls/s after moving warnings off the reader.

The [live eBPF follow-up](ebpf-subscriber-load.md) measures kernel loss,
subscriber and downstream drops, CPU, retained memory and time to worker
delivery under fixed offered load. Keep the handoff opt-in pending a
full-agent comparison that includes slow enrichment and rule evaluation.

```sh
pkg=./pkg/containerwatcher/v2/tracers
go test -race -run '^TestSubscriber' -cpu=1,8 -count=10 "$pkg"
go test -run '^$' -bench '^BenchmarkSubscriberHandoff$|^BenchmarkSubscriberQueue$/^stalled$' \
  -benchtime=1s -count=3 -cpu=8 "$pkg"
```
