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

## Concurrent producers and batch drains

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

## Stalled consumer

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
log sink could amplify this cost. The next experiment should move overflow
reporting off the reader and compare bounded handoffs with identical inputs.
Preserve per-container drop accounting and ownership of accepted and rejected
copies.

## Reproduce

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
