# Detection windows, sharded engine and CEL snapshots

Local measurements on 2026-12-17, based on node-agent `092876a0`. The
[detection package](../../pkg/detection) is standalone. The
[open replay](../../pkg/containerwatcher/v2/detection_replay_test.go) compares
the windows directly with a [compiled plan](../../pkg/detection/plan) that
includes the engine. Separate benchmarks isolate locking and admission.
The [CEL experiment](../../pkg/rulemanager/cel/detection.go) binds detection
results to a single rule and event. Production routing and subscription
callbacks are unchanged.

## Semantics

The engine serializes access to one `Threshold` or `Distinct` per key and
reserves capacity before allocating it. The caller validates the source clock. Both
windows keep the newest N observations or member timestamps. Their backing
arrays use 8N and 16N bytes respectively, plus fixed bookkeeping. The distinct
window compares 64-bit IDs. A collision in a caller's path hash would merge
two paths.

Each observation advances the latest event time T. Expire timestamps at or
before T − W **before** checking for a crossing. An event inside the window
can cross even if it arrived late. A negative or expired timestamp returns
the zero result. Once saturated, a window continues refreshing its contents
so it can rearm when enough evidence expires. No background timer is needed.

## Engine lifecycle

1. Construct one `Engine` with explicit `Limits`. At rule load, call
   `ApplyRule` with a stable rule ID, generation and all its declarations.
   Keep the returned detector pointers in the compiled plan. Identical
   refreshes reuse the generation. Advance it when any part of the plan
   changes, including filters. A failed replacement leaves the old plan live.
2. Register a kind-qualified scope ID once with `OpenScope`. Workers retain
   the original scope and detector handles. Call `Detector.Observe` after
   filtering and extracting the typed group. Each observation locks one
   shard, keyed by detector, scope and group. The result belongs to that
   event. Evaluation and delivery can proceed after the lock is released.
3. Use `Run` with a cancellable context or schedule `Sweep` explicitly. A sweep
   checks up to 64 entries per shard. A key becomes reclaimable after its
   window plus `IdleGrace` since the last accepted update on the monotonic
   clock. Set grace from observed queue lag. Delays beyond this allowance
   can lose crossings, independently of event-time expiry.
4. Close retired rules and removed scopes. Retirement invalidates the handle
   before scanning each shard under its own lock. Old work cannot re-create
   purged entries. Keep these scans and all observation work off the eBPF
   reader callback.

### Capacity and recovery

Admission reserves a rule slot, a scope slot and bytes across the engine.
Existing keys skip reservation. On pressure the target shard examines at
most eight entries from a rotating list. It clears idle entries and retries
if capacity was released. If necessary it selects a single eligible victim
with the lowest count relative to its threshold, breaking ties by oldest
update. It transfers reservations only after securing any extra capacity.
No eligible victim in the sample means rejection, even if another shard
could help. `Stats` exposes bytes, evictions, rejections, idle expirations
and events dropped outside the window. Eviction can lose or repeat a
crossing. Rejection skips the incoming observation.

The logical charge includes 512 bytes for bookkeeping, map storage and
allocator overhead, the combined string lengths of rule ID, detection name,
scope ID and group, and 10N or 20N bytes for the array. This reserves 25%
above the raw array size for allocator rounding. For example, with N = 300
the threshold array plus fixed charge and 21 key bytes originally budgeted
2,933 bytes against about 3,000 measured. The revised charge is 3,533 bytes.

`MaxBytes` limits active key charges. Process memory also depends on shard
count, Go map capacity after churn, live rule and scope registries, garbage
collection and the allocator. Size those separately before rollout.

## Compiled declarations

`plan.ApplyRule` resolves every field and condition before installing a rule.
The loader owns the generation number. Advance it for changes to filters,
key paths, event types or scopes even if N and the window stay the same.
The engine compares a per-declaration fingerprint of these inputs on
refresh. Changing the ordered conditions or their literal lists without a
generation change rejects the replacement and preserves the previous plan.
Workers use the original scope handle and supply validated event time in
nanoseconds. Each detector checks the event type and tests conditions in order
before reading keys or taking a shard lock.

| Event | Common scalar fields | Additional scalar fields | List fields |
|---|---|---|---|
| open | pid, comm, containerId | path | flags |
| exec | pid, comm, containerId | tty, hasTty | args |
| ssh | pid, comm, containerId | srcIp, dstPort | |

Use literal paths such as `event.pid`. Scalars support `==`, `!=` and `in`.
String fields also support `prefix`. A list supports only `in` and qualifies
once on the first exact, case-sensitive match. Open flag literals must
name modes or flags supported by the agent's decoder. Missing fields fail even
for `!=`. These adapters treat empty identity strings and PID zero as missing.
Group strings compare exactly. Distinct strings use process-local 64-bit
fingerprints, so collisions can undercount.

The [test declarations](../../pkg/detection/plan/plan_test.go) exercise
SSH banner observations, distinct paths opened for writing and token commands
from multiple cloud CLIs. SSH still needs connection attribution and
retransmission handling before it can count attempts. The CLI and argument
sets match independently. A matching argument may occur as an option value.
The YAML here is an internal compiler input. Production rule delivery and
worker dispatch still need integration.

## Reading a snapshot from CEL

At rule load, `CEL.ApplyDetectionRule` compiles the predicates, message and
unique ID against the declarations before replacing any active generation.
Changing only a predicate, message or unique ID also requires a new
generation. The engine rejects reuse of an old generation for changed text.
The two CEL accessors require a literal, declared name. They resolve to
private typed variables in this rule's programs. Identical expression text
can refer to different declarations in another rule, so these programs
stay outside the shared expression cache.

For example, declare a threshold named `opens` and a distinct path counter
named `paths`, grouped by the same PID. A rule can check for repeated opens
concentrated on a small number of paths.

```cel
detection.triggered("opens") &&
detection.cappedCount("paths") > 0 &&
detection.cappedCount("paths") < 5
```

1. Call `DetectionRule.Observe` once for an eligible event with its validated
   event timestamp and already-open scope handles. It does no CEL work.
   The snapshot holds the results by value and borrows the event until
   evaluation finishes. Finish before releasing the event.
2. Use `snapshot.Triggered()` to check for any crossing without building a
   CEL activation. A skipped or rejected update contributes false and zero.
   Report observation errors separately, since another detector in the same
   rule can still cross.
3. Call `snapshot.Evaluate()` to check this event type's predicates and,
   on a match, render the message and unique ID from the same activation.
   Evaluation never advances a window. Errors and false predicates leave
   the observations in place. The caller still owns ID hashing and cooldown.

For SSH, `event.srcIp` is available in CEL for messages and unique IDs.
The [snapshot tests](../../pkg/rulemanager/cel/detection_test.go) cover
concurrent evaluation, rule isolation, validation before replacement and
later observations arriving before an earlier event is rendered.

### Snapshot costs

The benchmark uses a synthetic open and two declarations for the same PID.
Observation updates both windows. The evaluation runs reuse one previously
captured snapshot each and include CEL context creation. The matching case
renders both strings. These are isolated costs per operation.

| Operation | ns/op | Bytes/op | Allocations/op |
|---|---:|---:|---:|
| Observe two declarations | 253 | 0 | 0 |
| Evaluate a false predicate | 725 | 528 | 7 |
| Evaluate and render an alert | 1,543 | 624 | 14 |

Two results fit inline. More declarations can allocate additional result
storage. The measurements exclude rule selection, queueing and alert export.

## Reproduce

Run from the module root. The measurements below are medians of three runs
on Linux amd64, Ryzen 9 7900, Go 1.27.5. Use the same CPU allocation and
input mix for comparisons.

```sh
go test -race ./pkg/detection/... ./pkg/dedupcache ./pkg/utils ./pkg/containerwatcher/v2 ./pkg/rulemanager/cel
go test ./pkg/rulemanager/cel -run '^$' -bench '^BenchmarkDetectionSnapshot$' -benchmem -cpu=1 -count=3 -benchtime=250ms
go test ./pkg/detection -run '^$' -fuzz '^FuzzWindow$' -parallel=4 -fuzztime=25s
go test ./pkg/detection -bench '^BenchmarkWindow$' -cpu=1 -count=3 -benchtime=200ms
go test ./pkg/detection -run '^$' -bench '^BenchmarkEngine' -benchmem -cpu=1,8 -count=3 -benchtime=250ms
go test ./pkg/detection -run '^$' -bench '^BenchmarkRetainedHeap$' -cpu=1 -count=3 -benchtime=1x
go test ./pkg/utils -run '^$' -bench '^Benchmark(ExecArg|OpenFlag)Match$' -benchmem -cpu=1 -count=3 -benchtime=200ms
go test ./pkg/containerwatcher/v2 -run '^TestOpenReplay' \
  -bench '^BenchmarkOpen(Replay|Queue)$' -cpu=1 -count=3 -benchtime=250ms
```

## Engine contention

Each cell shows elapsed ns per completed observation at **1 / 8 workers**
using `RunParallel`. This measures aggregate throughput. An individual
worker can wait longer for a lock. All workers share one scope and update
pre-filled windows with N = 100 and W = 1 minute. The multi-group runs
cycle through 1,024 integer groups. Distinct updates use fresh member IDs.

| Shards | One threshold key | Many threshold groups | Many distinct groups |
|---:|---:|---:|---:|
| 1 | 76.6 / 122.2 | 84.8 / 148.2 | 141.4 / 188.7 |
| 16 | 77.0 / 122.1 | 82.7 / 45.1 | 140.9 / 61.8 |
| 64 | 76.5 / 121.7 | 84.0 / 33.2 | 142.5 / 41.5 |
| 256 | 76.1 / 118.4 | 82.3 / 31.6 | 138.1 / 46.3 |

Sharding helps independent groups. One hot key still serializes. At eight
workers, 64 shards gave about 4.5 times the throughput of one shard for both
multi-group runs. Keep shard count configurable pending busy-node tests.

With one shard and a full 128-key scope, replacing a key for the same
threshold detector took 190.6 / 215.6 ns per observation. When the rule
and scope budgets were full with disjoint keys, rejection took 107.0 /
141.8 ns. All these engine benchmarks reported zero allocations per
operation. The replacement reuses the window after resetting its contents.
New windows, changing detectors and copying new string groups can allocate.

## Retained heap in bytes per key

The heap benchmark compares `HeapAlloc` after garbage collection before
and after filling a fresh 64-shard engine with 8,192 integer groups,
one detector and one scope. Each key gets a single observation, which
reserves the entire window. The process-wide delta is approximate.

| N | Threshold heap | Threshold charge | Distinct heap | Distinct charge |
|---:|---:|---:|---:|---:|
| 2 | 332 | 553 | 331 | 573 |
| 100 | 1,213 | 1,533 | 2,093 | 2,533 |
| 300 | 3,003 | 3,533 | 5,165 | 6,533 |
| 512 | 4,414 | 5,653 | 8,491 | 10,773 |

## Window cost in ns per observation

The windows start full. Ordered updates use new IDs. In the late workload
every fourth observation lags by N/2 timestamp steps. The repeat workload
refreshes the newest member. All measured windows showed zero allocations
per update after construction.

| N | Threshold ring | Threshold slice | Late ring | Late slice | Distinct new | Distinct repeat |
|---:|---:|---:|---:|---:|---:|---:|
| 2 | 3.9 | 8.2 | 4.1 | 8.6 | 10.2 | 3.6 |
| 10 | 4.1 | 9.3 | 4.9 | 11.2 | 13.9 | 4.3 |
| 50 | 4.1 | 10.6 | 7.3 | 12.8 | 31.0 | 3.8 |
| 100 | 4.2 | 12.0 | 10.4 | 13.8 | 51.5 | 3.6 |
| 256 | 4.3 | 19.0 | 21.9 | 21.3 | 121.7 | 3.7 |

The threshold ring avoids shifting the full slice on every chronological
update. Late insertions can still move N elements. At N = 256 that trade-off
is visible in the late workload. The distinct slice scans backward for a
member and updates the newest one in place. Its worst case grows linearly
with N. Include that cost when setting limits and measuring contention.

## List matching cost in ns per event

These runs use synthetic Inspektor Gadget packets. Compare decoding via
`GetArgs` or `GetFlags` followed by a list scan with matching a compiled
set against the encoded argument boundaries or raw flag bits. The compiled
checks reported zero allocations per operation. The exec comparison uses
three literals. Unmatched arguments are eight bytes long.

| Field | Workload | Getter and scan | Compiled |
|---|---|---:|---:|
| flags | Read-only with O_CLOEXEC | 72.5 | 24.8 |
| flags | Read-write with O_CLOEXEC | 55.3 | 23.5 |
| args | 4 elements, first hit | 120.4 | 33.1 |
| args | 4 elements, last hit | 120.1 | 69.7 |
| args | 4 elements, miss | 119.0 | 70.5 |
| args | 128 elements, first hit | 3,023 | 34.5 |
| args | 128 elements, last hit | 3,256 | 1,708 |
| args | 128 elements, miss | 3,282 | 1,715 |

## Open replay cost in ns per input event

Replay 2,048 synthetic opens from one process per batch at 1 ms event-time
intervals. Advance the clock by two minutes between batch starts. Reads cycle
through 256 paths. Repeated writes cycle through eight paths. Unique writes
use a new path for every open within a batch. All detectors use N = 100
and a one-minute window.

| Trace | Dedup enabled | Baseline | Threshold | Distinct | Compiled distinct |
|---|---|---:|---:|---:|---:|
| reads | false | 0.6 | 2.0 | 2.0 | 14.9 |
| reads | true | 53.7 | 54.8 | 55.2 | 67.1 |
| repeats | false | 0.6 | 4.5 | 37.6 | 125.8 |
| repeats | true | 52.3 | 55.7 | 92.1 | 183.3 |
| writes | false | 0.6 | 4.4 | 60.6 | 151.1 |
| writes | true | 58.1 | 62.7 | 123.4 | 216.7 |

With dedup enabled the baseline runs the existing watcher's open-key
function and cache. With it disabled the baseline measures loop overhead
alone. Standalone windows check the raw write access mode on every event,
including duplicates. Distinct also reads and hashes the path. The compiled
plan checks decoded flags on a `StructEvent`, groups by PID and hashes the
path before updating the sharded engine. The packet benchmarks above
measure the separate datasource decoding cost. Benchmark
output includes input, duplicates, updates and crossings per second. One Go
benchmark operation here covers a full batch. Use the custom `ns/event`
column for individual events.

The replay tests exercise both sides of the 100-path threshold and a delayed
batch containing A at 0s, A at 9s and B at 11s. For N = 2 and W = 10s the
second A must refresh the set even though the cache suppresses it. Removing
that observation prevents the crossing despite simultaneous delivery.

## Queue baseline and limitations

| Batch | Add p99 | Add p99.9 | Mean drain time |
|---:|---:|---:|---:|
| 256 | 41 ns | 51 ns | 11.9 µs |
| 15,000 | 61 ns | 110 ns | 1.78 ms |

The queue benchmark times individual `AddEventDirect` calls and then
`PopBatch` on the same goroutine. Percentiles use up to the last 65,536
inserts and include timing overhead. Each drain holds the queue mutex.
A concurrent producer can wait behind a drain. The insert percentiles above
exclude that wait.

The queue and open replay measurements use synthetic events. They exclude the
eBPF reader, data copy, enrichment, deployed filters, cross-key budgeting,
locks between workers and CEL dispatch. Measure callback latency under
contention, kernel and userspace drops, heap retention and end-to-end
throughput on a busy node when the detectors are wired into the agent.
