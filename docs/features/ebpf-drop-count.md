# eBPF drop count

`ContainerWatcher.EbpfEventsDroppedAsOf() (dropped uint64, asOf time.Time)` returns the node-wide number of eBPF events the agent lost since the process started, and the time up to which that number is complete: every loss that happened before `asOf` is in `dropped`. When no moment can be claimed complete, `asOf` is the zero time (see below). The unit is events (lost samples). It is a read-only getter: all containers or none, never reset, and separate from the OTel metric `node_agent.ebpf.events_dropped.total`. The count is also exported as a metric (see Metrics below).

Counted:

- Kernel loss: samples the kernel ring buffer or perf buffer lost. The inspektor-gadget eBPF operator reports them with `ReportLostData`; the kubescape fork adds them to `datasource.LostDataTotal()`. These events never reach node-agent and are not in the OTel metric.
  - Ring buffer loss is counted when the operator polls the ring buffer's lost sample map: once when the tracer starts, then about once a second, once more when the tracer stops, and a last time when its gadget instance is closed, after all its programs are detached. Between the stop and that last poll, `asOf` stays at or before the stop, since a producer that is still attached can still lose samples. It does not wait for the next ring buffer record. The operator never resets the map; it reports the increase since its previous read, so a loss that lands during a read is counted by the next one.
  - Perf buffer loss comes with the records and is counted when the reader reaches it.
- Each copy rejected by the [optional subscriber handoff](../experiments/ebpf-subscriber-contention.md#bounded-subscriber-handoff) adds one to `DroppedTotal` immediately. The processing loop reports `subscriber_queue_full` when slots or bytes run out and `subscriber_queue_shutdown` for copies discarded on cancellation. A rejected copy never reaches the ordered queue.
- `ordered_queue_full`: events dropped by the ordered event queue on overflow, one per event, counted by `OrderedEventQueue.AddEventDirect` itself (`DroppedTotal`), not when the processing loop drains them (`accountQueueDrops`).
- `worker_channel_full`: events dropped when the worker channel is full and `BlockEvents` is off, one per event.
- `profile_drop`: samples an event reports lost before it: the event's `LostSampleCount()` when it has one, else 1, since `HasDroppedEvents` only says at least one was lost. They are counted at subscriber rejection or when the tracer hands the event to `OrderedEventQueue.AddEventDirect` (`CarriedLostTotal`), before the event waits in the queue or the worker channel. So they are counted even when the event itself is then dropped (overflow or worker channel, which add 1 for the event), or filtered out by `ProcessEvent` (attribution drops, `IgnoreContainer`). The OTel `profile_drop` metric is still recorded by `ProcessEvent`. `asOf` does not cover this path: such a sample is counted only when its event is rejected at the subscriber or reaches `AddEventDirect`, and nothing waits for an event still unread in the buffer or on its way there. Today no event carries a loss, so this path always adds 0: in the pinned fork every `datasource.Data` returns 0 from `LostSampleCount()` (ring buffer loss is read from the lost sample map and perf buffer loss is reported apart from the records, both through `ReportLostData`), and every other event type returns false from `HasDroppedEvents`. `TestDatasourceEventCarriesNoLostSamples` fails if the pinned fork starts setting a count; a source that does must then hold `datasource.LostDataCheckedAt()` at a time its carried losses are complete, as perf buffer tracers do, before the interval rule below can rely on it.

Node-agent counts each queue or channel drop at the point of loss.

Not counted: the `missing_container_id` and `container_not_found` attribution drops themselves. Those events reached user space; only their container could not be identified. Samples they report lost before them are counted, as above.

## asOf

`asOf` is the earlier of the time taken at the start of the call and `datasource.LostDataCheckedAt()`, both read before the counters. `LostDataCheckedAt()` is the earliest last poll time over the ring buffer tracers with a lost sample map, and the current time when no tracer has registered. So `asOf` trails real time by about one poll period (1 s) for ring buffer loss.

`asOf` is the zero time, which covers no moment, when:

- a ring buffer tracer has started but not polled yet. The tracer registers its checker just before its reader starts, and the poller's first action is a poll, so this lasts only an instant; if the tracer cannot open its lost sample map, it never polls and the zero stays;
- a perf buffer tracer is running or has run in this process. Perf buffer loss is only known when the reader reaches the record that carries it, and records left unread when a perf tracer stops are never counted, so the fork never claims a time as complete for it;
- a ring buffer tracer stopped and its last poll (after the detach) failed, and it had never polled successfully. If it had, `asOf` stays at or before its last successful poll for the rest of the process.

## Using it

A consumer that needs "did any drop happen after time T" reads `dropped` at T and compares it with a later read. A rise means events may have been lost anywhere on the node, but not necessarily between the two reads: a loss that happened before T and was counted after it (ring buffer loss is counted at the next poll, perf buffer loss when its reader reaches it) also shows as a rise. So a rise says "uncertain", and does not place the loss in the interval; only an unchanged count with `asOf` past the end of the interval says nothing was lost in it.

To judge an interval from M to an end point E (for example "no loss between the job start M and the alert E"), take the baseline with a read that completes no later than M (a loss between M and a later baseline read would be inside the baseline and could not show as a rise), then wait until a read has `asOf` at or after E, and compare that read with the baseline. A read whose `asOf` is after M but before E does not show that nothing was lost before E. Losses after E stay unknown. The consumer reads again until `asOf` passes E, within a bound it chooses, or treats the interval as uncertain. A zero `asOf` never advances on its own, so the consumer can answer "uncertain" at once:

```go
dropped, asOf := cw.EbpfEventsDroppedAsOf()
for !asOf.IsZero() && asOf.Before(e) && time.Now().Before(deadline) {
	time.Sleep(100 * time.Millisecond)
	dropped, asOf = cw.EbpfEventsDroppedAsOf()
}
if asOf.IsZero() || asOf.Before(e) {
	// uncertain: the count may not include a loss before e
}
```

`ContainerWatcherMock` returns `(0, time.Now())`.

## Metrics

`ContainerWatcher` exports the count as two OTel observable counters, read at each collection (`registerDropCountMetrics`, unregistered by `Stop`):

- `node_agent.ebpf.drop_count.total` (Prometheus `node_agent_ebpf_drop_count_total`): the `dropped` value of `EbpfEventsDroppedAsOf`, every source above. `asOf` is not exported.
- `node_agent.ebpf.lost_samples.total` (Prometheus `node_agent_ebpf_lost_samples_total`): the kernel ring and perf buffer loss alone, `datasource.LostDataTotal()`. `node_agent.ebpf.events_dropped.total` does not include this loss, so before these counters it was visible only in the agent log (`reading event: lost N samples`).

Both are cumulative since the process started and never reset, so the drop rate over a window is their increase (for example `increase(node_agent_ebpf_drop_count_total[24h])`). In one scrape `drop_count` is at least `lost_samples`. Both have no labels: they count the whole node.
