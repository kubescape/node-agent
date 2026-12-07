# eBPF drop count

`ContainerWatcher.EbpfEventsDroppedAsOf() (dropped uint64, asOf time.Time)` returns the node-wide number of eBPF events the agent lost since the process started, and the time up to which that number is complete: every loss that happened before `asOf` is in `dropped`. The unit is events (lost samples). It is a read-only getter: all containers or none, never reset, and the OTel metric `node_agent.ebpf.events_dropped.total` is unchanged.

Counted:

- Kernel loss: samples the kernel ring buffer or perf buffer lost. The inspektor-gadget eBPF operator reports them with `ReportLostData`; the kubescape fork adds them to `datasource.LostDataTotal()`. These events never reach node-agent and are not in the OTel metric.
  - Ring buffer loss is counted when the operator polls the ring buffer's lost sample map: once when the tracer starts, then about once a second. It does not wait for the next ring buffer record.
  - Perf buffer loss comes with the records and is counted when the reader reaches it.
- `ordered_queue_full`: events dropped by the ordered event queue on overflow, counted by `OrderedEventQueue.AddEventDirect` itself (`DroppedTotal`), not when the processing loop drains them (`accountQueueDrops`).
- `worker_channel_full`: events dropped when the worker channel is full and `BlockEvents` is off.
- `profile_drop`: lost samples carried on an event (`EventHandlerFactory.ProcessEvent`): the event's `LostSampleCount()` when it has one, else 1, since `HasDroppedEvents` only says at least one was lost.

The last three are counted when the loss happens.

Not counted: the `missing_container_id` and `container_not_found` attribution drops. Those events reached user space; only their container could not be identified.

## asOf

`asOf` is the earlier of the time taken at the start of the call and `datasource.LostDataCheckedAt()`, both read before the counters. `LostDataCheckedAt()` is the earliest last poll time over the running ring buffer tracers with a lost sample map: the zero time while one of them has not polled yet, and the current time when none is running. So `asOf` trails real time by about one poll period (1 s) for ring buffer loss. Perf buffer loss is not covered by `asOf`: it is counted when the reader reaches it.

## Using it

A consumer that needs "did any drop happen after time T" reads `dropped` at T and compares it with a later read. A rise means events may have been lost anywhere on the node.

To judge a moment M (for example "no loss since M"), the later read must have `asOf` after M; a read with `asOf` before M may not include a loss that already happened. The consumer then either reads again until `asOf` passes M, within a bound it chooses, or treats the moment as uncertain:

```go
dropped, asOf := cw.EbpfEventsDroppedAsOf()
for asOf.Before(m) && time.Now().Before(deadline) {
	time.Sleep(100 * time.Millisecond)
	dropped, asOf = cw.EbpfEventsDroppedAsOf()
}
if asOf.Before(m) {
	// uncertain: the count may not include a loss before m yet
}
```

`ContainerWatcherMock` returns `(0, time.Now())`.
