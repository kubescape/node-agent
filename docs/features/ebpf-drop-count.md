# eBPF drop count

`ContainerWatcher.EbpfEventsDropped() uint64` returns the node-wide number of eBPF events the agent lost since the process started. The unit is events (lost samples). It is a read-only getter: all containers or none, never reset, and the OTel metric `node_agent.ebpf.events_dropped.total` is unchanged.

Counted, each at the moment the loss happens, so a read right after a loss includes it:

- Kernel loss: samples the kernel ring buffer or perf buffer lost. The inspektor-gadget eBPF operator reports them with `ReportLostData`; the kubescape fork adds them to `datasource.LostDataTotal()`. These events never reach node-agent and are not in the OTel metric.
- `ordered_queue_full`: events dropped by the ordered event queue on overflow, counted by `OrderedEventQueue.AddEventDirect` itself (`DroppedTotal`), not when the processing loop drains them (`accountQueueDrops`).
- `worker_channel_full`: events dropped when the worker channel is full and `BlockEvents` is off.
- `profile_drop`: lost samples carried on an event (`EventHandlerFactory.ProcessEvent`): the event's `LostSampleCount()` when it has one, else 1, since `HasDroppedEvents` only says at least one was lost.

Not counted: the `missing_container_id` and `container_not_found` attribution drops. Those events reached user space; only their container could not be identified.

A consumer that needs "did any drop happen after time T" reads the value at T and compares it later. A rise means events may have been lost anywhere on the node.
