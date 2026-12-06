# eBPF drop count

`ContainerWatcher.EbpfEventsDropped() uint64` returns the node-wide number of eBPF events the agent lost since the process started. It is a read-only getter: all containers or none, never reset, and the OTel metric `node_agent.ebpf.events_dropped.total` is unchanged.

Counted, at the same points and by the same amounts as the metric:

- `ordered_queue_full`: events dropped by the ordered event queue on overflow (`accountQueueDrops`).
- `worker_channel_full`: events dropped when the worker channel is full and `BlockEvents` is off.
- `profile_drop`: events the kernel reported as having dropped events (`EventHandlerFactory.ProcessEvent`).

Not counted: the `missing_container_id` and `container_not_found` attribution drops. Those events reached user space; only their container could not be identified.

A consumer that needs "did any drop happen after time T" reads the value at T and compares it later. A rise means events may have been lost anywhere on the node.
