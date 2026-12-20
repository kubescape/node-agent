# Process tree: thread events are not process events

The process tree is keyed by process id. Two of its inputs are raised by the
kernel per thread, and both carry the process id:

- `sched_process_exit` fires for every thread that ends.
- `sched_process_fork` fires for every new thread. The "child" of such an
  event has the same process id as its parent.

The tree used to read both as process events. For a process that starts and
ends threads while it runs (a .NET or Java runtime with a thread pool, for
example) this went wrong in two steps:

1. A thread ended. The tree recorded a pending exit for the whole process.
2. The process started another thread. The tree saw a fork on a pid with a
   pending exit, took it for a recycled pid (see
   [process-id-reuse-hardening.md](./process-id-reuse-hardening.md)), removed
   the node and moved its children to the grandparent.

The live process came back as a node without a parent. Until the next `/proc`
scan repaired the chain:

- its existing children hung under an ancestor, with the levels in between
  missing;
- the scan of such a child wrote the real parent's name into `Pcomm` while the
  parent id stayed on the ancestor, so the id and the name disagreed;
- a child started in that window had no path to the container's shim, so its
  alerts carried no tree, only the event's own process.

Without the second step the node was still removed, `exitCleanup::cleanupDelay`
after the thread ended.

## What the tree does now

`ProcessTreeManagerImpl.ReportEvent` drops a fork or exit event that
`conversion.IsThreadEvent` reports as a thread event: its thread id is set and
differs from its process id. The exit of the main thread (thread id equal to
process id) is a process exit, as before. An event without a thread id, such as
the exit that the `/proc` scan synthesises, is a process event.

`handleProcfsEvent` applies the scanned `Pcomm` only when the scanned parent id
was kept, the same rule `handleExecEvent` follows. A refused parent no longer
leaves its name on the node.

## Limits

- A process whose main thread ends while other threads keep running (`main`
  calling `pthread_exit`) is still read as exited. The kernel keeps such a
  process alive without its main thread, and the event does not say whether
  other threads remain.
- The events are still sent from the kernel and dropped in the agent. Dropping
  them in the eBPF programs would save the transfer, at the cost of rebuilding
  the gadgets.

## Tests

- `TestManager_ThreadExitAndStartKeepTheProcessNode` and
  `TestManager_MainThreadExitStillRemovesTheProcess` in `pkg/processtree`.
- `TestIsThreadEvent` in `pkg/processtree/conversion`.
- `TestProcfsKeepsParentNameWhenParentIsRefused` in
  `pkg/processtree/creator`.
