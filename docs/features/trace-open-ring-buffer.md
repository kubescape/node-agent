---
type: reality
status: active
owner: kubescape/node-agent
scope: repo
related_code:
  - pkg/ebpf/gadgets/trace_open/program.bpf.c
  - pkg/ebpf/gadgets/trace_open_ringbuf_test.go
---

# trace_open ring buffer size

The trace_open gadget sends its events to user space through an 8 MiB BPF
ring buffer (`GADGET_TRACER_MAP(events, 8 * 1024 * 1024)`). The other gadgets
keep 256 KiB or 1 MiB.

## Why 8 MiB

An open event is about 1.4 KiB: `exepath` and `fpath` are 512 bytes each,
`fname` is 255, plus the user stack and the process fields. 256 KiB holds about
180 events. One Python start alone makes about 44 opens.

When many processes start at once (a CI job step, a container start), the
reader falls behind for a moment and the buffer fills. The kernel then drops
the events that do not fit. A drop is not partial: every open of a process
that started in that moment can be gone, so a rule on file opens sees the
process exec and none of its opens, and does not fire.

On GitHub-hosted runners, 12 jobs lost 11,777 open events with 256 KiB, and
some attacks got no alert. With 8 MiB, 24 jobs lost no event and every attack
alerted. 8 MiB holds about 5,800 open events.

## Cost

The ring buffer is kernel memory, allocated once per node when the gadget
starts: 8 MiB instead of 256 KiB. On kernel 5.11 and newer it is charged to
the memory cgroup of node-agent, so it counts against the agent's memory
limit. A BPF ring buffer size must be a power of
two and a multiple of the page size.

## Seeing loss

Lost events are counted in `node_agent_ebpf_lost_samples_total` and
`node_agent_ebpf_drop_count_total` (see `ebpf-drop-count.md`), and logged as
`reading event: lost N samples`.

`TestTraceOpenRingBufferSize` fails if the buffer is made smaller than 8 MiB
or is not a power of two.
