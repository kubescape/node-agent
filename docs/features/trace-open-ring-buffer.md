---
type: reality
status: active
owner: kubescape/node-agent
scope: repo
related_code:
  - pkg/ebpf/gadgets/trace_open/program.bpf.c
  - pkg/ebpf/gadgets/trace_open/gadget.yaml
  - pkg/ebpf/gadgets/trace_open_ringbuf_test.go
  - pkg/config/config.go
  - pkg/containerwatcher/v2/tracers/open.go
---

# trace_open ring buffer size

The trace_open gadget sends its events to user space through a BPF ring
buffer. Its default size is 256 KiB, the same as most other gadgets. The
`openEventsBufferBytes` config sets a bigger size for hosts with bursts of
short processes, such as CI runners.

## How the size is set

`program.bpf.c` declares the map with `GADGET_TRACER_MAP(events, 256 * 1024)`
and a parameter `events_max_entries` (`GADGET_PARAM`). When the gadget loads,
inspektor-gadget sets the size of every map `<name>` that has a
`<name>_max_entries` variable from that variable. So the parameter and the map
name must stay in step.

`openGadgetParams` in `pkg/containerwatcher/v2/tracers/open.go` passes
`operator.oci.ebpf.events_max_entries` only when `openEventsBufferBytes` is not
0. With 0 (the default), the gadget keeps 256 KiB.

The config accepts 0 or a power of two of at least one page
(`validateOpenEventsBufferBytes`): the kernel rejects other ring buffer sizes,
and the open gadget would then not start.

## Why a bigger size helps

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
alerted. 8 MiB holds about 5,800 open events. A very fast loop of opens can
still fill 8 MiB.

## Cost

The ring buffer is kernel memory, allocated once per node when the gadget
starts. On kernel 5.11 and newer it is charged to the memory cgroup of
node-agent, so it counts against the agent's memory limit. On older kernels it
counts against `RLIMIT_MEMLOCK`, which node-agent removes at start. Fewer
dropped events also mean more events to process in a burst, so the agent's
peak heap can rise for a short time.

On kernels without BPF ring buffers, inspektor-gadget uses a perf event array
instead, and the size works as it did before this parameter.

## Seeing loss

Lost events are counted in `node_agent_ebpf_lost_samples_total` and
`node_agent_ebpf_drop_count_total` (see `ebpf-drop-count.md`), and logged as
`reading event: lost N samples`.

`TestTraceOpenRingBufferParam` fails if the parameter, the map default or the
`gadget.yaml` entry changes.
