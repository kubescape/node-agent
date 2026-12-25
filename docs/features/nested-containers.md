# Nested containers

node-agent keeps the events of containers that are started inside a monitored
container, for example by a Docker daemon that runs in a pod (Docker-in-Docker).
This is on by default. `nestedContainersEnabled: false` turns it off.

## What it does

- A nested container is not a container of its own for node-agent. Its events
  are events of the container it was started in: they carry that container's
  ID, pod and workload, and their own mount namespace ID.
- Profile learning and rule evaluation get these events as events of the outer
  container, with no other change.
- The procfs scan gives a process of a nested container the ID of the outer
  container (`LookupContainerByNestedMntns` in `pkg/containerwatcher/v2/tracers/procfs.go`).

## How it works

The mechanism is in the inspektor-gadget fork (`pkg/nestedcontainers` there,
and its `docs/features/nested-containers.md`): a tracker follows the mount
namespaces that are created inside a container, and the mount namespace filter
of every gadget accepts them.

node-agent builds its own gadget managers, so `ContainerWatcher.Start` starts
the tracker itself, before the first gadget, and `Stop` stops it. The tracker
attaches syscall tracepoints, which need tracefs, so `Start` first mounts
bpffs, debugfs and tracefs when they are not mounted
(`prepareHostFilesystems`). If the
tracker cannot start, node-agent logs one warning and runs as without the
option. The tracker is process-wide and reference counted: a `Start` that
fails after the tracker started gives its reference back, so a later `Start`
and `Stop` leave none behind.

## Network events

A nested container on a bridge network has no socket in the network namespace
of the outer container, so its packets arrive without a socket record. The
`network`, `ssh` and `trace_dns` gadgets filter with
`gadget_should_discard_packet`, which keeps such a packet only in a network
namespace that is in IG's map `gadget_nested_netns_map`, and never in the host
network namespace. So the DNS events of a nested container follow the same
rule and the same limits as its `network` and `ssh` events. These events have
no process fields: the `network` and `ssh` gadgets clear them, because the
event buffer is reused.

A network namespace is in the map when a process in a container created a
mount namespace there: for a nested container, but also for a sandbox or a
plain `unshare` of the mount namespace, with no nested container. It stays in
the map while a task in any tracked mount namespace, including the outer
container's original one, still runs there, and IG's cleanup (`syncNetns`)
removes it the second time in a row it finds none. So the outer container
alone keeps its network namespace in the map for as long as it runs, also
after its last nested container exits. Within a namespace in the map, the
filter keeps every packet without a socket record, not only those of nested
containers.

A network namespace that is not in the map sends no such packet to
node-agent. On a node where no container ever created a mount namespace the
map stays empty. In a benchmark on such a node the option costs under 1% of
the agent's CPU; when the filter kept these packets in every pod it cost about
10%.

In a network namespace in the map, for an incoming TCP SYN,
`unsolicitedIngress` then reads the listening ports of the container from
`/proc/<pid>/net/tcp` and `tcp6`, and drops the event when the port is closed.
A closed port that keeps getting SYNs causes up to two reads a second for each
container. The read stops after the listening sockets, which the kernel lists
first (`parseListeningPorts` in `pkg/containerwatcher/v2/listeners.go`), so its
cost does not grow with the number of connections of the container. A read still
has a fixed cost when a file has no row after the listeners, for example `tcp6`
in a container with IPv4 connections only: the kernel then searches the
connection table of the whole node.

## Limits

- Sandbox policy enforcement is not covered. The `enforce_*` gadgets do not
  use the container filter, and no test applies a policy to a nested
  container. Do not rely on a policy of the outer container to restrict the
  containers started inside it.
- In a pod where several containers share the network namespace (a sidecar),
  a packet without a socket record cannot be attributed to one container: the
  enrichment by network namespace names only the pod. The event has no
  container ID and is dropped, counted as `missing_container_id` in
  `node_agent.ebpf.events_dropped.total`. So the `network` and `ssh` events of
  a nested container on a bridge network are kept only when the outer
  container is the only container of its pod. A nested container that uses
  the network namespace of the pod has sockets there, and its events are
  attributed as usual.
- A nested container with its own network namespace, inside a container that
  uses the host network, has no network events.
- The network namespace of a pod is added when a nested mount namespace is
  created by a task that is in it, as Docker does. A runtime that joins a
  prepared network namespace first and creates the mount namespace after
  (Podman, containerd with CNI) is only seen by the periodic sync of the
  tracker, up to about a minute later. Until then the packets without a socket
  record of the first nested container of that pod are dropped, its DNS events
  included.
- The gadget images must be built with the headers of the pinned fork commit,
  as `make gadgets` does ([inspektor-gadget-fork.md](inspektor-gadget-fork.md)).
  An image built with other headers ignores the option.
