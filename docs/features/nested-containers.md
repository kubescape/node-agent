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
`network` and `ssh` gadgets filter with `gadget_should_discard_packet`, which
keeps such a packet only in a network namespace that holds a nested container
(IG's `gadget_nested_netns_map`, which the nested container tracker fills and
IG's local manager passes to the gadget). In any other network namespace,
the host's included, it is dropped, so a node without nested containers gets
no more network events than without the option. These events have no process
fields: the gadgets clear them, because the event buffer is reused.

Within such a network namespace the filter keeps every packet without a socket
record, not only those of the nested containers. The network namespace stays
in the map while the outer container runs. For an incoming TCP SYN,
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
- The gadget images must be built with the headers of the pinned fork commit,
  as `make gadgets` does ([inspektor-gadget-fork.md](inspektor-gadget-fork.md)).
  An image built with other headers ignores the option.
