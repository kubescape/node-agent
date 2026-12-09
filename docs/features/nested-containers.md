# Nested containers

A container runtime can run inside a pod container: for example a Docker daemon in a "Docker in
Docker" sidecar starts its own containers. The node's container hook watches the node's runtime
only, so these nested containers never enter the container collection. Every mount-namespace
filtered tracer (exec, open, fork, exit, capabilities, ...) gets its filter from the collection,
so the events of a nested container are dropped in the kernel and exec-based rules never fire
inside it.

`ContainerWatcher.RegisterNestedContainer` adds such a container. A caller that detects nested
container starts (node-agent itself has no detector) gives the nested container's ID, name,
image, the host PID of its init process, and the ID of the pod container it runs in.

## What registration does

`RegisterNestedContainer` (`pkg/containerwatcher/v2/nested_container.go`):

Registrations are serialized (one mutex).

1. Checks the ID (`ValidateContainerID`), the PID (> 1), and the parent: monitored, a pod
   container, not the host pseudo-container and not nested itself. The same container (same ID,
   parent and PID) again is a no-op, except that it restores the shared data if a previous
   instance's remove callback deleted it.
2. A restart (`docker restart`, a restart policy) keeps the ID. While the previous instance is in
   the collection, the call returns `ErrNestedPreviousInstance` and the caller retries: the
   collection's termination watch is keyed by ID and holds the old PID until it sees it exit
   (it polls `/proc` once a second), so a new instance added before that would be removed with
   the old one. The same holds for a previous instance that left the collection while its process
   ran (a namespace-filter or rule-binding change): the call returns `ErrNestedPreviousInstance`
   while that process runs and for 2 seconds after it is seen gone
   (`utils.NestedPreviousInstanceWatched`).
3. While the parent's shared data is not ready it returns `ErrNestedParentNotReady`, and the
   caller retries.
4. Marks the container nested (`utils.MarkNestedContainer`) and adds it to the IG container
   collection, with the parent's Kubernetes metadata and the nested name as
   `K8s.ContainerName` (the tracers skip a pod container without a container name). The
   collection's enrichers read its namespaces and cgroup from the PID, add its mount namespace to
   the tracers' filters, and watch the PID: the container is removed when its init process exits.
   If an enricher drops the container (its process is gone already), the marker is released and
   the call returns an error.
5. Sets the nested container's shared data, copied from the parent's (`WatchedContainerData`:
   workload ID, workload and pod UID, workload labels, instance ID, container type and index,
   label overrides), without the parent's image tag and image ID. There is no API server lookup:
   no Pod lists the nested container. It is set after the add, and only while the container is
   the collection's instance of the ID. The write and the remove callback's check and delete are
   serialized (`nestedDataMu`): on remove, the container watcher keeps the shared data when a newer
   instance of the ID is in the collection, so the remove callbacks of a previous instance, which
   may still run, cannot delete the new instance's data.

## Receivers

| Receiver | Nested container |
|---|---|
| Container watcher (`containerCallbackAsync`) | No shared-data lookup on add; shared data and marker removed on remove |
| Rule manager | Monitored. Keyed by `nested:<container ID>:<PID>`, so it never merges with a pod container of the same name or with another instance of the same ID, and its removal never stops another monitor. On remove, the PIDs it keeps per container ID are dropped only when they are the removed instance's (the add and the remove update them under one lock). Rules come from the pod's rule bindings |
| Event handler, process tree, DNS manager | Unchanged |
| Container profile manager, container profile cache | Skipped: no profile learning, no profile |
| SBOM manager, malware manager | Skipped |
| Network stream | Skipped: no entity; its network events are dropped without the missing-entity error. Its record of the nested container goes on its remove, or at the next flush once the container watcher handled the remove (callbacks may run out of order) |

`utils.IsNestedContainer` tells a receiver, also one outside node-agent registered with
`RegisterContainerReceiver`, that a container is nested; `utils.NestedContainerParent` gives its
parent. The marker is kept per container object (two instances of a restarted container are both
known) and stays for 10 minutes after the remove event, so receivers that handle the remove after
the container watcher still see it.

## Alerts

An alert of a nested process names the nested container (ID, name, image) and the parent's pod,
namespace and workload. The shared data's instance ID, container type and index are the parent
container's: what uses them (profiles, the pod spec of a container) describes the parent. Rules
that need an application profile do not fire in a nested container (it has none); other rules do.

## Limits

- The nested container's image digest is unknown, so the runtime enricher asks the node's runtime
  for the container once, and that lookup fails.
- A nested container that shares the pod's network namespace (host network of the nested runtime)
  is one more container of that network namespace.
- A namespace-filter change, or a rule-binding change, that stops monitoring the pod removes the
  nested container; it is not added back when the pod is monitored again (a later start of the
  same container is registered again, see step 2).
