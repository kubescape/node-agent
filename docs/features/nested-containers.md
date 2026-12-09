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

1. Checks the ID (`ValidateContainerID`), the PID (> 1), and the parent: monitored, a pod
   container, not the host pseudo-container and not nested itself. Registering the same container
   with the same parent again is a no-op.
2. Copies the parent's shared data (`WatchedContainerData`: workload ID, workload and pod UID,
   workload labels, instance ID, container type and index, label overrides) under the nested ID,
   without the parent's image tag and image ID. There is no API server lookup: no Pod lists the
   nested container. While the parent's shared data is not ready it returns
   `ErrNestedParentNotReady`, and the caller retries.
3. Marks the container nested (`utils.MarkNestedContainer`) and adds it to the IG container
   collection, with the parent's Kubernetes metadata and the nested name as
   `K8s.ContainerName` (the tracers skip a pod container without a container name). The
   collection's enrichers read its namespaces and cgroup from the PID, add its mount namespace to
   the tracers' filters, and watch the PID: the container is removed when its init process exits.

If an enricher drops the container (its process is gone already), the shared data and the
marker are removed again and the call returns an error.

## Receivers

| Receiver | Nested container |
|---|---|
| Container watcher (`containerCallbackAsync`) | No shared-data lookup on add; shared data and marker removed on remove |
| Rule manager | Monitored. Keyed by `nested:<container ID>`, so it never merges with a pod container of the same name, and its removal never stops the pod container's monitor. Rules come from the pod's rule bindings |
| Event handler, process tree, DNS manager | Unchanged |
| Container profile manager, container profile cache | Skipped: no profile learning, no profile |
| SBOM manager, malware manager | Skipped |
| Network stream | Skipped |

`utils.IsNestedContainer` tells a receiver, also one outside node-agent registered with
`RegisterContainerReceiver`, that a container is nested; `utils.NestedContainerParent` gives its
parent. The marker is kept per container object and stays for 10 minutes after the remove event,
so receivers that handle the remove after the container watcher still see it.

## Alerts

An alert of a nested process names the nested container (ID, name, image) and the parent's pod,
namespace and workload. Rules that need an application profile do not fire in a nested container
(it has none); other rules do.

## Limits

- The nested container's image digest is unknown, so the runtime enricher asks the node's runtime
  for the container once, and that lookup fails.
- A nested container that shares the pod's network namespace (host network of the nested runtime)
  is one more container of that network namespace.
- A namespace-filter change that stops monitoring the pod removes the nested container; it is not
  added back when the pod is monitored again.
