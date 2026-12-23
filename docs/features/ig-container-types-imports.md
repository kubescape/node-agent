---
type: reality
status: active
owner: kubescape/node-agent
scope: repo
related_code:
  - pkg/importboundary/linkdeps/linkdeps_test.go
  - pkg/importboundary/importboundary_test.go
  - pkg/importboundary/ownerref/typesonly/typesonly_test.go
  - pkg/importboundary/ownerref/withcollection/withcollection_test.go
  - .github/workflows/go-basic-tests.yaml
---

# Importing Inspektor Gadget container types

## Rule

A node-agent package that needs only Inspektor Gadget's container types
(`Container`, `PubSubEvent`, the `EventType*` constants, `ContainerSelector`,
the runtime and Kubernetes metadata types) imports
`github.com/inspektor-gadget/inspektor-gadget/pkg/container-collection/containertypes`,
under the usual `containercollection` alias. It does not import
`pkg/container-collection` itself.

Only code that uses the collection (`ContainerCollection`, its
`ContainerCollectionOption` functions such as `WithPubSub`, the container
watcher in `pkg/containerwatcher`) imports `pkg/container-collection`.

## Why

`pkg/container-collection` imports IG's `k8sutil`, the container runtime
clients and `container-hook`. Through them, any package that imports it links
`k8s.io/client-go/kubernetes`, cli-runtime, kustomize and the AWS ECS SDK. A
package that only reads a `Container` or handles a `PubSubEvent` does not need
any of that. The types live in `containertypes`, and `container-collection`
keeps aliases to them, so both import paths name the same types and values of
one can be passed where the other is expected. The one runtime difference is
the owner reference lookup, below.

The node-agent binary still links the collection through the container
watcher, so this rule does not shrink the agent. It keeps the packages that
other binaries reuse (the profile manager, the object caches, the context
detectors, the DNS and malware managers, the per-container process tree and
`pkg/utils`) free of the Kubernetes clientset.

## Owner reference lookup in programs that reuse these packages

IG's `Container.GetOwnerReference` returns the cached owner reference when
there is one. Otherwise it calls a lookup that queries the Kubernetes API. That
lookup lives in `pkg/container-collection`, which registers it in an `init`
function (Linux only). `containertypes` alone does not register it.

Before this rule, importing any of the packages listed under "Check" below
linked `pkg/container-collection`, so the lookup was always registered. Now a
program that imports these node-agent packages but nothing that links
`pkg/container-collection` gets this error from an uncached
`GetOwnerReference`:

```
owner reference lookup unavailable: pkg/container-collection is not linked in
```

- **Who it affects:** only programs that reuse node-agent's packages without
  the container watcher or another importer of the collection, and that call
  `GetOwnerReference` on a container whose owner reference is not cached.
  node-agent's own code does not call `GetOwnerReference`.
- **node-agent's own binaries:** unchanged. They still link
  `pkg/container-collection` through the container watcher, so the lookup is
  registered.
- **Migration:** a program that needs the lookup blank-imports the collection:

  ```go
  import _ "github.com/inspektor-gadget/inspektor-gadget/pkg/container-collection"
  ```

  That links the collection's dependencies (client-go and the rest listed
  above) again, so only do it when the lookup is needed.

Two tests pin both cases, each in its own test package so that the link set
differs: `pkg/importboundary/ownerref/typesonly` links `pkg/utils` and
`containertypes` only and expects the error above;
`pkg/importboundary/ownerref/withcollection` (linux) adds the blank import and
expects the registered lookup to run (it fails on a kubeconfig path that does
not exist, before any API call).

## Check

`pkg/importboundary/linkdeps` runs `go list -deps` (linux/amd64, cgo off, as
the agent is built) on:

- `pkg/utils`
- `pkg/objectcache`
- `pkg/objectcache/containerprofilecache`
- `pkg/contextdetection`
- `pkg/dnsmanager`
- `pkg/malwaremanager`
- `pkg/processtree/container`
- `pkg/containerprofilemanager/v1`

It fails when the build graph of any of them contains IG
`pkg/container-collection` (the root package; `containertypes` is allowed),
`k8s.io/client-go/kubernetes` or `github.com/aws/aws-sdk-go-v2/service/ecs`,
and prints the shortest import chain to it.

The test in `pkg/importboundary` walks only node-agent's own imports, so it
cannot see a chain through another module. The `linkdeps` test follows the
whole graph.

The test shells out to the `go` tool. The unit-test step in
`go-basic-tests.yaml` runs tests under `sudo`, where the runner's module cache
and `go` are not found, so that step leaves `linkdeps` out and a separate step
runs it without `sudo`, as for the root barrier `forkdrift` test. With `CI`
set the test fails, rather than skips, when it cannot run `go list`.

## Adding a package

When a reused package starts to use IG container types, import
`containertypes` and add the package to the `light` list in
`pkg/importboundary/linkdeps/linkdeps_test.go`. If the test then reports a
chain, the chain names the import to cut.
