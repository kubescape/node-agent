# Sandbox policy http section: gateway redirect

The `http` section of a `SandboxPolicy` is enforced by a gateway that runs on
each node. node-agent's part is to send a bound pod's TCP connections to
destinations outside the cluster into that gateway and to record, in the
kernel, which pod owns each connection. The code is in
`pkg/sandboxpolicy/httpgateway`.

The redirect is off by default. `sandboxPolicyGatewayEnabled` turns it on; the
keys are in `docs/CONFIGURATION.md`. The plan this was built from is
`docs/plans/2026-11-24-sandbox-http-gateway-redirect.md`.

## What the programs do

The package loads its eBPF programs with `cilium/ebpf` and attaches them once,
at the kubelet's pods cgroup (`kubepods.slice`, `/kubepods` with the cgroupfs
driver, or `kubelet.slice/kubelet-kubepods.slice` in kind). The gateway pod's
programs are the exception, see below. They are not Inspektor Gadget gadgets,
because the gadget runtime attaches no cgroup socket-address, sockops or
iterator programs.

The attach point matters. Programs on a child cgroup run before those on its
ancestors. Cilium's socket load balancer (and GKE Dataplane V2) attaches at
the cgroup root, so at the pods cgroup the redirect runs first and sees the
ClusterIP the pod asked for, not the backend that the load balancer picks.
node-agent learns the pods cgroup from the cgroup path of a running pod
container. A connection from a process outside the pods cgroup (a node shell,
a systemd service) is never seen.

A task is covered when its own cgroup has an entry in the `bindings` map, or
else when a cgroup above it has one (the nearest one wins). For a covered
task, `cgroup/connect4` and `cgroup/connect6` rewrite every TCP connection, on
any port, to the gateway listener. These are checked first, in this order, and
each leaves the call alone:

1. a loopback destination (`127.0.0.0/8`, `::1`), an unspecified one
   (`0.0.0.0/8`, `::`, which the kernel connects to loopback) or a link-local
   one (`169.254.0.0/16`, `fe80::/10`);
2. a task whose own cgroup is in `skip` (a mesh proxy container, see "Mesh
   proxies");
3. a task that is not covered;
4. a connection straight to the gateway listener: it is recorded, with no
   rewrite;
5. a binding whose gate is failing open;
6. a destination in `exempt`, the in-cluster addresses;
7. a destination in the binding's `bypass` entries: the entry on the port,
   then the one on every port, while its expiry is 0 or in the future (see
   `docs/features/sandbox-gateway-bypass.md`).

Then:

- UDP to port 443 is refused with EPERM, so QUIC falls back to TCP. Other UDP
  passes. The refusal applies to connected UDP (`connect4`, `connect6`) and to
  unconnected UDP (`sendmsg4`, `sendmsg6`). They are counted apart:
  `getaddrinfo` connects a UDP socket to each address it resolved, on the
  requested port, to sort them, so each lookup for port 443 is counted as a
  connect refusal, while QUIC itself shows up as a sendmsg refusal.
- An IPv4 destination, or an IPv4-mapped one on a dual-stack socket, goes to
  the IPv4 gateway listener.
- A real IPv6 destination goes to the IPv6 gateway listener when one is
  configured (`sandboxPolicyGatewayIPv6`), and is refused with EPERM
  otherwise, so the client falls back to IPv4.
- Once the connection is established, a sockops program writes its entry to
  `conns`, keyed by the socket's own address and port (real IPv6 or
  IPv4-mapped). The entry holds the bound cgroup, the pid, the binding id and
  the original destination. It is deleted when the socket closes.

With no gateway configured nothing is redirected. A binding that is failing
open lifts the UDP and IPv6 refusals too.

A BPF LSM `socket_connect` program, such as the one the `network` section
uses, runs before the rewrite. It sees the destination the pod asked for, and
when it denies, the redirect never runs.

## In-cluster exemption

In-cluster destinations go direct, so Kubernetes NetworkPolicy and service
meshes keep applying to them, and `http` rules do not cover in-cluster HTTP.
The `exempt` map holds:

- **Pod addresses.** Each pod's own IPs as /32 and /128 entries, from a watch
  on every pod in the cluster. Host-network pods are left out (their addresses
  are node addresses), and so are finished pods, whose addresses get reused.
  On a VPC-routed CNI (EKS VPC CNI, Azure CNI), where pods take addresses from
  the VPC's subnets, other hosts in those subnets (a database, a VPC endpoint)
  stay redirected. The watch keeps only the fields it reads.
- **Node addresses.** Every node's internal and external addresses, from a
  watch on `Node` objects.
- **Service ranges.** From `ServiceCIDR` objects (Kubernetes 1.33 and later),
  else from `kubeadm-config`, plus `sandboxPolicyGatewayRedirectExemptCIDRs`
  and the `kubernetes.default` ClusterIPs. On a cluster where neither source
  answers, set the service range in `sandboxPolicyGatewayRedirectExemptCIDRs`;
  until then only the API server's ClusterIP is exempt, and the missing range
  is reported.

The watches update the map on each event, one entry at a time. An address
that two objects give (a pod's address while the pod that had it is still
being deleted) stays until both drop it. A new pod that is not in the map yet
is redirected for a moment, so the race errs toward inspection, never toward
bypass. The service ranges are read at most every 30 seconds, and a failed
read is retried after 5 seconds. The manager starts only after both watches
have listed, and fills the map before the programs are attached. It adopts
the pinned map without first emptying it: until the service ranges and the
API server's ClusterIP have been read once, nothing in the map is removed, so
a restart while the API server is away keeps the service ranges exempt. A
write that fails is retried by rewriting the whole map, at most every 30
seconds.

Link-local destinations (`169.254.0.0/16`, `fe80::/10`) are left alone too,
checked in the programs themselves like loopback. NodeLocal DNSCache
(`169.254.20.10`) and the cloud metadata service (`169.254.169.254`) are
reached directly, never through the gateway, which could not reach them
anyway. The kernel `network` rules (`noMetadataService`) stay the control for
the metadata service.

What stays redirected: private addresses outside these sets (VPC endpoints,
peered networks, databases in the VPC), and an API server endpoint outside the
cluster's ranges, which needs `kubernetes-api` in the bypass annotation.

## Mesh proxies

A mesh sidecar must not be redirected: its mTLS to destinations outside the
cluster would break, and its own connections must not be attributed to the
app. node-agent writes a `skip` entry for the cgroup of every running
`istio-proxy` and `linkerd-proxy` container, native sidecar init containers
included, from its container start events, and removes it when the container
stops. The name alone is not enough: the pod must also carry the mark its
mesh's injector sets, the annotation `sidecar.istio.io/status` for
`istio-proxy`, and the annotation `linkerd.io/proxy-version` or the label
`linkerd.io/control-plane-ns` for `linkerd-proxy`. A container with one of the
names in a pod without its mesh's mark is redirected like any other. The marks
are read from the cluster-wide pod watch, which keeps those keys. Each
reconcile also rewrites the map from the running containers. The connect
programs look at the task's own cgroup in `skip` before they look for a
binding, so the pod cgroup stays bound and a container that starts later is
still covered.

The app's own connection must not be captured by the sidecar either. The
mesh's iptables rules would send the redirected connection (now to the
gateway port) into the sidecar, which then dials the gateway from its own
socket, with no `conns` entry, and the connection fails. So the gateway's
admission webhook adds the gateway ports to the mesh's outbound exclusions
(`traffic.sidecar.istio.io/excludeOutboundPorts`,
`config.linkerd.io/skip-outbound-ports`) when it prepares a pod, and
node-agent binds only pods the webhook prepared (see "Which pods are bound").
A meshed pod that is bound therefore always has the exclusion.

The skip by name and mark is a trust boundary of the same kind as the bypass
annotation. Whoever can write a pod's spec could give an app container a
proxy's name and the mark, but could just as well drop the sandbox label and
take the pod out of the sandbox. The kernel `network` rules still apply to a
skipped container.

The entry is keyed by the container's cgroup, which changes on every restart.
Between a sidecar's start and the event, its connections to destinations
outside the cluster go to the gateway and can fail; a synchronous NRI hook
would close that window and is not built. The skip is not narrowed by the
proxy's UID: an app container in the same pod that runs as that UID would
bypass the gateway.

## Which pods are bound

`Decide` applies the rule to one pod. A pod is bound when all of these hold:

- a policy with an `http` section selects it, and that policy's `spec.mode` is
  not `off`;
- the pod has the annotation `sandbox.kubescape.io/gateway-prepared`, which the
  gateway's admission webhook sets when it injects the trust bundle;
- the annotation holds the fingerprint of the root CA that signed this node's
  intermediate: the `rootFingerprint` the gateway's health listener returns on
  `/healthz/certs`. Until the gateway has answered, no pod is newly bound.

The binding's posture is `deny` when any covering policy has
`onUnavailable: deny`, and `allow` otherwise.

During a root rotation the operator publishes the state in the ConfigMap
`sandbox-gateway-trust` (key `rotation.json`). Inside the rotation window a pod
that trusts the current root stays bound. Once the window has ended, or at once
under an emergency rotation, a pod whose annotation lacks the next root is
unbound: its connections go direct until it restarts and is prepared again.
Such a pod, and a pod with no annotation or with another root, is reported as
needing a restart.

`Reconciler.Apply` takes the pods that policies select and makes the `bindings`
map match. Each bound pod gets one binding id, written for its pod cgroup and
for every container cgroup. The id stays the same while the pod lives, and a
new id is never one that a connection, a bypass entry or a binding left by an
earlier process still carries.

A pod is reported bound only once all its binding entries are written. When a write fails, the pod keeps its binding id and is retried on
the next reconcile, and it counts as newly bound until every write succeeds,
so its socket kill runs then. The lookup socket answers for each cgroup the
kernel already redirects. A pod also counts as newly bound when one of its
container cgroups gets its first entry and the pod cgroup above it is not
bound: that container's connections were direct until then.

The reconciler never changes the gate value of an entry it rewrites; that
value belongs to the health gate. A `deny` binding's gate is always
redirecting.

## Health gate

The redirect must not make a pod's connections depend on a gateway that is down,
unless the policy asks for that. `HealthGate` probes the gateway's health
listener and turns the answer into the gate value of each binding.

It probes three paths, each answered by a different process:
`/healthz/envoy`, `/healthz/processor` and `/healthz/certs`. The last one
returns `canDecrypt`, `decryptValidUntil` and `rootFingerprint`. The defaults
are a round every 500 ms with a 400 ms timeout.

The gate opens on the first round in which Envoy or the processor does not
answer, `canDecrypt` is false, or the last known `decryptValidUntil` is less
than five minutes away. A certificate probe that does not answer opens nothing
by itself: the last answer stands, and the node controller is reported as
degraded. Before the first answer there is no certificate signal.

What open means depends on the pod's posture. Bindings with posture `allow`
get gate value 1: their new connections keep their own route, and the UDP and
IPv6 refusals lift. Bindings with posture `deny` keep gate value 0: their
connections still go to the gateway and fail there.

The gate closes in steps, once every signal has been healthy for 10 seconds:

1. The bindings that failed open get gate value 2. New connections go to the
   gateway again.
2. The socket kill runs for each pod that failed open, so the direct
   connections it opened during the window are reset.
3. The bindings get gate value 0, and only then does `Status` report the node
   as redirecting.

The gate and the reconciler both rewrite rows of the `bindings` map, so every
read-modify-write of a row, theirs, runs under one shared lock and reads the
row as it is under it: the gate never writes a row the reconciler just turned
`deny`. The gate also changes the value a new binding gets only under that
lock, so once it publishes "redirecting", every row written later carries it.
And the window ends only when every allow row still open was present when its
pod's kill ran; a row written after that (a container that started during
recovery) sends the gate back for another kill.

A pod with no running container has no network namespace to kill in. Recovery
waits one healthy period (longer than the reconcile interval, so a container
that started meanwhile is seen) before it counts such a pod as done.

A failure during these steps opens the window again. Each step is retried
until it is done: the map writes of the current state are swept again on
every round, no kill runs while a binding still fails open, and a kill that
fails keeps the node at step 2 for the next healthy round. Step 2 covers every
binding that failed open, also one whose pod turned `deny` during the window.
A gateway that flaps for less than 10 seconds at a time resets nothing.

A pod bound while the window is open follows its posture at once, and is
killed with the others at recovery. A pod bound during recovery gets gate
value 2 and is killed before the window ends. A pod bound at any other time
is killed right after the bind (`Bound`), and a kill that fails is tried again
on every reconcile until it succeeds.

After a restart the gate reads the gate values the last process left. A window
that was open or half closed is still open, and its recovery still runs the
kill. While node-agent is down nothing moves the gate.

The kill cannot run on a kernel before 6.5, for a pod on the host network (the
iterator walks a whole network namespace, which that pod shares with every
other host-network workload), or for a pod whose network namespace is not
known. Each such case is counted per pod (`PreAttachBypass` in `Status`): the
pod may still hold direct connections that the redirect would now send to the
gateway.

## Workload lookup socket

A `conns` entry names a cgroup, not a workload. The gateway's processor asks
node-agent who that cgroup is, over HTTP on a unix socket
(`/run/kubescape-sandbox/lookup.sock` by default, a hostPath shared with the
gateway pod):

```
GET /v1/workload?cgroup=<id>
200 {"namespace","pod","container","controller":{"kind","name"},
     "bindingId","policies":[{"uid","generation"}]}
404 when the cgroup is not bound
400 when the query is not a cgroup id
```

`container` is empty when the cgroup is the pod's own. `policies` are the
objects that cover the pod, sorted by UID; the answer does not carry their
rules. The answers come from the reconciler's last `Apply`, so a pod that a
policy selects but that is not bound answers 404.

`ServeLookup` creates the socket with mode 0660 and removes it on shutdown. A
socket file left by an earlier process is replaced; any other file at that
path is an error and is left alone. The manager creates the socket before it
binds any pod, and does not start without it. While node-agent is down the socket does
not answer, and the processor serves from its cache.

## How node-agent runs it

When the redirect is enabled, the sandbox policy service starts a `Manager`
after its first policy listing. A start that fails (the API server is away,
the lookup socket path is taken) is retried with backoff, from one second up
to one minute, until it succeeds or node-agent stops. The manager loads the programs, then runs
three loops: the health gate, a reconcile every five seconds and on every pod,
container or policy change, and the lookup socket.

Each reconcile lists the node's pods, keeps the ones that a policy with an
`http` section selects (a policy selects a pod when it selects one of its
declared containers), and adds each pod's prepared annotation, its pod cgroup
and the cgroups of its running containers. A failed listing changes nothing:
the bindings stay as they are.

The gateway listener is the node's first internal IPv4 address with
`sandboxPolicyGatewayListenPort`; the health listener is the same address with
`sandboxPolicyGatewayHealthPort`. With `sandboxPolicyGatewayIPv6`, the IPv6
listener is the node's first internal IPv6 address that is not link-local, on
the same port; the gateway must listen there too.

The programs attach at the pods cgroup, which node-agent learns from a running
pod container; until it knows it, the start is retried. Links that an earlier
version pinned at another cgroup (the cgroup root) are replaced: the new link
is attached first, then the old one is detached, so there is no moment with
neither. A connection made in the microseconds both run can lose its
original destination and be reset by the gateway. A pinned map whose definition changed (the `exempt`,
`cfg` and `stats` maps of an earlier version) is replaced by an empty one, and
the `ai_dsts` pin of an earlier version is removed.

### Node status

For a policy with an `http` section, the policy's `SandboxPolicyNodeStatus`
carries an `http` block on a node that runs the redirect:

| Field | Meaning |
|---|---|
| `boundPods` | Pods the policy covers that are bound |
| `needRestart` | `<namespace>/<pod>` of covered pods that cannot be bound until they restart: no prepared annotation, another root, or no next root after a rotation window. At most 64 names; `truncated` is set when names were left out |
| `preAttachBypass` | Bound pods that may still hold direct connections the redirect would now send to the gateway, because the socket kill could not run for them |
| `gate` | `not_bound` with no bound pod. `failing_open` while a fail-open window is open, until its direct connections are closed, when a bound pod has posture `allow`. `failing_closed` while the gateway cannot serve and the bound pods have posture `deny`. Otherwise `redirecting` |
| `nodeControllerDegraded` | The gateway's certificate probe is not answering |

On a node that does not run the redirect no `http` block is written.

### Restart, upgrade, uninstall

The pins keep the redirect running while node-agent is down, with the bindings
and gate values as they were. On start the manager adopts them:

- a pod whose cgroup is already bound keeps its binding id, and the socket
  kill does not run for it again;
- the first health probe goes out at once;
- until the gateway has answered with its root fingerprint, no pod is newly
  bound and no bound pod is unbound.

The pins live under the same directory as the pinned sets of the kernel
sections, so an uninstall, or turning `sandboxPolicyEnabled` off, removes them
with the rest. Turning only `sandboxPolicyGatewayEnabled` off removes the
redirect's own pins at the next start.

## Configuration and permissions

The keys are in `docs/CONFIGURATION.md`. Two of them add ranges, and they do
different things:

- `sandboxPolicyGatewayRedirectExemptCIDRs`: extra destinations the redirect
  leaves alone. Empty by default. Use it for a service range that cannot be
  detected, never for a VPC range.
- `sandboxPolicyGatewayProxyDeniedCIDRs`: extra ranges the gateway's own pods
  may not reach (see "The gateway pod's own cgroup").

### Deprecated key

`sandboxPolicyGatewayExemptCIDRs` used to feed both the redirect exemption and
the gateway pods' deny list. When it is the only one set, it is read as
`sandboxPolicyGatewayProxyDeniedCIDRs`, and node-agent logs a deprecation
warning at start; it no longer exempts anything from the redirect. When
`sandboxPolicyGatewayProxyDeniedCIDRs` is also set, the old key is ignored.
The change of meaning is deliberate: the gateway has not been released, so no
installation relies on the old key exempting destinations from the redirect.

### Permissions the chart must grant

node-agent's ClusterRole needs, for the redirect:

| Resource | Verbs | Scope | Why |
|---|---|---|---|
| `pods` | `get`, `list`, `watch` | all namespaces | the pod watch that feeds the exemption, the node's pods to bind, the gateway's own pods |
| `nodes` | `get`, `list`, `watch` | cluster | node addresses for the exemption and the deny list |
| `namespaces` | `list` | cluster | namespace labels for policy selection |
| `networking.k8s.io/servicecidrs` | `list` | cluster | the service ranges (not granted yet) |
| `configmaps` | `get` | `kube-system/kubeadm-config`, the trust namespace's `sandbox-gateway-trust` | service range fallback, root rotation state |
| `services` | `get` on `default/kubernetes`, `list` in `kube-system` | | the API server's ClusterIP, the cluster DNS service for bypass names |
| `discovery.k8s.io/endpointslices` | `list` | `default`, `kube-system` | the `kubernetes-api` bypass keyword and the DNS endpoints |

## The gateway pod's own cgroup

Two more programs from the same object attach to the cgroup of each of the
gateway's own pods, never at the root. The gateway runs on the host network,
where a NetworkPolicy does not apply, and a limit the gateway loaded itself
could be removed by it. Other host processes are not affected.

**Original destination.** The gateway forwards a passthrough connection with
Envoy's `original_dst` listener filter, which calls
`getsockopt(SO_ORIGINAL_DST)` on the accepted socket. The redirect rewrote the
destination before netfilter saw it, so the kernel has no answer. A
`cgroup/getsockopt` program answers instead: on a socket whose local port is
the gateway port, it looks up the socket's peer address and port in `conns`
(the peer of the accepted socket is the pod socket, which is the `conns` key;
a dual-stack listener sees an IPv4 peer in its mapped form) and returns the
original destination. It answers only a socket accepted on the gateway's own
address (`gateway_ip4`, the IPv6 gateway address, or the mapped IPv4 one on a
dual-stack listener), as defence in depth. At `SOL_IP` it answers a `sockaddr_in` for an IPv4
destination; at `SOL_IPV6` (`IP6T_SO_ORIGINAL_DST`) a `sockaddr_in6`, with an
IPv4 destination in its mapped form. With no entry, an entry whose
destination is the gateway listener itself, an IPv6 destination asked at
`SOL_IP`, or any other `SO_ORIGINAL_DST` call, it fails the call with EPERM,
also when netfilter would have had an answer. Envoy then has no destination and resets the connection.
The SNI is never used.

**Outbound limit.** `cgroup/connect4`, `connect6`, `sendmsg4` and `sendmsg6`
programs refuse (EPERM) a destination in `proxy_deny` unless `proxy_allow` has
it. The deny set is loopback, `0.0.0.0/8`, `169.254.0.0/16` (cloud metadata),
`::1`, `::`, `fe80::/10`, the clouds' metadata and host services
(`fd00:ec2::/32` on AWS, `fd20:ce::254` on GCP over IPv6, `100.100.100.200` on
Alibaba Cloud, `168.63.129.16` on Azure, `192.0.0.192` on Oracle Cloud; the
others use `169.254.169.254`), the
cluster's pod and service ranges, every node's addresses and
`sandboxPolicyGatewayProxyDeniedCIDRs`. In-cluster destinations are exempt from the
redirect, so the gateway never needs to reach them. The allow set is
`sandboxPolicyGatewayProxyAllowedDestinations` plus the API server address
node-agent itself uses (`KUBERNETES_SERVICE_HOST`, `KUBERNETES_SERVICE_PORT`).
An allow entry is one address and port, or a range on every port. A range that
overlaps the fixed deny ranges is refused, compared as the kernel sees
addresses (`::ffff:169.254.0.0/112` overlaps `169.254.0.0/16`), and the
metadata addresses (`169.254.169.254`, `fd00:ec2::/32`, `fd20:ce::254`,
`100.100.100.200`, `192.0.0.192`) cannot be allowed at all. A zoned address
(`fe80::1%eth0`, `[fe80::1%eth0]:443`) is refused in every form, since the
limit matches addresses, not interfaces. One address and
port elsewhere in them (NodeLocal DNSCache on `169.254.20.10:53`) can. The
destination checked is the one the process asked for, before kube-proxy
translates a ClusterIP, so an exception for a service names its ClusterIP.

The chart has to allow the DNS server the gateway resolves with (its
ClusterIP and port 53, or the node's resolver) and the OTLP endpoint it
exports to (address and port). Without them the gateway cannot resolve or
export, and nothing leaks.

The cluster ranges come from the reader the `network` section uses. On a
VPC-routed CNI (EKS VPC CNI) nodes have no pod range, and the service range
needs `list` on `networking.k8s.io/servicecidrs`, which the chart's node-agent
ClusterRole does not grant yet. Where detection fails, the operator sets
`sandboxPolicyGatewayProxyDeniedCIDRs`, which only adds to the gateway pod
deny set. It does not exempt anything from the redirect. It stands in for a
range detection misses only when it covers the addresses known to be in that
range: every pod address the cluster-wide pod watch knows (at least one) for
the pod range, and the API server's ClusterIP for the service range. A
range that is still unknown and not covered is reported: a warning in the log, the gauge
`node_agent.sandbox_gateway.cluster_range_missing` (`part` = `pods` or
`services`), and the gate counts the gateway as down, so no connection is
redirected into a gateway whose limit has that hole. Each `proxy_deny` entry
records which range it came from; while detection of a range has not read a
good value in this process (it fails, or returns something that does not
parse), that range's entries from an earlier run stay, override or not, so a
restart cannot shrink the set. When a deny write fails (the map holds 65,536
entries), the stale entries of fixed, node and configured ranges (those the
new set no longer has) are removed and the failed writes are tried again, so
a full map recovers to a set that fits. If a write still fails, no other deny
entry is removed in that pass and the gate counts the gateway as down until a
later write succeeds; stale allow entries are still removed. After every
start the limit counts as not written until this process has written it once,
since a pinned map may hold a partial write.

On EKS with the VPC CNI, set `sandboxPolicyGatewayProxyDeniedCIDRs` to the VPC
range (for example `10.0.0.0/16`), which holds the pods and nodes, plus the
service range if it lies outside the VPC. Do not put the VPC range in
`sandboxPolicyGatewayRedirectExemptCIDRs`: the pod and node watches already
exempt the cluster's own addresses, and other hosts in the VPC (databases,
VPC endpoints) stay redirected. A private endpoint inside it that
the gateway must reach (a PrivateLink or Azure private endpoint for an AI
provider) goes into `sandboxPolicyGatewayProxyAllowedDestinations` as one
address and port, for example `10.0.9.9:443`. The ranges are read at most every 30
seconds; the Nodes and the gateway pods come from informer caches. The Node
cache keeps only each node's name, addresses and pod ranges.

The gateway's pods are the pods on the node in
`sandboxPolicyGatewayProxyNamespace` that match
`sandboxPolicyGatewayProxyPodSelector`. The selector needs a `key=value` or
`key in (...)` term, and only a matching pod on the host network run by a
DaemonSet gets the programs. Another matching pod gets no limit, makes the
gate count the gateway as down, and stays subject to the redirect like any
workload. Each reconcile
writes the two sets and then attaches to the pods' cgroups; a gateway pod
whose cgroup is not known yet, or a failed listing, leaves everything as it
is. A gateway pod is never bound by the redirect. The links are pinned
(`link_proxy_<cgroup id>_<program>`), so the limit stays while node-agent is
down, and a gateway pod that is gone is released at the next reconcile. A pod
left with part of the programs (a failed attempt, or an adopted partial set)
gets a full new set attached before the old links go, so it is never without
a limit; when that attach fails, the old links stay. A terminating gateway pod
(with a deletion timestamp) stays limited while its cgroup exists; once the
cgroup is gone it is skipped, so it does not hold back the release of other
stale links.

**Capabilities.** The limit sits on the cgroup socket hooks. Raw and packet
sockets skip them, and with `CAP_BPF` or `CAP_SYS_ADMIN` a process can detach
the links. Every container of the gateway pod (init and ephemeral ones too)
must therefore drop ALL capabilities and add none of these back. node-agent
still attaches the limit to a pod that does not, but the gate counts the
gateway as down while any container could hold one of them: a privileged
container holds all; `NET_RAW` is in the runtime's default set, so it is held
unless dropped (by name or `ALL`); `BPF` and `SYS_ADMIN` are not, so they are
held only when added (by name or `ALL`).

The health gate counts the gateway as down while the last reconcile found a
gateway pod on the node, including one that is still starting, with no limit
attached, found no gateway pod with one, or found the spec not ready. Each
probe uses that result and only checks that the links are still attached; it
lists nothing. A probe that finds the gateway unlimited asks for a reconcile,
at most once per reconcile interval, and a new gateway pod is seen at the next
reconcile (one runs on every pod change).

The programs need Linux 5.7 (`cgroup/getsockopt` and cgroup links) and
`openat2`; the gateway as a whole needs 6.5. On an older kernel the redirect
does not load, the manager retries, and nothing is redirected. A pin left by
an earlier version for a program this one lacks is removed at start.

## Socket kill

A connection that a pod opened before it was bound is not redirected, and can
carry requests for hours. `KillDirect` closes such connections with a
`bpf_sock_destroy` socket iterator: every outbound TCP connection that the
redirect would now send to the gateway or refuse. Left alone, by the same
rules as the connect programs: loopback and link-local destinations, the
gateway listener (where redirected connections go), `exempt` destinations,
live `bypass` entries of the binding, and sockets whose cgroup is in `skip`.
The destination is read in full, so a real IPv6 connection made while the gate
failed open matches as well as an IPv4 or IPv4-mapped one. Sockets that are
not live connections (TIME_WAIT and the like) are skipped.

The iterator runs twice over the namespace: the first pass notes the
listening ports, and the second leaves alone every socket whose local port is
one of them. Those are inbound connections the pod accepted, not ones it
made. The application reconnects and the new connection is redirected.

The iterator walks the network namespace of the thread that runs it. It needs
Linux 6.5. On an older kernel `KillDirect` returns `ErrKillUnsupported` and the
redirect itself still works.

## Pinned maps

Maps and links are pinned under one bpffs directory
(`kubescape-sandbox/http` on the host bpffs), so the redirect keeps running
while node-agent is down: connections still go to the gateway and `conns`
keeps filling. On the next start the loader reopens the maps with their
content and swaps its programs into the links that are already attached.
`Remove` detaches everything and deletes the pins.

Other components read four of the maps here, and the `bypass` map below. Their layout is a contract; the
constants and codecs are in `layout.go`, and `layout_test.go` fails when the
compiled object and the constants disagree.

| Map | Key | Value |
|---|---|---|
| `bindings` | cgroup id, u64 (8 bytes) | binding id u32, posture u8 (0 allow, 1 deny), gate u8 (0 redirecting, 1 failing open, 2 recovering), padded to 8 bytes |
| `conns` | the pod socket's address 16 bytes, port u16 (18 bytes) | cgroup id u64, pid u32, binding id u32, original destination address 16 bytes and port u16, padded to 40 bytes |
| `exempt` | LPM trie: prefix length u32, address 16 bytes (20 bytes); 262,144 entries | u8 |
| `skip` | cgroup id, u64 (8 bytes) | u8 |

Integers are in host byte order, ports included. Addresses are in network
order, IPv4 in its IPv6-mapped form (`::ffff:a.b.c.d`); an IPv4 prefix in
`exempt` is stored 96 bits longer. `conns.cgroup` is the cgroup whose binding
matched, so it is always a key of `bindings`. `conns.pid` is the thread group
id as the initial pid namespace sees it. `conns` is an LRU hash.

The directory also holds the `bypass` map, which node-agent fills from each
bound pod's `sandbox.kubescape.io/gateway-bypass` annotation; its layout and
the lookup the connect programs make are in
`docs/features/sandbox-gateway-bypass.md`. The redirect object declares the
same map, so both open one pin.

The directory also holds the loader's own maps (`pending`, `cfg`, `stats`,
`proxy_deny`, `proxy_allow`, `proxy_stats`), one `link_<program>` pin per
attachment at the pods cgroup, and one `link_proxy_<cgroup id>_<program>` pin per
gateway pod attachment. They are not part of the contract.

## Building the eBPF objects

The compiled objects and their Go bindings are committed
(`redirect_bpfel.*`, `sockkill_bpfel.*`, `testdata/lsmprobe.bpfel.o`), so
building node-agent needs no clang. After changing a `.bpf.c` file, rebuild
them and commit the result:

```
make httpgateway-bpf
```

## Tests

`go test ./pkg/sandboxpolicy/httpgateway/` runs the layout, reconciler,
exempt table and gate tests anywhere. The kernel tests need root, cgroup v2 at
`/sys/fs/cgroup`, a bpffs at `/sys/fs/bpf`, the initial pid namespace and the
`ip` command, and are skipped otherwise. They create their own cgroups (the
programs attach at their parent), a dummy interface with their addresses, and
their listeners, so nothing else on the machine is redirected; loopback is
never redirected, so the destinations and the gateway are on the dummy
interface. They cover the redirect on any port, the exemption, the bypass
lookup with its expiry, the skip, an unbound pod, the bind rule, the move of
the attach point, real IPv6, and the kill. The hook-order test also needs BPF
LSM to be active, and the kill tests need Linux 6.5.
`TestProxyPassthroughThroughEnvoy` runs only when `HTTPGW_TEST_ENVOY` names an
Envoy binary.

One way to run them on a Linux host or VM, one container at a time:

```
docker run --rm --privileged --pid=host -v /sys/fs/bpf:/sys/fs/bpf \
  -v $PWD:/src -w /src/pkg/sandboxpolicy/httpgateway <golang image with iproute2> go test .
```
