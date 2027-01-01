# Sandbox policy http section: gateway redirect

The `http` section of a `SandboxPolicy` is enforced by a gateway that runs on
each node. node-agent's part is to send a bound pod's TCP connections, to
destinations inside the cluster as well as outside it, into that gateway and
to record, in the kernel, which pod owns each connection. The code is in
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
container. The container collection drops containers of excluded namespaces
(for example `kube-system`), so a fresh node can have no such container. Then
node-agent lists the node's pods and searches the host cgroup v2 tree, at most
4 levels deep, for the pod cgroup of any of them. It keeps the first layout it
finds. A connection from a process outside the pods cgroup (a node shell,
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
6. a binding with posture `allow` while node-agent's lease has run out (see
   "Node-agent lease");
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
open, or an `allow` binding with a lapsed lease, lifts the UDP and IPv6 refusals too.

A BPF LSM `socket_connect` program, such as the one the `network` section
uses, runs before the rewrite. It sees the destination the pod asked for, and
when it denies, the redirect never runs.

## In-cluster destinations are redirected

A sandbox is a sandbox: a bound pod's connections to pod IPs, ClusterIPs and
node addresses go to the gateway like any other, so `http` rules cover
in-cluster HTTP too. There is no cluster-wide exemption and no
operator-configured one. What goes direct is only:

- loopback, unspecified and link-local destinations, checked in the programs
  themselves. NodeLocal DNSCache (`169.254.20.10`) and the cloud metadata
  service (`169.254.169.254`) are reached directly, never through the
  gateway, which may not reach them. The kernel `network` rules
  (`noMetadataService`) stay the control for the metadata service;
- a connection straight to the gateway listener;
- the destinations in the pod's bypass annotation, the only per-pod exception
  (`docs/features/sandbox-gateway-bypass.md`);
- the mesh proxy containers' own connections (see "Mesh proxies");
- every connection of a binding whose gate is failing open, and of an `allow`
  binding while node-agent's lease has run out.

Because the gateway forwards redirected in-cluster traffic, its own pods may
reach pod, service and node addresses (see "The gateway pod's own cgroup").
By default the gateway forwards with its own source address: the destination
sees the gateway's node, not the pod, so a NetworkPolicy that admits a client
by pod selector does not admit it through the gateway. With
`sandboxPolicyGatewayNetnsUpstream` the gateway's upstream connections leave
from the pod's own network namespace instead (see "Netns connector").

## Mesh proxies

A mesh sidecar must not be redirected: its mTLS would break, and its own
connections must not be attributed to the app. node-agent writes a `skip` entry for the cgroup of every running
`istio-proxy` and `linkerd-proxy` container, native sidecar init containers
included, from its container start events, and removes it when the container
stops. The name alone is not enough: the pod must also carry the mark its
mesh's injector sets, the annotation `sidecar.istio.io/status` for
`istio-proxy`, and the annotation `linkerd.io/proxy-version` or the label
`linkerd.io/control-plane-ns` for `linkerd-proxy`. A container with one of the
names in a pod without its mesh's mark is redirected like any other. The marks
are read from a watch of the node's pods (field selector `spec.nodeName`),
which keeps only those keys and the pod UID. The cached pod must have the
container's pod UID, so a replacement pod with the same name does not inherit
the old pod's mark while the cache still holds the old pod. When the watch
gains a marked pod (a new one, one whose UID changed, or one that gained another mesh's mark), it asks for a
reconcile, so a proxy that started before its pod reached the cache gets its
entry without waiting for the next refresh. Each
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

With in-cluster destinations redirected, the app's connections to services in
the mesh go to the gateway, not through the sidecar, so they cannot keep the
mesh's mTLS. Until the pod's identity can be preserved through the gateway
(a separate piece of work), this is the defined behaviour:

- a destination in the mesh that must keep mTLS needs a bypass entry for the
  pod (a ClusterIP, a CIDR or a name in `sandbox.kubescape.io/gateway-bypass`);
  the connection then goes direct, the sidecar captures it, and the mesh
  applies as before;
- without one, the gateway forwards in plaintext. A destination whose mesh
  policy requires mTLS (Istio `PeerAuthentication` STRICT, a Linkerd
  `Server` that requires identity) refuses the connection, and one in
  permissive mode accepts it as plaintext. Both are to be reported by the
  gateway, with the pod that made the connection: a refused one as an upstream
  failure, a downgraded one as a plaintext passthrough to an in-cluster
  destination.

The skip by name and mark is a trust boundary of the same kind as the bypass
annotation. Whoever can write a pod's spec could give an app container a
proxy's name and the mark, but could just as well drop the sandbox label and
take the pod out of the sandbox. The kernel `network` rules still apply to a
skipped container.

The entry is keyed by the container's cgroup, which changes on every restart.
Between a sidecar's start and the event, its connections go to the gateway and
can fail; a synchronous NRI hook
would close that window and is not built. The skip is not narrowed by the
proxy's UID: an app container in the same pod that runs as that UID would
bypass the gateway.

## Which pods are bound

`Decide` applies the rule to one pod. A pod is bound when all of these hold:

- a policy selects it, and that policy's `spec.mode` is not `off`. The policy
  can have no `http` section: the operator's webhook prepares every pod with
  the sandbox label, so a sandboxed pod goes through the gateway for
  observation before any gateway rule exists, and a rule added later applies
  with no restart. Such a policy counts only when the gateway's last
  `/healthz/certs` answer had `policyWithoutHTTP: true` (an older gateway
  resets a pod it does not know), never for a pod on the host network,
  whose connections the gateway cannot tell from the node's, and never for a
  pod with no address in its status yet: the gateway's listener accepts only
  pod addresses it knows, so it would reset such a pod. Before the gateway's
  first answer it counts, but no pod is newly bound then.

  Observation is not fully neutral. Once such a pod is bound, UDP to port 443
  is refused (QUIC falls back to TCP), and a real IPv6 destination is refused
  when the node has no IPv6 gateway listener (`sandboxPolicyGatewayIPv6` off,
  the chart's default). Before, a pod with only kernel policies had both.

  The Kubernetes API is the first thing such a pod hits. A pod with only
  kernel policies calls the API server directly today. Once it is bound,
  `kubectl` or client-go fails with an x509 error, in audit too, because the
  client trusts only its service-account CA. The gateway reports it as
  `handshake_failed` with the API server's `ip:port` as the host. When this
  starts depends on the pod:

  - A pod that is not prepared yet is bound only after it is recreated, which
    can be days after the upgrade.
  - A running pod that is already prepared (it has the `gateway-prepared`
    annotation, for example because an operator with the label rule prepared
    it before node-agent was upgraded) is bound at the next reconcile after
    the upgrade, with no restart.

  To keep the API calls working, add the `kubernetes-api` keyword to the
  bypass annotation before the upgrade, on the pod template for future pods
  and on the running pods (`kubectl annotate pod`, which applies live):
  `sandbox.kubescape.io/gateway-bypass: "kubernetes-api"`. A change of the
  template alone does not protect running pods. See
  [sandbox-gateway-bypass.md](sandbox-gateway-bypass.md).

  The annotation does not make the bind seamless. A refresh binds the pod
  first and writes its bypass entries after, so an API connection opened in
  that short interval goes to the gateway and fails. After a node-agent
  restart the API server's addresses are read again; until that read
  succeeds, the `kubernetes-api` entry has no addresses and API connections
  fail the same way. Clients retry, so this is usually a short error, not a
  lasting one.

  On a gateway rollback the older gateway answers without
  `policyWithoutHTTP`. A change of that value starts a reconcile at once, which
  unbinds these pods. Until then, the older gateway resets their new
  connections. With the default `maxSurge: 1` and no handoff, the older and the
  newer gateway pod share the listener port for a short time before that, and
  the older one already gets part of the connections. So a rollback has a short
  window in which some new connections of these pods fail;
- the pod has the annotation `sandbox.kubescape.io/gateway-prepared`, which the
  gateway's admission webhook sets when it injects the trust bundle;
- the annotation holds the fingerprint of the root CA that signed this node's
  intermediate: the `rootFingerprint` the gateway's health listener returns on
  `/healthz/certs`. Until the gateway has answered, no pod is newly bound.

The binding's posture is `deny` when any covering policy has
`onUnavailable: deny`, and `allow` otherwise. A policy without an `http`
section has posture `allow`: the `onUnavailable` default.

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
kernel already redirects: a newly bound cgroup's owner is published before its
row is written, so the gateway does not look up a newly redirected connection
whose owner is unknown. A row whose deletion failed is the exception (see the
known gap below). A pod also counts as newly bound when one of its
container cgroups gets its first entry and the pod cgroup above it is not
bound: that container's connections were direct until then.

The reconciler never changes the gate value of an entry it rewrites; that
value belongs to the health gate. A `deny` binding's gate is always
redirecting.

A pod that is no longer bound keeps its rows until their deletion succeeds.
Known gap: while a deletion fails and a row stays live, the pod's `bypass`
entries are not kept: the bypass writer gets only the bound pods. Until the
retry deletes the row, a destination the pod bypassed goes to the gateway.
The lookup socket also has no owner for that row (the final owners hold only
the bound pods), so it answers 404 until the retry, and the pod's records
there have no pod name.

## Health gate

The redirect must not make a pod's connections depend on a gateway that is down,
unless the policy asks for that. `HealthGate` probes the gateway's health
listener and turns the answer into the gate value of each binding.

It probes three paths, each answered by a different process:
`/healthz/envoy`, `/healthz/processor` and `/healthz/certs`. The last one
returns `canDecrypt`, `decryptValidUntil` and `rootFingerprint`, and
`policyWithoutHTTP` from a gateway that accepts a pod that only policies
without an `http` section select (see "Which pods are bound"). The defaults
are a round every 500 ms with a 400 ms timeout.

The gate opens on the first round in which Envoy or the processor does not
answer, `canDecrypt` is false, or the last known `decryptValidUntil` is less
than five minutes away. A certificate probe that does not answer opens nothing
by itself: the last answer stands, and the node controller is reported as
degraded. Before the first answer there is no certificate signal.

A probe that gets no answer before the 400 ms timeout (no refusal, reset or
error status) is proof only when node-agent itself was running: a node-agent
throttled by its CPU limit reads an answer the gateway sent in a millisecond
too late. On dev, a node-agent throttled in 96% of its CFS periods flapped the
gate every few seconds this way. So each round also measures how late a 20 ms
timer of node-agent fires; when Envoy or the processor only timed out and that
timer was 50 ms late or more (a quarter of the timeout when that is less), the
round is starved and does not open a redirecting gate. Measured under a 200m
limit, every such timeout came with 90 ms or more of lag, and a hung gateway
probed by a running node-agent (busy or not) with 12 ms or less. Starved
rounds open the gate once they have lasted 5 s, so a gateway that hangs while
node-agent is starved still fails each pod's posture, 5 s later than usual.
Every other round counts at once: a gateway that refuses, resets, answers an
error or hangs while node-agent runs opens the gate on its first round, about
a second in the worst case. A held round still counts its certificate answer.
A refusal or reset read after the deadline is still a refusal: only a request
that ran out of time is a timeout. Go's HTTP transport can report the deadline
instead of a refusal or reset it read as the deadline passed, so the default
prober records each dial's error, and each read or write error of the
connection, against the request using it, and checks them when the request
or its 200 body ends at the deadline. It waits up to 100 ms for a dial
still running. An EOF or a connection the transport closed itself is not
recorded. The lag
timer counts from the round's start, even when its goroutine first runs late.
A window left open by the last process is adopted before a round is held, so
a starved round never starts its healthy time. The default prober keeps up to
three idle connections to the health listener, one per concurrent probe.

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
kill.

The kill cannot run on a kernel before 6.5, for a pod on the host network (the
iterator walks a whole network namespace, which that pod shares with every
other host-network workload), or for a pod whose network namespace is not
known. Each such case is counted per pod (`PreAttachBypass` in `Status`): the
pod may still hold direct connections that the redirect would now send to the
gateway.

### Gateway upgrades

With `sandboxPolicyGatewayHandoffPort` and `sandboxPolicyGatewayHandoffHealthPort`
set, a gateway upgrade is a blue/green handoff between two port pairs: A
(`sandboxPolicyGatewayListenPort`, `sandboxPolicyGatewayHealthPort`) and B (the
handoff ports). The redirect's `cfg` map holds the listener port in use; a
restart keeps the one the pinned map holds. node-agent writes that port to
`sandboxPolicyGatewayActivePortFile` (default
`/run/kubescape-sandbox-handoff/active-port`, a directory no gateway pod keeps
sockets in, unlike the lookup socket's) for the gateway pods: a new pod takes
the other pair, and is Ready only once `active-port` names its listener.

Every probe round asks both health ports. The gate sees only the pair in use.
node-agent moves the redirect to the other pair when its pod has been healthy
(Envoy, processor, certificates, as for the gate) for `HealthyFor` with one
`startedAt` and UID, its outbound limit is attached (by the `podUID` it reports on
`/healthz/certs`; a pod the last refresh did not see asks for a refresh and
waits) and every other gateway pod's is too, and that pod is newer than the one
in use (`startedAt` on `/healthz/certs`) or the one in use is down; with the
pod in use down (a refusal, an error answer or certificates it cannot serve
with), the first healthy round moves (the gate waits its own healthy period
after the move); a round that only timed out keeps the normal wait, unless the last
certificate answer cannot serve (cannot decrypt, or inside the margin). A standby that answers with the active pod's own UID is
refused, and one healthy for `HealthyFor` whose limit is not confirmed (no UID,
or none a refresh lists) is reported once and waits. The UID alone is not
trusted: before the move, node-agent lists the TCP sockets listening in the
node's network namespace (socket diagnostics, which report the cgroup of the
task that made each socket; Linux 5.7 or later, with `tcp_diag` built in or
loadable, which the kernel loads on demand: without it the move is refused and
reported as socket diagnostics unavailable) and requires two things: the
claimed pod (its cgroup or one below it) listens on both ports of the pair, and
any other listener on those ports belongs to a gateway pod the last refresh
listed, terminating ones still limited included (two pods share a port during
the shared-port upgrade). A host-network
process that took the free pair and claims a new pod's UID is refused, reported
once per claimed UID while the refusal lasts, and waits. The check runs inside
the probe round's deadline, so it never delays the lease renewal past one
round; when a move is possible (a healthy standby seen, its directory checked) the health probes get the first 60% of the round, so an endpoint that
accepts and never answers still leaves the check time. A dump that runs out of
time, or that the kernel marks interrupted, is a refusal and the next round
checks again. Down means
what the gate counts unhealthy: Envoy or the processor does not answer, or the
last certificate answer of the pod in use (kept while the endpoint is silent,
as the gate keeps it, and reset on a move) cannot serve now: it cannot decrypt,
or its validity is inside the margin. Silence alone does not move the redirect
back to an older pod until that last answer runs into the margin; a newer pod
still moves in on the kept start time. A round with Envoy or the processor down
drops the kept start time (the pod on the pair may be replaced), and until the
next answer the redirect stays.

The move writes the new port into `cfg`, keeping the lease, and the old one as
`drain_port`: the old pod's listener still gets `SO_ORIGINAL_DST` answers (the
same address and `conns` checks) for connections it accepted before the move,
and the kill on recovery leaves connections to it alone. Then it writes
`active-port`. New connections go to the new pod; open ones stay on the old
one, which drains after the DaemonSet controller stops it. The redirect never
moves back to the older pod while the newer one serves. A restart keeps
`drain_port` as the other pair's listener.

`active-port` is read back every round and written again when it does not hold
the port in use (a failed write, or a file someone changed or removed). The read
takes only a small regular file, without following a link or blocking (a FIFO,
a device or a large file is refused and the file is written again), so the
probe round and the lease renewal after it never wait on it. When the handoff
starts, node-agent creates its own directory (`/run/kubescape-sandbox-handoff`,
the default and the chart's) as root's 0755; it never changes the lookup
socket's directory, which a shared-port gateway uses for its own sockets. Any
other active-port directory is checked, never changed: one that is not root's
or is writable by others is reported, since a gateway process could replace the
file there, and while the check fails (it runs again every round) node-agent
writes no active port and does not move the redirect: the new gateway pod stays
unready and the old one serves. The file is written to a temporary name, its mode set through the open descriptor, then renamed into place. A failed write leaves the new pod unready,
so the rollout waits with the old pod still running; the next round retries.
The active port file may not be in the lookup socket's directory, and only a
regular file at its name is ever removed.

`cfg` also keeps, for node-agent alone, the health port of the pod the redirect
uses. When node-agent starts with the handoff off and the pinned `cfg` still
redirects to another pair, it does not move the redirect to the shared port at
once: it keeps the pinned port, probes that pod on the kept health port, writes
`active-port`, and moves the redirect to the shared port once its pod is healthy
for `HealthyFor` and a refresh lists that pod, by the UID it reports, with its
outbound limit attached (the shared-port gateway reports its UID but no start
time). It never moves away
from the shared port again. The chart's shared-port pod is not Ready while
`active-port` names another port, so either rollout order works: a gateway that
rolls first waits for node-agent, and a node-agent that restarts first stays on
the old pod until the new one serves. Otherwise, with the handoff off,
node-agent removes `active-port` once `cfg` holds the shared port (a failed
removal is retried), so gateway pods take pair A and share it. With the
redirect off, it is removed after the pins are, and kept when they cannot be
removed or no host bpffs is visible; a failed removal is retried. A restart
keeps a pinned draining listener that is not the one in use, so the pod the
redirect left keeps its lookups while it drains.

### Node-agent lease

The gate values are written by node-agent, so on their own they would stay
as they were while node-agent is down. That is not safe for `allow` pods: a
gateway pod that restarts meanwhile has no `proxy_getsockopt` program (node-agent
attaches it per gateway pod cgroup), so netfilter answers `SO_ORIGINAL_DST` with
the listener itself, Envoy forwards to itself, and every redirected request
fails with 503 until node-agent is back (96 s on dev; a chart upgrade that rolls
node-agent and the gateway together does the same).

So every probe round also renews a lease in `cfg` (`lease_until`, on the
`bpf_ktime_get_ns` clock): 30 s (`LeaseLifetime`) from now. Once it has run out,
the connect programs treat every binding with posture `allow` as failing
open, whatever its gate value: its connections keep their own route, and the
gateway's audit of them is lost while the traffic flows. Bindings with posture
`deny` keep redirecting and fail closed, as before. 30 s is long enough that a
node-agent throttled by its CPU limit (see the starved rounds above) still
renews in time; one starved for longer flaps the same way, and each lapse is
handled as below.

A renewal that finds the lease had run out, the first one of a new process
included, opens a fail-open window: the gate reports `failing_open`, every
binding is on the list to kill (also a `deny` one: it may have been `allow`
during the lapse, and the kill only closes direct connections), and the
recovery above runs once the gateway has been healthy for 10 seconds,
resetting the direct connections opened during the lapse. The map write that
renews the lease sets `recovery_pending` in `cfg`; a second write clears it
again only when the clock read after the first shows the old lease was still
running and no recovery was pending. The recovery clears it once its kills
ran, and not while a lapse it has not adopted yet (its bindings could not be
read) is outstanding, nor before a renewal of this process has read the flag: a node-agent that stops in between leaves the
recovery to the next one, whose first renewal adopts the flag. The renewal itself sends the `allow` pods' new
connections to the gateway again at once; a pod bound during the window
follows the window, as above. The lease survives a restart in the pinned `cfg`; a `cfg` from before the
lease starts with a fresh one (that version never failed open for a missing
node-agent), and a later layout carries the lease and the flag. A failed renewal is reported and the round goes on.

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
503 before the first Apply after a start
400 when the query is not a cgroup id
```

`container` is empty when the cgroup is the pod's own. `policies` are the
objects that cover the pod, sorted by UID; the answer does not carry their
rules. The answers come from the reconciler's last `Apply`, so a pod that a
policy selects but that is not bound answers 404. Until the first `Apply` after a
start the socket answers 503 instead: the redirect keeps running from the pins an
earlier process left, so the kernel still binds cgroups the reconciler has not
named yet. A 404 while a row is live does not refuse the request: the processor
adds `lookup_error` to the record and the posture decides, so an `allow` pod
passes with no pod name on its record and only a `deny` pod is blocked.
The processor treats 503 as a socket that does not answer and serves its cached
answer.

`ServeLookup` creates the socket with mode 0660 and removes it on shutdown.
Its group is `sandboxPolicyGatewayProcessorGID` (the gateway processor's
group; 0 is node-agent's own, set explicitly so that a setgid directory's
group is not kept), set through a descriptor opened without
following symlinks, and only on a socket node-agent owns with one link: the
socket's directory may belong to the gateway (an older chart gave it to the
gateway; with the handoff node-agent takes it back, see "Gateway upgrades"),
which could otherwise swap in a symlink or a hard link to another file. A
socket file left by an earlier process is replaced; any other file at that
path is an error and is left alone. A directory that exists is left alone
(an older chart's gateway owns it; with the handoff node-agent makes it
root's and writable by root alone); one node-agent creates is node-agent's, with
the same group and mode 0710 (0700 for group 0), so the processor's group can
reach the socket. The manager creates the socket before it
binds any pod, and does not start without it. While node-agent is down the socket does
not answer, and the processor serves from its cache.

## How node-agent runs it

When the redirect is enabled, the sandbox policy service starts a `Manager`
after its first policy listing. A start that fails (the API server is away,
the lookup socket path is taken) is retried with backoff, from one second up
to one minute, until it succeeds or node-agent stops. The manager loads the programs, then runs
three loops: the health gate, a reconcile every five seconds and on every pod,
container or policy change, and the lookup socket.

Each reconcile lists the node's pods, keeps the ones that a policy selects,
with or without an `http` section (a policy selects a pod when it selects one
of its declared containers), and adds each pod's prepared annotation, its pod cgroup
and the cgroups of its running containers. A failed listing changes nothing:
the bindings stay as they are.

The gateway listener is the node's first internal IPv4 address with
`sandboxPolicyGatewayListenPort`; the health listener is the same address with
`sandboxPolicyGatewayHealthPort`. With `sandboxPolicyGatewayIPv6`, the IPv6
listener is the node's first internal IPv6 address that is not link-local, on
the same port; the gateway must listen there too.

The programs attach at the pods cgroup, which node-agent learns from a running
pod container, or else from a pod cgroup of any pod of the node on the host
(see above); until it knows it, the start is retried. The retry error names a failed
pod listing (for example `Forbidden`), apart from a node with no matching pod cgroup yet. Only the redirect start
creates the pin directory that the gateway pod mounts, so until then the
gateway pod waits. Links that an earlier
version pinned at another cgroup (the cgroup root) are replaced: the new link
is attached first, then the old one is detached, so there is no moment with
neither. A connection made in the microseconds both run can lose its
original destination and be reset by the gateway. A pinned map whose definition changed (the
`cfg` and `stats` maps of an earlier version) is replaced by an empty one, except
`bindings`: its entries are copied into the new map and checked before any link
gets the new programs, and the new map then replaces the pin in one rename, so a
bound pod stays redirected while the first reconcile waits for the gateway. If
the copy fails, the load fails and the old programs and map keep enforcing. The
`ai_dsts` and `exempt` pins of an earlier version are removed.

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
| `bypass` | Covered bound pods with a `sandbox.kubescape.io/gateway-bypass` annotation and their counts (`entries`, `invalid`, `names`, `namesResolved`, `destinations`, `destinationsDropped`, `forgedAnswers`, `namesOff`), sorted by namespace and pod, at most 64. Omitted when no pod has the annotation |
| `bypassDropped` | Annotated pods left out of `bypass` past the cap. It does not set `truncated`. Omitted when zero |
| `failOpenWindows` | The node's latest fail-open windows in which traffic could go direct, oldest first, at most 8, when a bound pod has posture `allow`. A window counts once an `allow` binding fails open in it (a sweep, a pod bound while the gate fails open, or a pod whose binding was written only in part and has a row failing open, or whose rows cannot be read then: `Bound` marks these before the status that follows the bind; a row bound while recovering redirects and does not count), or once the lease runs out while any binding exists (its posture during the lapse is not known). The manager renews the lease once before the gate and the reconciler start, so a lapse is counted with the rows it left, even when the first reconcile deletes them. A failed renewal is reported, and the first round of the gate tries it again; the reconciler does not wait for it. A window without a lapse and with no `allow` binding failing open (a gateway slow to start on a new node, a node with only `deny` pods) let nothing through: it is not listed, and when it closes it is not kept. The cap of 8 counts only affected windows, so such a window never pushes out one that counts. `openedAt` is when the window first counted, not when the gate left `redirecting`: before that no `allow` binding failed open in it. After a lapse, or for a window adopted at a restart, `openedAt` is when node-agent found the window: `allow` pods may have gone direct before, from the moment the lease ran out. `closedAt` is when the gate published `redirecting` again. That comes after the recovery's socket kills ran; a kill that could not run (an old kernel, a pod sharing the node's network) is not a failure, so such a pod may keep direct connections after `closedAt`, and `preAttachBypass` counts it. The open window has no `closedAt`. Omitted when there is none |

A change in `bypass` or `bypassDropped` alone does not write the status: the
list goes out with the next write, at most `StatusHeartbeat` (5 minutes) later.
A change in `failOpenWindows` writes at once when the stored report has a list,
compared to the second. One window can close and the next open with `gate`
`failing_open` in both reports, so the gate alone would not show it. A stored
report with no list does not count: an API server with an older CRD prunes the
list, and that must not make every refresh write. The first window comes with a
change of `gate`, which writes; one that opened and closed between two writes
goes out with the heartbeat.

The windows exist because the synchronizer sends only the latest state of an
object. A window that opens and closes between two sends shows in no `gate`
value the backend receives, but it stays in `failOpenWindows` of the later
reports. The gate keeps the windows in memory: a restart loses the closed ones,
and a window the last process left open is adopted as a new window that opens
at the restart.

On a node that does not run the redirect no `http` block is written.

### Restart, upgrade, uninstall

The pins keep the redirect running while node-agent is down, with the bindings
and gate values as they were, until the lease runs out: then `allow` pods go
direct (see "Node-agent lease"). On start the manager adopts them:

- a pod whose cgroup is already bound keeps its binding id, and the socket
  kill does not run for it again. Known gap: if the last process stopped after
  it wrote a pod's first row and before that pod's kill ran, a connection the
  pod made before the bind stays direct until it closes. A later `http` rule
  does not close it either, because the binding is not new then;
- the first health probe goes out at once, and renews the lease; a lease that
  ran out opens a fail-open window, so its direct connections are reset;
- bindings pinned by an earlier version whose map definition changed are
  copied into the new map before the links switch (see "How node-agent runs it");
- until the gateway has answered with its root fingerprint, no pod is newly
  bound and no bound pod is unbound.

The pins live under the same directory as the pinned sets of the kernel
sections, so an uninstall, or turning `sandboxPolicyEnabled` off, removes them
with the rest. Turning only `sandboxPolicyGatewayEnabled` off removes the
redirect's own pins at the next start.

## Upstream network namespace links

With `sandboxPolicyGatewayNetnsUpstream` (off by default), node-agent keeps a
directory, `sandboxPolicyGatewayNetnsLinkDir` (`/run/kubescape-sandbox/netns`),
that tells the netns connector in which network namespace to open each
upstream connection: `<dir>/<pod IP>` names the network namespace of the bound
pod with that IP. The upstream connection then leaves from the source pod
itself, and the pod's own network policies and identity apply to it.

**Security rule.** A wrong entry gives one pod another's network identity.
So:

- An entry is written only after the IP is seen configured on an interface
  inside that namespace, read through a file descriptor whose inode was
  checked to be the pod's namespace. An IP claimed by a pod whose namespace
  does not hold it (a stale status) is not linked to that pod. An IP gets no
  entry, and an existing entry for it is removed, when it is held by more than
  one bound pod's namespace, or when any pod claiming it cannot be checked:
  its namespace is not known (no running container yet, or containers that
  disagree or whose namespace is unknown), or its addresses cannot be read.
  When the named namespaces cannot be read at all, the claimed entries are
  removed (every entry, after the bindings).
- An entry is a symlink to the pod's named namespace, `/var/run/netns/<name>`
  (the runtimes' `cni-<uuid>` files), found by matching the inode of the pod
  sandbox's namespace (from the container collection; every running container
  of the pod must report the same, known namespace) against the nsfs files
  there. A pod whose containers do not is treated as having no known
  namespace, which also turns off its bypass names until they agree. Only regular files
  there count (a symlink is ignored), and the target must be a direct child of
  `/var/run/netns`. It never points into
  `/proc/<pid>/ns/net`: a pid can be reused by another pod's process. The
  node's own namespace and host-network pods are never linked.
- With no named namespace (a runtime that does not name them), the entry is a
  bind mount of `/proc/<pid>/ns/net` instead: the file is opened, its inode
  checked, and the open descriptor (not the path) is mounted, then the mount
  is checked again. It is unmounted when the entry is removed.
- Only node-agent writes the directory. It is created mode 0755, and refused
  when it is not a directory owned by node-agent's user. The gateway mounts it
  read-only.
- A failed write (`ENOSPC`, a failed rename) removes the old entry too (it may
  name the namespace of the IP's previous pod), so the IP has no entry until
  the next reconcile. Two residual cases are reported but cannot be fixed by
  node-agent: a bind mount that cannot be unmounted stays (a mount point cannot
  be removed or renamed over), and when removing the old entry fails as well
  (a read-only link directory) it stays. The binding is not held back in
  either case: an unbound pod's connections would go direct, past the policy.

**Threat model.** The namespace is picked by the connection's source IP. On
CNIs without source-IP anti-spoofing (bridge or flannel-style L2), a bound pod
with `CAP_NET_RAW` could send packets with a neighbour's IP to the gateway
listener and have its upstream connection opened in that neighbour's
namespace. Cilium and CNIs with a route per veth (ptp) drop such packets.
Sandboxed pods should drop `NET_RAW`; the bypass names already depend on that.

**Ordering.** On each reconcile the entries a pod needs are written after the
binding decisions and before its cgroup bindings are written, so its first
redirected connection finds its entry. An entry is removed only after the
reconcile has removed the pod's bindings. A pod that is no longer to be bound
keeps its claim on its IPs, and its entries, until its binding is removed:
when a new pod reuses such an IP, the IP has no entry while both are bound, and the new pod's entry
is written by the pass after the old binding is deleted (the same reconcile,
unless the delete fails). The link work runs outside the lock the lookup
socket's answers take. A failure to write
an entry does not hold the binding back: the pod's connections then fail
closed at the gateway instead of going direct.

**Atomic writes.** A symlink is written as `.<ip>.tmp` and renamed over the
entry, so the entry never disappears while it is replaced. A bind mount
cannot be renamed over: the entry is removed, then mounted again; meanwhile it
is missing or an empty file, both of which the gateway fails closed on.

**Reconcile.** Before the bindings, entries that already name the right
namespace are kept without reading its addresses again. After the bindings,
every entry is checked again (target, inode and address), wrong ones are
replaced and entries of unbound pods, stale entries from an earlier run and
temp links are removed. The first reconcile after a start therefore cleans
the directory, and every later one (every five seconds) repeats it. Files
whose names are not pod IPs are left alone.

**Names.** An IPv4 address is written dotted (Envoy turns an IPv4-mapped peer
on its dual-stack listener into IPv4, so `::ffff:a.b.c.d` is never a name). An
IPv6 address is written as `inet_ntop` prints it: lowercase, the longest run
of zero groups compressed, no brackets, no zone. Link-local, loopback and the
deprecated IPv4-compatible `::a.b.c.d` addresses are not linked.

**Turning it off.** With the key off, or the redirect off, the entries an
earlier run left (symlinks and mounts) are removed at start. The links stay
while node-agent is down, like the bindings.

**Mounts the chart must give.** node-agent reads `/var/run/netns` through the
host root. The chart must mount the link directory in node-agent with
`mountPropagation: Bidirectional`, and in the connector with `HostToContainer`:
otherwise a bind-mount entry does not reach the connector, which then sees an
empty file and fails closed. The connector mounts `/var/run/netns` read-only at
the same path, with `HostToContainer`. The gateway mounts neither.

## Netns connector

Opening a socket in another network namespace needs `CAP_SYS_ADMIN` (`setns`),
and a gateway holding it could detach its own outbound limit (see
"Capabilities"). So the gateway's Envoy holds no capability, and a root
process does that one step for it: `netns-connector`
(`cmd/netns-connector`, `pkg/sandboxpolicy/httpgateway/netnsconnector`), a
container of node-agent's own DaemonSet, shipped in node-agent's image.

The trade: a compromised Envoy now reaches only what the connector's checks
allow (below), while the connector runs as root with `SYS_ADMIN` and
`SYS_PTRACE` in node-agent's host-PID pod, so whoever takes the connector over
has the node, as with node-agent itself. Its input is one short line per
connection from the gateway's uid; it parses no traffic.

**Protocol.** One request per connection on a unix socket
(`/run/kubescape-sandbox-connector/connector.sock`):
`socket <pod ip:port>[ <listener port>]\n`, the pod address as Envoy prints
`%DOWNSTREAM_REMOTE_ADDRESS%`, then optionally the gateway listener port the
connection came in on (decimal, no leading zero). Today's `conns` key has no
listener, so the port is checked and then ignored; the gateway's shim always
sends it, so every node-agent release with the connector must accept it. The answer is `ok <destination>\n` with the
socket in `SCM_RIGHTS`, or `err <errno>\n`. The socket is a non-blocking TCP
socket created in the pod's namespace, already connecting to the connection's
original destination: the gateway never chooses where it goes. The gateway's
shim (in sandbox-gateway) hands it to Envoy in place of the socket Envoy would
have made there. `check\n` answers `ok\n` when a `socket` request would get
past the peer and guard checks, else `err <errno>\n`: the gateway pod runs it
before its Envoy starts, so a new gateway takes connections only once its
node's connector serves.

**What it checks, per request,** failing closed with an errno:

- the peer (`SO_PEERCRED`) is the gateway Envoy's uid, in a cgroup below a
  gateway pod's cgroup (one that carries node-agent's limit pins,
  `link_proxy_<cgroup id>_*`), else `EACCES`;
- the request parses, else `EINVAL`. `EINVAL` means only this: no later
  check, nor a failed connect, answers it;
- node-agent's guard is attached to the connector's own cgroup (queried with
  `BPF_PROG_QUERY` and checked by program name), and node-agent has pinned
  every link of it (its `connector_cgroups` entry is 2, written only after the
  last pin), else `ENOLINK`. A link attached but not pinned would go with
  node-agent's process while the gateway still holds the socket;
- `conns` has an entry for the pod address and port: a live connection the
  pod's redirect sent to this node's gateway. Its cgroup must still be bound
  with the same binding id, and its destination must not be the gateway
  listener itself (a connection made straight to the listener is recorded for
  attribution, never forwarded), else `EPERM`;
- the rate limits: 200 sockets a second (burst 400) per pod address, 20 a
  second (burst 64) per redirected connection, else `EPERM`. Past 8192
  remembered sources only refilled budgets are forgotten; a new source is
  refused rather than resetting a spent one; at most 64
  requests at once, else `EAGAIN`;
- the link of the pod address opens a network namespace, and it is the
  namespace of the process that made the connection (`conns.pid`), else
  `EPERM`. A connection whose process has exited fails closed, even if another
  process of the pod still holds the socket: upstream connections opened after
  that are refused (the direct path never had this limit);
- the socket is created with `setfsuid` to the gateway's uid (its `sk_uid`, so
  rules that match root's sockets do not apply), and its owner is checked with
  `fstat`, else `EPERM`;
- the connect itself runs under the guard and the limit: a denied destination
  is `EPERM`. Any other failed connect (no route, a link-local address with no
  scope, ...) is `EHOSTUNREACH`, with the kernel's errno in the log line. The
  gateway fails the connection closed either way.

At start it refuses to run in a cgroup with child cgroups or without a
`memory.max`, or with a socket directory that is not root-owned or is
writable by others, or below a directory another user could rename it in
(not root-owned, or writable by others without the sticky bit). `netns-connector -check` exits 0 only when the guard is
attached and pinned (a readiness probe).

**The guard.** A socket keeps the cgroup of the task that created it, and the
cgroup socket hooks run the programs of the socket's cgroup, not the calling
task's. So a socket the connector hands out is outside the gateway pod's
limit: without more, the gateway could disconnect it (`connect(AF_UNSPEC)`)
and connect it anywhere. node-agent therefore attaches to the connector's
container cgroup:

| Program | Hook | Rule |
|---|---|---|
| `guard_connect4`, `guard_connect6` | `cgroup/connect4`, `connect6` | only a task of a `connector_cgroups` cgroup may connect, and then only where the gateway pods' limit permits (`proxy_deny`, `proxy_allow`) |
| `proxy_sendmsg4`, `proxy_sendmsg6` | `cgroup/sendmsg4`, `sendmsg6` | the gateway pods' limit |
| `guard_bind4`, `guard_bind6` | `cgroup/bind4`, `bind6` | another task may bind only the wildcard address with port 0 |
| `guard_sockopt` | `cgroup/setsockopt` | another task may set only what Envoy sets on an upstream socket (`SO_KEEPALIVE`, `TCP_NODELAY`, `TCP_KEEPIDLE`, `TCP_KEEPINTVL`, `TCP_KEEPCNT`, `IP_BIND_ADDRESS_NO_PORT`, `IPV6_V6ONLY`): no device binding, no IP options or routing headers (source routing past the checked destination), no `SO_RESERVE_MEM` |
| `guard_ingress` | `cgroup_skb/ingress` | every packet to a listening socket of the cgroup is dropped: `listen()` has no cgroup hook, so a handed-out socket could otherwise accept connections inside a pod's namespace |

The connector's cgroup id is written to `connector_cgroups` before the
programs are attached, so the connector's own connect is never refused by
them; the entry becomes 2 once every link is pinned. The cgroup is found from
node-agent's own pod (the container collection leaves that pod out): the
running container named `sandboxPolicyGatewayNetnsConnectorContainer` in the
pod's status, and the directory below the pod's cgroup whose name holds its
container id (or its `container` child, where crun with the systemd driver
runs the process; CRI-O's `crio-conmon-<id>` scope beside it, with
`conmon_cgroup = "pod"`, is not the container's). A failed lookup (the API server away) keeps the last one
found. An entry no link of the running node-agent holds is deleted on
every refresh: a cgroup whose attach failed, or one a node-agent that stopped
between writing the entry and pinning (or between unpinning and deleting)
left (the map holds 64, so an orphan would otherwise keep a later connector
from its guard).

The gate counts the gateway as down once the connector has been missing, or
its guard not fully attached and pinned with its entry at 2 (checked on every
probe, like the gateway pods' limit), for 2 minutes since it was last seen so.
Within that grace, as when the connector restarts with node-agent's pod, the
connector refuses every request, so the gateway's new netns connections fail
closed, never from the node's address. A node-agent restart keeps the grace's
original end: when the connector was last seen guarded is kept in the pin
directory (an empty `connector_seen_<CLOCK_MONOTONIC ns>` directory, rewritten
at most every 10 s), so a restart neither starts nor extends it, and a
connector never seen guarded gets none: one that stays broken counts the
gateway as down at every start. While
node-agent itself is away, its 30 s lease still applies: `deny` bindings keep
redirecting, `allow` bindings go direct once the lease lapses, as for any
node-agent outage. Past the grace the policy's `onUnavailable` applies as for
any gateway outage.

**The guard outlives the container.** A socket keeps its cgroup, and that
cgroup's programs, after the connector's container is replaced. An explicit
detach would still remove them, so the links of a connector cgroup that is no
longer running are kept pinned (`link_connector_<cgroup id>_<program>`) until
the kernel has released that cgroup: a released cgroup's link reports cgroup
id 0, which happens only after its last socket was freed. A restart adopts the
pins. Every cleanup keeps these (and `connector_cgroups`) while their cgroup
lives: a node-agent that starts with the gateway off, or with the sandbox
policy feature off, and the uninstall all remove the redirect's other pins,
and the full cleanups remove everything else under the pin root, but the
gateway's directory goes only through the same removal; each later cleanup
removes the guards whose cgroup has been released.

**32-bit system calls.** The kernel runs `cgroup/setsockopt` programs only for
native calls: a 64-bit x86 process that enters `setsockopt` through the 32-bit
compat path (`int 0x80`) would skip `guard_sockopt` and the gateway pods'
`proxy_sockopt` (the connect, bind and ingress hooks are not affected).
`RuntimeDefault` does not stop it: containerd's default profile lists
`SCMP_ARCH_X86` and `SCMP_ARCH_X32` on amd64 and `SCMP_ARCH_ARM` on arm64. So,
with the netns upstream, node-agent writes two seccomp profiles to the kubelet's
seccomp directory (`$KUBELET_ROOT/seccomp`) each time the redirect starts:
`kubescape.io/sandbox-gateway.json` and, for the processor,
`kubescape.io/sandbox-gateway-bpf.json`. Each is containerd's default profile
for that container's bounding set (none, and `CAP_BPF`), generated on the node
by containerd's own code, with only the native architecture
(`SCMP_ARCH_X86_64` or `SCMP_ARCH_AARCH64`): any 32-bit system call is refused
(runc kills the calling thread with `SIGSYS`). A failed write is retried like
any other start failure; the chart's gateway pod uses the profiles as
`Localhost`, so the kubelet does not start its containers until the files
exist. The gate counts the gateway as down while a container of a gateway pod
that uses the connector (one of its containers, init and ephemeral ones too,
mounts a host path showing `/run/kubescape-sandbox-connector`) runs with any
other profile (its own or the pod's). A gateway pod from before the netns
upstream was turned on has no such mount and keeps its old profile until the
rollout replaces it, so turning it on does not count the gateway down meanwhile. `kubescape.io` is not a namespace name, so the SeccompProfile manager,
which writes one directory per namespace, never writes there.
`pkg/sandboxpolicy/httpgateway/testdata/seccomp-compat/run.sh` checks the
profiles on kind (the `Gateway Seccomp` workflow): Envoy serves under them,
and on amd64 an `int 0x80` `setsockopt(IP_OPTIONS)` is refused while the same
pod on `RuntimeDefault` sets it.

**Memory.** Every upstream socket's buffers are charged to the connector's
memory cgroup, not the gateway's. The chart sizes its limit for the gateway's
concurrent upstream connections; past it the kernel shrinks socket buffers
and, in the worst case, restarts the connector, after which only new
connections fail until it is back.

**Attribution.** Tools keyed on a socket's cgroup or on the task that
connects now see the connector, not Envoy, for upstream connections.
node-agent ignores its own pod for profiles and alerts. The packets still
leave the pod's interface, so captures by network namespace see them as the
pod's.

## Configuration and permissions

The keys are in `docs/CONFIGURATION.md`. One of them adds ranges:
`sandboxPolicyGatewayProxyDeniedCIDRs`, extra ranges the gateway's own pods
may not reach (see "The gateway pod's own cgroup"). No key exempts a
destination from the redirect.

### Deprecated key

`sandboxPolicyGatewayExemptCIDRs` used to feed both the redirect exemption and
the gateway pods' deny list. When it is the only one set, it is read as
`sandboxPolicyGatewayProxyDeniedCIDRs`, and node-agent logs a deprecation
warning at start; it no longer exempts anything from the redirect. When
`sandboxPolicyGatewayProxyDeniedCIDRs` is also set, even to an empty list, the
old key is ignored and not validated.
The change of meaning is deliberate: the gateway has not been released, so no
installation relies on the old key exempting destinations from the redirect.

### Permissions the chart must grant

node-agent's ClusterRole needs, for the redirect:

| Resource | Verbs | Scope | Why |
|---|---|---|---|
| `pods` | `get`, `list`, `watch` | all namespaces (field selector `spec.nodeName`) | the node's pods to bind, their mesh marks, the gateway's own pods |
| `nodes` | `get` | the node itself | the node's addresses for the gateway listeners |
| `namespaces` | `list` | cluster | namespace labels for policy selection |
| `configmaps` | `get` | the trust namespace's `sandbox-gateway-trust` | root rotation state |
| `services` | `get` on `default/kubernetes`, `list` in `kube-system` | | the API server's ClusterIP for the `kubernetes-api` bypass keyword, the cluster DNS service for bypass names |
| `discovery.k8s.io/endpointslices` | `list` | `default`, `kube-system` | the `kubernetes-api` bypass keyword and the DNS endpoints |

The `network` section reads the cluster ranges (`networking.k8s.io/servicecidrs`,
`kube-system/kubeadm-config`, Node pod ranges) for its own `clusterInternal`
class; the redirect no longer does.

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
the gateway port (or `drain_port`, the listener a blue/green handoff left, see
"Gateway upgrades"), it looks up the socket's peer address and port in `conns`
(the peer of the accepted socket is the pod socket, which is the `conns` key;
a dual-stack listener sees an IPv4 peer in its mapped form) and returns the
original destination. It answers only a socket accepted on the gateway's own
address (`gateway_ip4`, the IPv6 gateway address, or the mapped IPv4 one on a
dual-stack listener), as defence in depth. At `SOL_IP` it answers a `sockaddr_in` for an IPv4
destination; at `SOL_IPV6` (`IP6T_SO_ORIGINAL_DST`) a `sockaddr_in6`, with an
IPv4 destination in its mapped form. With no entry, an entry whose
destination is a gateway listener itself, an IPv6 destination asked at
`SOL_IP`, or any other `SO_ORIGINAL_DST` call, it fails the call with EPERM,
also when netfilter would have had an answer. Envoy then has no destination and resets the connection.
The SNI is never used.

**Outbound limit.** `cgroup/connect4`, `connect6`, `sendmsg4` and `sendmsg6`
programs refuse (EPERM) a destination in `proxy_deny` unless `proxy_allow` has
it. A `cgroup/setsockopt` program refuses IP options and IPv6 routing headers,
which would route a connection past the destination the connect hook checked. The default deny set is loopback, `0.0.0.0/8`, `169.254.0.0/16` (cloud
metadata), `::1`, `::`, `fe80::/10`, and the clouds' metadata and host
services (`fd00:ec2::/32` on AWS, `fd20:ce::254` on GCP over IPv6,
`100.100.100.200` on Alibaba Cloud, `168.63.129.16` on Azure, `192.0.0.192` on
Oracle Cloud; the others use `169.254.169.254`). `sandboxPolicyGatewayProxyDeniedCIDRs`
adds to it. Pod, service and node addresses are not in the default set: the
gateway forwards redirected in-cluster traffic and must reach them. An
operator who wants the gateway kept off part of the cluster (the control
plane's nodes, a namespace's pod range) lists those ranges there; a bound
pod's connection to them is then refused at the gateway. The allow set is
`sandboxPolicyGatewayProxyAllowedDestinations` plus the API server address
node-agent itself uses (`KUBERNETES_SERVICE_HOST`, `KUBERNETES_SERVICE_PORT`).
An allow entry is one address and port, or a range on every port. A range that
overlaps the fixed deny ranges is refused, compared as the kernel sees
addresses (`::ffff:169.254.0.0/112` overlaps `169.254.0.0/16`), and the
metadata addresses (`169.254.169.254`, `fd00:ec2::/32`, `fd20:ce::254`,
`100.100.100.200`, `192.0.0.192`) cannot be allowed at all. A zoned address
(`fe80::1%eth0`, `[fe80::1%eth0]:443`) is refused in every form, in the allow
and the deny lists, since the limit matches addresses, not interfaces. One
address and port elsewhere in the fixed ranges (NodeLocal DNSCache on
`169.254.20.10:53`) can be allowed. The destination checked is the one the
process asked for, before kube-proxy translates a ClusterIP, so an exception
for a service names its ClusterIP.

The chart has to allow the gateway's own resolver if it is on a fixed range
(NodeLocal DNSCache, the node's resolver on loopback). Its OTLP endpoint and a
cluster DNS ClusterIP are reachable without an entry.

When a deny write fails (the map holds 65,536 entries) and the new set fits,
the old entries the new set no longer has are removed to make room, except
any that overlaps a write still failing, and the failed writes are tried
again. If the map is still full because every old entry overlaps a failed
write (old `/32` entries under a new `/8`), old entries are swapped for the
failed writes one at a time: an old entry that a new prefix covers is
deleted and that prefix is written in its slot right after, so the only
range left undenied is that one entry, for the time between the two
writes; the other entries under the prefix are removed once it is in. When
the only old entries are wider than the new prefixes (a range narrowed), the
same swap leaves the new prefixes under the deleted entry undenied until
they are written in the same pass; if any write still fails at the end, each
such wide entry is put back first and only then are the keys written inside it
deleted (on a full map one of them makes room, and goes back if the wide entry
still cannot be written), so a failed pass leaves no range it found denied undenied. The one
exception is a double fault (a wanted write fails, then the wide entry's restore fails with ENOMEM): the
keys written inside it stay, the rest of its range is undenied, the probe reports `ProxyUnlimited` and
every refresh retries; deny-posture pods keep going through the gateway's L7 policy meanwhile. A swap
whose write fails puts the deleted entry back. A set that cannot fit removes nothing. If a write still
fails, no other old deny entry is removed in that pass and the gate counts
the gateway as down until a later write succeeds; stale allow entries are
still removed. A configured deny range that does not parse is reported and
also counts the gateway as down, since that range is not denied. After
every start the limit counts as not written until this process has written it
once, since a pinned map may hold a partial write. The gateway pods come from
an informer cache.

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
down, and a gateway pod that is gone is released at the next reconcile. A pin
that fails is tried again on every reconcile, and so is the removal of a pin
of a gateway pod that is gone. A pod
left with part of the programs (a failed attempt, or an adopted partial set)
gets a full new set attached before the old links go, so it is never without
a limit; when that attach fails, the old links stay. A terminating gateway pod
(with a deletion timestamp) stays limited while its cgroup exists; once the
cgroup is gone it is skipped, so it does not hold back the release of other
stale links.

**Capabilities.** The limit sits on the cgroup socket hooks. Raw and packet
sockets skip them, with `CAP_BPF` or `CAP_SYS_ADMIN` a process can detach
the links, with `CAP_NET_ADMIN` on the host network a process can add a
netfilter rule that sends a connection the hooks allowed somewhere else, and
`CAP_SYS_MODULE` loads any kernel code. Every
container of the gateway pod (init and ephemeral ones too) must therefore drop
ALL capabilities and add none of these back. node-agent still attaches the
limit to a pod that does not, but the gate counts the gateway as down while
any container could hold one of them: a privileged container holds all;
`NET_RAW` is in the runtime's default set, so it is held unless dropped (by
name or `ALL`); `NET_ADMIN`, `BPF`, `SYS_ADMIN` and `SYS_MODULE` are not, so
they are held only when added (by name or `ALL`). An init container that has
finished still counts: it ran in the pod's cgroup before the limit was
attached, and a netfilter rule or a BPF attachment it made outlives it.

One exception: an added `BPF` is not counted on a container that is not
privileged, runs as an explicit non-root user (its own `runAsUser` or the
pod's) and sets `allowPrivilegeEscalation: false`. The gateway's processor
needs it in the bounding set, because the runtime's default seccomp profile
(containerd's and Docker's) allows `bpf(2)` only when `CAP_BPF` or
`CAP_SYS_ADMIN` is in the bounding set. Runtimes set no ambient capabilities,
so a binary without file capabilities runs with none. A file capability
(`setcap cap_bpf+ep`) does make it effective, even with `no_new_privs`:
containerd puts an added capability in the permitted set too, and
`no_new_privs` only caps what an exec gains at the permitted set it had
(`cap_bprm_creds_from_file` in `security/commoncap.c`). Even then it reaches
only what the next section grants the processor: read-only fds of `conns` and
`bindings`, and `bindings` is read-only to programs as well. The other pins are
0600 and `BPF_*_GET_FD_BY_ID` needs `CAP_SYS_ADMIN`, so it gets no other map
and no link, and loading a cgroup socket program needs `CAP_NET_ADMIN`.
And any container that mounts the host bpffs (a hostPath of `/sys/fs/bpf`, a
directory below it, or one above it such as `/`) must meet the same three
conditions, or the gate counts the gateway as down: as uid 0 it owns the 0600
pins and could write the limit's maps or detach its links with no capability.
A mount's fixed `subPath` is joined to the hostPath first, so `/` with
`subPath: var/log` does not count and with `subPath: sys/fs/bpf` does; a
`subPathExpr` is judged by the whole volume.

Without the blue/green handoff (see "Gateway upgrades"), so the gateway pod
needs no privileged init container, node-agent sets
`net.ipv4.tcp_migrate_req=1` in the node's network namespace each time the
redirect starts (from a thread that entered `/proc/1/ns/net`, through the
host's `/proc`): during a surge rollout, connections queued on the old Envoy's
`SO_REUSEPORT` listeners move to the new one instead of being reset. A
failure (a kernel before 5.14, a read-only host `/proc`) is reported and does
not stop the redirect.

The health gate counts the gateway as down while the last reconcile found a
gateway pod on the node, including one that is still starting, with no limit
attached, found no gateway pod with one, or found a gateway pod that is not
limitable or could hold an escape capability (or, with the netns upstream,
could make 32-bit system calls). Each
probe uses that result and only checks that the links are still attached; it
lists nothing. A probe that finds the gateway unlimited asks for a reconcile,
at most once per reconcile interval, and a new gateway pod is seen at the next
reconcile (one runs on every pod change).

One exception: the kubelet makes a new pod's cgroup a moment after the pod is
listed on the node. A gateway pod with no container started yet (none running,
terminated or restarted) whose cgroup does not exist yet holds no process, so
it does not count the gateway as down. The reconcile skips it, and each probe
checks for its cgroup and attaches the limit as soon as it exists, before it
answers. A probe attaches only for the latest reconcile: a probe that read an
older result does not attach to a pod that a later reconcile dropped (for
example, a pod that no longer matches the selector). It still counts such a
pod as limited while the pod has all the programs, so it does not report a
limited gateway as down. Without this exception, a probe in that moment of a blue/green handoff
failed the node open for `HealthyFor`, while the old pod still served; the
recovery then closed the streams opened direct meanwhile. The handoff does not
move to such a pod until its limit is attached. A missing cgroup of a pod with
a started container is still an error, so a wrong cgroup path is never
skipped.

The programs need Linux 5.7 (`cgroup/getsockopt` and cgroup links) and
`openat2`, and the socket kill needs 6.5. These are technical limits: sandbox
policies are supported on Linux 6.12 or later (see
[supported kernels](sandbox-policy.md#shared-engine-supported-kernels)). Before 5.7 the redirect
does not load, the manager retries, and nothing is redirected. A pin left by
an earlier version for a program this one lacks is removed at start.

## Socket kill

A connection that a pod opened before it was bound is not redirected, and can
carry requests for hours. `KillDirect` closes such connections with a
`bpf_sock_destroy` socket iterator: every outbound TCP connection of the
binding that the redirect would now send to the gateway or refuse, in-cluster
ones included. A socket is the binding's when its cgroup, or the nearest
cgroup above it with a `bindings` entry, carries the binding id, as the
connect programs decide; every other socket in the namespace (an unbound
container of the pod, a process that entered the namespace) is left alone, and
so is every socket when the kernel does not report its cgroup. Left alone too,
by the same rules as the connect programs: loopback and link-local
destinations, the gateway listener (where redirected connections go), live
`bypass` entries of the binding, and sockets whose cgroup is in `skip`. The
destination is read in full, so a real IPv6 connection made while the gate
failed open matches as well as an IPv4 or IPv4-mapped one. Sockets that are
not live connections (TIME_WAIT and the like) are skipped.

Inbound connections the pod accepted are left alone. The redirect's sockops
program marks every socket the kernel establishes as accepted (passive)
below the attach point, bound pod or not, in the `passive` socket-storage
map; the mark lives as long as the socket, so an accepted connection stays
open after its listener closes, and a connection the pod made never carries
it. A socket accepted before the redirect was first loaded has no mark; for
those the iterator runs twice over the namespace: the first pass notes the
listeners' family, address and port, and the second leaves alone a socket
of the same family on a listener's address and port, or on a wildcard
listener's port (`0.0.0.0` for IPv4 sockets, `::` for IPv6 sockets). An
accepted socket has its listener's family, so a dual-stack `::` listener's
IPv4 connections are IPv6 sockets with an IPv4-mapped address and still
match it, while an `IPV6_V6ONLY` `::` listener does not match an
IPv4-mapped socket, and a `0.0.0.0` listener does not match an IPv6 socket.
An outbound socket bound to a port that a listener on another address, or
of another family, uses is still killed. An unmarked accepted socket whose
listener has closed is killed. The application reconnects and the new
connection is redirected.

The iterator walks the network namespace of the thread that runs it. It needs
Linux 6.5. On an older kernel `KillDirect` returns `ErrKillUnsupported` and the
redirect itself still works.

## Pinned maps

Maps and links are pinned under one bpffs directory
(`kubescape-sandbox/http` on the host bpffs), so the redirect keeps running
while node-agent is down: connections still go to the gateway and `conns`
keeps filling (for `allow` pods, until the lease runs out). On the next start the loader reopens the maps with their
content and swaps its programs into the links that are already attached.
`Remove` detaches everything and deletes the pins.

Other components read three of the maps here, and the `bypass` map below. Their layout is a contract; the
constants and codecs are in `layout.go`, and `layout_test.go` fails when the
compiled object and the constants disagree.

| Map | Key | Value |
|---|---|---|
| `bindings` | cgroup id, u64 (8 bytes) | binding id u32, posture u8 (0 allow, 1 deny), gate u8 (0 redirecting, 1 failing open, 2 recovering), padded to 8 bytes |
| `conns` | the pod socket's address 16 bytes, port u16 (18 bytes) | cgroup id u64, pid u32, binding id u32, original destination address 16 bytes and port u16, padded to 40 bytes |
| `skip` | cgroup id, u64 (8 bytes) | u8 |

Integers are in host byte order, ports included. Addresses are in network
order, IPv4 in its IPv6-mapped form (`::ffff:a.b.c.d`). `conns.cgroup` is the cgroup whose binding
matched, so it is always a key of `bindings`. `conns.pid` is the thread group
id as the initial pid namespace sees it. `conns` is an LRU hash.

The directory also holds the `bypass` map, which node-agent fills from each
bound pod's `sandbox.kubescape.io/gateway-bypass` annotation; its layout and
the lookup the connect programs make are in
`docs/features/sandbox-gateway-bypass.md`. The redirect object declares the
same map, so both open one pin.

The directory also holds the loader's own maps (`pending`, `cfg`, `stats`, `passive`,
`proxy_deny`, `proxy_allow`, `proxy_stats`, `connector_cgroups`), one `link_<program>` pin per
attachment at the pods cgroup, one `link_proxy_<cgroup id>_<program>` pin per
gateway pod attachment and one `link_connector_<cgroup id>_<program>` pin per
connector attachment, and the empty `connector_seen_<ns>` directory (when the
connector was last seen guarded). They are not part of the contract, except that the
connector reads the gateway pods' cgroup ids from the `link_proxy_` names.

**Access.** The kernel creates every pin root-owned, mode 0600. After each
load, pins an earlier process left included, node-agent gives the group `sandboxPolicyGatewayProcessorGID` search on
the directory (root-owned, mode 0710) and read on `conns` and `bindings`
(mode 0640); every other pin stays 0600, and with the group 0 the directory
goes back to 0700 and the two maps to 0600. The gateway's processor mounts
only this directory (the host bpffs root is 0700 under systemd) and opens the
two maps read-only, as uid 65532 with `CAP_BPF` in its bounding set only (for
the seccomp profile; see "Capabilities"). Opening a pin checks the file mode (`BPF_OBJ_GET`
asks for read, or read and write, as the flags say), so the group gets no
writable descriptor, no other map and no link (a link opens only read-write),
and without write on the directory it cannot add, remove or replace a pin.
The fd's mode binds only the syscalls, though: a program that references the
map can write it whatever mode its fd was opened with. A process that can load
one (with `CAP_BPF` effective, see "Capabilities", or on a node with
`kernel.unprivileged_bpf_disabled=0`) could otherwise write through the
processor's fds. So `bindings` is created `BPF_F_RDONLY_PROG`: the verifier
refuses any program that writes it, node-agent's own included (they only read
it), and node-agent still writes it by syscall. `conns` cannot be: the sockops
program writes it. A forged `conns` entry changes what the gateway reads for
a connection: the original destination, and the cgroup and binding id, so the
workload lookup can return another workload and its policies. Only a process
in the gateway pod holds the fd, and the gateway already decides which policy
it applies, so a forged entry gives it nothing it could not do anyway; its
outbound limit stays on `proxy_allow` and `proxy_deny`, which it cannot open. A pinned `bindings` without the flag (an
older node-agent's) is replaced at the next load by a copy that has it (see
"How node-agent runs it"); a running processor still holds the old map, so restart the gateway
pods after that upgrade. Since Linux 5.19, `kernel.unprivileged_bpf_disabled` refuses only map
creation and program loading, so the kernel asks no capability to open and
read the maps.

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
gate and netns link tests anywhere. `TestNetNSLinksReal*` need root, the
`ip` command and the capabilities to create network and mount namespaces (the
privileged container below); without root or `ip` they skip, or fail when `CI`
is set: they create real named namespaces and check the inode matching,
the address check and the bind-mount fallback end to end. The kernel tests need root, cgroup v2 at
`/sys/fs/cgroup`, a bpffs at `/sys/fs/bpf`, the initial pid namespace and the
`ip` command, and are skipped otherwise. They create their own cgroups (the
programs attach at their parent), a dummy interface with their addresses, and
their listeners, so nothing else on the machine is redirected; loopback is
never redirected, so the destinations and the gateway are on the dummy
interface. They cover the redirect on any port, in-cluster destinations (a
pod IP and a ClusterIP go to the gateway), the bypass lookup with its expiry, the skip, an unbound pod, the bind rule, the move of
the attach point, real IPv6, and the kill, which counts and closes only
the test's own bound cgroups' sockets, so other sockets in the namespace (a CI
runner's) do not change the result. The kill tests include accepted
connections whose listener closed, and listeners of each family
(`TestKillListenerFamilies` drops the passive mark to test the listener pass).
`TestReplaceKeys*` check the deny map replacement on a full map.
`TestLeaseFailsAllowOpen` checks that a lapsed lease sends an `allow` binding
direct (any gate value) and keeps a `deny` one redirecting, and that a renewal
reports the lapse and sets the recovery flag; `TestLoadKeepsLease` that a
restart keeps the lease and the flag, a `cfg` without a lease starts fresh and
later layouts carry them; `TestGateAdoptsLapsedLease` that a process stopping
right after it renewed a lapsed lease leaves the recovery to the next one, which
resets the connection opened meanwhile.
`TestProcessorReadsOnlyItsMaps` runs a copy of the test binary as uid 65532
with no capabilities, reaching the pin directory as a mount of it would: it
opens `conns` and `bindings` read-only once the group is granted on the pins an
earlier load left, and is
refused before that, with another group, read-write, on the other maps and
links, and to remove or add a pin. `TestLookupSocketProcessorGroup` does the
same for the lookup socket, and checks that a symlink, a socket with a second
link and another user's socket are refused; `TestGatewayOptionsFromConfigCarriesEveryKey` checks that every
`sandboxPolicyGateway*` key reaches the service's options through
`integration.GatewayOptionsFromConfig`, which every main that runs the service
must use (a private build's own copy once dropped
`sandboxPolicyGatewayProcessorGID`). `TestLookupSocketRootOnlyUnderSetgidDir` checks
that group 0 is set under a setgid directory, and `TestLookupDirCreatedForProcessor`
that a directory node-agent creates lets the processor's group reach the socket
and an existing one is left alone. `TestProcessorProgramCannotWriteBindings`
gives that user `CAP_BPF`: a program writing `conns` through the read-only fd
loads, one writing `bindings` is refused by the verifier.
`TestGrantProcessor` checks the
modes and that a symlink is never followed; and `TestSetNetNSSysctl`, run from
a new namespace so both values start at 0, that the sysctl is set in
the namespace named and not in the caller's. The hook-order test also needs BPF
LSM to be active, and the kill tests need Linux 6.5.
`TestProxyPassthroughThroughEnvoy` runs only when `HTTPGW_TEST_ENVOY` names an
Envoy binary.

The guard tests (`connector_linux_test.go`) run a stand-in connector in its own
cgroup and a stand-in gateway as uid 65532 with no capability:
`TestPassedSocketSkipsTheGatewayLimit` is the negative control (a handed-out
socket ignores the limit on the gateway's cgroup); `TestGuardOnTheConnectorsCgroup`
checks connect, reconnect after `AF_UNSPEC`, bind, the option allowlist and
device binding, over IPv4 and IPv6; `TestGuardDropsListeners` that a listening
socket gets no connection (and does without the guard); `TestGuardOutlivesTheConnector`
that a replaced connector's cgroup keeps its guard across a restart until its
last socket closes, `TestRemoveKeepsALiveConnectorGuard` the same when node-agent
starts with the gateway off, and `TestGuardDetachedEarlyIsABypass` what an early detach
would allow. `TestConnectorOwnerEntries` covers the pinned mark (a failed pin,
then a restart) and orphan entries. `TestGatewayRefusesSourceRouting` covers the gateway pods' own
setsockopt rule, and `TestConnectorReadiness` and `TestConnectorGrace` the gate.

The connector's tests (`netnsconnector`, the same needs plus the host's cgroup
namespace: `--cgroupns=host`) build a pod and a destination namespace on veth
pairs: `TestConnectorKeepsThePodsAddress` (the destination sees the pod's IPv4
and IPv6 address, and the socket is owned by the gateway's uid),
`TestConnectorRefuses` (each refusal next to an accepted request, the check
request, a connection straight to the listener),
`TestConnectorServesOnlyAPinnedGuard` (a link attached but not pinned, then a
node-agent restart) and `TestConnectorNeedsAMemoryLimit`. `TestConnectorThroughEnvoy` runs stock Envoy as
uid 101 with no capability and sandbox-gateway's shim against the real
connector and guard; it runs only when `NETNSCONN_TEST_ENVOY` names an Envoy
binary and `NETNSCONN_TEST_SHIM` the shim.

One way to run them on a Linux host or VM, one container at a time:

```
docker run --rm --privileged --pid=host --cgroupns=host -v /sys/fs/bpf:/sys/fs/bpf \
  -v $PWD:/src -w /src/pkg/sandboxpolicy/httpgateway <golang image with iproute2> go test .
```
