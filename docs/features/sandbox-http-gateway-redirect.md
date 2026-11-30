# Sandbox policy http section: gateway redirect

The `http` section of a `SandboxPolicy` is enforced by a gateway that runs on
each node. node-agent's part is to send a bound pod's TLS connections to AI
addresses into that gateway and to record, in the kernel, which pod owns each
connection. The code is in `pkg/sandboxpolicy/httpgateway`.

The redirect is off by default. `sandboxPolicyGatewayEnabled` turns it on; the
keys are in `docs/CONFIGURATION.md`. The plan this was built from is
`docs/plans/2026-11-24-sandbox-http-gateway-redirect.md`.

## What the programs do

The package loads its eBPF programs with `cilium/ebpf` and attaches them once,
at the cgroup root. They are not Inspektor Gadget gadgets, because the gadget
runtime attaches no cgroup socket-address, sockops or iterator programs.

A task is covered when its own cgroup has an entry in the `bindings` map, or
else when a cgroup above it has one (the nearest one wins). For a covered task:

- A TCP connection to port 443 whose destination is in the binding's `ai_dsts`
  set is rewritten to the gateway listener (`cgroup/connect4`, and
  `cgroup/connect6` for an IPv4-mapped destination on a dual-stack socket).
- Once the connection is established, a sockops program writes its entry to
  `conns`, keyed by the socket's own address and port. The entry holds the
  bound cgroup, the pid, the binding id and the original destination. It is
  deleted when the socket closes.
- A connection made straight to the gateway listener is recorded the same way,
  with no rewrite.
- UDP to port 443 and real IPv6 to port 443 are refused with EPERM when the
  destination is in the same set, so the client falls back to TCP over IPv4.

Everything else keeps its own route: another port, a destination outside the
set, an entry that has expired, a destination in `exempt`, a task that is not
covered, and a binding whose gate is failing open. In that last case the UDP
and IPv6 refusals lift too.

A BPF LSM `socket_connect` program, such as the one the `network` section
uses, runs before the rewrite. It sees the destination the pod asked for, and
when it denies, the redirect never runs.

## Which pods are bound

`Decide` applies the rule to one pod. A pod is bound when all of these hold:

- a policy with an `http` section selects it, and that policy's `spec.mode` is
  not `off`;
- the pod has the annotation `sandbox.kubescape.io/gateway-prepared`, which the
  gateway's admission webhook sets when it injects the trust bundle;
- the annotation holds the fingerprint of the root CA that this node's gateway
  chains to.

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
new id is never one that a connection, an AI set entry or a binding left by an
earlier process still carries. When a binding goes, its `ai_dsts` entries go
with it. A static list of addresses from configuration is written to every
binding's set; the DNS feed (below) adds the rest.

The static list owns the AI set entries with expiry 0: an address removed
from the configuration is removed from every binding, also after a restart.
Any other writer of the set uses a nonzero expiry.

A pod is reported bound only once its AI set and all its binding entries are
written. When a write fails, the pod keeps its binding id and is retried on
the next reconcile, and it counts as newly bound until every write succeeds,
so its socket kill runs then. The lookup socket answers for each cgroup the
kernel already redirects. A pod also counts as newly bound when one of its
container cgroups gets its first entry and the pod cgroup above it is not
bound: that container's connections were direct until then.

The reconciler never changes the gate value of an entry it rewrites; that
value belongs to the health gate. A `deny` binding's gate is always
redirecting.

`ExemptSet` builds the `exempt` map's content: the cluster's pod and service
ranges, the node's own addresses, and extra ranges from configuration.

## DNS feed

The DNS feed (`Feed`, `dnsfeed.go`) fills each binding's `ai_dsts` set with
the addresses of the hosts its policies decrypt, and tells the gateway's node
controller about names learned under a pattern.

**Where the answers come from.** A `trace_dns` instance of the gateway's own
(`DNSGatewayTracer`, started when the redirect is on), which hands every query
and response straight from the gadget's callback to the feed; nothing goes
through the ordered event queue, which hands events to handlers about 100 ms
later. It attaches to every container's network namespace through the kube
manager but turns off the mount namespace filter: with that filter on, the
gadget drops every packet whose socket is not in its node-wide socket map
(16,384 entries), which any pod can fill to hide other pods' DNS. Packets are
attributed by network namespace only. The socket enricher still runs for it
(the gadget needs its BTF to load), but with the filter off a socket missing
from its map no longer drops a packet. A kernel test
(`TestDNSGatewayTracerFilterOffReachesTheLoadedProgram`) loads the gadget this
way and checks both cases. The runtime-detection DNS tracer is a separate
instance and is unchanged. Samples the gateway's instance loses are counted
and reported like dropped answers. `dDns` turns both off, and the feed then
has only the pre-resolved exact hosts.

**Which answers count, and for whom.** The gadget reports DNS packets in both
directions in every network namespace, so a pod could send a forged response
as easily as receive a real one. The hook gets queries as well as responses,
and the feed applies a response only when all of these hold, counting every
other one as dropped:

- it was received (`PACKET_HOST`), not sent;
- its network namespace is a bound pod's (a host-network pod has none of its
  own and gets no answers);
- node-agent paired it, in Go, with a query sent from that namespace in the
  last 10 seconds: same name and transaction id, sent from the port the
  response arrives on, to the address the response comes from. The feed keeps
  at most 256 queries per namespace, and a full table drops that namespace's
  own oldest query, so one pod's unanswered queries never affect another's.
  The gadget's own pairing (`latency_ns`) is not used: its query map is shared
  by the node and fills up;
- it came from one of that pod's nameservers: for a `ClusterFirst` pod the
  kubelet's `clusterDNS`, the cluster DNS service's address and endpoints
  (`sandboxPolicyGatewayDNSService`, default `kube-system/kube-dns`) and
  NodeLocal DNSCache at `169.254.20.10`, or `sandboxPolicyGatewayDNSServers`
  when set; for a `Default` pod the kubelet's `resolvConf` file; and the pod's
  own `dnsConfig.nameservers`. The kubelet's settings come from its flags or
  its config file, read only from a kubelet process in the host's PID
  namespace and only through clean absolute paths. If the DNS service's
  EndpointSlices cannot be listed, its own address is kept and the error is
  reported; node-agent needs `list` on `discovery.k8s.io` `endpointslices` and
  `get` on the service, in the service's namespace. A loopback address is never trusted: any pod can listen on
  its own loopback.

An answer then goes to that pod's binding only, for a name its own lists
cover: a name in `decrypt.exactHosts`, or under a `decrypt.hostPatterns` entry,
and not in `decrypt.passthrough`, merged over the pod's active policies.
Pattern syntax, the pattern width rule (`CheckWidth`, with the shared test
vectors), the hostname check and the passthrough subtraction are the node
controller's, so node-agent redirects exactly the names the gateway can
decrypt. A pattern that fails the width rule covers nothing and its traffic
stays direct. The cache scope of a binding is its binding id, which is never
reused, so a pod that gets a namespace inode another pod had inherits nothing
from it.

**Trust model.** What is guaranteed: a response counts only for the binding of
the pod in whose namespace it was received, and only within that binding's
share. A pod can still put addresses into its own set, by running its own
resolver behind one of its nameservers or forging a response in its own
namespace (with `NET_RAW`). That is the same class as a hardcoded IP or DNS
over HTTPS: it changes only which of the pod's own connections go through the
gateway, and the kernel `network` rules are the backstop for where it may
connect. Its effect on other pods is bounded by the caps below: it can fill
its own share and no more.

**Caps.** The name cache (`pkg/sandboxpolicy/dnscache`) is scoped per
binding, with a node scope for pre-resolved hosts. Bindings hold at most 64
names each and 16,384 in all, with 16 addresses per name; the node scope has
its own room of 4,096 names, so pods' answers never take it and a pre-resolved
host is refused only when policies list more than that (reported as an
error). An address the cache does not take is not written either. Entries
written from pods' own answers are capped at 32,768 in all, well below the
65,536 `ai_dsts` holds, and each binding's share is that total divided by the
bound pods, at most 256 and at least 16: no pod can take more than its share,
and up to 2,048 pods every one keeps room of its own. Pre-resolved entries
count against neither. Drops by reason are counted (`Feed.DropCounts`) and summarised at most
once a minute: at Info, or as a warning when answers were unpaired,
unattributed, from a server the pod does not use, or lost by the tracer, since
those send pattern hosts direct (exact hosts stay covered by pre-resolution).

**Expiry: the answer's TTL.** The gadget has no TTL field, but node-agent's
own DNS operator decodes the whole message, so it keeps the lowest TTL of the
answer's A and AAAA records (`answer_ttl`). An address expires that long after
the answer, raised to `sandboxPolicyGatewayDNSMinTTL` (30 s): a TTL of zero or
a few seconds would expire before the client connects, and clients that cache
answers connect after the TTL. It is also capped at
`sandboxPolicyGatewayDNSFixedTTL` (5 minutes), because an address can move to
another owner long before a day-long TTL ends. A pre-resolved address has no
TTL (the Go resolver does not give one) and gets that fixed expiry. The
kernel ignores an expired entry, so a new connection to an expired address
keeps its own route.

**Pre-resolution.** The feed resolves every exact host itself, as a fully
qualified name so search domains do not apply, so its addresses are there
before the first workload asks. A host seen for the first time is resolved
during the reconcile, before its pod is bound (at most two seconds; a host
that failed is tried again after 30 seconds); the cached addresses are written to a binding's set before its
binding entries (`Reconciler.Prime`). Every host is resolved again every
`sandboxPolicyGatewayDNSResolveInterval` (1 minute). node-agent resolves
through the cluster DNS; for rotating or geo DNS its answer can differ from a
pod's, and the pod's own answer then adds its addresses.

**Removal.** Every 10 seconds the feed drops expired names from the cache and
removes `ai_dsts` entries that have expired, or that it wrote for a name the
binding's lists no longer cover. An entry whose binding and address match a
live `conns` entry stays. Entries with expiry 0, and any address on the static
list, belong to the reconciler and are never written or removed by the feed; a gone binding's entries are the reconciler's to remove.
After a restart the feed does not know which name an earlier process's entry
was for, so such an entry stays until it expires.

**Sightings.** For a name under one of a binding's own patterns, learned from
that binding's own answers, the feed posts `{"name","addresses","bindingIds"}`
to the node controller's `POST /v1/sightings` on
`sandboxPolicyGatewaySightingsSocket` (`/run/kubescape-sandbox/gateway.sock`);
`bindingIds` are the bindings that learned the name and whose patterns cover
it. It posts when the name becomes live (its first answer, or the first after
all its addresses expired) and when that set of bindings changes, not on every
answer and not when only the addresses rotate. Each binding may post 20
sightings at once and one more every 3 seconds, from its own tokens: a name
waits in the queue of the binding that learned it, and a name another binding
already sighted costs nothing.
A post that fails is retried on the next sweep, and every live learned name is
posted again every 5 minutes, so a node controller that restarted or evicted
a name learns it back. Exact hosts and pre-resolved names are never posted:
the node controller decrypts exact hosts without a sighting.

**The race it does not close.** A pod that connects before its answer is
processed goes direct, is recorded only by the TLS tap, and nothing fails.
The hook keeps that window short; pre-resolution closes it for exact hosts.

The cache also answers `Resolve(scope, glob)`, which is what the `network`
section's `dnsName` targets need. It must not serve `dnsName` rules until
those lookups are attributed the same way, per container namespace; the
`network` section does not use it yet.

## Health gate

The redirect must not make a pod's AI calls depend on a gateway that is down,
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
pod may still hold direct connections to AI addresses.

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
four loops: the health gate, a reconcile every five seconds and on every pod,
container or policy change, the lookup socket, and the DNS feed.

Each reconcile lists the node's pods, keeps the ones that a policy with an
`http` section selects (a policy selects a pod when it selects one of its
declared containers), and adds each pod's prepared annotation, its pod cgroup
and the cgroups of its running containers. A failed listing changes nothing:
the bindings stay as they are.

The gateway listener is the node's first internal IPv4 address with
`sandboxPolicyGatewayListenPort`; the health listener is the same address with
`sandboxPolicyGatewayHealthPort`.

### Node status

For a policy with an `http` section, the policy's `SandboxPolicyNodeStatus`
carries an `http` block on a node that runs the redirect:

| Field | Meaning |
|---|---|
| `boundPods` | Pods the policy covers that are bound |
| `needRestart` | `<namespace>/<pod>` of covered pods that cannot be bound until they restart: no prepared annotation, another root, or no next root after a rotation window. At most 64 names; `truncated` is set when names were left out |
| `preAttachBypass` | Bound pods that may still hold direct connections to AI addresses, because the socket kill could not run for them |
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

## Socket kill

A connection that a pod opened before it was bound is not redirected, and can
carry requests for hours. `KillDirect` closes such connections with a
`bpf_sock_destroy` socket iterator: TCP connections to port 443 of an address
the redirect would now send to the gateway (a live entry of the binding's AI
set that is not exempt). The destination is read in full, so a real IPv6
connection made while the gate failed open matches as well as an IPv4 or
IPv4-mapped one. A connection that went through the gateway has the gateway as
its destination, so it never matches. Sockets that are not live
connections (TIME_WAIT and the like) are skipped. The application reconnects
and the new connection is redirected.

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

Other components read four of the maps. Their layout is a contract; the
constants and codecs are in `layout.go`, and `layout_test.go` fails when the
compiled object and the constants disagree.

| Map | Key | Value |
|---|---|---|
| `bindings` | cgroup id, u64 (8 bytes) | binding id u32, posture u8 (0 allow, 1 deny), gate u8 (0 redirecting, 1 failing open, 2 recovering), padded to 8 bytes |
| `ai_dsts` | binding id u32, address 16 bytes (20 bytes) | expiry u64, on the clock of `bpf_ktime_get_ns`; 0 never expires |
| `conns` | the pod socket's address 16 bytes, port u16 (18 bytes) | cgroup id u64, pid u32, binding id u32, original destination address 16 bytes and port u16, padded to 40 bytes |
| `exempt` | LPM trie: prefix length u32, address 16 bytes (20 bytes) | u8 |

Integers are in host byte order, ports included. Addresses are in network
order, IPv4 in its IPv6-mapped form (`::ffff:a.b.c.d`); an IPv4 prefix in
`exempt` is stored 96 bits longer. `conns.cgroup` is the cgroup whose binding
matched, so it is always a key of `bindings`. `conns.pid` is the thread group
id as the initial pid namespace sees it. `conns` is an LRU hash.

The directory also holds the loader's own maps (`pending`, `cfg`, `stats`) and
one `link_<program>` pin per attachment. They are not part of the contract.

## Building the eBPF objects

The compiled objects and their Go bindings are committed
(`redirect_bpfel.*`, `sockkill_bpfel.*`, `testdata/lsmprobe.bpfel.o`), so
building node-agent needs no clang. After changing a `.bpf.c` file, rebuild
them and commit the result:

```
make httpgateway-bpf
```

## Tests

`go test ./pkg/sandboxpolicy/httpgateway/` runs the layout tests anywhere. The
kernel tests need root, cgroup v2 at `/sys/fs/cgroup`, a bpffs at
`/sys/fs/bpf` and the initial pid namespace, and are skipped otherwise. They
create their own cgroups and loopback listeners and bind only those, so
nothing else on the machine is redirected. The hook-order test also needs BPF
LSM to be active, and the kill test needs Linux 6.5. `TestDNSFeedOnKernelMaps`
runs the DNS feed against the real maps: a connection before the answer goes
direct, the next one reaches the gateway, and once the answer's expiry has
passed a new one goes direct again.
