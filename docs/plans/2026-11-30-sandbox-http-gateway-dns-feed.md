# Sandbox policy http section: DNS feed into the AI address set (SUB-9950)

Step-level plan for filling each binding's `ai_dsts` set from DNS answers,
reporting pattern names to the gateway's node controller, and pre-resolving
exact hosts. It builds on the redirect of
`docs/plans/2026-11-24-sandbox-http-gateway-redirect.md` (SUB-9947).

Two stacked pull requests. Each leaves `main` working with the feature off.

## What the code gives today

- The `trace_dns` gadget feeds `DNSTracer` in
  `pkg/containerwatcher/v2/tracers/dns.go`. The tracer's own operator
  (`NewDnsOperator`, `dnsoperator.go`) unpacks every packet with
  `golang.org/x/net/dns/dnsmessage` and writes the name, the addresses and the
  record counts into the event. It reads the TTL of each record but does not
  keep it. Events then go to the ordered event queue
  (`AddEventDirect`), which hands them to handlers about 100 ms later.
- The tracer starts only when `networkServiceEnabled` or
  `runtimeDetectionEnabled` is on, and never with `dDns`.
- `httpgateway.Reconciler.Apply` writes every bound pod's static AI set
  (expiry 0) before its binding entries, keeps entries with a nonzero expiry
  for live bindings, and removes all entries of a binding that is gone. The
  kernel ignores an entry whose expiry has passed; removing it is left to the
  DNS feed.
- `httpgateway.Policy` carries a policy's ref, `Off` and `Deny`, not its
  `decrypt` lists. `sandboxpolicy.HTTPPolicy` has the parsed spec.
- The node controller (kubescape/sandbox-gateway, `internal/gatewaysock`)
  serves `POST /v1/sightings` on `/run/kubescape-sandbox/gateway.sock`, body
  `{"name","addresses":[...],"bindingIds":[...]}`, answer
  `200 {"changed": bool}`, body limit 64 KiB. It uses only `name`; it keeps a
  sighted name that waits for a slot, so one post per name is enough. This is
  the shape the ticket gives.

## Decisions

- **TTL.** The gadget has no TTL field, but node-agent's own operator holds
  the decoded message, so the TTL is available. The operator adds a field,
  `answer_ttl`: the lowest TTL among the answer's A and AAAA records. An
  address from an answer expires after that TTL, raised to a floor
  (`sandboxPolicyGatewayDNSMinTTL`, default 30 s), because a TTL of 0 or a
  few seconds would expire the entry before the client connects, and clients
  that cache answers (the JVM caches for 30 s) connect after the TTL.
  Pre-resolved addresses come from the Go resolver, which gives no TTL; they
  get the fixed expiry `sandboxPolicyGatewayDNSFixedTTL`, default 5 minutes.
- **Hook point.** The tracer gets an option that calls a hook from inside the
  gadget's subscribe callback, before the event is copied and queued. The hook
  is set late (the sandbox service starts after the tracers are built), so it
  is an `atomic.Pointer` holder created in `cmd/main.go` and passed through
  `containerwatcher.ThirdPartyTracers`.
- **The tracer runs for the gateway.** When the gateway is on, the DNS tracer
  starts even with network tracing and runtime detection off; in that case it
  only calls the hook and queues nothing. `dDns` still turns it off; the feed
  then has only the pre-resolved exact hosts.
- **One cache, node-wide.** Answers from every container go into one
  name-to-address cache. A binding gets the addresses of every live name its
  own lists cover, whoever resolved it; that is what pre-resolution does too.
  The cache stores only names some user has asked for (`SetInterest`), with a
  cap on names and on addresses per name, so a pod resolving random names
  under a pattern cannot grow it without bound.
- **Matching** follows the node controller exactly: the same pattern syntax
  (`*.` is one or more leading labels, `*` inside a label stays in that label),
  the same width rule (copied with its test vectors), and the same
  `passthrough` subtraction. A pattern that fails the width rule matches
  nothing, so its traffic stays direct. A name in a binding's passthrough list
  is not added to that binding's set.
- **Sightings.** A name that one of a binding's patterns covers is posted when
  it becomes live (first answer, or first answer after all its addresses
  expired) or when the set of bindings whose patterns cover it changes, not
  per answer and not when only its addresses rotate (the node controller does
  not use them). A failed post is retried on the next sweep.
- **Removal.** A sweep every 10 seconds removes `ai_dsts` entries that have
  expired or that no binding's lists cover any more, except an entry whose
  binding and address match a live `conns` entry. Entries with expiry 0 belong
  to the static set and are never touched.
- **`dnsName`.** The cache answers `Resolve(glob)` and calls subscribers on a
  change, which is what the `network` section needs for `dnsName`. Wiring it
  into the `network` section's translation and the 30-second warm-up changes
  what that section enforces and is not done here (see "Not in this ticket").

## Pull requests

### PR 1: plan, name cache, gadget hook

- `docs/plans/2026-11-30-sandbox-http-gateway-dns-feed.md` (this file).
- `pkg/sandboxpolicy/dnscache`:
  - `pattern.go`: `Match(pattern, name) bool` and `Normalize(name)`, the node
    controller's syntax.
  - `cache.go`: `Answer{Name, Addrs, TTL, HasTTL}`; `Cache` with
    `New(Options{MaxNames, MaxAddrs, Now})`, `SetInterest(owner, globs)`,
    `Add(name, addrs, expiry) (changed bool)`, `Addrs(name)`,
    `Resolve(glob)`, `Names()`, `Expire() (gone []string)`, `Subscribe(fn)`.
    Expiry is in kernel monotonic nanoseconds.
  - `hook.go`: `Hook` with `Set(func(Answer))` and `Deliver(Answer)`.
  - `clock_linux.go`, `clock_other.go`: `MonoNow()`, `CLOCK_MONOTONIC`, the
    clock of `bpf_ktime_get_ns`.
- `pkg/containerwatcher/v2/tracers/dnsoperator.go`: the `answer_ttl` field.
- `pkg/containerwatcher/v2/tracers/dns.go`: `WithDNSAnswerHook(*dnscache.Hook,
  queue bool)`; the hook gets every response with A or AAAA answers,
  before the queue.
- `pkg/containerwatcher/container_watcher_interface.go`: `DNSAnswers` on
  `ThirdPartyTracers`; the tracer factory passes it on; `IsEnabled` also
  when the gateway is on.

Tests, failing first:

1. `dnscache/pattern_test.go`: the node controller's match cases.
2. `dnscache/cache_test.go`: a name outside every interest is not stored; a
   repeated answer reports no change and a new address does; `Expire` drops a
   name once all its addresses expired; `Resolve` serves an exact name and a
   glob; the caps hold.
3. `tracers/dns_hook_test.go`: a packed DNS response through the operator's
   decode gives the lowest A/AAAA TTL; the hook sees name, addresses and TTL;
   a query and a response without addresses do not call it; with queueing off
   the event callback is not called.

### PR 2: the feed

Package `pkg/sandboxpolicy/httpgateway`, file `dnsfeed.go`, tested without a
kernel (the maps are an interface), plus one kernel test.

- `Policy` gains `ExactHosts`, `HostPatterns`, `Passthrough`; `gatewayPods`
  fills them from `HTTPPolicy` (new field `Decrypt`).
- `width.go`: `CheckWidth`, copied from the node controller with
  `testdata/host_pattern_vectors.json`.
- `Feed`, from `NewFeed(FeedOptions{Maps, Cache, Post, Resolve, MinTTL,
  FixedTTL, ResolveEvery, Report})`:
  - `Answer(dnscache.Answer)`: the hook. Into the cache; for every binding that
    covers the name, `SetAIDst` with the expiry, unless an equal or later
    expiry was already written; queue a sighting when the name changed.
  - `SetBindings([]PodState)`: the bindings and their lists after each
    `Apply`; updates the cache interest.
  - `Prime(binding, pod)`: called by `Reconciler.Apply` for every bound pod
    before its binding entries are written (new optional hook
    `Reconciler.Prime`), so pre-resolved and cached addresses are there at
    bind.
  - `ResolveNew(ctx, pods)`: resolves exact hosts never tried before, with a
    two-second bound; `Manager.Refresh` calls it before `Apply`.
  - `Run(ctx)`: the sweep (10 s), re-resolution of every exact host
    (`ResolveEvery`), and the sighting poster.
- `sightings.go`: `NewSightingsClient` posting over the unix socket, 1 s timeout.
- `ManagerOptions.DNS` with the hook and the options; the manager builds the
  feed, sets the hook, and stops both on `Close`.
- Configuration: `sandboxPolicyGatewaySightingsSocket` (default
  `/run/kubescape-sandbox/gateway.sock`, empty posts nothing),
  `sandboxPolicyGatewayDNSMinTTL` (30 s), `sandboxPolicyGatewayDNSFixedTTL`
  (5 min), `sandboxPolicyGatewayDNSResolveInterval` (1 min);
  `docs/CONFIGURATION.md`.
- `docs/features/sandbox-http-gateway-redirect.md`: the DNS feed section, with
  the TTL decision.

Tests, failing first (`dnsfeed_test.go` unless noted):

1. A and AAAA answers land in the binding whose lists cover the name, and in
   no other binding.
2. A pattern name is posted once for repeated answers and new addresses,
   again when another binding's pattern covers it, and again after it fully
   expired and is answered again;
   an exact-only name is never posted; a failed post is retried.
3. An expired address is removed by the sweep; one with a live `conns` entry
   for that binding is kept; a static entry is never touched.
4. Pre-resolved exact hosts are written before the binding (`Prime` through
   `Apply`).
5. A name no binding covers, a name under a rejected pattern, and a name in
   the binding's passthrough list change nothing.
6. `width_test.go`: the shared vectors.
7. `redirect_linux_test.go`, `TestDNSFeedOnKernelMaps` (root, cgroup v2,
   bpffs): a bound pod connects before the answer and goes direct with no
   error and no `conns` entry; after `Answer` the next connection reaches the
   gateway; once the expiry has passed the next connection goes direct again.
8. `sightings_test.go`: the body the node controller's handler decodes (its
   struct copied into the test), over a unix socket.

## What changed while building

- The TTL is also capped at `sandboxPolicyGatewayDNSFixedTTL`, so a day-long
  TTL does not keep an address that may have changed owner.
- The feed writes only the addresses the cache took (past its caps the sweep
  would otherwise remove a live entry), never writes or removes an address of
  the static set, and stops writing once the manager closes.
- A name that is answered again after expiring is sighted again even when no
  sweep ran in between.

- Independent review found the node-wide cache let any pod inject addresses
  into other pods' sets: the gadget reports DNS packets in both directions.
  The decision "one cache, node-wide" is replaced: an answer counts only when
  it was received, paired with a query, in a bound pod's namespace, from one
  of that pod's nameservers, and it goes to that pod's binding only. The cache
  is scoped per namespace, with caps per namespace, per name and for the node,
  and every drop is reported. Sightings are rate limited per binding and
  reposted every 5 minutes. Pre-resolution uses fully qualified names and
  retries a failure after 30 seconds.

- A second review found the gadget's query pairing fails open (its shared
  1,024-entry query map, filled by unanswered queries, zeroed every later
  answer's latency) and that shared caps let a self-poisoning pod starve
  others. node-agent now pairs responses with queries in Go, per namespace;
  each binding has its own share of names and entries, its own sighting
  tokens and its own cache scope (keyed by binding id, so a reused namespace
  inode inherits nothing); the node scope has room of its own. Nameservers
  come from the kubelet's settings and a configurable DNS service, and
  loopback addresses are never trusted.

- A third review found the gadget's mount namespace filter depends on its
  node-wide socket map, which any pod can fill to hide other pods' DNS. The
  gateway now runs its own `trace_dns` instance without that filter,
  attributed by network namespace only, and the runtime DNS tracer is back to
  its behaviour on main. The per-binding share shrinks with the number of
  bound pods; a failed EndpointSlices list keeps the service address; the
  kubelet is read only from the host PID namespace through clean paths; lost
  tracer samples are reported.

## Not in this ticket

- `dnsName` in the `network` section: making it enforceable needs the
  translator to take addresses from `Resolve`, recompile on every change, and
  the 30-second warm-up per container start. That changes kernel enforcement
  and gets its own ticket; the cache is the part it needs.
- Chart (SUB-9952): `get` on the DNS Service and `list` on
  `discovery.k8s.io` `endpointslices` in its namespace (default
  `kube-system`); without the list the service address is still trusted, but
  not its endpoints.
- Chart: the node-agent pod's mount of `/run/kubescape-sandbox` is the same
  one the lookup socket uses (SUB-9952).
- The time from DNS answer to map entry on EKS, and the first decrypted call
  to a pattern host after its sighting: no test cluster exists, so it is left
  for Validation.
