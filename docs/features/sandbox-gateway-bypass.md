# Sandbox policy http section: gateway bypass

A pod bound to the sandbox gateway can take destinations out of the gateway
with one annotation. Connections to those destinations go direct: they are not
decrypted and the gateway never sees them. The kernel `network` rules still
apply to them. This is how the Kubernetes API, mTLS services (in-mesh
services included), pinned clients and SSH keep working.

node-agent parses the annotation of every bound pod, turns its entries into
addresses, and writes them into the pinned `bypass` map. The code is in
`pkg/sandboxpolicy/httpgateway` (`bypass*.go`) and
`pkg/sandboxpolicy/dnscache`.

The annotation is the only per-pod exception to the redirect. In-cluster
destinations (pod IPs, ClusterIPs, node addresses) are redirected like any
other, and there is no node-wide or operator-configured exemption; only
loopback, unspecified and link-local destinations, the gateway listener and
mesh proxy containers' own connections go direct without an entry. A pod that
must reach an in-cluster service directly (the API server, a service in a
mesh that requires mTLS) lists it here, as `kubernetes-api`, its ClusterIP or
a CIDR, or its full DNS name.

The connect programs and the socket kill read the map as "Contract for the
connect hook" below describes (`redirect.bpf.c`, `sockkill.bpf.c`).

## The annotation

```yaml
metadata:
  annotations:
    sandbox.kubescape.io/gateway-bypass: "kubernetes-api, *.mongodb.net:27017, 10.0.0.0/8:5432"
```

The value is a comma-separated list. Whitespace around an entry is ignored.
Each entry is one of these:

| Entry | Example | Meaning |
|---|---|---|
| `kubernetes-api` | `kubernetes-api` | The API server: the `default/kubernetes` ClusterIPs on the service's ports, and the ready addresses of its EndpointSlices on their ports. It takes no port of its own |
| Name | `db.example.com`, `db.example.com:5432` | The addresses the pod's own DNS answers gave for that name |
| Wildcard | `*.mongodb.net:27017` | The same, for any name under the suffix at any depth: `a.mongodb.net` and `cluster0-shard-00-00.abcde.mongodb.net`, but never `mongodb.net` itself or `evilmongodb.net` |
| IP address | `203.0.113.7`, `2001:db8::1`, `[2001:db8::1]:443` | That address |
| CIDR | `10.0.0.0/8:5432`, `[2001:db8::/32]:22` | That range |

An entry with no port covers every port. A port is a decimal number from 1 to
65535, with no sign and no leading zero. An IPv6 address or range with a port
goes in brackets; a bare IPv6 address takes no port (`2001:db8::1:443` is an
address). IPv4-mapped IPv6 forms are stored as IPv4.

The parser is strict. These are rejected:

- a wildcard that is not the whole leading label (`db*.example.com`,
  `db.*.example.com`, `*.*.example.com`), or whose suffix is a single label
  (`*.com`);
- a single-label name (`redis`): DNS answers carry the full name, so it would
  never match. Use the full name, for example
  `redis.default.svc.cluster.local`;
- a name whose last label is numeric, and an IPv4 address that does not parse
  (`10.0.0.256`, `010.0.0.1`);
- a CIDR with host bits set (`10.0.0.1/8`), and a range wider than /8 for IPv4
  or /16 for IPv6;
- the unspecified address, loopback (never redirected anyway), multicast and
  the IPv4 broadcast address;
- characters other than letters, digits and `.-:*/[]`, zones (`%eth0`), and
  `kubernetes-api` with a port.

Limits: the value is at most 4096 bytes (a longer value applies nothing), at
most 64 distinct entries (the rest are skipped), and an entry at most 260
bytes. Duplicate entries count once.

A bad entry never fails the pod. It is skipped, the other entries still apply,
and node-agent reports it once per annotation change, with the pod, the
entry's position, the entry (quoted and cut to 64 bytes) and the reason.

The annotation is read on every reconcile, so `kubectl annotate pod` applies
within seconds without a restart. Removing an entry, or the annotation,
removes its map entries on the next reconcile.

## Rules

These are deliberate choices, beyond the bare format:

- **Wildcard depth.** `*.<suffix>` matches any name with one or more labels
  in front of the suffix, never the suffix itself. The suffix needs at least
  two labels, and `*` is allowed only as the whole leading label.
- **Range width.** An IPv4 range must be /8 or longer and an IPv6 range /16 or
  longer. A wider range is not a bypass but leaving the sandbox; drop the
  sandbox label instead.
- **`kubernetes-api` ports.** The keyword covers the API server only on its
  own ports: the `default/kubernetes` service ports on its ClusterIPs, and the
  EndpointSlice ports on its endpoints (every port only when a slice lists
  none). It takes no port of its own.
- **Forgery quarantine.** A DNS response seen leaving a pod with its
  nameserver's source address drops every name the pod learned, with their
  map entries, and its answers are ignored for 10 minutes (see "Forged
  answers").
- **No names for pods that can forge answers.** Name entries are resolved only
  when every container of the pod (init and ephemeral ones included) drops
  `NET_RAW`, with `drop: [NET_RAW]` or `drop: [ALL]`, and does not add it
  back. A pod with a privileged container, or a container that adds
  `NET_ADMIN`, `SYS_ADMIN` or `ALL`, gets no name entries resolved, nor does a
  host-network pod. Its address, CIDR and `kubernetes-api` entries still
  apply, and the counts say why names are off (see "Forged answers").
- **No names with Istio's DNS capture.** Name entries are not supported with
  Istio's DNS capture (`ISTIO_META_DNS_CAPTURE`, the in-pod DNS proxy). The
  sidecar answers the pod's queries from inside the pod, and its replies are
  sent with the nameserver's source address, so they look like forgeries and
  quarantine the pod. Address and CIDR entries are unaffected.

## Names

At `connect()` only an address is known, so a name has to become addresses.
node-agent uses the addresses the pod itself resolved, so a CDN or geo DNS
answer is the one the client got. It keeps a small cache per pod, fed by the
gateway's own `trace_dns` instance through a hook that runs before the event
queue. The cache keeps only names that match the pod's own annotation.

An answer counts only when all of these hold:

- it was received in the pod's own network namespace (attributed by the
  namespace inode; a host-network pod gets no names);
- it came from one of the pod's nameservers. These come from the pod's spec,
  as the kubelet writes its `resolv.conf`: for `ClusterFirst`, the kubelet's
  `clusterDNS` plus the ClusterIPs and endpoints of the `kube-system` service
  behind it (with socket-level load balancing the answer comes from an
  endpoint); for `Default`, the kubelet's `resolvConf` file; plus
  `dnsConfig.nameservers`. Loopback is never trusted. The `resolv.conf`
  inside the container is not read, because a process in the pod can rewrite
  it;
- it answers a query the same namespace sent to that nameserver within the
  last 10 seconds, with the same transaction id, local port and name. The
  query table holds 256 queries per namespace; a flood evicts only that
  namespace's oldest.

An answer is never shared with another pod, even one that lists the same name.

**Forged answers.** With `CAP_NET_RAW`, which container runtimes grant by
default, a process can send a DNS answer that carries its nameserver's source
address. On a CNI without anti-spoofing the node routes it back into the pod,
where it is received like a real answer. An `AF_PACKET` socket with
`PACKET_QDISC_BYPASS` sends it past the point where the tracer sees outgoing
packets, so node-agent cannot tell it from a real answer. Names are therefore
resolved only for pods whose containers all drop `NET_RAW`; for any other pod
the counts say "container may send raw packets (NET_RAW not dropped)". A
container runtime that leaves `NET_RAW` out of its default set still needs
the explicit drop, because node-agent cannot see the runtime's set.

A DNS response seen leaving the pod with its nameserver's source address,
which a real answer never does, is still treated as a forgery: node-agent
drops every name the pod has learned, removes their map entries, and ignores
the pod's answers for 10 minutes. The count is reported per pod. The packet
can be delivered just before its outgoing copy is seen; its addresses are
then removed a moment later. A process with `NET_ADMIN` or `SYS_ADMIN`, or a
privileged container, could forge answers that are not seen leaving (a tun
device, NAT rules), so for such a pod names are not resolved at all. In every
case the pod's address entries still apply.

**Bounds.** Each pod holds at most 64 names (a wildcard can match many), each
name at most 16 addresses, and the node at most 16,384 names. An address
expires after the answer's TTL, raised to 1 minute and capped at 15 minutes
(5 minutes when the TTL is unknown). The expiry is written into the map too,
so the kernel stops honouring an address on time even while node-agent is
down. A sweep every 10 seconds removes expired entries.

A connection made before a name's addresses are known goes to the gateway, as
if the annotation were not there. A name on a shared CDN address bypasses
every name on that address, because the map holds addresses.

## The bypass map

Pinned at `kubescape-sandbox/http/bypass` next to the redirect's maps. It is
an LPM trie, created by node-agent with the spec in `BypassMapSpec`. The
redirect object will declare the same map, so its loader adopts the pin;
`TestBypassMapSpecMatchesObject` fails if the two disagree.

| | Layout | Size |
|---|---|---|
| Key | prefix length u32, binding id u32, port u16, address 16 bytes, 2 bytes of padding | 28 bytes |
| Value | expiry u64, source u8 (1 address, 2 kubernetes-api, 3 name), 7 bytes of padding | 16 bytes |

Integers are in host byte order, ports included; port 0 means every port.
Addresses are in network order, IPv4 in its IPv6-mapped form. The prefix
length counts the binding and port bits too (48), so an entry always matches
its binding and port exactly: an IPv4 /8 has prefix length 48 + 96 + 8. The
expiry is on the clock of `bpf_ktime_get_ns`; 0 never expires. Map type
`BPF_MAP_TYPE_LPM_TRIE`, 65,536 entries, `BPF_F_NO_PREALLOC`.

Each pod has at most 512 entries. Addresses, CIDRs and the API server's
addresses are written first, so names cannot push them out. Entries past the
cap, and writes that fail, are counted.

The writer rewrites the whole map on every reconcile: entries of pods that are
no longer bound, including those an earlier process left, are removed. A new
answer rewrites only its pod's entries, at once, on the tracer's goroutine.

### Contract for the connect hook

For a bound pod's connect to `addr:port` (IPv4 in its mapped form), outside
loopback, unspecified and link-local destinations and the gateway's own
listener, and once the binding's gate is not failing open:

1. Look up `{176, binding, port, addr}`, then `{176, binding, 0, addr}`.
2. If either finds an entry whose expiry is 0 or later than
   `bpf_ktime_get_ns()`, the connection is bypassed: leave it alone and count
   it for the binding.
3. Otherwise redirect it as usual.

An LPM lookup returns only the longest match. So that an expiring entry never
hides a wider static one, the writer does not write a name's address that a
static entry of the same binding (on the same port or on every port) already
covers. The socket kill at bind time and on recovery skips bypassed
connections by the same rule. The programs count bypassed connections for the
node (`Stats().Bypassed`); a count per pod needs a per-binding counter, which
does not exist yet.

## Counts

`Manager.BypassCounts` returns, per bound pod: valid and rejected entries,
name entries and those with at least one live address, the pod's entries in
the map, entries dropped (cap or failed write), why names are off, and how
many forged answers were seen. Each policy's node status lists them in
`http.bypass` for the bound pods it covers that carry the annotation (see
"Node status" in `docs/features/sandbox-http-gateway-redirect.md`).

## Permissions

The API server reads are cached for 30 seconds: `get` on the
`default/kubernetes` service, `list` on services in `kube-system`, and `list`
on `discovery.k8s.io` EndpointSlices in `default` and `kube-system`. node-agent
also reads the kubelet's command line and config file through the host's
`/proc` and root mount to learn `clusterDNS` and `resolvConf`.

## Tests

`go test ./pkg/sandboxpolicy/httpgateway/ ./pkg/sandboxpolicy/dnscache/` runs
the parser (with `FuzzParseBypass`), the map layout, the writer against a fake
map with the kernel's longest-prefix lookup, and the name feed, anywhere.
`TestBypassMapKernelLookup` checks the same cases against a real LPM trie and
needs root and a bpffs at `/sys/fs/bpf`. The integration package's tests cover
the nameserver discovery and the API server's addresses with a fake client.
