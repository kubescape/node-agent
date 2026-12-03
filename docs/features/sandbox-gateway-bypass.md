# Sandbox policy http section: gateway bypass

A pod bound to the sandbox gateway can take destinations out of the gateway
with one annotation. Connections to those destinations go direct: they are not
decrypted and the gateway never sees them. The kernel `network` rules still
apply to them. This is how the Kubernetes API, mTLS services, pinned clients
and SSH keep working.

node-agent parses the annotation of every bound pod, turns its entries into
addresses, and writes them into the pinned `bypass` map. The code is in
`pkg/sandboxpolicy/httpgateway` (`bypass*.go`).

The `bypass` map is separate from `exempt`, the node-wide ranges that are
never redirected (cluster pod and service ranges, node addresses). A
destination is left alone if either says so; neither replaces the other.

**Status.** The writer is not run by the gateway manager yet, and the connect
programs do not read the map yet. Until they do, the annotation has no effect on traffic. "Contract for the
connect hook" below describes what the programs must do.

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
| Wildcard | `*.mongodb.net:27017` | The same, for any name with exactly one more label: `a.mongodb.net`, but not `mongodb.net` or `a.b.mongodb.net` |
| IP address | `203.0.113.7`, `2001:db8::1`, `[2001:db8::1]:443` | That address |
| CIDR | `10.0.0.0/8:5432`, `[2001:db8::/32]:22` | That range |

An entry with no port covers every port. A port is a decimal number from 1 to
65535, with no sign and no leading zero. An IPv6 address or range with a port
goes in brackets; a bare IPv6 address takes no port (`2001:db8::1:443` is an
address). IPv4-mapped IPv6 forms are stored as IPv4.

The parser is strict. These are rejected:

- a wildcard that is not the whole leading label (`db*.example.com`,
  `db.*.example.com`, `*.*.example.com`), or that covers a single label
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
and the error names the entry's position, the entry (quoted and cut to 64
bytes) and the reason.

## Names

A name or wildcard entry is resolved from a per-pod cache of the pod's own
DNS answers (`BypassNames`). Until that cache is wired in, name entries are
counted but write nothing.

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

`Apply` rewrites the whole map: entries of pods that are no longer bound,
including those an earlier process left, are removed. `Refresh` rewrites one
pod's entries after its names changed.

### Contract for the connect hook

For a bound pod's TCP connect to `addr:port` (IPv4 in its mapped form),
outside loopback and the gateway's own listener:

1. Look up `{176, binding, port, addr}`, then `{176, binding, 0, addr}`.
2. If either finds an entry whose expiry is 0 or later than
   `bpf_ktime_get_ns()`, the connection is bypassed: leave it alone and count
   it for the binding.
3. Otherwise redirect it as usual.

An LPM lookup returns only the longest match. So that an expiring entry never
hides a wider static one, the writer does not write a name's address that a
static entry of the same binding (on the same port or on every port) already
covers. The socket kill at bind time and on recovery must skip bypassed
connections by the same rule. Counting bypassed connections per pod needs a
counter the programs write; node-agent does not have one yet.

## Counts

`BypassWriter.Counts` returns, per bound pod: valid and rejected entries,
name entries and those with at least one live address, the pod's entries in
the map, and entries dropped (cap or failed write). The policy node status
has no field for them yet.

## Tests

`go test ./pkg/sandboxpolicy/httpgateway/` runs
the parser (with `FuzzParseBypass`), the map layout and the writer against a
fake map with the kernel's longest-prefix lookup, anywhere.
`TestBypassMapKernelLookup` checks the same cases against a real LPM trie and
needs root and a bpffs at `/sys/fs/bpf`.
