# enforce_network

Container egress enforcement with BPF LSM programs. It enforces an egress
network policy: destination CIDRs (IPv4 and IPv6), destination ports and port ranges,
and protocol (TCP, UDP or any), for `connect` and for every send with a
destination address (`sendto`, `sendmsg`, `sendmmsg`, TCP Fast Open, io_uring).

The gadget is built on the [common enforcement library](../common/README.md).
It depends only on Inspektor Gadget and that library. One instance runs per
node, with the same model as enforce_privilege:

- A **slot** is one combination of policy documents; containers with the same
  combination share it. Binding or unbinding a container is a live write to the
  `sbx2_net_bindings` map. The state maps are pinned by name (`../common/pin.h`,
  prefix `sbx2_net_`; `sbx1_net_` was the egress-only layout), so the next load re-opens them; the runtime then adopts
  the published slots and reserves their rule lists. Limits per node: 1024 containers, 64 slots, 32
  documents per slot, 16384 prefixes and 1024 rule lists (each slot counts its
  own lists).
- The policy maps are keyed by storage index (`../common/slots.h`): each slot
  has two buffers. A publication writes the inactive buffer (rule lists,
  prefixes, the slot header last) and flips the slot in one map write; the old
  buffer is deleted after a quarantine. `net_rules` is a pool: the runtime
  gives each publication its own list indexes and takes them back when its
  buffer is deleted. Programs cannot write the maps.

`policy/` parses and compiles policy documents; `runtime/` is the native
operator an owner drives with `runtime.WithConfig` and `runtime.GetBindings`.

Requires cgroup v2, kernel BTF and BPF LSM enabled (`bpf` in
`/sys/kernel/security/lsm`). A node without BPF LSM cannot run it. Build the
image with `make build` (it sets `IG_SOURCE_PATH`, see the library README).

## Programs

The gadget attaches `lsm/socket_connect` and `lsm/socket_sendmsg` (egress),
and `lsm/socket_bind`, `lsm/socket_listen` and `lsm/socket_accept` (listen).
They share the maps and the decision function (`net_decide` in
`network_policy.h`). Each program returns the verdict of an earlier BPF LSM
program when it is not 0, so it never replaces another deny
(`runtime/lsm_chain_kernel_test.go`, every hook in both attach orders). The
five hooks and their argument counts are those of Linux 5.7, where BPF LSM was
added; the loader checks the counts against the kernel BTF (`runtime.Hooks`).
The kernel tests (`network_kernel`) run on Linux 6.12 and 6.18, in CI as
described in [scripts/kernel-tests](../../../../scripts/kernel-tests/vm-run.sh) (`vm-run.sh` and `build.sh`).

## Policy

A policy document (YAML or JSON), parsed with `policy.Parse`. Full example:
[examples/policy.yaml](examples/policy.yaml).

```yaml
version: 1
name: example                # qualifies rule names in events
policy:
  mode: enforce              # audit | enforce | off
  egress:
    default: allow           # allow | deny
    defaultMode: enforce     # optional; else the policy mode
    rules:
      - name: no-test-net-1
        action: deny
        cidrs: [192.0.2.0/24, "2001:db8::/32"]
        except: [192.0.2.7/32]
      - name: no-dns-to-test-net-3
        action: deny
        proto: udp           # tcp | udp | any (default)
        cidrs: [203.0.113.0/24]
        ports: [{from: 53}, {from: 5300, to: 5399}]
  listen:                    # optional; absent allows every bind and listen
    default: deny
    rules:
      - name: loopback
        action: allow
        cidrs: [127.0.0.0/8, "::1/128"]
      - name: metrics
        action: allow
        cidrs: [0.0.0.0/0, "::/0"]
        ports: [{from: 9090}]
        proto: tcp
```

- A rule has a name, an action (`allow` or `deny`), an optional mode, an
  optional origin (copied to events), one or more CIDRs, optional port ranges
  (none = every port) and a protocol. Each section can set `defaultMode` and
  `defaultOrigin` for its default. Rule names are unique over both sections. A missing origin and an
  explicit `""` are different: only a present origin is reported.
- Resolution: an explicit deny beats an allow, an allow beats the default,
  independent of rule order. Each rule has its own mode.
- `except` (deny rules only) lifts that deny for prefixes inside its CIDRs. The
  other rules and the default still apply there.
- An IPv4 rule also matches IPv4-mapped IPv6 destinations (`::ffff:a.b.c.d`).
  An IPv6 rule never matches them, so `::/0` covers IPv6 only. IPv4-mapped
  CIDRs are rejected; write them as IPv4.
- `tcp` also matches MPTCP and `udp` also matches UDP-Lite. Other protocols
  (for example ICMP ping sockets) match only `any` rules and the default.
- **Several documents in one slot** combine by the shared
  [merge contract](../common/merge/CONTRACT.md): the union of rules; the
  default is deny if any document denies, with the strictest mode among the
  documents that agree; an audit deny never weakens another document's enforce
  default deny; an explicit allow still beats another document's default deny.

## How it decides

- **Scope.** Every task in a bound cgroup is judged; there is no arming.
  Container runtimes make no inet connect and no addressed send inside the
  container cgroup before the workload runs, so `docker run` and `docker exec`
  keep working under a default deny. A binding covers its exact cgroup; a
  subtree binding (a parent cgroup of containers, `BINDING_SUBTREE`) also covers its
  descendant cgroups. A task in a child cgroup of a Strict exact binding is a
  structural fault (see below).
- **Structural faults.** A bound cgroup whose slot has no policy (generation
  0), or a task outside a Strict exact binding's scope, is not treated as
  unbound. A Strict binding (its slot's mode is enforce, `BINDING_STRICT`)
  denies with `-EPERM` and counts a slot fault in `net_faults`; an Audit
  binding allows and counts it in `net_unevaluated`. Both count in `counters`
  slot 4. Every judged call of a bound task counts in `net_attempts` (per CPU),
  the denominator of the owner's fail rate (the reporting rule is in the
  feature docs; after each policy edit the new slot's window is empty, so the
  policy reads `Ready=Unknown` for about 60 s). The owner reads `net_faults`
  with `Bindings.SlotFaults`, and a nonzero count makes the binding's
  protection unconfirmed. Each fault also sends a verdict with hook `fault`,
  no destination, the slot and the slot's generation (0 when the slot has no
  policy): enforce when it denies, audit when it allows. The controller
  exports it with reason `operational_error`, as the file section does.
  The fault is found before the address is parsed, so every inet connect and
  addressed send of such a task reports one (within the report limit).
- **Unreadable addresses.** A connect, send or bind address that the program
  cannot read, or a local address that `listen` or `accept` cannot read, is
  not decided: it is handled as a fault (a Strict slot denies and counts it in
  `net_faults`, an Audit slot allows and counts it in `net_unevaluated`, both
  send a `fault` verdict). It never takes the default. An address that is
  read but is too short for its family or is not IPv4 or IPv6 is judged by
  the default of its direction.
- **Hooks.** `connect` and every send with an address, on AF_INET and
  AF_INET6 sockets. A send without an address (a connected socket) is not
  judged; its destination was judged at `connect`. A connected UDP socket that
  sends to another address is judged at that send. A TCP or MPTCP send with an
  address is judged when it sets `MSG_FASTOPEN` or the socket is closed (TCP
  Fast Open connects there); otherwise TCP ignores the address. A
  `MSG_FASTOPEN` send is judged on any socket state, because the state can
  change after the hook reads it. So on a connected socket a `MSG_FASTOPEN`
  send to a denied address fails with `EPERM` (the kernel alone returns
  `EISCONN`). The io_uring sends, `SEND_ZC` and `SENDMSG_ZC` included, pass
  through the same hook with their flags.
- **Address.** Parsed by the address family, not the socket family:
  an AF_INET6 UDP socket accepts a `sockaddr_in`, and an AF_INET socket sends
  to a `sockaddr_in` whose family is AF_UNSPEC. An AF_INET6 raw or L2TP/IP
  socket sends to a `sockaddr_in6` whose family is AF_UNSPEC (the kernel reads
  it as AF_INET6); other AF_INET6 sends with AF_UNSPEC use the peer and are
  not judged. `connect` with AF_UNSPEC (disconnect) is not judged. An address that is not IPv4 or IPv6 gets the
  default.
- **Listen.** A listen rule matches the local address and port that the
  socket serves on, never the peer: the peer of an accept is not known when
  `socket_accept` runs. The verdict carries them in `local`; `dst` stays
  empty (it is the destination of an egress verdict only).
  - `listen` on a stream or seqpacket socket (TCP, MPTCP, SCTP or any other
    protocol) is judged on the bound address and port; a socket that was not
    bound is judged as the any address with port 0 (the kernel picks the port
    after the hook).
  - `accept` is judged again on the listening socket, so a listener made
    before the binding, or before a change to a deny, stops accepting.
  - `bind` is judged for every socket type (TCP, UDP, UDP-Lite, raw, ping or
    any other protocol), on an explicit port only: a bind to port 0 is not
    judged. A stream bind is judged as well as its `listen`, because
    `socket_listen` runs before the kernel locks the socket: another thread
    that shares the socket could bind it after the check. A TCP client that
    binds an explicit local port is therefore judged by the listen rules.
    UDP: a bind to an explicit port is judged; receive itself is not (see
    Known limits).
  - Families and protocols follow the egress hooks: only AF_INET and AF_INET6
    sockets are judged (AF_UNIX, AF_VSOCK, netlink and packet sockets are not,
    as an AF_UNIX `connect` is not), and a protocol other than TCP or UDP
    matches only `any` rules and the default, so it is never allowed because
    it is not recognised.
  - The any address: a socket bound to `0.0.0.0` or `::` serves every address
    and is judged as that address. Only a CIDR that covers it matches
    (`0.0.0.0/0`, `::/0`, `0.0.0.0/32`), never `127.0.0.0/8`. A dual-stack
    AF_INET6 listener on `::` (`IPV6_V6ONLY` 0, the Linux default) also
    serves IPv4 but is judged as `::`, so an IPv4 rule such as `0.0.0.0/0`
    does not allow it.
  - An IPv4-mapped address (`::ffff:a.b.c.d`) is judged as IPv4, as on
    egress.
- **Deny** fails the connect, send, bind, listen or accept with `EPERM`
  before it happens. Audit allows and reports.
- The decision (`network_policy.h`) takes only a slot, a direction, an address
  and a protocol. Listen prefixes are keyed with the `NET_KEY_LISTEN` bit of
  the slot, so each direction has its own rules and default.

## Known limits

- Host names, DNS, TLS and HTTP are not judged; the policy is CIDRs only.
- Unix and packet sockets are not judged. An enforce deny (rule or default)
  with an unsupported proto, or a class resolved only in part, makes its
  policy `Ready=False` with reason `NotEnforceable`; the part that can enforce
  still enforces. An allow on such a part never weakens enforcement and keeps
  Ready.
- Listen, UDP and other datagram sockets: only a bind to an explicit port is
  judged. These receive under an enforce listen deny:
  - a socket bound to port 0, or never bound (the kernel gives it an
    ephemeral port at its first send), which receives on that port;
  - a socket bound before its container was bound, or before a deny applied
    to it (UDP has no listen or accept to judge again);
  - a socket passed in from outside the container.
  A listening stream socket passed in is judged at each accept.
- An AF_INET6 socket bound to `::` with `IPV6_V6ONLY` 0 also serves IPv4; it
  is judged as `::`, so a listen deny on an IPv4 range alone does not cover
  it (a deny on `::/0` or the default does).
- A task is judged by its cgroup at the time of the call.
- A socket that connected before its container was bound, or before a deny
  applied to it, keeps sending: a send without an address is not judged. A
  controller can prepare the slot in advance and bind a new container as soon
  as its cgroup exists. A live change to a stricter policy does not cut
  existing connections.
- SCTP is not covered. `SCTP_SOCKOPT_CONNECTX` goes through `security_sctp_bind_connect`, which has no program here.
- MPTCP extra subflows that the kernel path manager opens are not judged;
  only the connect of the MPTCP socket is.
- A bound cgroup covers its child cgroups to a depth of 31 levels only.
  Deeper cgroups are not judged.
- A raw socket with `IP_HDRINCL` writes its own IP header, so the address of
  the send is not the destination. Block raw sockets with the privilege
  section (drop the `NET_RAW` capability).

## Using it outside this repository

The same as enforce_privilege: a Go program drives it with
`runtime.WithConfig` and `runtime.GetBindings` (see
`runtime/runtime_kernel_test.go`, which loads the example file). There is no
`ig` command for it yet. The guard test in
`common/enforcement/portability_test.go` covers this folder.

## Maps and events

| Map | Content |
|---|---|
| `sbx2_net_net_slots` | pinned array (128), storage index → merged egress default `{rank, rule_id, origin_id, mode, generation}` and the documents whose egress default denies in enforce mode, then the same for the listen default (its mode and generation unused) |
| `sbx2_net_net_prefix` | pinned LPM trie (32768), `{prefixlen, storage (with `NET_KEY_LISTEN` for a listen rule), 16-byte address}` → rule list index; IPv4 stored IPv4-mapped; each entry lists every rule that covers the prefix |
| `sbx2_net_net_rules` | pinned array (2048, a pool shared by the publications), rule list index → up to 32 `{port range, protocol, rank, document, rule_id, origin_id}` |
| `sbx2_net_bindings`, `sbx2_net_slot_state` (pinned), `counters` | from the common library |

The `verdict` datasource shares `generation`, `cgroup`, `deny` and `mode` with
the other enforcement gadgets and adds `host_pid`, `rule_id`, `origin_id`,
`is_default`, `slot`, `comm`, `hook` (the program that judged), `dst` (address, port, protocol;
IPv4-mapped addresses as IPv4) and `local` (the same fields). `dst` is the
destination of a connect or send and is empty for bind, listen and accept;
`local` is the local address and port of bind, listen and accept and is empty
for connect and send. Only denies are reported (mode 1 = audit, the
connection was allowed). Rule and origin names are in the owner's compiled
policy (`RuleNames`, `Origins`). Origin id 0 means no origin; an explicit empty
origin has its own id. A default verdict (rule `default`) takes its origins from
`DefaultOrigins[slot]` for connect and send, and from
`ListenDefaultOrigins[slot]` for bind, listen and accept: the `defaultOrigin` of
the documents that agree with the slot's merged default of that direction. Reporting is limited to 100 events per CPU per
second; enforcement is never throttled.
