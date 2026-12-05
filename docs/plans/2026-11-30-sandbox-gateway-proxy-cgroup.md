# Sandbox gateway: original destination and the proxy pod's outbound limit

Two cgroup programs on the gateway pod's own cgroup, loaded by the redirect
loader in `pkg/sandboxpolicy/httpgateway`. The loader owns `conns`, and a proxy
that loaded its own limit could remove it. A NetworkPolicy does not cover a
host-network pod, so the limit has to be in the kernel.

## What the gateway does today

The gateway's redirect listener (port 18443 by default) sends a passthrough
connection through Envoy's `original_dst` listener filter, a `tcp_proxy` and
an `ORIGINAL_DST` cluster. The filter calls `getsockopt(SOL_IP,
SO_ORIGINAL_DST)` on the accepted socket. The redirect rewrites the
destination in `cgroup/connect4`, before netfilter, so the kernel has no NAT
entry to answer from. The answer has to come from `conns`.

## Which tuple answers the call

The pod's socket is `pod_addr:pod_port -> gateway_addr:18443` after the
rewrite. The sockops program keys `conns` by the pod socket's own address and
port. On Envoy's accepted socket the same pair is the peer: `bpf_sock.dst_ip4`
and `bpf_sock.dst_port` (network order). So the key is
`{::ffff:dst_ip4, ntohs(dst_port)}`, and `bpf_sock.src_port` (host order) is the
listener port.

## Steps

1. `bpf/redirect.bpf.c`, in the same object so the programs share `conns` and
   `cfg` with the redirect:
   - `proxy_getsockopt` (`cgroup/getsockopt`). For `SO_ORIGINAL_DST` at
     `SOL_IP` or `SOL_IPV6`: answer only for a socket whose local port is the
     gateway port in `cfg`, from the `conns` entry of its peer. At `SOL_IP` the
     answer is a `sockaddr_in` and exists only for an IPv4 destination; at
     `SOL_IPV6` it is a `sockaddr_in6`, a real IPv6 destination as recorded or
     an IPv4 one in its mapped form (`TestProxyOrigDstDualStack`). No entry,
     an entry whose destination is the gateway itself, any other socket, or no
     gateway configured: return 0, so the call fails with EPERM whatever the
     kernel would have said. Other options pass untouched.
   - `proxy_connect4`, `proxy_connect6`, `proxy_sendmsg4`, `proxy_sendmsg6`:
     refuse (EPERM) a destination in `proxy_deny` unless `proxy_allow` has it.
     `proxy_allow` is an LPM keyed by port then address, so an entry is either
     one address and port, or a range on any port (port 0).
   - Their counters in `proxy_stats`, a map of their own, so the pinned
     `stats` of a running node keeps its size.
2. `proxy.go` (no kernel): `ProxyAllow`, `ParseProxyAllow` ("ip:port",
   "[v6]:port", a CIDR or an IP for any port), `FixedProxyDeny` (loopback,
   `0.0.0.0/8`, `169.254.0.0/16`, `::1`, `::`, `fe80::/10`, `fd00:ec2::254`), and
   `ProxyDenySet`, which reuses `ExemptSet` for the pod and service ranges and
   the node addresses.
3. `proxy_linux.go`: `ReplaceProxyLimit(deny, allow)`,
   `ReplaceProxyCgroups(paths)` and `ProxyStats`. A path is relative to the
   cgroup root and opened with `openat2(RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS)`;
   the root itself is refused. When a path fails nothing is detached. Links are pinned as `link_proxy_<cgroup id>_<program>`
   in the redirect's pin directory, swapped to the new programs on `Load`, and
   unpinned when the cgroup is no longer wanted. `Remove` already removes
   every pin in the directory.
4. `ManagerOptions.Proxy`: called on every refresh, before the bindings. The
   maps are written before any attach.
5. Integration (`pkg/sandboxpolicy/integration/gateway_proxy.go`): the gateway
   pods are the pods on this node in the proxy namespace that match the
   selector; their pod cgroup comes from the same layout the bindings use. The
   deny set is the fixed ranges, the pod and service ranges
   (`ClusterCIDRReader`) and every node's addresses. The allow list is the
   configured one plus the API server address node-agent itself uses
   (`KUBERNETES_SERVICE_HOST`, `KUBERNETES_SERVICE_PORT`). A gateway pod is never
   bound by the redirect.
6. Configuration, read only when `sandboxPolicyGatewayEnabled` is true:
   - `sandboxPolicyGatewayProxyNamespace` (default: node-agent's namespace);
   - `sandboxPolicyGatewayProxyPodSelector` (default
     `app.kubernetes.io/component=sandbox-gateway`; must not be empty);
   - `sandboxPolicyGatewayProxyAllowedDestinations` (default empty: DNS and the
     OTLP endpoint have to be listed by the chart).
7. Docs: `docs/CONFIGURATION.md`, `docs/features/sandbox-http-gateway-redirect.md`.

## Tests

Kernel tests (`proxy_linux_test.go`, root, cgroup v2, bpffs; skipped
otherwise). Test addresses live on a dummy interface the test creates.

- `TestProxyOriginalDst`: a bound pod's connection to an AI address reaches a
  stand-in gateway in the proxy cgroup; `SO_ORIGINAL_DST` returns the address
  and port from `conns`, and dialing it reaches that listener. A connection
  with no entry, a call on another port, and an entry whose destination is the
  gateway get EPERM.
- `TestProxyOutboundLimit`: from the proxy cgroup (and a container cgroup
  below it), 169.254.169.254:443, a ClusterIP:443, a pod address, a node
  address and loopback are refused with EPERM; a public address is reached;
  an allowed address and port are reached and the same address on another
  port is not; an allowed range works on any port. The same connections from a
  sibling cgroup and from the test process itself are not refused.
- `TestProxyCgroupsLifecycle`: the root cgroup and a path outside it are
  refused; a cgroup no longer wanted is detached; a second `Load` adopts the
  pinned links and they keep refusing; `Remove` detaches everything.
- `TestProxyPassthroughThroughEnvoy` (runs only with `HTTPGW_TEST_ENVOY` set
  to an Envoy binary): Envoy with the same listener filter, `tcp_proxy` and
  `ORIGINAL_DST` cluster as the gateway's passthrough chain, in the proxy
  cgroup. A connection whose TLS ClientHello names a host that resolves to a
  node, pod, service or link-local address reaches the original destination
  from `conns`; one with no entry is reset; one whose recorded destination is
  link-local never reaches it.

Unit tests: `ParseProxyAllow`, `ProxyDenySet`, the config keys, the selection
of the gateway pods.

Every new test gets a negative control: the program change it guards is
reverted and the test is seen failing.

## What changed while building

- Returning 0 from the getsockopt program keeps the kernel's own error when
  it had one (ENOENT with no NAT entry), and gives EPERM only when the kernel
  had an answer. The program sets the return value to EPERM itself, so a miss
  fails the same way in both cases.
- `proxy_allow`'s key is 24 bytes, not 22: the struct is padded to the u32
  alignment, and the last two bytes are never inside a prefix.
- A link whose pin is removed is released after an RCU grace period, so the
  tests wait for a released limit instead of checking at once.
- The kernel tests ran on Linux 6.8 (arm64). `TestProxyPassthroughThroughEnvoy`
  ran with Envoy v1.40.2, the version the gateway pins.

## After review

- A spec whose pod or service range was never read is incomplete: deny
  entries are added and none removed, and the refresh reports an error. A
  missing range is a warning and the gauge
  `node_agent.sandbox_gateway.cluster_range_missing`.
- The gate counts the gateway as down while a gateway pod has no limit.
- The Nodes and the gateway pods come from informers, and the cluster ranges
  are read at most every 30 seconds.
- `fd00:ec2::/32` replaces `fd00:ec2::254`. Allow entries may not be ranges
  over the fixed deny set, nor the metadata addresses. The selector needs a
  positive term, and only host-network DaemonSet pods are attached.
- The getsockopt program zeroes `optlen` over a page on calls it passes on.
- Where the ranges cannot be detected (EKS VPC CNI), the operator listed the
  VPC range in `sandboxPolicyGatewayProxyDeniedCIDRs`, the replacement of the
  deprecated `sandboxPolicyGatewayExemptCIDRs`, which is read as it only when
  the new key is not configured. That key only denies ranges to the gateway
  pods; it never kept a destination off the redirect. Exact private endpoints
  inside it go into `sandboxPolicyGatewayProxyAllowedDestinations`.

## After in-cluster destinations were redirected too

Review reversed the in-cluster exemption: a bound pod's connections to pods,
services and nodes now go to the gateway, so the gateway must reach them.

- The default deny set is the fixed ranges only: loopback, `0.0.0.0/8`,
  link-local and the metadata addresses. `sandboxPolicyGatewayProxyDeniedCIDRs`
  adds to it. The pod and service ranges and the node addresses are gone from
  it, and with them the cluster range reads, the per-range entry kinds, the
  "range unknown" not-ready checks and the
  `node_agent.sandbox_gateway.cluster_range_missing` gauge.
- The Node informer is gone; the gateway pods still come from an informer.
- A deny write that cannot fit reclaims nothing, and one that fits never
  drops an old entry that overlaps a write still failing.
- `TestProxyOriginalDst` checks that a bound pod reaches a ClusterIP, a pod and
  a node through the gateway, and that the gateway is refused the metadata
  address; `TestProxyDefaultLimit` checks the same from the gateway's cgroup.
  The other kernel tests use a configured deny list that holds the test's
  cluster ranges.

## Not in this change

- Removing the gateway's loopback loop guard once passthrough no longer
  resolves SNI (a sandbox-gateway change).
- The chart values that pass the selector and the exceptions.
