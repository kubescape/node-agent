// SPDX-License-Identifier: GPL-2.0
// Copyright 2026 The Kubescape Authors

// Gateway redirect for the http section of a sandbox policy.
//
// Attached once at the kubelet's pods cgroup, except the proxy_ programs at
// the end of the file. A task is covered when its cgroup, or the nearest bound
// cgroup above it, has an entry in `bindings`. For a covered task:
//
//   cgroup/connect4, connect6  every TCP connection is rewritten to the
//       node's gateway listener, and the original destination is kept under
//       the socket cookie. A connection straight to the gateway listener is
//       recorded too, with no rewrite. UDP to port 443 is refused (EPERM) so
//       QUIC falls back to TCP. Real IPv6 goes to the IPv6 listener, or is
//       refused when there is none.
//   cgroup/sendmsg4, sendmsg6  the same refusal for unconnected UDP.
//   sockops                    when the connection is established the record
//       moves to `conns`, keyed by the socket's local address and port and
//       the gateway listener port it connected to; it is deleted when the
//       socket closes. Every accepted socket below the attach
//       point, bound or not, is marked in `passive`.
//
// Checked in this order, each one leaving the call alone: loopback, unspecified
// and link-local destinations (IPv4 and IPv6), a task whose own cgroup is in
// `skip`, an unbound task, a binding whose gate is failing open, an allow
// binding while node-agent's lease in `cfg` has run out, and a live `bypass`
// entry of the binding. In-cluster destinations (pods, services,
// nodes) are redirected like any other.
//
// The layout of `bindings`, `conns`, `skip` and `bypass` is a contract with
// the readers of the pinned maps (layout.go, bypass_map.go). Integers are in
// host byte order; addresses are 16 bytes in network order, IPv4 in its
// IPv6-mapped form.

#include <linux/bpf.h>
#include <linux/types.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

char LICENSE[] SEC("license") = "GPL";

#define AF_INET 2
#define AF_INET6 10
#define IPPROTO_TCP 6
#define IPPROTO_UDP 17

#define PORT_QUIC bpf_htons(443)
#define V4_MAPPED bpf_htonl(0xffff)

// Cgroup levels checked for a bound cgroup above the task's own.
#define MAX_CGROUP_LEVELS 12

#define GATE_REDIRECTING 0
#define GATE_FAILING_OPEN 1
#define GATE_RECOVERING 2

#define POSTURE_ALLOW 0

// Prefix length of a full bypass key: binding, port and address.
#define BYPASS_FULL_PREFIX (48 + 128)

struct binding {
	__u32 id;
	__u8 posture; // 0 allow, 1 deny
	__u8 gate;
	__u8 pad[2];
};

struct conn_key {
	__u8 addr[16];
	__u16 port; // host order
	__u16 listener; // host order, the gateway listener port the pod connected to
};

struct conn {
	__u64 cgroup;
	__u32 pid; // thread group id in the initial pid namespace
	__u32 binding;
	__u8 addr[16]; // original destination
	__u16 port; // host order
	__u8 pad[6];
};

struct prefix_key {
	__u32 prefixlen;
	__u32 addr[4];
};

struct bypass_key {
	__u32 prefixlen;
	__u32 binding;
	__u16 port; // host order, 0: every port
	__u8 addr[16];
	__u8 pad[2];
};

struct bypass_value {
	__u64 expiry; // bpf_ktime_get_ns clock; 0: no expiry
	__u8 source;
	__u8 pad[7];
};

struct config {
	__u32 gateway_ip4; // network order; 0: no gateway, nothing is redirected
	__u16 gateway_port; // network order
	__u16 drain_port; // network order; 0: none. The listener the redirect left, still answered while it drains
	__u32 gateway_ip6[4]; // network order; all 0: real IPv6 is refused
	__u64 lease_until; // bpf_ktime_get_ns clock; node-agent renews it every probe round
	__u32 recovery_pending; // node-agent only: a lapse whose direct connections are not closed yet
	__u32 pad2;
};

// Read-only to every program: the gateway's processor holds a read-only fd, and a program it could load (with
// CAP_BPF, or unprivileged BPF on) could otherwise write through that fd. Only node-agent writes it, by syscall.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 16384);
	__type(key, __u64);
	__type(value, struct binding);
	__uint(map_flags, BPF_F_RDONLY_PROG);
} bindings SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 65536);
	__type(key, struct conn_key);
	__type(value, struct conn);
} conns SEC(".maps");

// Per-binding destinations from the bypass annotation (bypass_map.go).
struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(max_entries, 65536);
	__type(key, struct bypass_key);
	__type(value, struct bypass_value);
	__uint(map_flags, BPF_F_NO_PREALLOC);
} bypass SEC(".maps");

// Container cgroups whose own connections are never touched (mesh proxies).
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 16384);
	__type(key, __u64);
	__type(value, __u8);
} skip SEC(".maps");

// Accepted (passive) TCP sockets, marked when they are established: the kill leaves them alone.
struct {
	__uint(type, BPF_MAP_TYPE_SK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, __u8);
} passive SEC(".maps");

// Connections between connect and establish, by socket cookie.
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 65536);
	__type(key, __u64);
	__type(value, struct conn);
} pending SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct config);
} cfg SEC(".maps");

enum {
	STAT_REDIRECTED,
	STAT_RECORDED_DIRECT,
	STAT_ESTABLISHED,
	STAT_CLOSED,
	STAT_QUIC_REFUSED, // sendmsg
	STAT_IPV6_REFUSED,
	STAT_GATE_OPEN,
	STAT_BYPASSED,
	STAT_SKIPPED,
	STAT_UDP_CONNECT_REFUSED, // connect; also address sorting in getaddrinfo
	STAT_REDIRECTED6,
	STAT_LEASE_OPEN,
	STAT_MAX,
};

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, STAT_MAX);
	__type(key, __u32);
	__type(value, __u64);
} stats SEC(".maps");

static __always_inline void bump(__u32 i)
{
	__u64 *v = bpf_map_lookup_elem(&stats, &i);
	if (v)
		*v += 1;
}

// covering returns the binding of the task's own cgroup (own), or else of the
// nearest bound cgroup above it, and the id of that cgroup.
static __always_inline struct binding *covering(__u64 own, __u64 *cgroup)
{
	struct binding *found = bpf_map_lookup_elem(&bindings, &own);
	struct binding *b;
	__u64 id;

	if (found) {
		*cgroup = own;
		return found;
	}
	for (int level = 1; level < MAX_CGROUP_LEVELS; level++) {
		id = bpf_get_current_ancestor_cgroup_id(level);
		if (!id)
			break;
		b = bpf_map_lookup_elem(&bindings, &id);
		if (b) {
			found = b;
			*cgroup = id;
		}
	}
	return found;
}

static __always_inline int is_mapped(const __u32 addr[4])
{
	return addr[0] == 0 && addr[1] == 0 && addr[2] == V4_MAPPED;
}

// is_local reports loopback (127.0.0.0/8, ::1), unspecified (0.0.0.0/8, ::; the kernel
// connects those to loopback) and link-local (169.254.0.0/16, fe80::/10).
static __always_inline int is_local(const __u32 addr[4])
{
	if (is_mapped(addr))
		return (bpf_ntohl(addr[3]) >> 24) == 127 || (bpf_ntohl(addr[3]) >> 24) == 0 ||
		       (bpf_ntohl(addr[3]) >> 16) == 0xa9fe;
	if (addr[0] == 0 && addr[1] == 0 && addr[2] == 0 &&
	    (addr[3] == bpf_htonl(1) || addr[3] == 0))
		return 1;
	return (bpf_ntohl(addr[0]) & 0xffc00000) == 0xfe800000;
}

static __always_inline int has_gateway6(const struct config *c)
{
	return c->gateway_ip6[0] | c->gateway_ip6[1] | c->gateway_ip6[2] | c->gateway_ip6[3];
}

// is_gateway_addr reports the gateway's own address.
static __always_inline int is_gateway_addr(const struct config *c, const __u32 addr[4])
{
	if (is_mapped(addr))
		return c->gateway_ip4 && addr[3] == c->gateway_ip4;
	return has_gateway6(c) && addr[0] == c->gateway_ip6[0] && addr[1] == c->gateway_ip6[1] &&
	       addr[2] == c->gateway_ip6[2] && addr[3] == c->gateway_ip6[3];
}

// is_gateway reports a destination that is the gateway listener itself.
static __always_inline int is_gateway(const struct config *c, const __u32 addr[4], __u16 port_net)
{
	return c && port_net == c->gateway_port && is_gateway_addr(c, addr);
}

// is_listener reports a gateway listener port: the one in use, or the one draining.
static __always_inline int is_listener(const struct config *c, __u16 port_net)
{
	return port_net == c->gateway_port || (c->drain_port && port_net == c->drain_port);
}

// lease_lapsed reports that node-agent has not renewed its lease in time (0: never renewed).
static __always_inline int lease_lapsed(const struct config *c)
{
	return c && bpf_ktime_get_ns() >= c->lease_until;
}

// is_bypassed looks up {binding, port, addr}, then {binding, 0, addr}; an
// entry counts while its expiry is 0 or in the future.
static __always_inline int is_bypassed(__u32 binding, const __u32 addr[4], __u16 port_net)
{
	struct bypass_key k = { .prefixlen = BYPASS_FULL_PREFIX, .binding = binding };
	struct bypass_value *v;

	k.port = bpf_ntohs(port_net);
	__builtin_memcpy(k.addr, addr, sizeof(k.addr));
	v = bpf_map_lookup_elem(&bypass, &k);
	if (v && (v->expiry == 0 || v->expiry > bpf_ktime_get_ns()))
		return 1;
	k.port = 0;
	v = bpf_map_lookup_elem(&bypass, &k);
	return v && (v->expiry == 0 || v->expiry > bpf_ktime_get_ns());
}

static __always_inline void remember(void *ctx, struct binding *b, __u64 cgroup,
				     const __u32 addr[4], __u16 port_net, __u64 flags)
{
	struct conn c = {};
	__u64 cookie = bpf_get_socket_cookie(ctx);

	c.cgroup = cgroup;
	c.pid = bpf_get_current_pid_tgid() >> 32;
	c.binding = b->id;
	__builtin_memcpy(c.addr, addr, sizeof(c.addr));
	c.port = bpf_ntohs(port_net);
	bpf_map_update_elem(&pending, &cookie, &c, flags);
}

enum verdict {
	PASS, // leave the call alone
	REFUSE, // EPERM
	REDIRECT, // rewrite the destination to the gateway (IPv4 or IPv4-mapped)
	REDIRECT6, // rewrite a real IPv6 destination to the IPv6 gateway
};

// judge decides one connect or sendmsg to addr (IPv4 in its mapped form).
static __always_inline enum verdict judge(struct bpf_sock_addr *ctx, const __u32 addr[4],
					  int sendmsg, struct config **cfgp)
{
	__u32 zero = 0;
	struct config *c = bpf_map_lookup_elem(&cfg, &zero);
	__u16 port = ctx->user_port;
	__u32 proto = ctx->protocol;
	__u64 own, cgroup = 0;
	struct binding *b;
	int mapped = is_mapped(addr);

	*cfgp = c;
	if (proto != IPPROTO_TCP && proto != IPPROTO_UDP)
		return PASS;
	if (is_local(addr))
		return PASS;
	own = bpf_get_current_cgroup_id();
	if (bpf_map_lookup_elem(&skip, &own)) {
		bump(STAT_SKIPPED);
		return PASS;
	}
	b = covering(own, &cgroup);
	if (!b)
		return PASS;
	if (is_gateway(c, addr, port)) {
		// Recorded, so every connection a bound pod makes to the gateway
		// has an identity the kernel observed. NOEXIST: a redirect made by
		// a program below this cgroup is kept.
		if (proto == IPPROTO_TCP) {
			remember(ctx, b, cgroup, addr, port, BPF_NOEXIST);
			bump(STAT_RECORDED_DIRECT);
		}
		return PASS;
	}
	if (b->gate == GATE_FAILING_OPEN) {
		bump(STAT_GATE_OPEN);
		return PASS;
	}
	// No node-agent to run the gate: allow pods keep their own route, deny pods keep redirecting.
	if (b->posture == POSTURE_ALLOW && lease_lapsed(c)) {
		bump(STAT_LEASE_OPEN);
		return PASS;
	}
	if (is_bypassed(b->id, addr, port)) {
		bump(STAT_BYPASSED);
		return PASS;
	}
	if (proto == IPPROTO_UDP) {
		if (port != PORT_QUIC)
			return PASS;
		bump(sendmsg ? STAT_QUIC_REFUSED : STAT_UDP_CONNECT_REFUSED);
		return REFUSE;
	}
	if (sendmsg || !c || !c->gateway_ip4)
		return PASS;
	if (!mapped) {
		if (!has_gateway6(c)) {
			bump(STAT_IPV6_REFUSED);
			return REFUSE;
		}
		remember(ctx, b, cgroup, addr, port, BPF_ANY);
		bump(STAT_REDIRECTED6);
		return REDIRECT6;
	}
	remember(ctx, b, cgroup, addr, port, BPF_ANY);
	bump(STAT_REDIRECTED);
	return REDIRECT;
}

SEC("cgroup/connect4")
int gw_connect4(struct bpf_sock_addr *ctx)
{
	__u32 addr[4] = { 0, 0, V4_MAPPED, ctx->user_ip4 };
	struct config *c;

	switch (judge(ctx, addr, 0, &c)) {
	case REFUSE:
		return 0;
	case REDIRECT:
		ctx->user_ip4 = c->gateway_ip4;
		ctx->user_port = c->gateway_port;
	default:
		return 1;
	}
}

SEC("cgroup/connect6")
int gw_connect6(struct bpf_sock_addr *ctx)
{
	__u32 addr[4] = { ctx->user_ip6[0], ctx->user_ip6[1], ctx->user_ip6[2],
			  ctx->user_ip6[3] };
	struct config *c;

	switch (judge(ctx, addr, 0, &c)) {
	case REFUSE:
		return 0;
	case REDIRECT:
		// An IPv4-mapped destination keeps its mapped prefix.
		ctx->user_ip6[3] = c->gateway_ip4;
		ctx->user_port = c->gateway_port;
		return 1;
	case REDIRECT6:
		ctx->user_ip6[0] = c->gateway_ip6[0];
		ctx->user_ip6[1] = c->gateway_ip6[1];
		ctx->user_ip6[2] = c->gateway_ip6[2];
		ctx->user_ip6[3] = c->gateway_ip6[3];
		ctx->user_port = c->gateway_port;
	default:
		return 1;
	}
}

SEC("cgroup/sendmsg4")
int gw_sendmsg4(struct bpf_sock_addr *ctx)
{
	__u32 addr[4] = { 0, 0, V4_MAPPED, ctx->user_ip4 };
	struct config *c;

	return judge(ctx, addr, 1, &c) != REFUSE;
}

SEC("cgroup/sendmsg6")
int gw_sendmsg6(struct bpf_sock_addr *ctx)
{
	__u32 addr[4] = { ctx->user_ip6[0], ctx->user_ip6[1], ctx->user_ip6[2],
			  ctx->user_ip6[3] };
	struct config *c;

	return judge(ctx, addr, 1, &c) != REFUSE;
}

SEC("sockops")
int gw_sockops(struct bpf_sock_ops *skops)
{
	// Every field is loaded before any branch: the verifier refuses a
	// context access the compiler merged across branches.
	__u32 op = skops->op;
	__u32 family = skops->family;
	__u32 local4 = skops->local_ip4;
	__u32 w0 = skops->local_ip6[0];
	__u32 w1 = skops->local_ip6[1];
	__u32 w2 = skops->local_ip6[2];
	__u32 w3 = skops->local_ip6[3];
	__u32 port = skops->local_port; // host order
	__u32 remote = skops->remote_port; // network order, in the upper 16 bits on little endian
	__u32 state = skops->args[1];
	struct bpf_sock *sk = skops->sk;
	__u32 addr[4] = { 0, 0, V4_MAPPED, 0 };
	struct conn_key k = {};
	struct conn *c;
	__u64 cookie;

	asm volatile("" : "+r"(local4), "+r"(w0), "+r"(w1), "+r"(w2), "+r"(w3));
	if (op == BPF_SOCK_OPS_PASSIVE_ESTABLISHED_CB) {
		if (sk)
			bpf_sk_storage_get(&passive, sk, 0, BPF_SK_STORAGE_GET_F_CREATE);
		return 1;
	}
	if (op != BPF_SOCK_OPS_ACTIVE_ESTABLISHED_CB &&
	    !(op == BPF_SOCK_OPS_STATE_CB && state == BPF_TCP_CLOSE))
		return 1;
	if (family == AF_INET) {
		addr[3] = local4;
	} else if (family == AF_INET6) {
		// IPv4-mapped on a dual-stack socket, or real IPv6.
		addr[0] = w0;
		addr[1] = w1;
		addr[2] = w2;
		addr[3] = w3;
	} else {
		return 1;
	}
	__builtin_memcpy(k.addr, addr, sizeof(k.addr));
	k.port = port;
	k.listener = bpf_ntohl(remote);

	if (op == BPF_SOCK_OPS_STATE_CB) {
		bpf_map_delete_elem(&conns, &k);
		bump(STAT_CLOSED);
		return 1;
	}
	cookie = bpf_get_socket_cookie(skops);
	c = bpf_map_lookup_elem(&pending, &cookie);
	if (!c)
		return 1;
	bpf_map_update_elem(&conns, &k, c, BPF_ANY);
	bpf_map_delete_elem(&pending, &cookie);
	bpf_sock_ops_cb_flags_set(skops, BPF_SOCK_OPS_STATE_CB_FLAG);
	bump(STAT_ESTABLISHED);
	return 1;
}

// Gateway pod cgroup programs (Linux 5.7+, the gateway's floor is 6.5), never attached at the root.
// getsockopt answers SO_ORIGINAL_DST from `conns` by the accepted socket's peer and listener port; a miss fails with EPERM.
// connect4/6 and sendmsg4/6 refuse a `proxy_deny` destination unless `proxy_allow` has it.
// setsockopt refuses source routing (IP_OPTIONS, IPv6 routing headers).
//
// Netns connector cgroup programs (guard_*): the connector creates each upstream socket in a pod's
// namespace and hands it to the gateway, so the socket keeps the connector's cgroup. Only a task of a
// `connector_cgroups` cgroup may connect it (within the limit); any other task may bind it only to the
// wildcard address and port 0, set only the options Envoy sets, and never get a packet to a listener.

#define SOL_IP 0
#define SOL_IPV6 41
#define SOL_SOCKET 1
#define SOL_TCP 6
#define SO_ORIGINAL_DST 80
#define PAGE_SIZE 4096
#define IP_OPTIONS 4
#define IPV6_2292PKTOPTIONS 6
#define IPV6_2292RTHDR 5
#define IPV6_RTHDR 57

// Port (network order, 0: any) then address; the last two bytes are padding no prefix reaches.
struct proxy_allow_key {
	__u32 prefixlen;
	__u8 data[20];
};

struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(max_entries, 65536); // the fixed ranges and sandboxPolicyGatewayProxyDeniedCIDRs
	__type(key, struct prefix_key);
	__type(value, __u8);
	__uint(map_flags, BPF_F_NO_PREALLOC);
} proxy_deny SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(max_entries, 256);
	__type(key, struct proxy_allow_key);
	__type(value, __u8);
	__uint(map_flags, BPF_F_NO_PREALLOC);
} proxy_allow SEC(".maps");

enum {
	PSTAT_ORIGDST_ANSWERED,
	PSTAT_ORIGDST_REFUSED,
	PSTAT_CONNECT_REFUSED,
	PSTAT_GUARD_REFUSED,
	PSTAT_SOCKOPT_REFUSED,
	PSTAT_MAX,
};

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, PSTAT_MAX);
	__type(key, __u32);
	__type(value, __u64);
} proxy_stats SEC(".maps");

// The cgroups node-agent attached the guard to; their tasks own the sockets created there.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 64);
	__type(key, __u64);
	__type(value, __u8);
} connector_cgroups SEC(".maps");

static __always_inline void pbump(__u32 i)
{
	__u64 *v = bpf_map_lookup_elem(&proxy_stats, &i);
	if (v)
		*v += 1;
}

// orig_dst_refused fails the call with EPERM, also over an answer the kernel had.
static __always_inline int orig_dst_refused(struct bpf_sockopt *ctx)
{
	*(volatile __s32 *)&ctx->retval = -1; // -EPERM
	pbump(PSTAT_ORIGDST_REFUSED);
	return 0;
}

SEC("cgroup/getsockopt")
int proxy_getsockopt(struct bpf_sockopt *ctx)
{
	__s32 level = ctx->level;
	__s32 optname = ctx->optname;
	struct bpf_sock *sk;
	struct sockaddr_in {
		__u16 sin_family;
		__u16 sin_port;
		__u32 sin_addr;
		__u8 zero[8];
	} *sa;
	struct sockaddr_in6 {
		__u16 sin6_family;
		__u16 sin6_port;
		__u32 sin6_flowinfo;
		__u32 sin6_addr[4];
		__u32 sin6_scope_id;
	} *sa6;
	struct conn_key k = {};
	struct config *c;
	struct conn *v;
	__u32 zero = 0;
	__u32 peer[4] = { 0, 0, V4_MAPPED, 0 }, local[4] = { 0, 0, V4_MAPPED, 0 }, dst[4];
	__u32 family, d4, q0, q1, q2, q3, s4, l0, l1, l2, l3;
	__u16 peer_port, local_port;

	if (optname != SO_ORIGINAL_DST || (level != SOL_IP && level != SOL_IPV6)) {
		// Pass-through: a buffer over a page is the kernel's to keep.
		if (ctx->optlen > PAGE_SIZE)
			ctx->optlen = 0;
		return 1;
	}
	sk = ctx->sk;
	if (!sk)
		return orig_dst_refused(ctx);
	c = bpf_map_lookup_elem(&cfg, &zero);
	if (!c || !c->gateway_ip4)
		return orig_dst_refused(ctx);
	// Every field is loaded before any branch, as in sockops.
	family = sk->family;
	local_port = sk->src_port; // host order
	peer_port = sk->dst_port; // network order
	d4 = sk->dst_ip4;
	q0 = sk->dst_ip6[0];
	q1 = sk->dst_ip6[1];
	q2 = sk->dst_ip6[2];
	q3 = sk->dst_ip6[3];
	asm volatile("" : "+r"(d4), "+r"(q0), "+r"(q1), "+r"(q2), "+r"(q3));
	s4 = sk->src_ip4;
	l0 = sk->src_ip6[0];
	l1 = sk->src_ip6[1];
	l2 = sk->src_ip6[2];
	l3 = sk->src_ip6[3];
	asm volatile("" : "+r"(s4), "+r"(l0), "+r"(l1), "+r"(l2), "+r"(l3));
	// The draining listener's connections were accepted before the redirect moved: still answered.
	if (!is_listener(c, bpf_htons(local_port)))
		return orig_dst_refused(ctx);
	if (family == AF_INET) {
		peer[3] = d4;
		local[3] = s4;
	} else if (family == AF_INET6) {
		// A dual-stack listener sees an IPv4 peer in its mapped form.
		peer[0] = q0;
		peer[1] = q1;
		peer[2] = q2;
		peer[3] = q3;
		local[0] = l0;
		local[1] = l1;
		local[2] = l2;
		local[3] = l3;
	} else {
		return orig_dst_refused(ctx);
	}
	// Only a connection accepted on the gateway's own address is answered.
	if (!is_gateway_addr(c, local))
		return orig_dst_refused(ctx);
	__builtin_memcpy(k.addr, peer, sizeof(k.addr));
	k.port = bpf_ntohs(peer_port);
	k.listener = local_port;
	v = bpf_map_lookup_elem(&conns, &k);
	if (!v)
		return orig_dst_refused(ctx);
	__builtin_memcpy(dst, v->addr, sizeof(dst));
	// A connection made straight to the gateway would loop back into it.
	if (is_gateway_addr(c, dst) && is_listener(c, bpf_htons(v->port)))
		return orig_dst_refused(ctx);

	if (level == SOL_IP) {
		// Only an IPv4-mapped destination has an IPv4 answer.
		if (!is_mapped(dst))
			return orig_dst_refused(ctx);
		sa = ctx->optval;
		if ((void *)(sa + 1) > ctx->optval_end)
			return orig_dst_refused(ctx);
		sa->sin_family = AF_INET;
		sa->sin_port = bpf_htons(v->port);
		sa->sin_addr = dst[3];
		__builtin_memset(sa->zero, 0, sizeof(sa->zero));
		// Separate 4-byte stores: the verifier refuses one merged 8-byte store.
		*(volatile __s32 *)&ctx->optlen = sizeof(*sa);
	} else {
		// IP6T_SO_ORIGINAL_DST is also 80; an IPv4 destination stays mapped.
		sa6 = ctx->optval;
		if ((void *)(sa6 + 1) > ctx->optval_end)
			return orig_dst_refused(ctx);
		sa6->sin6_family = AF_INET6;
		sa6->sin6_port = bpf_htons(v->port);
		sa6->sin6_flowinfo = 0;
		sa6->sin6_addr[0] = dst[0];
		sa6->sin6_addr[1] = dst[1];
		sa6->sin6_addr[2] = dst[2];
		sa6->sin6_addr[3] = dst[3];
		sa6->sin6_scope_id = 0;
		*(volatile __s32 *)&ctx->optlen = sizeof(*sa6);
	}
	*(volatile __s32 *)&ctx->retval = 0;
	pbump(PSTAT_ORIGDST_ANSWERED);
	return 1;
}

// proxy_permits reports whether the gateway pod may reach addr (IPv4 mapped) on port_net.
static __always_inline int proxy_permits(const __u32 addr[4], __u16 port_net)
{
	struct proxy_allow_key ak = { .prefixlen = 16 + 128 };
	struct prefix_key dk = { .prefixlen = 128 };

	__builtin_memcpy(ak.data, &port_net, 2);
	__builtin_memcpy(&ak.data[2], addr, 16);
	if (bpf_map_lookup_elem(&proxy_allow, &ak))
		return 1;
	ak.data[0] = 0;
	ak.data[1] = 0;
	if (bpf_map_lookup_elem(&proxy_allow, &ak))
		return 1;
	__builtin_memcpy(dk.addr, addr, 16);
	if (bpf_map_lookup_elem(&proxy_deny, &dk)) {
		pbump(PSTAT_CONNECT_REFUSED);
		return 0;
	}
	return 1;
}

SEC("cgroup/connect4")
int proxy_connect4(struct bpf_sock_addr *ctx)
{
	__u32 addr[4] = { 0, 0, V4_MAPPED, ctx->user_ip4 };

	return proxy_permits(addr, ctx->user_port);
}

SEC("cgroup/connect6")
int proxy_connect6(struct bpf_sock_addr *ctx)
{
	__u32 addr[4] = { ctx->user_ip6[0], ctx->user_ip6[1], ctx->user_ip6[2],
			  ctx->user_ip6[3] };

	return proxy_permits(addr, ctx->user_port);
}

SEC("cgroup/sendmsg4")
int proxy_sendmsg4(struct bpf_sock_addr *ctx)
{
	__u32 addr[4] = { 0, 0, V4_MAPPED, ctx->user_ip4 };

	return proxy_permits(addr, ctx->user_port);
}

SEC("cgroup/sendmsg6")
int proxy_sendmsg6(struct bpf_sock_addr *ctx)
{
	__u32 addr[4] = { ctx->user_ip6[0], ctx->user_ip6[1], ctx->user_ip6[2],
			  ctx->user_ip6[3] };

	return proxy_permits(addr, ctx->user_port);
}

// source_routing reports an option that routes a socket past the destination its connect hook saw.
static __always_inline int source_routing(__s32 level, __s32 optname)
{
	return (level == SOL_IP && optname == IP_OPTIONS) ||
	       (level == SOL_IPV6 &&
		(optname == IPV6_RTHDR || optname == IPV6_2292RTHDR || optname == IPV6_2292PKTOPTIONS));
}

SEC("cgroup/setsockopt")
int proxy_sockopt(struct bpf_sockopt *ctx)
{
	__s32 level = ctx->level;
	__s32 optname = ctx->optname;

	// Pass-through: 0 keeps the caller's buffer over a page (-1 would skip the kernel's handler).
	if (ctx->optlen > PAGE_SIZE)
		ctx->optlen = 0;
	if (source_routing(level, optname)) {
		pbump(PSTAT_SOCKOPT_REFUSED);
		return 0;
	}
	return 1;
}

// connector_task reports whether the calling task belongs to a connector cgroup.
static __always_inline int connector_task(void)
{
	__u64 id = bpf_get_current_cgroup_id();

	return bpf_map_lookup_elem(&connector_cgroups, &id) != 0;
}

static __always_inline int guard_refused(void)
{
	pbump(PSTAT_GUARD_REFUSED);
	return 0;
}

SEC("cgroup/connect4")
int guard_connect4(struct bpf_sock_addr *ctx)
{
	__u32 addr[4] = { 0, 0, V4_MAPPED, ctx->user_ip4 };

	if (!connector_task())
		return guard_refused();
	return proxy_permits(addr, ctx->user_port);
}

SEC("cgroup/connect6")
int guard_connect6(struct bpf_sock_addr *ctx)
{
	__u32 addr[4] = { ctx->user_ip6[0], ctx->user_ip6[1], ctx->user_ip6[2],
			  ctx->user_ip6[3] };

	if (!connector_task())
		return guard_refused();
	return proxy_permits(addr, ctx->user_port);
}

SEC("cgroup/bind4")
int guard_bind4(struct bpf_sock_addr *ctx)
{
	__u32 ip = ctx->user_ip4;
	__u32 port = ctx->user_port;

	if (connector_task() || (ip == 0 && port == 0))
		return 1;
	return guard_refused();
}

SEC("cgroup/bind6")
int guard_bind6(struct bpf_sock_addr *ctx)
{
	__u32 a0 = ctx->user_ip6[0];
	__u32 a1 = ctx->user_ip6[1];
	__u32 a2 = ctx->user_ip6[2];
	__u32 a3 = ctx->user_ip6[3];
	__u32 port = ctx->user_port;

	if (connector_task() || ((a0 | a1 | a2 | a3) == 0 && port == 0))
		return 1;
	return guard_refused();
}

// envoy_option reports an option Envoy sets on an upstream socket.
static __always_inline int envoy_option(__s32 level, __s32 optname)
{
	switch (level) {
	case SOL_SOCKET:
		return optname == 9; // SO_KEEPALIVE
	case SOL_TCP:
		// TCP_NODELAY, TCP_KEEPIDLE, TCP_KEEPINTVL, TCP_KEEPCNT
		return optname == 1 || optname == 4 || optname == 5 || optname == 6;
	case SOL_IP:
		return optname == 24; // IP_BIND_ADDRESS_NO_PORT
	case SOL_IPV6:
		return optname == 26; // IPV6_V6ONLY
	}
	return 0;
}

SEC("cgroup/setsockopt")
int guard_sockopt(struct bpf_sockopt *ctx)
{
	__s32 level = ctx->level;
	__s32 optname = ctx->optname;

	if (ctx->optlen > PAGE_SIZE)
		ctx->optlen = 0;
	if (connector_task() || envoy_option(level, optname))
		return 1;
	return guard_refused();
}

// guard_ingress drops every packet to a listening socket of the cgroup (it runs in tcp_filter, before
// the listener branch of tcp_v4_rcv/tcp_v6_rcv), so a handed-out socket never accepts in a pod.
SEC("cgroup_skb/ingress")
int guard_ingress(struct __sk_buff *skb)
{
	struct bpf_sock *sk = skb->sk;

	if (!sk)
		return 1;
	sk = bpf_sk_fullsock(sk);
	if (!sk)
		return 1;
	if (sk->state == BPF_TCP_LISTEN)
		return guard_refused();
	return 1;
}
