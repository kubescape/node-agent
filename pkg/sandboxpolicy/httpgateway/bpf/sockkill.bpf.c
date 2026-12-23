// SPDX-License-Identifier: GPL-2.0
// Copyright 2026 The Kubescape Authors

// Socket kill for a bound pod: a TCP socket iterator that destroys the pod's
// outbound connections that the redirect would now send to the gateway (or
// refuse). The application reconnects, and the new connection is redirected.
//
// Only a socket whose cgroup is covered by the binding is touched: its own
// cgroup, or the nearest cgroup above it with a `bindings` entry, must carry
// binding_id, as the connect hook decides. Every other socket in the namespace
// (an unbound container of the pod, another process that entered it) is left
// alone, and so is every socket when the kernel does not say its cgroup.
//
// Left alone, as by the connect hook: loopback and link-local destinations,
// the gateway listener itself (where redirected connections go), live
// `bypass` entries of the binding, and sockets of a cgroup in `skip`. Inbound
// connections are left alone too: a socket the redirect's sockops program
// marked in `passive` when it was accepted, also after its listener closed.
// A socket accepted before the redirect was loaded has no mark; for it the
// iterator runs twice, first noting the namespace's listeners, then killing,
// and a socket on a listener's family, address and port is taken as
// accepted. A wildcard IPv6 listener counts for IPv4-mapped sockets only when
// it is not IPV6_V6ONLY.
//
// The iterator walks the network namespace of the task that opens it, so the
// loader opens it inside the pod's network namespace. It needs
// bpf_sock_destroy (Linux 6.5); it is a separate object so that the redirect
// loads on older kernels.

#include <linux/bpf.h>
#include <linux/types.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_core_read.h>

char LICENSE[] SEC("license") = "GPL";

#define AF_INET 2
#define AF_INET6 10
#define V4_MAPPED bpf_htonl(0xffff)

// Socket states that are not a connection an application still holds. The
// iterator visits these too: a TIME_WAIT entry stays for a minute after its
// connection closed.
#define TCP_TIME_WAIT 6
#define TCP_CLOSE 7
#define TCP_LISTEN 10
#define TCP_NEW_SYN_RECV 12

#define BYPASS_FULL_PREFIX (48 + 128)

// Cgroup levels checked for a bound cgroup, as in the connect hook.
#define MAX_CGROUP_LEVELS 12

// The kernel types, with only the fields read here (CO-RE).
struct in6_addr {
	union {
		__u8 u6_addr8[16];
		__be32 u6_addr32[4];
	} in6_u;
} __attribute__((preserve_access_index));

struct sock_common {
	struct in6_addr skc_v6_daddr;
	struct in6_addr skc_v6_rcv_saddr;
	__be32 skc_daddr;
	__be32 skc_rcv_saddr;
	__be16 skc_dport;
	__u16 skc_num;
	unsigned short skc_family;
	volatile unsigned char skc_state;
	unsigned char skc_ipv6only : 1;
} __attribute__((preserve_access_index));

struct kernfs_node {
	__u64 id;
} __attribute__((preserve_access_index));

struct cgroup {
	struct kernfs_node *kn;
	int level;
	struct cgroup *ancestors[];
} __attribute__((preserve_access_index));

struct sock_cgroup_data {
	struct cgroup *cgroup;
} __attribute__((preserve_access_index));

struct sock {
	struct sock_cgroup_data sk_cgrp_data;
} __attribute__((preserve_access_index));

struct bpf_iter__tcp {
	void *meta;
	struct sock_common *sk_common;
} __attribute__((preserve_access_index));

struct tcp_sock;

extern int bpf_sock_destroy(struct sock_common *sk) __ksym;

struct binding {
	__u32 id;
	__u8 posture;
	__u8 gate;
	__u8 pad[2];
};

// A listening socket's local address (all zero for a wildcard), port (host order) and family.
struct listen_key {
	__u32 addr[4];
	__u16 port;
	__u8 family;
	__u8 pad;
};

// What a wildcard IPv6 listener accepts: IPv4-mapped peers unless V6ONLY, real IPv6 unless bound to ::ffff:0.0.0.0.
#define ACCEPTS_MAPPED 1
#define ACCEPTS_V6 2

struct bypass_key {
	__u32 prefixlen;
	__u32 binding;
	__u16 port;
	__u8 addr[16];
	__u8 pad[2];
};

struct bypass_value {
	__u64 expiry;
	__u8 source;
	__u8 pad[7];
};

struct config {
	__u32 gateway_ip4;
	__u16 gateway_port;
	__u16 drain_port;
	__u32 gateway_ip6[4];
	__u64 lease_until;
	__u32 recovery_pending;
	__u32 pad2;
};

// Shared with the redirect object: the loader passes its maps in.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 16384);
	__type(key, __u64);
	__type(value, struct binding);
	__uint(map_flags, BPF_F_RDONLY_PROG); // as in redirect.bpf.c
} bindings SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(max_entries, 65536);
	__type(key, struct bypass_key);
	__type(value, struct bypass_value);
	__uint(map_flags, BPF_F_NO_PREALLOC);
} bypass SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 16384);
	__type(key, __u64);
	__type(value, __u8);
} skip SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct config);
} cfg SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_SK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, __u8);
} passive SEC(".maps");

// Listening addresses and ports of the namespace, filled by the first pass, with what each accepts.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, struct listen_key);
	__type(value, __u8);
} listening SEC(".maps");

const volatile __u32 binding_id;
// 0: note listeners; 1: kill.
__u32 phase;
__u64 seen;
__u64 destroyed;

// left_alone reports a destination the connect hook would not redirect.
static __always_inline int left_alone(const __u32 a[4], __u16 dport_net)
{
	struct bypass_key bk = { .prefixlen = BYPASS_FULL_PREFIX, .binding = binding_id };
	struct bypass_value *bv;
	struct config *c;
	__u32 zero = 0;
	int mapped = a[0] == 0 && a[1] == 0 && a[2] == V4_MAPPED;

	if (mapped && ((bpf_ntohl(a[3]) >> 24) == 127 || (bpf_ntohl(a[3]) >> 16) == 0xa9fe))
		return 1;
	if (!mapped && a[0] == 0 && a[1] == 0 && a[2] == 0 && a[3] == bpf_htonl(1))
		return 1;
	if (!mapped && (bpf_ntohl(a[0]) & 0xffc00000) == 0xfe800000)
		return 1;
	c = bpf_map_lookup_elem(&cfg, &zero);
	// A connection to the draining listener was redirected before the redirect moved.
	if (c && (dport_net == c->gateway_port || (c->drain_port && dport_net == c->drain_port))) {
		if (mapped && a[3] == c->gateway_ip4)
			return 1;
		if (!mapped && a[0] == c->gateway_ip6[0] && a[1] == c->gateway_ip6[1] &&
		    a[2] == c->gateway_ip6[2] && a[3] == c->gateway_ip6[3])
			return 1;
	}
	bk.port = bpf_ntohs(dport_net);
	__builtin_memcpy(bk.addr, a, sizeof(bk.addr));
	bv = bpf_map_lookup_elem(&bypass, &bk);
	if (bv && (bv->expiry == 0 || bv->expiry > bpf_ktime_get_ns()))
		return 1;
	bk.port = 0;
	bv = bpf_map_lookup_elem(&bypass, &bk);
	return bv && (bv->expiry == 0 || bv->expiry > bpf_ktime_get_ns());
}

// owned reports whether the socket's cgroup is covered by binding_id: the
// nearest cgroup with a `bindings` entry, from the socket's own upwards.
static __always_inline int owned(struct sock_common *sk)
{
	struct cgroup *cg, *anc;
	struct binding *b;
	__u64 id;
	int level;

	if (!bpf_core_field_exists(((struct sock *)0)->sk_cgrp_data) ||
	    !bpf_core_field_exists(((struct cgroup *)0)->ancestors))
		return 0;
	cg = BPF_CORE_READ((struct sock *)sk, sk_cgrp_data.cgroup);
	if (!cg)
		return 0;
	level = BPF_CORE_READ(cg, level);
	for (int i = 0; i < MAX_CGROUP_LEVELS; i++) {
		if (level - i < 0)
			return 0;
		anc = 0;
		if (bpf_core_read(&anc, sizeof(anc), &cg->ancestors[level - i]) || !anc)
			return 0;
		id = BPF_CORE_READ(anc, kn, id);
		b = bpf_map_lookup_elem(&bindings, &id);
		if (b)
			return b->id == binding_id;
	}
	return 0;
}

// local_key fills k with the local address (all zero for a wildcard), port and family; it reports an IPv4 or IPv4-mapped address.
static __always_inline int local_key(struct sock_common *sk, struct listen_key *k)
{
	int mapped;

	k->family = sk->skc_family;
	if (bpf_core_field_exists(sk->skc_v6_rcv_saddr) && sk->skc_family == AF_INET6) {
		k->addr[0] = sk->skc_v6_rcv_saddr.in6_u.u6_addr32[0];
		k->addr[1] = sk->skc_v6_rcv_saddr.in6_u.u6_addr32[1];
		k->addr[2] = sk->skc_v6_rcv_saddr.in6_u.u6_addr32[2];
		k->addr[3] = sk->skc_v6_rcv_saddr.in6_u.u6_addr32[3];
	} else {
		k->addr[2] = V4_MAPPED;
		k->addr[3] = sk->skc_rcv_saddr;
	}
	mapped = k->addr[0] == 0 && k->addr[1] == 0 && k->addr[2] == V4_MAPPED;
	// 0.0.0.0, ::ffff:0.0.0.0 and :: are the wildcard.
	if (k->addr[0] == 0 && k->addr[1] == 0 && (k->addr[2] == 0 || k->addr[2] == V4_MAPPED) &&
	    k->addr[3] == 0)
		k->addr[2] = 0;
	k->port = sk->skc_num;
	return mapped;
}

SEC("iter/tcp")
int gw_kill(struct bpf_iter__tcp *ctx)
{
	struct sock_common *sk = ctx->sk_common;
	__u32 a[4] = { 0, 0, V4_MAPPED, 0 };
	struct listen_key lk = {};
	struct tcp_sock *tp;
	__u64 cgroup = 0;
	__u8 accepts, *have;
	int mapped;
	__u8 state;

	if (!sk)
		return 0;
	if (sk->skc_family != AF_INET && sk->skc_family != AF_INET6)
		return 0;
	state = sk->skc_state;
	mapped = local_key(sk, &lk);
	if (phase == 0) {
		if (state != TCP_LISTEN)
			return 0;
		accepts = ACCEPTS_MAPPED | ACCEPTS_V6;
		if (sk->skc_family == AF_INET6 && BPF_CORE_READ_BITFIELD(sk, skc_ipv6only))
			accepts = ACCEPTS_V6;
		else if (sk->skc_family == AF_INET6 && mapped)
			accepts = ACCEPTS_MAPPED; // ::ffff:0.0.0.0, which local_key made the wildcard
		// Listeners sharing a key (SO_REUSEPORT) accept what any of them does.
		have = bpf_map_lookup_elem(&listening, &lk);
		if (have)
			accepts |= *have;
		bpf_map_update_elem(&listening, &lk, &accepts, BPF_ANY);
		return 0;
	}
	if (state == TCP_TIME_WAIT || state == TCP_CLOSE || state == TCP_LISTEN ||
	    state == TCP_NEW_SYN_RECV)
		return 0;
	if (!owned(sk))
		return 0;
	seen += 1;
	// Marked by the redirect when the kernel established it as accepted.
	tp = bpf_skc_to_tcp_sock(sk);
	if (tp && bpf_sk_storage_get(&passive, tp, 0, 0))
		return 0;
	if (bpf_map_lookup_elem(&listening, &lk))
		return 0;
	__builtin_memset(lk.addr, 0, sizeof(lk.addr));
	have = bpf_map_lookup_elem(&listening, &lk);
	// An IPv4 socket is accepted only by an IPv4 listener (its family is in the key).
	if (have && (sk->skc_family == AF_INET || (*have & (mapped ? ACCEPTS_MAPPED : ACCEPTS_V6))))
		return 0;
	// An IPv6 socket's destination as it is: IPv4-mapped on a dual-stack
	// socket, or real IPv6. An IPv4 socket's in its mapped form.
	// bpf_core_field_exists is a load-time constant: on a kernel built
	// without IPv6 the read is removed and the IPv4 branch still loads.
	if (bpf_core_field_exists(sk->skc_v6_daddr) && sk->skc_family == AF_INET6) {
		a[0] = sk->skc_v6_daddr.in6_u.u6_addr32[0];
		a[1] = sk->skc_v6_daddr.in6_u.u6_addr32[1];
		a[2] = sk->skc_v6_daddr.in6_u.u6_addr32[2];
		a[3] = sk->skc_v6_daddr.in6_u.u6_addr32[3];
	} else {
		a[3] = sk->skc_daddr;
	}
	if (left_alone(a, sk->skc_dport))
		return 0;
	if (bpf_core_field_exists(((struct sock *)0)->sk_cgrp_data)) {
		cgroup = BPF_CORE_READ((struct sock *)sk, sk_cgrp_data.cgroup, kn, id);
		if (cgroup && bpf_map_lookup_elem(&skip, &cgroup))
			return 0;
	}
	if (bpf_sock_destroy(sk) == 0)
		destroyed += 1;
	return 0;
}
