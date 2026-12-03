// SPDX-License-Identifier: GPL-2.0
// Copyright 2026 The Kubescape Authors

// Socket kill for a bound pod: a TCP socket iterator that destroys the pod's
// outbound connections that the redirect would now send to the gateway (or
// refuse). The application reconnects, and the new connection is redirected.
//
// Left alone, as by the connect hook: loopback and link-local destinations,
// the gateway listener itself (where redirected connections go), `exempt`
// destinations, live `bypass` entries of the binding, and sockets of a cgroup
// in `skip`. Inbound connections are left alone too: the
// iterator runs twice, first noting the namespace's listening ports, then
// killing, and a socket whose local port is listened on is accepted, not
// connected.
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

// The kernel types, with only the fields read here (CO-RE).
struct in6_addr {
	union {
		__u8 u6_addr8[16];
		__be32 u6_addr32[4];
	} in6_u;
} __attribute__((preserve_access_index));

struct sock_common {
	struct in6_addr skc_v6_daddr;
	__be32 skc_daddr;
	__be32 skc_rcv_saddr;
	__be16 skc_dport;
	__u16 skc_num;
	unsigned short skc_family;
	volatile unsigned char skc_state;
} __attribute__((preserve_access_index));

struct kernfs_node {
	__u64 id;
} __attribute__((preserve_access_index));

struct cgroup {
	struct kernfs_node *kn;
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

extern int bpf_sock_destroy(struct sock_common *sk) __ksym;

struct exempt_key {
	__u32 prefixlen;
	__u32 addr[4];
};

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
	__u16 pad;
	__u32 gateway_ip6[4];
};

// Shared with the redirect object: the loader passes its maps in.
struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(max_entries, 262144);
	__type(key, struct exempt_key);
	__type(value, __u8);
	__uint(map_flags, BPF_F_NO_PREALLOC);
} exempt SEC(".maps");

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

// Listening ports of the namespace (host order), filled by the first pass.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, __u16);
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
	struct exempt_key ek = { .prefixlen = 128 };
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
	if (c && dport_net == c->gateway_port) {
		if (mapped && a[3] == c->gateway_ip4)
			return 1;
		if (!mapped && a[0] == c->gateway_ip6[0] && a[1] == c->gateway_ip6[1] &&
		    a[2] == c->gateway_ip6[2] && a[3] == c->gateway_ip6[3])
			return 1;
	}
	__builtin_memcpy(ek.addr, a, sizeof(ek.addr));
	if (bpf_map_lookup_elem(&exempt, &ek))
		return 1;
	bk.port = bpf_ntohs(dport_net);
	__builtin_memcpy(bk.addr, a, sizeof(bk.addr));
	bv = bpf_map_lookup_elem(&bypass, &bk);
	if (bv && (bv->expiry == 0 || bv->expiry > bpf_ktime_get_ns()))
		return 1;
	bk.port = 0;
	bv = bpf_map_lookup_elem(&bypass, &bk);
	return bv && (bv->expiry == 0 || bv->expiry > bpf_ktime_get_ns());
}

SEC("iter/tcp")
int gw_kill(struct bpf_iter__tcp *ctx)
{
	struct sock_common *sk = ctx->sk_common;
	__u32 a[4] = { 0, 0, V4_MAPPED, 0 };
	__u64 cgroup = 0;
	__u16 port;
	__u8 one = 1;
	__u8 state;

	if (!sk)
		return 0;
	if (sk->skc_family != AF_INET && sk->skc_family != AF_INET6)
		return 0;
	state = sk->skc_state;
	port = sk->skc_num;
	if (phase == 0) {
		if (state == TCP_LISTEN)
			bpf_map_update_elem(&listening, &port, &one, BPF_ANY);
		return 0;
	}
	seen += 1;
	if (state == TCP_TIME_WAIT || state == TCP_CLOSE || state == TCP_LISTEN ||
	    state == TCP_NEW_SYN_RECV)
		return 0;
	if (bpf_map_lookup_elem(&listening, &port))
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
