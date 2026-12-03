// Copyright 2026 The Kubescape Authors
// SPDX-License-Identifier: Apache-2.0

package httpgateway

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"slices"
	"testing"
)

func TestProxyMapsMatchObject(t *testing.T) {
	spec, err := loadRedirect()
	if err != nil {
		t.Fatal(err)
	}
	for name, key := range map[string]uint32{"proxy_deny": ProxyDenyKeySize, "proxy_allow": ProxyAllowKeySize} {
		m := spec.Maps[name]
		if m == nil || m.KeySize != key || m.ValueSize != 1 {
			t.Errorf("map %s: %v, want key %d bytes, value 1", name, m, key)
		}
	}
	for _, name := range []string{"proxy_getsockopt", "proxy_connect4", "proxy_connect6", "proxy_sendmsg4", "proxy_sendmsg6"} {
		if spec.Programs[name] == nil {
			t.Errorf("program %s is missing from the object", name)
		}
	}
}

func TestParseProxyAllow(t *testing.T) {
	tests := []struct {
		in   string
		want ProxyAllow
		err  bool
	}{
		{in: "10.96.0.10:53", want: ProxyAllow{Prefix: netip.MustParsePrefix("10.96.0.10/32"), Port: 53}},
		{in: "[fd00::a]:4317", want: ProxyAllow{Prefix: netip.MustParsePrefix("fd00::a/128"), Port: 4317}},
		{in: "[::ffff:10.0.0.1]:443", want: ProxyAllow{Prefix: netip.MustParsePrefix("10.0.0.1/32"), Port: 443}},
		{in: "10.0.0.0/8", want: ProxyAllow{Prefix: netip.MustParsePrefix("10.0.0.0/8")}},
		{in: "10.1.2.3/8", want: ProxyAllow{Prefix: netip.MustParsePrefix("10.0.0.0/8")}},
		{in: " 192.0.2.1 ", want: ProxyAllow{Prefix: netip.MustParsePrefix("192.0.2.1/32")}},
		{in: "10.0.0.1:0", err: true},
		{in: "kube-dns:53", err: true},
		{in: "", err: true},
		{in: "fe80::1%eth0", err: true},
		{in: "[fe80::1%eth0]:443", err: true},
		{in: "[fd00::a%eth0]:4317", err: true},
		{in: "fd00::a%eth0", err: true},
		{in: "[fd20:ce::254]:80", err: true},
		{in: "fd20:ce::254", err: true},
		{in: "fd20:ce::/32", err: true},
		{in: "169.254.20.10:53", want: ProxyAllow{Prefix: netip.MustParsePrefix("169.254.20.10/32"), Port: 53}},
		{in: "127.0.0.1:4317", want: ProxyAllow{Prefix: netip.MustParsePrefix("127.0.0.1/32"), Port: 4317}},
		{in: "0.0.0.0/0", err: true},
		{in: "::/0", err: true},
		{in: "169.254.0.0/16", err: true},
		{in: "169.254.20.10", err: true},
		{in: "169.254.169.254:80", err: true},
		{in: "[fd00:ec2::254]:80", err: true},
		{in: "[fd00:ec2::23]:123", err: true},
		{in: "::ffff:169.254.0.0/112", err: true},
		{in: "::/64", err: true},
		{in: "::fffe:0:0/95", err: true},
		{in: "::ffff:10.0.0.0/104", want: ProxyAllow{Prefix: netip.MustParsePrefix("10.0.0.0/8")}},
		{in: "100.100.100.200:80", err: true},
		{in: "192.0.0.192:80", err: true},
		{in: "168.63.129.16:53", want: ProxyAllow{Prefix: netip.MustParsePrefix("168.63.129.16/32"), Port: 53}},
		{in: "168.63.129.16", err: true},
	}
	for _, tt := range tests {
		got, err := ParseProxyAllow(tt.in)
		if (err != nil) != tt.err || got != tt.want {
			t.Errorf("ParseProxyAllow(%q) = %v, %v; want %v, error %t", tt.in, got, err, tt.want, tt.err)
		}
	}
}

// TestProxyDenySet: the default deny set is the loopback, link-local and
// metadata ranges plus the configured ones; pod, service and node addresses
// are not in it, because the gateway forwards redirected in-cluster traffic.
func TestProxyDenySet(t *testing.T) {
	set, bad := ProxyDenySet([]string{"10.0.0.0/16", "nope", "::ffff:10.1.0.0/112", "10.0.0.0/16"})
	if !slices.Equal(bad, []string{"nope"}) {
		t.Errorf("bad %v", bad)
	}
	for _, want := range []string{"127.0.0.0/8", "0.0.0.0/8", "169.254.0.0/16", "::1/128", "::/128", "fe80::/10", "fd00:ec2::/32", "fd20:ce::254/128", "100.100.100.200/32", "168.63.129.16/32", "192.0.0.192/32", "10.0.0.0/16", "10.1.0.0/16"} {
		if !slices.Contains(set, netip.MustParsePrefix(want)) {
			t.Errorf("%s is not in the deny set %v", want, set)
		}
	}
	if len(set) != len(FixedProxyDeny)+2 {
		t.Errorf("deny set %v: want the %d fixed ranges and the 2 configured ones, no duplicates", set, len(FixedProxyDeny))
	}
	defaults, _ := ProxyDenySet(nil)
	for _, reachable := range []string{"10.244.1.5", "10.96.0.1", "192.168.1.10", "fd00:10:244::5"} {
		a := netip.MustParseAddr(reachable)
		if slices.ContainsFunc(defaults, func(p netip.Prefix) bool { return p.Contains(a) }) {
			t.Errorf("the default deny set covers the in-cluster address %s", a)
		}
	}
	if !slices.ContainsFunc(defaults, func(p netip.Prefix) bool { return p.Contains(netip.MustParseAddr("169.254.169.254")) }) {
		t.Error("the default deny set does not cover the metadata address")
	}
}

func TestProxyAllowKeyBytes(t *testing.T) {
	u32 := func(v uint32) []byte { return binary.NativeEndian.AppendUint32(nil, v) }
	one := ProxyAllow{Prefix: netip.MustParsePrefix("10.96.0.10/32"), Port: 53}
	key := encodeProxyAllowKey(one)
	want := bytes.Join([][]byte{u32(16 + 128), {0, 53}, {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 10, 96, 0, 10}, {0, 0}}, nil)
	if !bytes.Equal(key[:], want) {
		t.Errorf("key % x, want % x", key, want)
	}
	anyPort := encodeProxyAllowKey(ProxyAllow{Prefix: netip.MustParsePrefix("fd00::/8")})
	want = bytes.Join([][]byte{u32(16 + 8), {0, 0}, {0xfd}, make([]byte, 17)}, nil)
	if !bytes.Equal(anyPort[:], want) {
		t.Errorf("any-port key % x, want % x", anyPort, want)
	}
}
