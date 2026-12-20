// Copyright 2026 The Kubescape Authors
// SPDX-License-Identifier: Apache-2.0

// Package proxyallow parses and checks the HTTP gateway's proxy allow list
// (ParseProxyAllow, FixedProxyDeny). It imports only the standard library, so
// pkg/config can validate the allow list without linking the gateway (eBPF,
// client-go). Package httpgateway re-exports each name.
package proxyallow

import (
	"fmt"
	"net/netip"
	"strings"
)

// FixedProxyDeny is never reachable: unspecified, loopback, link-local, and the clouds' metadata and host services.
var FixedProxyDeny = []string{
	"0.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "::/128", "::1/128", "fe80::/10",
	"fd00:ec2::/32",      // AWS IPv6 metadata, credentials and time
	"fd20:ce::254/128",   // GCP IPv6 metadata
	"100.100.100.200/32", // Alibaba Cloud metadata
	"168.63.129.16/32",   // Azure WireServer (also Azure's DNS, so one port of it may be allowed)
	"192.0.0.192/32",     // Oracle Cloud legacy metadata
}

// metadataDeny cannot be allowed even one port at a time.
var metadataDeny = []netip.Prefix{
	netip.MustParsePrefix("169.254.169.254/32"), netip.MustParsePrefix("fd00:ec2::/32"), netip.MustParsePrefix("fd20:ce::254/128"),
	netip.MustParsePrefix("100.100.100.200/32"), netip.MustParsePrefix("192.0.0.192/32"),
}

// KernelPrefix is p as the kernel matches it: IPv4 in its IPv6-mapped form.
func KernelPrefix(p netip.Prefix) netip.Prefix {
	if p.Addr().Is4() {
		return netip.PrefixFrom(netip.AddrFrom16(p.Addr().As16()), p.Bits()+96)
	}
	return p
}

// OverlapsInKernel reports whether a and b share an address in the kernel's address domain.
func OverlapsInKernel(a, b netip.Prefix) bool { return KernelPrefix(a).Overlaps(KernelPrefix(b)) }

// ProxyAllow is a destination the gateway pod may reach although the deny set covers it.
type ProxyAllow struct {
	Prefix netip.Prefix
	Port   uint16 // 0: every port
}

func (a ProxyAllow) String() string {
	if a.Port == 0 {
		return a.Prefix.String()
	}
	return netip.AddrPortFrom(a.Prefix.Addr(), a.Port).String()
}

// ParseProxyAllow parses "ip:port", "[ipv6]:port", a CIDR or an IP, refusing ranges over the fixed deny set.
// A zoned address is refused in every form: the limit matches addresses, not interfaces.
func ParseProxyAllow(s string) (ProxyAllow, error) {
	a, err := parseProxyAllow(s)
	if err != nil {
		return ProxyAllow{}, err
	}
	for _, m := range metadataDeny {
		if OverlapsInKernel(a.Prefix, m) {
			return ProxyAllow{}, fmt.Errorf("%q: the metadata service cannot be allowed", s)
		}
	}
	if a.Port == 0 || a.Prefix.Bits() != a.Prefix.Addr().BitLen() {
		for _, f := range FixedProxyDeny {
			if OverlapsInKernel(a.Prefix, netip.MustParsePrefix(f)) {
				return ProxyAllow{}, fmt.Errorf("%q overlaps %s: allow one address and port there", s, f)
			}
		}
	}
	return a, nil
}

func parseProxyAllow(s string) (ProxyAllow, error) {
	s = strings.TrimSpace(s)
	if strings.Contains(s, "%") {
		return ProxyAllow{}, fmt.Errorf("%q: a zoned address is not supported", s)
	}
	if ap, err := netip.ParseAddrPort(s); err == nil {
		if ap.Port() == 0 {
			return ProxyAllow{}, fmt.Errorf("%q: port 0", s)
		}
		a := ap.Addr().Unmap()
		return ProxyAllow{Prefix: netip.PrefixFrom(a, a.BitLen()), Port: ap.Port()}, nil
	}
	if p, err := netip.ParsePrefix(s); err == nil {
		if p.Addr().Is4In6() && p.Bits() >= 96 {
			p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
		}
		return ProxyAllow{Prefix: p.Masked()}, nil
	}
	if a, err := netip.ParseAddr(s); err == nil {
		a = a.Unmap()
		return ProxyAllow{Prefix: netip.PrefixFrom(a, a.BitLen())}, nil
	}
	return ProxyAllow{}, fmt.Errorf("%q is not ip:port, a CIDR or an IP address", s)
}
