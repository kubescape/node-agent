// Copyright 2026 The Kubescape Authors
// SPDX-License-Identifier: Apache-2.0

package httpgateway

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

// Sizes of the proxy limit maps' keys.
const (
	ProxyDenyKeySize  = prefixKeySize
	ProxyAllowKeySize = 24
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

// kernelPrefix is p as the kernel matches it: IPv4 in its IPv6-mapped form.
func kernelPrefix(p netip.Prefix) netip.Prefix {
	if p.Addr().Is4() {
		return netip.PrefixFrom(netip.AddrFrom16(p.Addr().As16()), p.Bits()+96)
	}
	return p
}

// overlapsInKernel reports whether a and b share an address in the kernel's address domain.
func overlapsInKernel(a, b netip.Prefix) bool { return kernelPrefix(a).Overlaps(kernelPrefix(b)) }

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

// ProxySpec is the gateway pods' cgroups (relative to the cgroup root) and their outbound limit.
type ProxySpec struct {
	Cgroups []string
	// Terminating are the cgroups of gateway pods being deleted: limited while they exist, skipped once gone.
	Terminating []string
	// Deny holds the fixed ranges and the configured ranges. Pod, service and
	// node addresses are not in it: the gateway forwards redirected in-cluster traffic.
	Deny  []netip.Prefix
	Allow []ProxyAllow
	// NotReady lists why the gateway must not count as healthy (an unlimited gateway pod).
	NotReady []string
}

// ParseProxyAllow parses "ip:port", "[ipv6]:port", a CIDR or an IP, refusing ranges over the fixed deny set.
// A zoned address is refused in every form: the limit matches addresses, not interfaces.
func ParseProxyAllow(s string) (ProxyAllow, error) {
	a, err := parseProxyAllow(s)
	if err != nil {
		return ProxyAllow{}, err
	}
	for _, m := range metadataDeny {
		if overlapsInKernel(a.Prefix, m) {
			return ProxyAllow{}, fmt.Errorf("%q: the metadata service cannot be allowed", s)
		}
	}
	if a.Port == 0 || a.Prefix.Bits() != a.Prefix.Addr().BitLen() {
		for _, f := range FixedProxyDeny {
			if overlapsInKernel(a.Prefix, netip.MustParsePrefix(f)) {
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

// ProxyDenySet is the fixed ranges and extra, sorted and without duplicates; bad holds what did not parse.
func ProxyDenySet(extra []string) (set []netip.Prefix, bad []string) {
	seen := map[netip.Prefix]bool{}
	for _, s := range append(slices.Clone(FixedProxyDeny), extra...) {
		var p netip.Prefix
		if v, err := netip.ParsePrefix(s); err == nil {
			p = v
		} else if a, err := netip.ParseAddr(s); err == nil {
			p = netip.PrefixFrom(a, a.BitLen())
		} else {
			bad = append(bad, s)
			continue
		}
		if p.Addr().Is4In6() && p.Bits() >= 96 {
			p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
		}
		if p = p.Masked(); !seen[p] {
			seen[p] = true
			set = append(set, p)
		}
	}
	slices.SortFunc(set, func(a, b netip.Prefix) int {
		if c := a.Addr().Compare(b.Addr()); c != 0 {
			return c
		}
		return a.Bits() - b.Bits()
	})
	return set, bad
}

// encodeProxyAllowKey is the LPM key: port in network order (0: any), then the address, IPv4 mapped.
func encodeProxyAllowKey(a ProxyAllow) [ProxyAllowKeySize]byte {
	var out [ProxyAllowKeySize]byte
	bits := a.Prefix.Bits()
	if a.Prefix.Addr().Is4() {
		bits += 96
	}
	binary.NativeEndian.PutUint32(out[0:], uint32(16+bits))
	binary.BigEndian.PutUint16(out[4:], a.Port)
	addr := a.Prefix.Masked().Addr().As16()
	copy(out[6:], addr[:])
	return out
}
