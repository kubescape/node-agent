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
	ProxyDenyKeySize  = ExemptKeySize
	ProxyAllowKeySize = 24
)

// FixedProxyDeny is never reachable: unspecified, loopback, link-local (metadata) and the EC2 IPv6 services.
var FixedProxyDeny = []string{"0.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "::/128", "::1/128", "fe80::/10", "fd00:ec2::/32"}

// metadataDeny cannot be allowed even one port at a time.
var metadataDeny = []netip.Prefix{netip.MustParsePrefix("169.254.169.254/32"), netip.MustParsePrefix("fd00:ec2::/32")}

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
	Deny    []netip.Prefix
	Allow   []ProxyAllow
	// Incomplete: a cluster range was never read, so deny entries are added and none removed.
	Incomplete bool
}

// ParseProxyAllow parses "ip:port", "[ipv6]:port", a CIDR or an IP, refusing ranges over the fixed deny set.
func ParseProxyAllow(s string) (ProxyAllow, error) {
	a, err := parseProxyAllow(s)
	if err != nil {
		return ProxyAllow{}, err
	}
	for _, m := range metadataDeny {
		if a.Prefix.Overlaps(m) {
			return ProxyAllow{}, fmt.Errorf("%q: the metadata service cannot be allowed", s)
		}
	}
	if a.Port == 0 || a.Prefix.Bits() != a.Prefix.Addr().BitLen() {
		for _, f := range FixedProxyDeny {
			if a.Prefix.Overlaps(netip.MustParsePrefix(f)) {
				return ProxyAllow{}, fmt.Errorf("%q overlaps %s: allow one address and port there", s, f)
			}
		}
	}
	return a, nil
}

func parseProxyAllow(s string) (ProxyAllow, error) {
	s = strings.TrimSpace(s)
	if ap, err := netip.ParseAddrPort(s); err == nil {
		if ap.Port() == 0 {
			return ProxyAllow{}, fmt.Errorf("%q: port 0", s)
		}
		a := ap.Addr().Unmap().WithZone("")
		return ProxyAllow{Prefix: netip.PrefixFrom(a, a.BitLen()), Port: ap.Port()}, nil
	}
	if p, err := netip.ParsePrefix(s); err == nil {
		return ProxyAllow{Prefix: p.Masked()}, nil
	}
	if a, err := netip.ParseAddr(s); err == nil && a.Zone() == "" {
		a = a.Unmap()
		return ProxyAllow{Prefix: netip.PrefixFrom(a, a.BitLen())}, nil
	}
	return ProxyAllow{}, fmt.Errorf("%q is not ip:port, a CIDR or an IP address", s)
}

// ProxyDenySet is the fixed ranges, the pod and service ranges, the nodes' addresses and extra; bad holds what did not parse.
func ProxyDenySet(podCIDRs, serviceCIDRs, nodeAddresses, extra []string) (set []netip.Prefix, bad []string) {
	return ExemptSet(podCIDRs, serviceCIDRs, nodeAddresses, append(slices.Clone(FixedProxyDeny), extra...))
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
