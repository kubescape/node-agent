// Copyright 2026 The Kubescape Authors
// SPDX-License-Identifier: Apache-2.0

package httpgateway

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"strings"
)

// Sizes of the proxy limit maps' keys.
const (
	ProxyDenyKeySize  = ExemptKeySize
	ProxyAllowKeySize = 24
)

// FixedProxyDeny are the destinations the gateway pod may never reach, on top
// of the cluster's ranges and the node addresses: loopback, the unspecified
// address (which connects to the host itself), link-local (cloud metadata
// included) and the IPv6 address of the EC2 metadata service.
var FixedProxyDeny = []string{"0.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "::/128", "::1/128", "fe80::/10", "fd00:ec2::254/128"}

// ProxyAllow is a destination the gateway pod may reach even when the deny
// set covers it.
type ProxyAllow struct {
	Prefix netip.Prefix
	// Port is the destination port; 0 allows every port.
	Port uint16
}

func (a ProxyAllow) String() string {
	if a.Port == 0 {
		return a.Prefix.String()
	}
	return netip.AddrPortFrom(a.Prefix.Addr(), a.Port).String()
}

// ProxySpec is what the gateway pods get: the cgroups the programs attach to
// and the limit on their outbound connections.
type ProxySpec struct {
	// Cgroups are the gateway pods' cgroups, relative to the cgroup root.
	Cgroups []string
	Deny    []netip.Prefix
	Allow   []ProxyAllow
}

// ParseProxyAllow parses "ip:port" or "[ipv6]:port" (one address on one port),
// or a CIDR or an IP (every port).
func ParseProxyAllow(s string) (ProxyAllow, error) {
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

// ProxyDenySet returns what the gateway pod may not reach: the fixed ranges,
// the cluster's pod and service ranges and the nodes' addresses. Entries that
// do not parse are returned in bad.
func ProxyDenySet(podCIDRs, serviceCIDRs, nodeAddresses []string) (set []netip.Prefix, bad []string) {
	return ExemptSet(podCIDRs, serviceCIDRs, nodeAddresses, FixedProxyDeny)
}

// encodeProxyAllowKey returns the LPM key of an allow entry: the port in
// network order (0 for any port), then the address, IPv4 in its mapped form.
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
