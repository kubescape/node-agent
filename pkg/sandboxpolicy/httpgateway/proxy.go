// Copyright 2026 The Kubescape Authors
// SPDX-License-Identifier: Apache-2.0

package httpgateway

import (
	"encoding/binary"
	"net/netip"
	"slices"

	"github.com/kubescape/node-agent/pkg/sandboxpolicy/httpgateway/proxyallow"
)

// Sizes of the proxy limit maps' keys.
const (
	ProxyDenyKeySize  = prefixKeySize
	ProxyAllowKeySize = 24
)

// FixedProxyDeny is proxyallow.FixedProxyDeny.
var FixedProxyDeny = proxyallow.FixedProxyDeny

// kernelPrefix forwards to proxyallow.KernelPrefix.
func kernelPrefix(p netip.Prefix) netip.Prefix { return proxyallow.KernelPrefix(p) }

// ProxyAllow is proxyallow.ProxyAllow.
type ProxyAllow = proxyallow.ProxyAllow

// ParseProxyAllow forwards to proxyallow.ParseProxyAllow.
func ParseProxyAllow(s string) (ProxyAllow, error) { return proxyallow.ParseProxyAllow(s) }

// ProxySpec is the gateway pods' cgroups (relative to the cgroup root) and their outbound limit.
type ProxySpec struct {
	Cgroups []string
	// Pods maps the pod UID of each of Cgroups to it.
	Pods map[string]string
	// Terminating are the cgroups of gateway pods being deleted: limited while they exist, skipped once gone.
	Terminating []string
	// Starting are those of Cgroups whose pod has no container started yet. The kubelet may not have made such a
	// cgroup yet; while it does not exist it holds no process, so it is skipped and limited once it appears.
	Starting []string
	// Deny holds the fixed ranges and the configured ranges. Pod, service and
	// node addresses are not in it: the gateway forwards redirected in-cluster traffic.
	Deny  []netip.Prefix
	Allow []ProxyAllow
	// NotReady lists why the gateway must not count as healthy (an unlimited gateway pod).
	NotReady []string
	// Connector are the netns connector's cgroups. With ConnectorWanted (the gateway opens its
	// upstream connections through the connector) the gateway counts as down until they are guarded.
	Connector       []string
	ConnectorWanted bool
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
