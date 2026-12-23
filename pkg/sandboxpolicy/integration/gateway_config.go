// Copyright 2026 The Kubescape Authors
// SPDX-License-Identifier: Apache-2.0

package integration

import (
	"github.com/kubescape/node-agent/pkg/config"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy/dnscache"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy/httpgateway"
	seccompmanagerv1 "github.com/kubescape/node-agent/pkg/seccompmanager/v1"
	"k8s.io/apimachinery/pkg/labels"
)

// GatewayOptionsFromConfig turns the validated gateway keys into the service's options. Every main that runs the
// service uses it, so a new key cannot be dropped by one of them.
func GatewayOptionsFromConfig(g config.SandboxPolicyGatewayConfig, answers *dnscache.Hook) GatewayOptions {
	out := GatewayOptions{
		Enabled: g.Enabled, ListenPort: g.ListenPort, HealthPort: g.HealthPort, HandoffPort: g.HandoffPort, HandoffHealthPort: g.HandoffHealthPort, LookupSocket: g.LookupSocket, ActivePortFile: g.ActivePortFile, ProcessorGID: g.ProcessorGID, TrustNamespace: g.TrustNamespace,
		ProxyDeniedCIDRs: g.ProxyDeniedCIDRs, IPv6: g.IPv6, DNSAnswers: answers,
		Gate: httpgateway.GateConfig{Interval: g.ProbeInterval, Timeout: g.ProbeTimeout, HealthyFor: g.HealthyFor, CertMargin: g.CertificateMargin},
	}
	out.ProxyNamespace = g.ProxyNamespace
	out.NetNSUpstream, out.NetNSLinkDir, out.NetNSConnectorContainer = g.NetnsUpstream, g.NetnsLinkDir, g.NetnsConnectorContainer
	out.SeccompProfilesDir, _ = seccompmanagerv1.ProfilesDir() // "": the start reports it
	// Validated at load; a selector that does not parse matches nothing.
	if sel, err := labels.Parse(g.ProxyPodSelector); err == nil && !sel.Empty() {
		out.ProxySelector = sel
	}
	for _, d := range g.ProxyAllowedDestinations {
		if a, err := httpgateway.ParseProxyAllow(d); err == nil { // validated at load
			out.ProxyAllow = append(out.ProxyAllow, a)
		}
	}
	return out
}
