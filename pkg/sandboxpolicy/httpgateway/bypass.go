// Copyright 2026 The Kubescape Authors
// SPDX-License-Identifier: Apache-2.0

package httpgateway

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"

	"github.com/kubescape/node-agent/pkg/sandboxpolicy/dnscache"
)

// BypassAnnotation lists the destinations a bound pod reaches directly, never through the gateway.
const BypassAnnotation = "sandbox.kubescape.io/gateway-bypass"

// KubernetesAPIKeyword expands to the API server's ClusterIP and the addresses of the default/kubernetes EndpointSlice.
const KubernetesAPIKeyword = "kubernetes-api"

// Bounds of the annotation.
const (
	MaxBypassAnnotationBytes = 4096
	MaxBypassEntries         = 64
	// MaxBypassEntryBytes fits a 253-byte name with a port.
	MaxBypassEntryBytes = 260
	// The shortest prefixes accepted: a wider range is not a bypass but leaving the sandbox.
	MinBypassPrefixV4 = 8
	MinBypassPrefixV6 = 16
)

// BypassKind is what one annotation entry names.
type BypassKind uint8

const (
	BypassAddress BypassKind = iota + 1
	BypassName
	BypassWildcard
	BypassKubernetesAPI
)

// BypassEntry is one valid entry of the annotation.
type BypassEntry struct {
	Kind BypassKind
	// Prefix is the range of a BypassAddress; a single address is a full-length prefix.
	Prefix netip.Prefix
	// Name is the name of a BypassName, or the suffix after "*." of a BypassWildcard.
	Name string
	// Port is 0 for every port.
	Port uint16
}

// Pattern is the name pattern of a name or wildcard entry, as the DNS cache matches it.
func (e BypassEntry) Pattern() string {
	switch e.Kind {
	case BypassName:
		return e.Name
	case BypassWildcard:
		return "*." + e.Name
	}
	return ""
}

// String returns the entry in its canonical form.
func (e BypassEntry) String() string {
	var host string
	switch e.Kind {
	case BypassAddress:
		if e.Prefix.IsSingleIP() {
			host = e.Prefix.Addr().String()
		} else {
			host = e.Prefix.String()
		}
		if e.Port != 0 && e.Prefix.Addr().Is6() {
			host = "[" + host + "]"
		}
	case BypassKubernetesAPI:
		return KubernetesAPIKeyword
	default:
		host = e.Pattern()
	}
	if e.Port != 0 {
		return host + ":" + strconv.Itoa(int(e.Port))
	}
	return host
}

// BypassEntryError is one entry that was rejected and skipped. Index is -1 for the whole annotation.
type BypassEntryError struct {
	Index  int
	Entry  string
	Reason string
}

func (e BypassEntryError) Error() string {
	if e.Index < 0 {
		return BypassAnnotation + ": " + e.Reason
	}
	return fmt.Sprintf("%s entry %d %s: %s", BypassAnnotation, e.Index+1, e.Entry, e.Reason)
}

// BypassSpec is a parsed annotation: the valid entries, deduplicated, and the rejected ones.
type BypassSpec struct {
	Entries []BypassEntry
	Errors  []BypassEntryError
}

// Patterns returns the name patterns of the spec's name and wildcard entries.
func (s BypassSpec) Patterns() []string {
	var out []string
	for _, e := range s.Entries {
		if p := e.Pattern(); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// HasKubernetesAPI reports whether the spec holds the kubernetes-api keyword.
func (s BypassSpec) HasKubernetesAPI() bool {
	for _, e := range s.Entries {
		if e.Kind == BypassKubernetesAPI {
			return true
		}
	}
	return false
}

// quoteEntry quotes an entry for an error message, cut to a readable length.
func quoteEntry(s string) string {
	const max = 64
	if len(s) > max {
		return strconv.Quote(s[:max]) + "..."
	}
	return strconv.Quote(s)
}

// ParseBypass parses the annotation's value: comma-separated entries, each a name, a "*." wildcard,
// an IP address or a CIDR, with an optional ":port" (IPv6 in brackets), or the kubernetes-api keyword.
// A bad entry is reported and skipped; the others still apply.
func ParseBypass(value string) BypassSpec {
	var spec BypassSpec
	if len(value) > MaxBypassAnnotationBytes {
		spec.Errors = append(spec.Errors, BypassEntryError{Index: -1,
			Reason: fmt.Sprintf("the value is %d bytes, more than %d; no entry applies", len(value), MaxBypassAnnotationBytes)})
		return spec
	}
	if strings.TrimSpace(value) == "" {
		return spec
	}
	seen := map[BypassEntry]bool{}
	for i, raw := range strings.Split(value, ",") {
		s := strings.TrimSpace(raw)
		fail := func(reason string) {
			spec.Errors = append(spec.Errors, BypassEntryError{Index: i, Entry: quoteEntry(s), Reason: reason})
		}
		if s == "" {
			fail("empty entry")
			continue
		}
		e, err := parseBypassEntry(s)
		if err != "" {
			fail(err)
			continue
		}
		if seen[e] {
			continue
		}
		if len(spec.Entries) >= MaxBypassEntries {
			fail(fmt.Sprintf("more than %d entries", MaxBypassEntries))
			continue
		}
		seen[e] = true
		spec.Entries = append(spec.Entries, e)
	}
	return spec
}

// parseBypassEntry parses one trimmed entry; the error is "" on success.
func parseBypassEntry(s string) (BypassEntry, string) {
	if len(s) > MaxBypassEntryBytes {
		return BypassEntry{}, fmt.Sprintf("longer than %d bytes", MaxBypassEntryBytes)
	}
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case c == '.', c == '-', c == ':', c == '*', c == '/', c == '[', c == ']':
		default:
			return BypassEntry{}, fmt.Sprintf("character %q is not allowed", c)
		}
	}
	host, portText, hasPort, bracketed, err := splitBypassPort(s)
	if err != "" {
		return BypassEntry{}, err
	}
	var port uint16
	if hasPort {
		if port, err = parseBypassPort(portText); err != "" {
			return BypassEntry{}, err
		}
	}
	if strings.EqualFold(host, KubernetesAPIKeyword) && !bracketed {
		if port != 0 {
			return BypassEntry{}, KubernetesAPIKeyword + " takes no port: it expands to the API server's own ports"
		}
		return BypassEntry{Kind: BypassKubernetesAPI}, ""
	}
	if strings.Contains(host, "/") {
		p, err := parseBypassPrefix(host)
		if err != "" {
			return BypassEntry{}, err
		}
		if bracketed && !p.Addr().Is6() {
			return BypassEntry{}, "brackets are for IPv6 only"
		}
		return BypassEntry{Kind: BypassAddress, Prefix: unmapPrefix(p), Port: port}, checkBypassPrefix(unmapPrefix(p))
	}
	if a, perr := netip.ParseAddr(host); perr == nil {
		if bracketed && !a.Is6() {
			return BypassEntry{}, "brackets are for IPv6 only"
		}
		a = a.Unmap()
		p := netip.PrefixFrom(a, a.BitLen())
		return BypassEntry{Kind: BypassAddress, Prefix: p, Port: port}, checkBypassPrefix(p)
	}
	if bracketed || strings.Contains(host, ":") {
		return BypassEntry{}, "not a valid IPv6 address"
	}
	return parseBypassName(host, port)
}

// splitBypassPort splits "host:port", "[v6]:port", "[v6]" and a bare IPv6 address, which takes no port.
func splitBypassPort(s string) (host, port string, hasPort, bracketed bool, err string) {
	if strings.HasPrefix(s, "[") {
		end := strings.IndexByte(s, ']')
		if end < 0 {
			return "", "", false, false, "unclosed bracket"
		}
		host, rest := s[1:end], s[end+1:]
		if strings.ContainsAny(host, "[]") || (rest != "" && !strings.HasPrefix(rest, ":")) {
			return "", "", false, false, "only a port may follow the closing bracket"
		}
		port, hasPort = strings.CutPrefix(rest, ":")
		return host, port, hasPort, true, ""
	}
	if strings.ContainsAny(s, "[]") {
		return "", "", false, false, "brackets must enclose the whole IPv6 address"
	}
	if strings.Count(s, ":") == 1 {
		host, port, _ := strings.Cut(s, ":")
		return host, port, true, false, ""
	}
	return s, "", false, false, ""
}

// parseBypassPort parses a decimal port from 1 to 65535 with no sign or leading zero.
func parseBypassPort(s string) (uint16, string) {
	if s == "" {
		return 0, "empty port"
	}
	if s[0] == '0' {
		return 0, "port " + strconv.Quote(s) + " is not a port from 1 to 65535"
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, "port " + strconv.Quote(s) + " is not a number"
		}
	}
	n, err := strconv.ParseUint(s, 10, 16)
	if err != nil || n == 0 {
		return 0, "port " + strconv.Quote(s) + " is not a port from 1 to 65535"
	}
	return uint16(n), ""
}

func parseBypassPrefix(s string) (netip.Prefix, string) {
	p, err := netip.ParsePrefix(s)
	if err != nil {
		return netip.Prefix{}, "not a valid CIDR"
	}
	if p.Addr().Is4In6() && p.Bits() < 96 {
		return netip.Prefix{}, "an IPv4-mapped prefix must be /96 or longer"
	}
	if p != p.Masked() {
		return netip.Prefix{}, fmt.Sprintf("host bits are set; the range is %s", p.Masked())
	}
	return p, ""
}

// unmapPrefix turns an IPv4-mapped IPv6 prefix into its IPv4 prefix.
func unmapPrefix(p netip.Prefix) netip.Prefix {
	if p.Addr().Is4In6() {
		return netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
	}
	return p
}

// checkBypassPrefix refuses ranges that are too wide and addresses no connection is redirected for.
func checkBypassPrefix(p netip.Prefix) string {
	a := p.Addr()
	switch {
	case a.Is4() && p.Bits() < MinBypassPrefixV4:
		return fmt.Sprintf("an IPv4 range must be /%d or longer", MinBypassPrefixV4)
	case a.Is6() && p.Bits() < MinBypassPrefixV6:
		return fmt.Sprintf("an IPv6 range must be /%d or longer", MinBypassPrefixV6)
	case a.IsUnspecified():
		return "the unspecified address is not a destination"
	case a.IsLoopback():
		return "loopback is never sent to the gateway"
	case a.IsMulticast():
		return "multicast is not a TCP destination"
	case a == netip.AddrFrom4([4]byte{255, 255, 255, 255}):
		return "broadcast is not a TCP destination"
	}
	return ""
}

// parseBypassName parses a name or a "*." wildcard of at least two labels after the wildcard.
func parseBypassName(host string, port uint16) (BypassEntry, string) {
	name := dnscache.Normalize(host)
	kind := BypassName
	if suffix, ok := strings.CutPrefix(name, "*."); ok {
		kind, name = BypassWildcard, suffix
	}
	if strings.Contains(name, "*") {
		return BypassEntry{}, "a wildcard must be the whole leading label, as in *.example.com"
	}
	if strings.Trim(name, "0123456789.") == "" {
		return BypassEntry{}, "not a valid IPv4 address"
	}
	if !dnscache.ValidHostname(name) {
		return BypassEntry{}, "not a valid DNS name (letters, digits and hyphens in labels of 1 to 63 bytes)"
	}
	labels := strings.Split(name, ".")
	if len(labels) < 2 {
		if kind == BypassWildcard {
			return BypassEntry{}, "a wildcard needs at least two labels after \"*.\""
		}
		return BypassEntry{}, "a single-label name never matches: DNS answers carry the full name"
	}
	if strings.Trim(labels[len(labels)-1], "0123456789") == "" {
		return BypassEntry{}, "the last label is numeric: neither a DNS name nor a valid IP address"
	}
	return BypassEntry{Kind: kind, Name: name, Port: port}, ""
}
