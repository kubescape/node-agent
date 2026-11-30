// Copyright 2026 The Kubescape Authors
// SPDX-License-Identifier: Apache-2.0

package dnscache

import "strings"

// Normalize returns a DNS name in lower case without its trailing dot.
func Normalize(name string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
}

// Match reports whether name matches a host pattern in the node controller's syntax ("*." is one or more labels, "*" in a label stays in it).
func Match(pattern, name string) bool {
	pattern, name = Normalize(pattern), Normalize(name)
	if pattern == "" || !ValidHostname(name) {
		return false
	}
	if !strings.Contains(pattern, "*") {
		return pattern == name
	}
	anyPrefix := strings.HasPrefix(pattern, "*.")
	if anyPrefix {
		pattern = pattern[2:]
	}
	labels := strings.Split(pattern, ".")
	if len(labels) < 2 {
		return false
	}
	for _, l := range labels {
		if l == "" {
			return false
		}
	}
	for _, l := range labels[len(labels)-2:] {
		if strings.Contains(l, "*") {
			return false
		}
	}
	host := strings.Split(name, ".")
	if anyPrefix {
		if len(host) <= len(labels) {
			return false
		}
		host = host[len(host)-len(labels):]
	} else if len(host) != len(labels) {
		return false
	}
	for i, l := range labels {
		if !globLabel(l, host[i]) {
			return false
		}
	}
	return true
}

// globLabel matches one label where '*' matches any run of characters.
func globLabel(p, s string) bool {
	if !strings.Contains(p, "*") {
		return p == s
	}
	parts := strings.Split(p, "*")
	if !strings.HasPrefix(s, parts[0]) {
		return false
	}
	s = s[len(parts[0]):]
	for i, part := range parts[1:] {
		if i == len(parts)-2 {
			return strings.HasSuffix(s, part)
		}
		j := strings.Index(s, part)
		if j < 0 {
			return false
		}
		s = s[j+len(part):]
	}
	return true
}

// ValidHostname reports whether name is a plain DNS hostname, as the node controller requires of a learned name.
func ValidHostname(name string) bool {
	if name == "" || len(name) > 253 {
		return false
	}
	for _, l := range strings.Split(name, ".") {
		if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return false
		}
		for i := 0; i < len(l); i++ {
			switch c := l[i]; {
			case c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '-':
			default:
				return false
			}
		}
	}
	return true
}
