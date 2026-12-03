// Copyright 2026 The Kubescape Authors
// SPDX-License-Identifier: Apache-2.0

package dnscache

import "strings"

// Normalize returns a DNS name in lower case without its trailing dot.
func Normalize(name string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
}

// Match reports whether name matches pattern: an exact name, or "*.<suffix>", where "*" stands for exactly one label.
func Match(pattern, name string) bool {
	pattern, name = Normalize(pattern), Normalize(name)
	if pattern == "" || !ValidHostname(name) {
		return false
	}
	suffix, wild := strings.CutPrefix(pattern, "*.")
	if !wild {
		return pattern == name
	}
	if !ValidHostname(suffix) {
		return false
	}
	_, rest, ok := strings.Cut(name, ".")
	return ok && rest == suffix
}

// ValidHostname reports whether name is a plain DNS hostname: letters, digits and hyphens in labels of 1 to 63 bytes.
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
