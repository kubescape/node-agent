// Copyright 2026 The Kubescape Authors
// SPDX-License-Identifier: Apache-2.0

package httpgateway

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"
)

func TestParseBypassEntries(t *testing.T) {
	t.Parallel()
	pfx := netip.MustParsePrefix
	cases := []struct {
		in   string
		want BypassEntry
	}{
		{"kubernetes-api", BypassEntry{Kind: BypassKubernetesAPI}},
		{"Kubernetes-API", BypassEntry{Kind: BypassKubernetesAPI}},
		{"db.example.com", BypassEntry{Kind: BypassName, Name: "db.example.com"}},
		{"DB.Example.COM.", BypassEntry{Kind: BypassName, Name: "db.example.com"}},
		{"db.example.com:5432", BypassEntry{Kind: BypassName, Name: "db.example.com", Port: 5432}},
		{"xn--bcher-kva.example", BypassEntry{Kind: BypassName, Name: "xn--bcher-kva.example"}},
		{"*.mongodb.net:27017", BypassEntry{Kind: BypassWildcard, Name: "mongodb.net", Port: 27017}},
		{"*.co.uk", BypassEntry{Kind: BypassWildcard, Name: "co.uk"}},
		{"10.0.0.0/8:5432", BypassEntry{Kind: BypassAddress, Prefix: pfx("10.0.0.0/8"), Port: 5432}},
		{"10.1.2.3", BypassEntry{Kind: BypassAddress, Prefix: pfx("10.1.2.3/32")}},
		{"10.1.2.3:65535", BypassEntry{Kind: BypassAddress, Prefix: pfx("10.1.2.3/32"), Port: 65535}},
		{"192.168.4.0/24", BypassEntry{Kind: BypassAddress, Prefix: pfx("192.168.4.0/24")}},
		{"2001:db8::1", BypassEntry{Kind: BypassAddress, Prefix: pfx("2001:db8::1/128")}},
		{"[2001:db8::1]", BypassEntry{Kind: BypassAddress, Prefix: pfx("2001:db8::1/128")}},
		{"[2001:db8::1]:443", BypassEntry{Kind: BypassAddress, Prefix: pfx("2001:db8::1/128"), Port: 443}},
		{"2001:db8::/32", BypassEntry{Kind: BypassAddress, Prefix: pfx("2001:db8::/32")}},
		{"[2001:db8::/32]:22", BypassEntry{Kind: BypassAddress, Prefix: pfx("2001:db8::/32"), Port: 22}},
		// A bare IPv6 address takes no port: the last group is part of the address.
		{"2001:db8::1:443", BypassEntry{Kind: BypassAddress, Prefix: pfx("2001:db8::1:443/128")}},
		// IPv4-mapped forms are stored as IPv4.
		{"::ffff:10.1.2.3", BypassEntry{Kind: BypassAddress, Prefix: pfx("10.1.2.3/32")}},
		{"[::ffff:10.0.0.0/104]:80", BypassEntry{Kind: BypassAddress, Prefix: pfx("10.0.0.0/8"), Port: 80}},
	}
	for _, c := range cases {
		spec := ParseBypass(c.in)
		if len(spec.Errors) != 0 || len(spec.Entries) != 1 || spec.Entries[0] != c.want {
			t.Errorf("ParseBypass(%q) = %+v, errors %v; want %+v", c.in, spec.Entries, spec.Errors, c.want)
		}
	}
}

func TestParseBypassRejects(t *testing.T) {
	t.Parallel()
	cases := []struct{ in, reason string }{
		{"kubernetes-api:443", "takes no port"},
		{"[kubernetes-api]", "not a valid IPv6"},
		{"db.example.com:", "empty port"},
		{"db.example.com:0", "1 to 65535"},
		{"db.example.com:65536", "1 to 65535"},
		{"db.example.com:0443", "1 to 65535"},
		{"db.example.com:+443", "not allowed"},
		{"db.example.com:44a", "not a number"},
		{"db.example.com:1:2", "not a valid IPv6"},
		// Wildcards: one leading label only, and not over a single label.
		{"*", "whole leading label"},
		{"*.com", "two labels"},
		{"*.*.example.com", "whole leading label"},
		{"db*.example.com", "whole leading label"},
		{"db.*.example.com", "whole leading label"},
		{"**.example.com", "whole leading label"},
		{"*example.com", "whole leading label"},
		{"redis", "single-label"},
		{"-db.example.com", "valid DNS name"},
		{"db_1.example.com", "not allowed"},
		{"db..example.com", "valid DNS name"},
		{strings.Repeat("a", 64) + ".example.com", "valid DNS name"},
		{"1.2.3", "IPv4"},
		{"10.0.0.256", "IPv4"},
		{"010.0.0.1", "IPv4"},
		{"db.example.123", "numeric"},
		{"0.0.0.0", "unspecified"},
		{"::", "unspecified"},
		{"127.0.0.1", "loopback"},
		{"[::1]:443", "loopback"},
		{"224.0.0.1", "multicast"},
		{"255.255.255.255", "broadcast"},
		{"0.0.0.0/0", "/8 or longer"},
		{"10.0.0.0/7", "/8 or longer"},
		{"::/0", "/16 or longer"},
		{"[::ffff:0.0.0.0/96]", "/8 or longer"},
		{"::ffff:0:0/95", "/96 or longer"},
		{"10.0.0.1/8", "host bits"},
		{"10.0.0.0/33", "valid CIDR"},
		{"[10.0.0.1]:80", "IPv6 only"},
		{"[10.0.0.0/8]", "IPv6 only"},
		{"[2001:db8::1", "unclosed"},
		{"[2001:db8::1]443", "closing bracket"},
		{"2001:db8::1]", "enclose"},
		{"fe80::1%eth0", "not allowed"},
		{"db.example.com/24", "valid CIDR"},
		{"db example.com", "not allowed"},
		{"bücher.example", "not allowed"},
		{"db.example.com\x00", "not allowed"},
		{"db.example.com;rm", "not allowed"},
		{strings.Repeat("a.", 130) + "com", "longer than"},
	}
	for _, c := range cases {
		spec := ParseBypass(c.in)
		if len(spec.Entries) != 0 || len(spec.Errors) != 1 {
			t.Errorf("ParseBypass(%q) = %+v, errors %v; want one error", c.in, spec.Entries, spec.Errors)
			continue
		}
		if !strings.Contains(spec.Errors[0].Reason, c.reason) {
			t.Errorf("ParseBypass(%q) reason %q, want it to mention %q", c.in, spec.Errors[0].Reason, c.reason)
		}
	}
}

// A bad entry is reported and skipped; the rest of the annotation still applies.
func TestParseBypassSkipsBadEntries(t *testing.T) {
	t.Parallel()
	spec := ParseBypass(" kubernetes-api,\t*.mongodb.net:27017\n ,, 10.0.0.0/8:5432, *.com, 10.0.0.0/8:5432, db.example.com:99999")
	var got []string
	for _, e := range spec.Entries {
		got = append(got, e.String())
	}
	if want := "kubernetes-api,*.mongodb.net:27017,10.0.0.0/8:5432"; strings.Join(got, ",") != want {
		t.Errorf("entries %v, want %s (deduplicated)", got, want)
	}
	if len(spec.Errors) != 3 || spec.Errors[0].Index != 2 || spec.Errors[1].Index != 4 || spec.Errors[2].Index != 6 {
		t.Fatalf("errors %+v, want entries 3, 5 and 7", spec.Errors)
	}
	if msg := spec.Errors[1].Error(); msg != BypassAnnotation+` entry 5 "*.com": a wildcard needs at least two labels after "*."` {
		t.Errorf("message %q", msg)
	}
	if !spec.HasKubernetesAPI() || strings.Join(spec.Patterns(), ",") != "*.mongodb.net" {
		t.Errorf("HasKubernetesAPI %v patterns %v", spec.HasKubernetesAPI(), spec.Patterns())
	}
}

func TestParseBypassBounds(t *testing.T) {
	t.Parallel()
	if spec := ParseBypass(""); len(spec.Entries)+len(spec.Errors) != 0 {
		t.Errorf("empty value: %+v", spec)
	}
	if spec := ParseBypass("  "); len(spec.Entries)+len(spec.Errors) != 0 {
		t.Errorf("blank value: %+v", spec)
	}
	// Over the byte limit nothing applies, not even the valid entries at the front.
	long := "10.0.0.1," + strings.Repeat(" ", MaxBypassAnnotationBytes)
	if spec := ParseBypass(long); len(spec.Entries) != 0 || len(spec.Errors) != 1 || spec.Errors[0].Index != -1 {
		t.Errorf("over the byte limit: %d entries, errors %v", len(spec.Entries), spec.Errors)
	}
	var many []string
	for i := range MaxBypassEntries + 5 {
		many = append(many, fmt.Sprintf("10.0.%d.%d", i/250, i%250+1))
	}
	spec := ParseBypass(strings.Join(many, ","))
	if len(spec.Entries) != MaxBypassEntries || len(spec.Errors) != 5 || !strings.Contains(spec.Errors[0].Reason, "more than") {
		t.Errorf("over the entry limit: %d entries, %d errors", len(spec.Entries), len(spec.Errors))
	}
	// Duplicates do not use up the limit.
	dups := strings.Repeat("10.0.0.1,", MaxBypassEntries*2) + "10.0.0.2"
	if spec := ParseBypass(dups); len(spec.Entries) != 2 || len(spec.Errors) != 0 {
		t.Errorf("duplicates: %d entries, errors %v", len(spec.Entries), spec.Errors)
	}
	// Error messages quote a hostile entry and cut it short.
	spec = ParseBypass("\x1b[31m" + strings.Repeat("x", 200))
	if len(spec.Errors) != 1 || strings.ContainsRune(spec.Errors[0].Error(), 0x1b) || len(spec.Errors[0].Entry) > 80 {
		t.Errorf("hostile entry reported as %q", spec.Errors[0].Error())
	}
}

func TestBypassEntryStringRoundTrips(t *testing.T) {
	t.Parallel()
	for _, in := range []string{"kubernetes-api", "db.example.com", "db.example.com:5432", "*.mongodb.net:27017", "10.0.0.0/8:5432",
		"10.1.2.3", "2001:db8::1", "[2001:db8::1]:443", "2001:db8::/32", "[2001:db8::/32]:22"} {
		spec := ParseBypass(in)
		if len(spec.Entries) != 1 || spec.Entries[0].String() != in {
			t.Errorf("%q came back as %+v", in, spec.Entries)
			continue
		}
		if again := ParseBypass(spec.Entries[0].String()); again.Entries[0] != spec.Entries[0] {
			t.Errorf("%q does not round-trip", in)
		}
	}
}

func FuzzParseBypass(f *testing.F) {
	for _, s := range []string{"kubernetes-api, *.mongodb.net:27017, 10.0.0.0/8:5432", "[2001:db8::/32]:22", "*.*", "[", "]:", "::ffff:0:0/96"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		spec := ParseBypass(s)
		if len(spec.Entries) > MaxBypassEntries {
			t.Fatalf("%d entries", len(spec.Entries))
		}
		for _, e := range spec.Entries {
			again := ParseBypass(e.String())
			if len(again.Entries) != 1 || again.Entries[0] != e {
				t.Fatalf("%q: entry %+v does not round-trip through %q", s, e, e.String())
			}
			if e.Kind == BypassAddress && (!e.Prefix.IsValid() || e.Prefix.Addr().Is4In6() || e.Prefix != e.Prefix.Masked()) {
				t.Fatalf("%q: bad prefix %v", s, e.Prefix)
			}
		}
	})
}
