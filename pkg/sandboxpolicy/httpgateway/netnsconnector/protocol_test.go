// Copyright 2026 The Kubescape Authors
// SPDX-License-Identifier: Apache-2.0

package netnsconnector

import (
	"net/netip"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestParseRequest(t *testing.T) {
	for line, want := range map[string]string{
		"socket 10.0.0.5:40001\n":                          "10.0.0.5:40001",
		"socket [fd00::5]:40001\n":                         "[fd00::5]:40001",
		"socket [::ffff:10.0.0.5]:40001\n":                 "10.0.0.5:40001",
		"socket 10.0.0.5:40001":                            "",
		"socket 10.0.0.5:0\n":                              "",
		"socket 10.0.0.5\n":                                "",
		"socket  10.0.0.5:1\n":                             "",
		"socket 10.0.0.5:1 x\n":                            "",
		"socket [fe80::1%eth0]:40001\n":                    "",
		"connect 10.0.0.5:40001\n":                         "",
		"socket 10.0.0.5:1\nsocket 1.2.3.4:5\n":            "",
		"socket " + strings.Repeat("1", MaxRequest) + "\n": "",
	} {
		got, err := ParseRequest([]byte(line))
		if want == "" {
			if err == nil {
				t.Errorf("%q: parsed as %s, want an error", line, got)
			}
			continue
		}
		if err != nil || got.String() != want {
			t.Errorf("%q: %s, %v; want %s", line, got, err, want)
		}
	}
}

func TestReplies(t *testing.T) {
	for _, dst := range []string{"10.96.0.10:443", "[fd00::10]:8080"} {
		a := netip.MustParseAddrPort(dst)
		got, err := ParseReply(string(FormatOK(a)))
		if err != nil || got != a {
			t.Errorf("ok %s: %s, %v", dst, got, err)
		}
	}
	if _, err := ParseReply(string(FormatErr(syscall.EPERM))); err != syscall.EPERM {
		t.Errorf("err reply: %v, want EPERM", err)
	}
	for _, bad := range []string{"", "err 0\n", "err x\n", "okay\n"} {
		if _, err := ParseReply(bad); err == nil {
			t.Errorf("%q: no error", bad)
		}
	}
}

func TestLimiter(t *testing.T) {
	now := time.Unix(1000, 0)
	l := newLimiter(Limits{PodRate: 1, PodBurst: 3, ConnRate: 1, ConnBurst: 2})
	a, b := netip.MustParseAddrPort("10.0.0.5:1"), netip.MustParseAddrPort("10.0.0.5:2")
	for range 2 {
		if !l.allow(a, now) {
			t.Fatal("the connection's burst was refused")
		}
	}
	if l.allow(a, now) {
		t.Error("a connection past its burst was allowed")
	}
	if !l.allow(b, now) {
		t.Error("another connection of the pod was refused within the pod's burst")
	}
	if l.allow(b, now) {
		t.Error("the pod past its burst was allowed")
	}
	if !l.allow(netip.MustParseAddrPort("10.0.0.6:1"), now) {
		t.Error("another pod was refused")
	}
	if !l.allow(a, now.Add(2*time.Second)) {
		t.Error("tokens did not refill")
	}
}

func TestLimiterBoundsItsKeys(t *testing.T) {
	now := time.Unix(1000, 0)
	l := newLimiter(DefaultLimits)
	for i := range 3 * maxBuckets {
		l.allow(netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)}), 1), now)
	}
	if len(l.pods) > maxBuckets || len(l.conns) > maxBuckets {
		t.Errorf("%d pod and %d connection buckets, cap %d", len(l.pods), len(l.conns), maxBuckets)
	}
}
