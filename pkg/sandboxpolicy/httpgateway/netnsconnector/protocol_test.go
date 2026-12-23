// Copyright 2026 The Kubescape Authors
// SPDX-License-Identifier: Apache-2.0

package netnsconnector

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestParseRequest(t *testing.T) {
	for line, want := range map[string]string{
		"socket 10.0.0.5:40001\n":                          "10.0.0.5:40001 0",
		"socket [fd00::5]:40001\n":                         "[fd00::5]:40001 0",
		"socket [::ffff:10.0.0.5]:40001\n":                 "10.0.0.5:40001 0",
		"socket 10.0.0.5:40001 18445\n":                    "10.0.0.5:40001 18445",
		"socket [fd00::5]:40001 18443\n":                   "[fd00::5]:40001 18443",
		"socket 10.0.0.5:40001":                            "",
		"socket 10.0.0.5:0\n":                              "",
		"socket 10.0.0.5\n":                                "",
		"socket  10.0.0.5:1\n":                             "",
		"socket 10.0.0.5:1 x\n":                            "",
		"socket 10.0.0.5:1 \n":                             "",
		"socket 10.0.0.5:1 0\n":                            "",
		"socket 10.0.0.5:1 018443\n":                       "",
		"socket 10.0.0.5:1 +18443\n":                       "",
		"socket 10.0.0.5:1 65536\n":                        "",
		"socket 10.0.0.5:1 18443 1\n":                      "",
		"socket [fe80::1%eth0]:40001\n":                    "",
		"connect 10.0.0.5:40001\n":                         "",
		"socket 10.0.0.5:1\nsocket 1.2.3.4:5\n":            "",
		"socket " + strings.Repeat("1", MaxRequest) + "\n": "",
	} {
		got, listener, err := ParseRequest([]byte(line))
		if want == "" {
			if err == nil {
				t.Errorf("%q: parsed as %s %d, want an error", line, got, listener)
			}
			continue
		}
		if err != nil || fmt.Sprintf("%s %d", got, listener) != want {
			t.Errorf("%q: %s %d, %v; want %s", line, got, listener, err, want)
		}
	}
}

func TestIsCheck(t *testing.T) {
	for line, want := range map[string]bool{"check\n": true, "check": false, "check \n": false, "socket 10.0.0.5:1\n": false, "checkx\n": false} {
		if got := IsCheck([]byte(line)); got != want {
			t.Errorf("IsCheck(%q) = %v, want %v", line, got, want)
		}
	}
	if _, _, err := ParseRequest([]byte("check\n")); err == nil {
		t.Error("a check request parses as a socket request")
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
		if !l.allow(a, 18443, now) {
			t.Fatal("the connection's burst was refused")
		}
	}
	if l.allow(a, 18443, now) {
		t.Error("a connection past its burst was allowed")
	}
	if !l.allow(b, 18443, now) {
		t.Error("another connection of the pod was refused within the pod's burst")
	}
	if l.allow(b, 18443, now) {
		t.Error("the pod past its burst was allowed")
	}
	if !l.allow(netip.MustParseAddrPort("10.0.0.6:1"), 18443, now) {
		t.Error("another pod was refused")
	}
	if !l.allow(a, 18443, now.Add(2*time.Second)) {
		t.Error("tokens did not refill")
	}
}

// TestLimiterPerListener: the same pod socket on two gateway listeners is two connections with their own budgets.
func TestLimiterPerListener(t *testing.T) {
	now := time.Unix(1000, 0)
	l := newLimiter(Limits{PodRate: 0, PodBurst: 100, ConnRate: 0, ConnBurst: 2})
	a := netip.MustParseAddrPort("10.0.0.5:40001")
	for range 2 {
		if !l.allow(a, 18443, now) {
			t.Fatal("the draining listener's connection was refused within its burst")
		}
	}
	if l.allow(a, 18443, now) {
		t.Error("the draining listener's connection past its burst was allowed")
	}
	if !l.allow(a, 18445, now) {
		t.Error("the new listener's connection was refused after the draining one spent its burst")
	}
}

// TestPickConn: one entry is picked with its listener; none, two, or any lookup error fail.
func TestPickConn(t *testing.T) {
	entry := func(p uint16) connValue { var v connValue; v[0] = byte(p); return v }
	errIO := errors.New("lookup failed")
	for _, c := range []struct {
		name    string
		entries map[uint16]bool
		fail    map[uint16]bool
		want    uint16 // 0: an error
	}{
		{"one entry", map[uint16]bool{18445: true}, nil, 18445},
		{"none", nil, nil, 0},
		{"on both listeners", map[uint16]bool{18443: true, 18445: true}, nil, 0},
		{"one entry, the other lookup fails", map[uint16]bool{18443: true}, map[uint16]bool{18445: true}, 0},
		{"the first lookup fails, the other has an entry", map[uint16]bool{18445: true}, map[uint16]bool{18443: true}, 0},
	} {
		v, got, err := pickConn([]uint16{18443, 18445}, func(p uint16, v *connValue) (bool, error) {
			if c.fail[p] {
				return false, errIO
			}
			if c.entries[p] {
				*v = entry(p)
				return true, nil
			}
			return false, nil
		})
		switch {
		case c.want == 0 && err == nil:
			t.Errorf("%s: picked listener %d, want an error", c.name, got)
		case c.want != 0 && (err != nil || got != c.want || v != entry(c.want)):
			t.Errorf("%s: listener %d, %v; want %d", c.name, got, err, c.want)
		}
	}
}

func TestLimiterBoundsItsKeys(t *testing.T) {
	now := time.Unix(1000, 0)
	l := newLimiter(Limits{PodRate: 0, PodBurst: 1 << 30, ConnRate: 0, ConnBurst: 2})
	a := netip.MustParseAddrPort("10.0.0.5:1")
	l.allow(a, 18443, now)
	l.allow(a, 18443, now)
	for i := range maxBuckets {
		l.allow(netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, 1, byte(i >> 8), byte(i)}), 1), 18443, now)
	}
	if len(l.pods) > maxBuckets || len(l.conns) > maxBuckets {
		t.Errorf("%d pod and %d connection buckets, cap %d", len(l.pods), len(l.conns), maxBuckets)
	}
	// Past the cap no budget is reset: a's spent budget is kept, and a new key is refused.
	if l.allow(a, 18443, now) {
		t.Error("a spent connection got a token back")
	}
	if l.allow(netip.MustParseAddrPort("10.2.0.1:1"), 18443, now) {
		t.Error("a new key was let in past the cap")
	}
	// Refilled buckets make room.
	l2 := newLimiter(Limits{PodRate: 1000, PodBurst: 10, ConnRate: 1000, ConnBurst: 10})
	for i := range 2 * maxBuckets {
		if !l2.allow(netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, 3, byte(i >> 8), byte(i)}), 1), 18443, now.Add(time.Duration(i)*time.Second)) {
			t.Fatalf("key %d refused although older buckets have refilled", i)
		}
	}
}
