// Copyright 2026 The Kubescape Authors
// SPDX-License-Identifier: Apache-2.0

package httpgateway

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/rlimit"
	"golang.org/x/sys/unix"
)

func newBypassMapEnv(t *testing.T) (*BypassMap, string) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	var st unix.Statfs_t
	if unix.Statfs(testBPFFS, &st) != nil || uint32(st.Type) != unix.BPF_FS_MAGIC {
		t.Skip("needs a bpffs at " + testBPFFS)
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(testBPFFS, fmt.Sprintf("httpgw-bypass-%d-%d", os.Getpid(), time.Now().UnixNano()))
	m, err := OpenBypassMap(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = m.Close()
		if err := Remove(dir); err != nil {
			t.Errorf("remove pins: %v", err)
		}
	})
	return m, dir
}

// kernelBypassed is the connect hook's decision, made with the kernel's own LPM lookups.
func kernelBypassed(t *testing.T, m *BypassMap, binding uint32, dst string, now uint64) bool {
	t.Helper()
	ap := netip.MustParseAddrPort(dst)
	for _, port := range []uint16{ap.Port(), 0} {
		var value [BypassValueSize]byte
		err := m.m.Lookup(encodeBypassKey(BypassKey{Binding: binding, Port: port, Prefix: hostPrefix(ap.Addr())}), &value)
		if errors.Is(err, ebpf.ErrKeyNotExist) {
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		v, err := decodeBypassValue(value[:])
		if err != nil {
			t.Fatal(err)
		}
		if v.Expiry == 0 || v.Expiry > now {
			return true
		}
	}
	return false
}

// TestBypassMapKernelLookup checks the key layout against the kernel's LPM trie, through the writer.
func TestBypassMapKernelLookup(t *testing.T) {
	m, dir := newBypassMapEnv(t)
	names := fakeNames{1: {"db.example.com": {netip.MustParseAddr("10.1.2.3"): 5000, netip.MustParseAddr("192.0.2.1"): 5000}}}
	w := NewBypassWriter(m, names)
	pods := []BypassPod{bypassPod(1, "kubernetes-api, 10.0.0.0/8:5432, [2001:db8::/32]:22, db.example.com:5432"), bypassPod(2, "203.0.113.0/24")}
	if err := w.Apply(pods, testKubeAPI); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		binding uint32
		dst     string
		now     uint64
		want    bool
	}{
		{1, "10.96.0.1:443", 0, true},
		{1, "10.96.0.1:444", 0, false},
		{1, "172.18.0.2:6443", 0, true},
		{1, "10.200.0.1:5432", 0, true},
		{1, "10.200.0.1:5433", 0, false},
		{1, "11.0.0.1:5432", 0, false},
		{1, "[2001:db8:1::5]:22", 0, true},
		{1, "[2001:db9::5]:22", 0, false},
		{1, "192.0.2.1:5432", 1000, true},
		{1, "192.0.2.1:5432", 6000, false},
		// The name's address inside the static range stays bypassed after it expires.
		{1, "10.1.2.3:5432", 6000, true},
		{1, "203.0.113.5:80", 0, false},
		{2, "203.0.113.5:80", 0, true},
		{2, "10.200.0.1:5432", 0, false},
	} {
		if got := kernelBypassed(t, m, c.binding, c.dst, c.now); got != c.want {
			t.Errorf("binding %d to %s at %d: bypassed %v, want %v", c.binding, c.dst, c.now, got, c.want)
		}
	}
	entries, err := m.BypassEntries()
	if err != nil || len(entries) != 6 {
		t.Errorf("%d entries (%v), want 6", len(entries), err)
	}
	// A second process reopens the same pin and sees the entries.
	again, err := OpenBypassMap(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = again.Close() }()
	if !kernelBypassed(t, again, 2, "203.0.113.5:80", 0) {
		t.Error("the reopened pin lost the entries")
	}
	if err := NewBypassWriter(again, nil).Apply(nil, nil); err != nil {
		t.Fatal(err)
	}
	if entries, _ := m.BypassEntries(); len(entries) != 0 {
		t.Errorf("%d entries left after every pod went", len(entries))
	}
}

// TestBypassMapRefusesAnIncompatiblePin: a pin with another layout is an error, never silently replaced.
func TestBypassMapRefusesAnIncompatiblePin(t *testing.T) {
	_, dir := newBypassMapEnv(t)
	other := BypassMapSpec()
	other.Name = "bypass"
	other.MaxEntries = 16
	if err := os.Remove(filepath.Join(dir, MapBypass)); err != nil {
		t.Fatal(err)
	}
	m, err := ebpf.NewMapWithOptions(other, ebpf.MapOptions{PinPath: dir})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = m.Close() }()
	if _, err := OpenBypassMap(dir); err == nil {
		t.Error("a pin with another size was adopted")
	}
}
