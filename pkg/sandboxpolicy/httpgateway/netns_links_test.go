// Copyright 2026 The Kubescape Authors
// SPDX-License-Identifier: Apache-2.0

package httpgateway

import (
	"errors"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// fakeNetNS is NetNSOps over a table: the netns inode of each path, and the addresses inside each netns.
type fakeNetNS struct {
	mu     sync.Mutex
	inodes map[string]uint64
	addrs  map[uint64][]netip.Addr
	// mountAs, when set, is the inode a mount really shows (a mount that names the wrong namespace).
	mountAs   uint64
	unmounted []string
	addrCalls int
	// addrErr fails Addrs for a namespace; unmountErr fails Unmount, leaving the mount when unmountSticks.
	addrErr       map[uint64]error
	unmountErr    error
	unmountSticks bool
}

func (f *fakeNetNS) Inode(path string) (uint64, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if ino, ok := f.inodes[path]; ok {
		return ino, true, nil
	}
	if _, err := os.Stat(path); err != nil {
		return 0, false, err
	}
	return 1, false, nil
}

func (f *fakeNetNS) Addrs(path string, ino uint64) ([]netip.Addr, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.addrCalls++
	if err := f.addrErr[ino]; err != nil {
		return nil, err
	}
	if f.inodes[path] != ino {
		return nil, errors.New("not that namespace")
	}
	return f.addrs[ino], nil
}

func (f *fakeNetNS) Mount(src string, ino uint64, dst string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.inodes[src] != ino {
		return errors.New("not that namespace")
	}
	if f.mountAs != 0 {
		ino = f.mountAs
	}
	f.inodes[dst] = ino
	return nil
}

func (f *fakeNetNS) Unmount(path string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.unmountSticks {
		return f.unmountErr
	}
	delete(f.inodes, path)
	if f.unmountErr != nil {
		return f.unmountErr
	}
	f.unmounted = append(f.unmounted, path)
	return nil
}

// netnsEnv is a link dir, a named netns dir with files the fake knows, and the reconciler wired as the manager wires it.
type netnsEnv struct {
	t     *testing.T
	ops   *fakeNetNS
	links *NetNSLinks
	maps  *fakeMaps
	rec   *Reconciler
	named string
	// addErr is the last error of the links' Add, run from the reconciler.
	addErr error
}

func newNetNSEnv(t *testing.T) *netnsEnv {
	root := t.TempDir()
	e := &netnsEnv{t: t, ops: &fakeNetNS{inodes: map[string]uint64{}, addrs: map[uint64][]netip.Addr{}}, named: filepath.Join(root, "named")}
	if err := os.Mkdir(e.named, 0o755); err != nil {
		t.Fatal(err)
	}
	e.links = &NetNSLinks{Dir: filepath.Join(root, "links"), NamedDir: e.named, TargetDir: "/var/run/netns", HostNetNS: 4026531840, Ops: e.ops}
	e.maps = newFakeMaps()
	e.rec = NewReconciler(e.maps)
	e.rec.BeforeBind = func(bound, departing []Pod) { e.addErr = e.links.Add(bound, departing) }
	return e
}

// netns makes a named namespace with the inode and addresses.
func (e *netnsEnv) netns(name string, ino uint64, addrs ...string) {
	path := filepath.Join(e.named, name)
	if err := os.WriteFile(path, nil, 0o644); err != nil {
		e.t.Fatal(err)
	}
	e.ops.mu.Lock()
	defer e.ops.mu.Unlock()
	e.ops.inodes[path] = ino
	e.ops.addrs[ino] = nil
	for _, a := range addrs {
		e.ops.addrs[ino] = append(e.ops.addrs[ino], netip.MustParseAddr(a))
	}
}

func (e *netnsEnv) dropNetNS(name string) {
	path := filepath.Join(e.named, name)
	_ = os.Remove(path)
	e.ops.mu.Lock()
	delete(e.ops.inodes, path)
	e.ops.mu.Unlock()
}

// refresh runs one reconcile in the manager's order: Apply (links added before the writes), then Sync.
func (e *netnsEnv) refresh(pods ...Pod) error {
	e.addErr = nil
	states, err := e.rec.Apply(pods, "aa11", Rotation{}, time.Now())
	if states == nil {
		e.t.Fatalf("apply: %v", err)
	}
	return errors.Join(err, e.addErr, e.links.Sync(linkedPods(states), e.rec.Lingering()))
}

// link returns the target of the entry for ip ("" when there is none).
func (e *netnsEnv) link(ip string) string {
	got, err := os.Readlink(filepath.Join(e.links.Dir, ip))
	if err != nil {
		return ""
	}
	return got
}

func netnsPod(uid string, cgroup, ino uint64, ips ...string) Pod {
	p := Pod{UID: uid, Namespace: "ns", Name: uid, Prepared: "aa11", Policies: []Policy{{Ref: PolicyRef{UID: "p"}}}, PodCgroup: cgroup, NetNSID: ino}
	for _, ip := range ips {
		p.IPs = append(p.IPs, netip.MustParseAddr(ip))
	}
	return p
}

func TestNetNSLinkBeforeBinding(t *testing.T) {
	e := newNetNSEnv(t)
	e.netns("cni-a", 101, "10.0.0.5", "fd00::5")
	var atWrite []string
	e.maps.failWhen = func(cgroup uint64, _ Binding) bool {
		atWrite = append(atWrite, e.link("10.0.0.5"), e.link("fd00::5"))
		return false
	}
	if err := e.refresh(netnsPod("a", 50, 101, "10.0.0.5", "fd00::5")); err != nil {
		t.Fatal(err)
	}
	want := []string{"/var/run/netns/cni-a", "/var/run/netns/cni-a"}
	if len(atWrite) != 2 || atWrite[0] != want[0] || atWrite[1] != want[1] {
		t.Fatalf("links when the binding was written: %q, want %q", atWrite, want)
	}
	if _, ok := e.maps.bindings[50]; !ok {
		t.Fatal("pod not bound")
	}
}

func TestNetNSLinkRemovedAfterUnbinding(t *testing.T) {
	e := newNetNSEnv(t)
	e.netns("cni-a", 101, "10.0.0.5")
	if err := e.refresh(netnsPod("a", 50, 101, "10.0.0.5")); err != nil {
		t.Fatal(err)
	}
	var atDelete string
	e.maps.onDelete = func(uint64) { atDelete = e.link("10.0.0.5") }
	if err := e.refresh(); err != nil {
		t.Fatal(err)
	}
	if _, ok := e.maps.bindings[50]; ok {
		t.Fatal("pod still bound")
	}
	if atDelete != "/var/run/netns/cni-a" {
		t.Fatalf("link before the unbind: %q", atDelete)
	}
	if got := e.link("10.0.0.5"); got != "" {
		t.Fatalf("link after the unbind: %q", got)
	}
}

func TestNetNSLinkReplacedOnIPReuse(t *testing.T) {
	e := newNetNSEnv(t)
	e.netns("cni-a", 101, "10.0.0.5")
	if err := e.refresh(netnsPod("a", 50, 101, "10.0.0.5")); err != nil {
		t.Fatal(err)
	}
	// Pod a is gone; pod b got its IP.
	e.dropNetNS("cni-a")
	e.netns("cni-b", 102, "10.0.0.5")
	var atWrite string
	e.maps.failWhen = func(cgroup uint64, _ Binding) bool {
		if cgroup == 60 {
			atWrite = e.link("10.0.0.5")
		}
		return false
	}
	if err := e.refresh(netnsPod("b", 60, 102, "10.0.0.5")); err != nil {
		t.Fatal(err)
	}
	// Pod a is still bound while pod b's binding is written: no entry, until a is unbound.
	if atWrite != "" {
		t.Fatalf("link when pod b was bound: %q", atWrite)
	}
	if got := e.link("10.0.0.5"); got != "/var/run/netns/cni-b" {
		t.Fatalf("link after pod a was unbound: %q", got)
	}
}

func TestNetNSLinkStaleStatusDoesNotWin(t *testing.T) {
	e := newNetNSEnv(t)
	// Pod a's status still says 10.0.0.5, but its namespace no longer holds it: pod b's does.
	e.netns("cni-a", 101, "10.0.0.9")
	e.netns("cni-b", 102, "10.0.0.5")
	if err := e.refresh(netnsPod("a", 50, 101, "10.0.0.5"), netnsPod("b", 60, 102, "10.0.0.5")); err != nil {
		t.Fatal(err)
	}
	if got := e.link("10.0.0.5"); got != "/var/run/netns/cni-b" {
		t.Fatalf("10.0.0.5 -> %q, want pod b's namespace", got)
	}
	// Both namespaces hold it: nobody gets it.
	e.netns("cni-a", 101, "10.0.0.5")
	if err := e.refresh(netnsPod("a", 50, 101, "10.0.0.5"), netnsPod("b", 60, 102, "10.0.0.5")); err == nil || !strings.Contains(err.Error(), "more than one") {
		t.Fatalf("err %v", err)
	}
	if got := e.link("10.0.0.5"); got != "" {
		t.Fatalf("10.0.0.5 -> %q, want no link", got)
	}
}

func TestNetNSLinkNeedsTheAddressInside(t *testing.T) {
	e := newNetNSEnv(t)
	e.netns("cni-a", 101, "10.0.0.9")
	if err := e.refresh(netnsPod("a", 50, 101, "10.0.0.5")); err != nil {
		t.Fatal(err)
	}
	if got := e.link("10.0.0.5"); got != "" {
		t.Fatalf("linked an IP the namespace does not hold: %q", got)
	}
	if _, ok := e.maps.bindings[50]; !ok {
		t.Fatal("the pod is bound anyway: its connections fail closed")
	}
}

func TestNetNSLinkStaleRemovedAtStart(t *testing.T) {
	e := newNetNSEnv(t)
	e.netns("cni-a", 101, "10.0.0.5")
	if err := os.MkdirAll(e.links.Dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for name, target := range map[string]string{"10.0.0.7": "/var/run/netns/cni-gone", "10.0.0.5": "/var/run/netns/cni-old", ".10.0.0.8.tmp": "/var/run/netns/x", "fd00::7": "/var/run/netns/cni-a"} {
		if err := os.Symlink(target, filepath.Join(e.links.Dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(e.links.Dir, "README"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := e.refresh(netnsPod("a", 50, 101, "10.0.0.5")); err != nil {
		t.Fatal(err)
	}
	entries, _ := os.ReadDir(e.links.Dir)
	var names []string
	for _, en := range entries {
		names = append(names, en.Name())
	}
	if strings.Join(names, ",") != "10.0.0.5,README" {
		t.Fatalf("entries %v, want 10.0.0.5 and the file that is not ours", names)
	}
	if got := e.link("10.0.0.5"); got != "/var/run/netns/cni-a" {
		t.Fatalf("10.0.0.5 -> %q", got)
	}
	if fi, _ := os.Stat(e.links.Dir); fi.Mode().Perm() != 0o755 {
		t.Fatalf("dir mode %v", fi.Mode().Perm())
	}
}

func TestNetNSLinkNeverIntoProc(t *testing.T) {
	e := newNetNSEnv(t)
	proc := filepath.Join(t.TempDir(), "proc", "4242", "ns", "net")
	if err := os.MkdirAll(filepath.Dir(proc), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(proc, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	e.ops.inodes[proc] = 103
	e.ops.addrs[103] = []netip.Addr{netip.MustParseAddr("10.0.0.6")}
	nameless := netnsPod("c", 70, 103, "10.0.0.6")
	nameless.NetNS = proc
	// A pod whose /proc path is some other namespace (a reused pid) gets nothing.
	reused := netnsPod("d", 80, 104, "10.0.0.7")
	reused.NetNS = proc
	hostNet := netnsPod("h", 90, 4026531840, "192.168.1.10")
	hostNet.NetNS = proc
	if err := e.refresh(nameless, reused, hostNet); err == nil {
		t.Fatal("want the reused pid reported")
	}
	entries, _ := os.ReadDir(e.links.Dir)
	for _, en := range entries {
		if target, err := os.Readlink(filepath.Join(e.links.Dir, en.Name())); err == nil && strings.Contains(target, "proc") {
			t.Fatalf("%s -> %s", en.Name(), target)
		}
	}
	path := filepath.Join(e.links.Dir, "10.0.0.6")
	fi, err := os.Lstat(path)
	if err != nil || !fi.Mode().IsRegular() {
		t.Fatalf("10.0.0.6 is not a mount point: %v %v", fi, err)
	}
	if ino, isNS, _ := e.ops.Inode(path); !isNS || ino != 103 {
		t.Fatalf("mount shows %d %v", ino, isNS)
	}
	for _, ip := range []string{"10.0.0.7", "192.168.1.10"} {
		if _, err := os.Lstat(filepath.Join(e.links.Dir, ip)); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("%s has an entry", ip)
		}
	}
	// The pod goes: the mount is unmounted, then removed.
	if err := e.refresh(); err != nil {
		t.Fatal(err)
	}
	if len(e.ops.unmounted) != 1 || e.ops.unmounted[0] != path {
		t.Fatalf("unmounted %v", e.ops.unmounted)
	}
	if _, err := os.Lstat(path); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("mount point left behind")
	}
}

func TestNetNSLinkNeverTheNodesNamespace(t *testing.T) {
	e := newNetNSEnv(t)
	// The node's namespace has a name too (ip netns attach) and holds the node IP.
	e.netns("node", 4026531840, "192.168.1.10")
	hostNS := netnsPod("n", 50, 4026531840, "192.168.1.10")
	hostNet := netnsPod("h", 60, 4026531840, "192.168.1.10")
	hostNet.HostNetwork = true
	if err := e.refresh(hostNS, hostNet); err != nil {
		t.Fatal(err)
	}
	if got := e.link("192.168.1.10"); got != "" {
		t.Fatalf("the node's namespace was linked: %q", got)
	}
}

func TestNetNSLinkMountShowingAnotherNamespaceIsRemoved(t *testing.T) {
	e := newNetNSEnv(t)
	proc := filepath.Join(t.TempDir(), "net")
	if err := os.WriteFile(proc, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	e.ops.inodes[proc] = 103
	e.ops.addrs[103] = []netip.Addr{netip.MustParseAddr("10.0.0.6")}
	e.ops.mountAs = 999
	p := netnsPod("c", 70, 103, "10.0.0.6")
	p.NetNS = proc
	if err := e.refresh(p); err == nil {
		t.Fatal("want the bad mount reported")
	}
	if _, err := os.Lstat(filepath.Join(e.links.Dir, "10.0.0.6")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("a mount of another namespace was kept")
	}
}

func TestNetNSLinkAtomicReplace(t *testing.T) {
	e := newNetNSEnv(t)
	e.netns("cni-a", 101, "10.0.0.5")
	e.netns("cni-b", 102, "10.0.0.5")
	if err := e.links.Sync([]Pod{netnsPod("a", 50, 101, "10.0.0.5")}, nil); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(e.links.Dir, "10.0.0.5")
	var stop atomic.Bool
	var missing, bad atomic.Int64
	done := make(chan struct{})
	defer func() {
		stop.Store(true)
		<-done
	}()
	go func() {
		defer close(done)
		for !stop.Load() {
			got, err := os.Readlink(path)
			switch {
			case err != nil:
				missing.Add(1)
			case got != "/var/run/netns/cni-a" && got != "/var/run/netns/cni-b":
				bad.Add(1)
			}
		}
	}()
	for i := range 300 {
		ino := uint64(101 + i%2)
		if err := e.links.Sync([]Pod{netnsPod("x", 50, ino, "10.0.0.5")}, nil); err != nil {
			t.Fatal(err)
		}
	}
	stop.Store(true)
	<-done
	if missing.Load() != 0 || bad.Load() != 0 {
		t.Fatalf("the entry was missing %d times, wrong %d times", missing.Load(), bad.Load())
	}
	if got := e.link("10.0.0.5"); got != "/var/run/netns/cni-b" {
		t.Fatalf("last link %q", got)
	}
	if _, err := os.Lstat(filepath.Join(e.links.Dir, ".10.0.0.5.tmp")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("temp link left behind")
	}
}

func TestNetNSLinkAddKeepsRightEntriesUnchecked(t *testing.T) {
	e := newNetNSEnv(t)
	e.netns("cni-a", 101, "10.0.0.5")
	p := netnsPod("a", 50, 101, "10.0.0.5")
	if err := e.links.Sync([]Pod{p}, nil); err != nil {
		t.Fatal(err)
	}
	calls := e.ops.addrCalls
	if err := e.links.Add([]Pod{p}, nil); err != nil {
		t.Fatal(err)
	}
	if e.ops.addrCalls != calls {
		t.Fatal("Add re-read the addresses of an entry already right")
	}
	// Sync re-checks: the address left the namespace, so the entry goes.
	e.ops.addrs[101] = nil
	if err := e.links.Sync([]Pod{p}, nil); err != nil {
		t.Fatal(err)
	}
	if got := e.link("10.0.0.5"); got != "" {
		t.Fatalf("10.0.0.5 -> %q after the address left", got)
	}
}

func TestNetNSLinkDirRefused(t *testing.T) {
	root := t.TempDir()
	real := filepath.Join(root, "real")
	if err := os.Mkdir(real, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(real, filepath.Join(root, "link")); err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{filepath.Join(root, "link"), "relative", root + "/x/../real", "/"} {
		l := &NetNSLinks{Dir: dir, NamedDir: root, TargetDir: "/var/run/netns", Ops: &fakeNetNS{}}
		if err := l.Sync(nil, nil); err == nil {
			t.Errorf("%s accepted", dir)
		}
	}
}

func TestRemoveNetNSLinks(t *testing.T) {
	e := newNetNSEnv(t)
	e.netns("cni-a", 101, "10.0.0.5")
	if err := e.links.Sync([]Pod{netnsPod("a", 50, 101, "10.0.0.5")}, nil); err != nil {
		t.Fatal(err)
	}
	keep := filepath.Join(e.links.Dir, "notes")
	if err := os.WriteFile(keep, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := RemoveNetNSLinks(e.ops, e.links.Dir); err != nil {
		t.Fatal(err)
	}
	if e.link("10.0.0.5") != "" {
		t.Fatal("link left")
	}
	if _, err := os.Stat(keep); err != nil {
		t.Fatal("removed a file that is not a link")
	}
	if err := RemoveNetNSLinks(e.ops, filepath.Join(t.TempDir(), "none")); err != nil {
		t.Fatal(err)
	}
}

func TestNetNSLinkName(t *testing.T) {
	for in, want := range map[string]string{
		"10.0.0.5":             "10.0.0.5",
		"::ffff:10.0.0.5":      "10.0.0.5",
		"FD00:0:0:0:0:0:0:5":   "fd00::5",
		"2001:db8:0:0:1:0:0:1": "2001:db8::1:0:0:1",
		"2001:db8:0:1:1:1:1:1": "2001:db8:0:1:1:1:1:1",
		"2001:0db8::0001":      "2001:db8::1",
		"fe80::1%eth0":         "",
		"fe80::1":              "",
		"169.254.1.1":          "",
		"::102:304":            "",
		"::1":                  "",
		"127.0.0.1":            "",
		"0.0.0.0":              "",
		"::":                   "",
	} {
		if got := netnsLinkName(netip.MustParseAddr(in)); got != want {
			t.Errorf("%s: got %q, want %q", in, got, want)
		}
	}
	for name, want := range map[string]bool{"10.0.0.5": true, "fd00::5": true, ".fd00::5.tmp": true, "FD00::5": false, "::ffff:10.0.0.5": false, "README": false, ".x.tmp": false, "10.0.0.5.tmp": false} {
		if got := isNetNSEntryName(name); got != want {
			t.Errorf("isNetNSEntryName(%q) = %v", name, got)
		}
	}
}

// relinkFailing links 10.0.0.5 to pod a, then moves the IP to pod b while fail is in place.
func relinkFailing(t *testing.T, fail func()) *netnsEnv {
	e := newNetNSEnv(t)
	e.netns("cni-a", 101, "10.0.0.5")
	if err := e.refresh(netnsPod("a", 50, 101, "10.0.0.5")); err != nil {
		t.Fatal(err)
	}
	e.dropNetNS("cni-a")
	e.netns("cni-b", 102, "10.0.0.5")
	fail()
	atWrite := "unset"
	e.maps.failWhen = func(cgroup uint64, _ Binding) bool {
		if cgroup == 60 {
			atWrite = e.link("10.0.0.5")
		}
		return false
	}
	if err := e.refresh(netnsPod("b", 60, 102, "10.0.0.5")); err == nil {
		t.Fatal("want the failed write reported")
	}
	if atWrite != "" {
		t.Fatalf("10.0.0.5 -> %q when pod b was bound, want no entry", atWrite)
	}
	if got := e.link("10.0.0.5"); got != "" {
		t.Fatalf("10.0.0.5 -> %q after a failed write, want no entry", got)
	}
	if _, ok := e.maps.bindings[60]; !ok {
		t.Fatal("pod b is not bound: its connections should fail closed, not go direct")
	}
	return e
}

func TestNetNSLinkTempCreateFailureLeavesNoEntry(t *testing.T) {
	relinkFailing(t, func() {
		netnsSymlink = func(string, string) error { return errors.New("injected symlink failure") }
		t.Cleanup(func() { netnsSymlink = os.Symlink })
	})
}

func TestNetNSLinkRenameFailureLeavesNoEntry(t *testing.T) {
	e := relinkFailing(t, func() {
		netnsRename = func(string, string) error { return errors.New("injected rename failure") }
		t.Cleanup(func() { netnsRename = os.Rename })
	})
	if _, err := os.Lstat(filepath.Join(e.links.Dir, ".10.0.0.5.tmp")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("temp link left behind")
	}
}

func TestNetNSLinkAddrsErrorLeavesNoEntry(t *testing.T) {
	e := newNetNSEnv(t)
	e.netns("cni-a", 101, "10.0.0.5")
	p := netnsPod("a", 50, 101, "10.0.0.5")
	if err := e.refresh(p); err != nil {
		t.Fatal(err)
	}
	e.ops.addrErr = map[uint64]error{101: errors.New("injected")}
	if err := e.refresh(p); err == nil {
		t.Fatal("want the Addrs error reported")
	}
	if got := e.link("10.0.0.5"); got != "" {
		t.Fatalf("10.0.0.5 -> %q although its addresses could not be read", got)
	}
}

func TestNetNSLinkIgnoresSymlinksInNamedDir(t *testing.T) {
	e := newNetNSEnv(t)
	e.netns("cni-b", 102, "10.0.0.5")
	// Sorts before cni-b and resolves to the same namespace.
	planted := filepath.Join(e.named, "aaa")
	if err := os.Symlink(filepath.Join(e.named, "cni-b"), planted); err != nil {
		t.Fatal(err)
	}
	e.ops.inodes[planted] = 102
	if err := e.refresh(netnsPod("b", 60, 102, "10.0.0.5")); err != nil {
		t.Fatal(err)
	}
	if got := e.link("10.0.0.5"); got != "/var/run/netns/cni-b" {
		t.Fatalf("10.0.0.5 -> %q, want the regular named file", got)
	}
}

func TestNetNSLinkTargetMustBeDirectChild(t *testing.T) {
	e := newNetNSEnv(t)
	e.netns("cni-a", 101)
	if err := e.links.Sync(nil, nil); err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{"/var/run/netns/../../proc/1/ns/net", "/var/run/netns/sub/x", "/var/run/netnsx/a"} {
		err := e.links.write("10.0.0.5", netnsSource{pod: netnsPod("a", 50, 101), target: target, open: filepath.Join(e.named, "cni-a")})
		if err == nil || e.link("10.0.0.5") != "" {
			t.Errorf("%s: accepted (%v)", target, err)
		}
	}
}

func TestNetNSLinkUnmountFailure(t *testing.T) {
	e := newNetNSEnv(t)
	proc := filepath.Join(t.TempDir(), "net")
	if err := os.WriteFile(proc, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	e.ops.inodes[proc] = 103
	e.ops.addrs[103] = []netip.Addr{netip.MustParseAddr("10.0.0.6")}
	p := netnsPod("c", 70, 103, "10.0.0.6")
	p.NetNS = proc
	if err := e.refresh(p); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(e.links.Dir, "10.0.0.6")
	// The unmount reports an error but the mount is gone: the entry is removed.
	e.ops.unmountErr = errors.New("EINVAL")
	if err := e.refresh(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(path); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("entry left after the namespace was unmounted")
	}
	// A mount that stays is reported.
	e.ops.unmountErr, e.ops.unmountSticks = nil, false
	if err := e.refresh(p); err != nil {
		t.Fatal(err)
	}
	e.ops.unmountErr, e.ops.unmountSticks = errors.New("EBUSY"), true
	if err := e.refresh(); err == nil {
		t.Fatal("want the stuck mount reported")
	}
}

func TestNetNSLinkDepartingPodKeepsItsIPUntilUnbound(t *testing.T) {
	e := newNetNSEnv(t)
	e.netns("cni-a", 101, "10.0.0.5")
	if err := e.refresh(netnsPod("a", 50, 101, "10.0.0.5")); err != nil {
		t.Fatal(err)
	}
	// The IP moved to pod b's namespace, while pod a's namespace and binding still exist.
	e.netns("cni-a", 101)
	e.netns("cni-b", 102, "10.0.0.5")
	e.maps.failDelete = map[uint64]bool{50: true}
	var atWrite string
	e.maps.failWhen = func(cgroup uint64, _ Binding) bool {
		if cgroup == 60 {
			atWrite = e.link("10.0.0.5")
		}
		return false
	}
	if err := e.refresh(netnsPod("b", 60, 102, "10.0.0.5")); !errors.Is(err, errInjected) {
		t.Fatalf("want the failed unbind reported, got %v", err)
	}
	if atWrite != "" {
		t.Fatalf("10.0.0.5 -> %q while pod a was still bound", atWrite)
	}
	// The unbind failed: pod a lingers and the IP still has no entry.
	if got := e.link("10.0.0.5"); got != "" {
		t.Fatalf("10.0.0.5 -> %q although pod a's binding remains", got)
	}
	e.maps.failDelete = nil
	if err := e.refresh(netnsPod("b", 60, 102, "10.0.0.5")); err != nil {
		t.Fatal(err)
	}
	if got := e.link("10.0.0.5"); got != "/var/run/netns/cni-b" {
		t.Fatalf("10.0.0.5 -> %q after pod a was unbound", got)
	}
}

func TestNetNSLinkUnknownNamespaceRemovesStaleEntry(t *testing.T) {
	e := newNetNSEnv(t)
	e.netns("cni-a", 101, "10.0.0.5")
	if err := e.links.Sync([]Pod{netnsPod("a", 50, 101, "10.0.0.5")}, nil); err != nil {
		t.Fatal(err)
	}
	// Pod b claims the IP but its namespace is not known yet.
	var atWrite string
	e.maps.failWhen = func(cgroup uint64, _ Binding) bool {
		if cgroup == 60 {
			atWrite = e.link("10.0.0.5")
		}
		return false
	}
	if err := e.refresh(netnsPod("b", 60, 0, "10.0.0.5")); err != nil {
		t.Fatal(err)
	}
	if atWrite != "" || e.link("10.0.0.5") != "" {
		t.Fatalf("10.0.0.5 -> %q when pod b was bound", atWrite)
	}
}

func TestNetNSLinkUncheckableClaimantMeansNoEntry(t *testing.T) {
	e := newNetNSEnv(t)
	e.netns("cni-a", 101, "10.0.0.5")
	e.netns("cni-b", 102, "10.0.0.5")
	e.ops.addrErr = map[uint64]error{101: errors.New("injected")}
	if err := e.links.Sync([]Pod{netnsPod("a", 50, 101, "10.0.0.5"), netnsPod("b", 60, 102, "10.0.0.5")}, nil); err == nil {
		t.Fatal("want the Addrs error reported")
	}
	if got := e.link("10.0.0.5"); got != "" {
		t.Fatalf("10.0.0.5 -> %q although pod a could not be checked", got)
	}
}

func TestNetNSLinkNamedDirFailureInvalidates(t *testing.T) {
	e := newNetNSEnv(t)
	e.netns("cni-a", 101, "10.0.0.5")
	e.netns("cni-c", 103, "10.0.0.7")
	if err := e.links.Sync([]Pod{netnsPod("a", 50, 101, "10.0.0.5"), netnsPod("c", 70, 103, "10.0.0.7")}, nil); err != nil {
		t.Fatal(err)
	}
	notes := filepath.Join(e.links.Dir, "notes")
	if err := os.WriteFile(notes, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	// Reading the named namespaces fails (not a directory).
	e.links.NamedDir = filepath.Join(e.named, "cni-a")
	if err := e.links.Add([]Pod{netnsPod("b", 60, 102, "10.0.0.5")}, nil); err == nil {
		t.Fatal("want the read error reported")
	}
	if e.link("10.0.0.5") != "" || e.link("10.0.0.7") == "" {
		t.Fatalf("Add: 10.0.0.5 -> %q, 10.0.0.7 -> %q; want only the claimed IP removed", e.link("10.0.0.5"), e.link("10.0.0.7"))
	}
	if err := e.links.Sync(nil, nil); err == nil {
		t.Fatal("want the read error reported")
	}
	if e.link("10.0.0.7") != "" {
		t.Fatal("Sync kept an entry it could not check")
	}
	if _, err := os.Stat(notes); err != nil {
		t.Fatal("removed a file that is not a link")
	}
}

func TestNetNSLinkBeforeBindDoesNotBlockOwner(t *testing.T) {
	e := newNetNSEnv(t)
	e.netns("cni-a", 101, "10.0.0.5")
	if err := e.refresh(netnsPod("a", 50, 101, "10.0.0.5")); err != nil {
		t.Fatal(err)
	}
	blocked := false
	e.rec.BeforeBind = func(bound, departing []Pod) {
		done := make(chan struct{})
		go func() {
			e.rec.Owner(50)
			e.rec.States()
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			blocked = true
		}
	}
	if err := e.refresh(netnsPod("a", 50, 101, "10.0.0.5")); err != nil {
		t.Fatal(err)
	}
	if blocked {
		t.Fatal("Owner waited for BeforeBind")
	}
}
