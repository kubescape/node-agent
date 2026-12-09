// Copyright 2026 The Kubescape Authors
// SPDX-License-Identifier: Apache-2.0

package httpgateway

import (
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// realNetNS makes a named network namespace with addresses on its loopback and returns its inode.
func realNetNS(t *testing.T, name string, addrs ...string) uint64 {
	t.Helper()
	if out, err := exec.Command("ip", "netns", "add", name).CombinedOutput(); err != nil {
		t.Fatalf("ip netns add %s: %v %s", name, err, out)
	}
	t.Cleanup(func() { _ = exec.Command("ip", "netns", "delete", name).Run() })
	for _, a := range addrs {
		if out, err := exec.Command("ip", "-n", name, "addr", "add", a, "dev", "lo").CombinedOutput(); err != nil {
			t.Fatalf("ip -n %s addr add %s: %v %s", name, a, err, out)
		}
	}
	ino, isNetNS, err := SystemNetNS{}.Inode(filepath.Join("/var/run/netns", name))
	if err != nil || !isNetNS {
		t.Fatalf("%s: %v %v", name, isNetNS, err)
	}
	return ino
}

// requireNetNSRoot skips without root or the ip command, and fails instead when CI is set.
func requireNetNSRoot(t *testing.T) {
	missing := ""
	if os.Geteuid() != 0 {
		missing = "root"
	} else if _, err := exec.LookPath("ip"); err != nil {
		missing = "the ip command"
	}
	if missing == "" {
		return
	}
	if os.Getenv("CI") != "" {
		t.Fatalf("needs %s (CI is set)", missing)
	}
	t.Skipf("needs %s", missing)
}

func TestNetNSLinksRealNamespaces(t *testing.T) {
	requireNetNSRoot(t)
	ops := SystemNetNS{}
	prefix := fmt.Sprintf("nalinks-%d-", os.Getpid())
	inoA := realNetNS(t, prefix+"a", "10.250.0.1/32", "fd99::1/128")
	inoB := realNetNS(t, prefix+"b", "10.250.0.2/32")
	own, _, err := ops.Inode("/proc/self/ns/net")
	if err != nil {
		t.Fatal(err)
	}
	links := &NetNSLinks{Dir: filepath.Join(t.TempDir(), "links"), NamedDir: "/var/run/netns", TargetDir: "/var/run/netns", HostNetNS: own, Ops: ops}

	a := netnsPod("a", 1, inoA, "10.250.0.1", "fd99::1", "10.250.0.2")
	b := netnsPod("b", 2, inoB, "10.250.0.2")
	// Labelled with b's namespace: it may only ever get b's addresses, and has none of its own.
	liar := netnsPod("liar", 3, inoB, "10.250.0.9")
	if err := links.Sync([]Pod{a, b, liar}, nil); err != nil {
		t.Fatal(err)
	}
	for ip, want := range map[string]uint64{"10.250.0.1": inoA, "fd99::1": inoA, "10.250.0.2": inoB} {
		path := filepath.Join(links.Dir, ip)
		target, err := os.Readlink(path)
		if err != nil || strings.HasPrefix(target, "/proc") {
			t.Fatalf("%s -> %q %v", ip, target, err)
		}
		// End to end: following the link enters the namespace that holds the IP.
		got, err := ops.Addrs(path, want)
		if err != nil {
			t.Fatalf("%s: %v", ip, err)
		}
		if !containsAddr(got, ip) {
			t.Fatalf("%s names a namespace with %v", ip, got)
		}
	}
	if _, err := os.Lstat(filepath.Join(links.Dir, "10.250.0.9")); err == nil {
		t.Fatal("linked an IP no namespace holds")
	}
	// Negative control: a namespace opened as another inode is refused.
	if _, err := ops.Addrs(filepath.Join(links.Dir, "10.250.0.1"), inoB); err == nil {
		t.Fatal("Addrs accepted the wrong inode")
	}
}

func TestNetNSLinksRealBindMount(t *testing.T) {
	requireNetNSRoot(t)
	ops := SystemNetNS{}
	name := fmt.Sprintf("nalinks-%d-c", os.Getpid())
	inoC := realNetNS(t, name, "10.250.0.3/32")
	sleeper := exec.Command("ip", "netns", "exec", name, "sleep", "60")
	if err := sleeper.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sleeper.Process.Kill(); _ = sleeper.Wait() })
	proc := fmt.Sprintf("/proc/%d/ns/net", sleeper.Process.Pid)
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		if ino, _, err := ops.Inode(proc); err == nil && ino == inoC {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the sleeper never entered the namespace")
		}
	}
	// No name left: only the process holds the namespace.
	if out, err := exec.Command("ip", "netns", "delete", name).CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	own, _, _ := ops.Inode("/proc/self/ns/net")
	links := &NetNSLinks{Dir: filepath.Join(t.TempDir(), "links"), NamedDir: "/var/run/netns", TargetDir: "/var/run/netns", HostNetNS: own, Ops: ops}
	// Registered before anything is mounted, so a failure never leaves a mount behind.
	t.Cleanup(func() { _ = RemoveNetNSLinks(ops, links.Dir) })
	c := netnsPod("c", 1, inoC, "10.250.0.3")
	c.NetNS = proc
	// Negative control: the node's namespace offered as the pod's is refused.
	wrong := netnsPod("w", 2, inoC, "10.250.0.4")
	wrong.NetNS = "/proc/self/ns/net"
	if err := links.Sync([]Pod{c, wrong}, nil); err == nil {
		t.Fatal("want the wrong namespace reported")
	}
	path := filepath.Join(links.Dir, "10.250.0.3")
	ino, isNetNS, err := ops.Inode(path)
	if err != nil || !isNetNS || ino != inoC {
		t.Fatalf("mount shows %d %v %v", ino, isNetNS, err)
	}
	if _, err := os.Lstat(filepath.Join(links.Dir, "10.250.0.4")); err == nil {
		t.Fatal("an entry for the wrong namespace")
	}
	// The mount holds the namespace once the process is gone.
	_ = sleeper.Process.Kill()
	_ = sleeper.Wait()
	if got, err := ops.Addrs(path, inoC); err != nil || !containsAddr(got, "10.250.0.3") {
		t.Fatalf("after the process ended: %v %v", got, err)
	}
	if err := links.Sync(nil, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(path); err == nil {
		t.Fatal("entry left")
	}
	mounts, _ := os.ReadFile("/proc/self/mountinfo")
	if strings.Contains(string(mounts), path) {
		t.Fatal("mount left")
	}
}

func containsAddr(addrs []netip.Addr, ip string) bool {
	want := netip.MustParseAddr(ip)
	for _, a := range addrs {
		if a == want {
			return true
		}
	}
	return false
}
