// Copyright 2026 The Kubescape Authors
// SPDX-License-Identifier: Apache-2.0

package httpgateway

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"
)

// The gateway processor's user and group in the chart, and a group it is not in.
const (
	processorUID   = 65532
	processorGID   = 65532
	unrelatedGroup = 65533
)

// openEnv makes this test binary try one access as another user (see runOpen).
const openEnv = "HTTPGW_TEST_OPEN"

// runOpen tries "<op>:<path>" and prints "ok" or the error: ro and rw open a pinned map, link a pinned link,
// remove unlinks the path, create makes a file in the directory path, dial connects to a unix socket. A path
// that starts with "@" is below the directory asUser passed as fd 3, as a hostPath mount of it would be: the
// directories above it are not searched.
func runOpen(spec string) {
	op, path, _ := strings.Cut(spec, ":")
	if rest, ok := strings.CutPrefix(path, "@"); ok {
		path = "/proc/self/fd/3" + rest
	}
	var err error
	switch op {
	case "ro", "rw":
		var m *ebpf.Map
		if m, err = ebpf.LoadPinnedMap(path, &ebpf.LoadPinOptions{ReadOnly: op == "ro"}); err == nil {
			_ = m.Close()
		}
	case "link":
		var l link.Link
		if l, err = link.LoadPinnedLink(path, nil); err == nil {
			_ = l.Close()
		}
	case "remove":
		err = os.Remove(path)
	case "create":
		err = os.WriteFile(filepath.Join(path, "planted"), nil, 0o600)
	case "dial":
		var c net.Conn
		if c, err = net.Dial("unix", path); err == nil {
			_ = c.Close()
		}
	default:
		err = fmt.Errorf("unknown op %q", op)
	}
	if err != nil {
		fmt.Println(err)
		return
	}
	fmt.Println("ok")
}

// asUser runs runOpen(spec) in a copy of this test binary as uid with only gid as its group, no capabilities,
// with mounted ("" none) open as fd 3.
func asUser(t *testing.T, uid, gid uint32, mounted, spec string) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "gwaccess")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(dir, "child")
	src, err := os.Open(self)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = src.Close() }()
	dst, err := os.OpenFile(bin, os.O_CREATE|os.O_WRONLY, 0o755)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(dst, src); err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(dst.Close(), os.Chmod(dir, 0o755)); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bin)
	cmd.Env = append(os.Environ(), openEnv+"="+spec)
	if mounted != "" {
		f, err := os.Open(mounted)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = f.Close() }()
		cmd.ExtraFiles = []*os.File{f}
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uid, Gid: gid, Groups: []uint32{}}}
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("%s as %d:%d: %v", spec, uid, gid, err)
	}
	return strings.TrimSpace(string(out))
}

// denied reports whether a runOpen answer is EACCES.
func denied(answer string) bool { return strings.Contains(answer, syscall.EACCES.Error()) }

func statOf(t *testing.T, path string) (uint32, os.FileMode) {
	t.Helper()
	var st unix.Stat_t
	if err := unix.Lstat(path, &st); err != nil {
		t.Fatal(err)
	}
	return st.Gid, os.FileMode(st.Mode & 0o7777)
}

func TestGrantProcessor(t *testing.T) {
	requireNetNSRoot(t)
	dir := filepath.Join(t.TempDir(), "http")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"conns", "bindings", "proxy_allow", "link_gw_connect4"} {
		if err := os.WriteFile(filepath.Join(dir, name), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := grantProcessor(dir, processorGID); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]os.FileMode{"": 0o710, "conns": 0o640, "bindings": 0o640, "proxy_allow": 0o600, "link_gw_connect4": 0o600} {
		gid, mode := statOf(t, filepath.Join(dir, name))
		wantGID := uint32(processorGID)
		if want == 0o600 {
			wantGID = 0
		}
		if gid != wantGID || mode != want {
			t.Errorf("%q: group %d mode %o, want %d %o", name, gid, mode, wantGID, want)
		}
	}
	// Group 0 takes the grant back.
	if err := grantProcessor(dir, 0); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]os.FileMode{"": 0o700, "conns": 0o600, "bindings": 0o600} {
		if gid, mode := statOf(t, filepath.Join(dir, name)); gid != 0 || mode != want {
			t.Errorf("%q after revoke: group %d mode %o, want 0 %o", name, gid, mode, want)
		}
	}
	// A symlink in place of a map is refused, and its target is left alone.
	outside := filepath.Join(t.TempDir(), "outside")
	if err := os.WriteFile(outside, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dir, "conns")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(dir, "conns")); err != nil {
		t.Fatal(err)
	}
	if err := grantProcessor(dir, processorGID); err == nil {
		t.Fatal("followed a symlink")
	}
	if gid, mode := statOf(t, outside); gid != 0 || mode != 0o600 {
		t.Fatalf("symlink target changed: group %d mode %o", gid, mode)
	}
	if err := os.Remove(filepath.Join(dir, "bindings")); err != nil {
		t.Fatal(err)
	}
	if err := grantProcessor(dir, processorGID); err == nil {
		t.Fatal("a missing map was not reported")
	}
}

func TestLookupSocketProcessorGroup(t *testing.T) {
	requireNetNSRoot(t)
	dir, err := os.MkdirTemp("/tmp", "gwl")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "lookup.sock")
	// Negative control: without the group, the processor's user cannot connect.
	l, err := ListenLookup(path, 0)
	if err != nil {
		t.Fatal(err)
	}
	if got := asUser(t, processorUID, processorGID, "", "dial:"+path); !denied(got) {
		t.Fatalf("group 0: the processor's user connected: %s", got)
	}
	_ = l.Close()
	if l, err = ListenLookup(path, processorGID); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	if gid, mode := statOf(t, path); gid != processorGID || mode != 0o660 {
		t.Fatalf("socket group %d mode %o", gid, mode)
	}
	if got := asUser(t, processorUID, processorGID, "", "dial:"+path); got != "ok" {
		t.Fatalf("the processor's group could not connect: %s", got)
	}
	if got := asUser(t, processorUID, unrelatedGroup, "", "dial:"+path); !denied(got) {
		t.Fatalf("another group connected: %s", got)
	}
	// The mode is never set through a symlink.
	outside := filepath.Join(t.TempDir(), "outside")
	if err := os.WriteFile(outside, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "planted")
	if err := os.Symlink(outside, link); err != nil {
		t.Fatal(err)
	}
	if err := socketAccess(link, processorGID); err == nil {
		t.Fatal("followed a symlink")
	}
	if gid, mode := statOf(t, outside); gid != 0 || mode != 0o600 {
		t.Fatalf("symlink target changed: group %d mode %o", gid, mode)
	}
	// Nor on a socket with a second link (another root socket linked in), or one another user made.
	other, err := net.Listen("unix", filepath.Join(dir, "other.sock"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = other.Close() }()
	hard := filepath.Join(dir, "hard.sock")
	if err := os.Link(filepath.Join(dir, "other.sock"), hard); err != nil {
		t.Fatal(err)
	}
	if err := socketAccess(hard, processorGID); err == nil {
		t.Fatal("changed a socket with two links")
	}
	if err := os.Remove(hard); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(filepath.Join(dir, "other.sock"), processorUID, processorGID); err != nil {
		t.Fatal(err)
	}
	if err := socketAccess(filepath.Join(dir, "other.sock"), processorGID); err == nil {
		t.Fatal("changed another user's socket")
	}
	if gid, mode := statOf(t, filepath.Join(dir, "other.sock")); gid != processorGID || mode == 0o660 {
		t.Fatalf("another user's socket changed: group %d mode %o", gid, mode)
	}
}

// The processor's user reads conns and bindings and nothing else, and can neither write nor replace a pin. It
// reaches the pin directory as the chart mounts it, without searching the directories above it.
func TestProcessorReadsOnlyItsMaps(t *testing.T) {
	e := newEnv(t)
	try := func(gid uint32, spec string) string { return asUser(t, processorUID, gid, e.pinDir, spec) }
	// Negative control: the default load keeps every pin root's.
	if got := try(processorGID, "ro:@/conns"); !denied(got) {
		t.Fatalf("group 0: the processor's user opened conns: %s", got)
	}
	e.redirect.Close()
	r, err := Load(Options{PinDir: e.pinDir, CgroupRoot: testCgroupRoot, AttachCgroup: filepath.Base(e.cgroup), Gateway: gatewayAddr, ProcessorGID: processorGID})
	if err != nil {
		t.Fatal(err)
	}
	e.redirect = r
	for _, name := range ProcessorMaps {
		if got := try(processorGID, "ro:@/"+name); got != "ok" {
			t.Errorf("read-only %s: %s", name, got)
		}
		if got := try(unrelatedGroup, "ro:@/"+name); !denied(got) {
			t.Errorf("another group opened %s: %s", name, got)
		}
	}
	for _, spec := range []string{
		"rw:@/conns",
		"rw:@/bindings",
		"ro:@/proxy_allow",
		"ro:@/proxy_deny",
		"ro:@/cfg",
		"link:@/link_gw_connect4",
		"remove:@/conns",
		"create:@",
	} {
		if got := try(processorGID, spec); !denied(got) {
			t.Errorf("%s: %s, want permission denied", spec, got)
		}
	}
}

// The sysctl is written in the namespace named, not in the caller's.
func TestSetNetNSSysctl(t *testing.T) {
	requireNetNSRoot(t)
	const path = "/proc/sys/net/ipv4/tcp_migrate_req"
	if _, err := os.Stat(path); err != nil {
		t.Skipf("kernel has no %s: %v", path, err)
	}
	read := func(args ...string) string {
		t.Helper()
		out, err := exec.Command(args[0], args[1:]...).Output()
		if err != nil {
			t.Fatalf("%v: %v", args, err)
		}
		return strings.TrimSpace(string(out))
	}
	// Two new namespaces: the value lands in the one named, not in the caller's (b stands in when the caller's is already 1).
	prefix := fmt.Sprintf("nasysctl-%d-", os.Getpid())
	realNetNS(t, prefix+"a")
	realNetNS(t, prefix+"b")
	own := read("cat", path)
	for _, ns := range []string{prefix + "a", prefix + "b"} {
		if got := read("ip", "netns", "exec", ns, "cat", path); got != "0" {
			t.Fatalf("a new namespace starts with %s", got)
		}
	}
	if err := SetNetNSSysctl(filepath.Join("/var/run/netns", prefix+"a"), path, "1"); err != nil {
		t.Fatal(err)
	}
	if got := read("ip", "netns", "exec", prefix+"a", "cat", path); got != "1" {
		t.Fatalf("the namespace named has %s", got)
	}
	if got := read("ip", "netns", "exec", prefix+"b", "cat", path); got != "0" {
		t.Fatalf("another namespace changed to %s", got)
	}
	if got := read("cat", path); got != own {
		t.Fatalf("the caller's namespace changed from %s to %s", own, got)
	}
	name := prefix + "a"
	if err := SetNetNSSysctl(filepath.Join("/var/run/netns", name), "/proc/sys/net/ipv4/no_such_sysctl", "1"); err == nil {
		t.Fatal("a missing sysctl was not reported")
	}
}
