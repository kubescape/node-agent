// Copyright 2026 The Kubescape Authors
// SPDX-License-Identifier: Apache-2.0

package httpgateway

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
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
// remove unlinks the path, create makes a file in the directory path, dial connects to a unix socket, migrate sets
// tcp_migrate_req in the network namespace at path, progwrite loads a program that writes the map opened read-only. A path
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
	case "migrate":
		err = SetNetNSSysctl(path, tcpMigrateReq, "1")
	case "progwrite":
		err = loadMapWriter(path)
	default:
		err = fmt.Errorf("unknown op %q", op)
	}
	if err != nil {
		fmt.Println(err)
		return
	}
	fmt.Println("ok")
}

// loadMapWriter opens the pinned map at path read-only and loads a socket filter that updates it through that fd.
func loadMapWriter(path string) error {
	m, err := ebpf.LoadPinnedMap(path, &ebpf.LoadPinOptions{ReadOnly: true})
	if err != nil {
		return err
	}
	defer func() { _ = m.Close() }()
	insns := asm.Instructions{}
	for off := int16(-128); off < 0; off += 8 { // a zero key at fp-64 and value at fp-128, 64 bytes each
		insns = append(insns, asm.StoreImm(asm.RFP, off, 0, asm.DWord))
	}
	insns = append(insns,
		asm.LoadMapPtr(asm.R1, m.FD()),
		asm.Mov.Reg(asm.R2, asm.RFP), asm.Add.Imm(asm.R2, -64),
		asm.Mov.Reg(asm.R3, asm.RFP), asm.Add.Imm(asm.R3, -128),
		asm.Mov.Imm(asm.R4, 0),
		asm.FnMapUpdateElem.Call(),
		asm.Mov.Imm(asm.R0, 0),
		asm.Return(),
	)
	prog, err := ebpf.NewProgram(&ebpf.ProgramSpec{Type: ebpf.SocketFilter, License: "GPL", Instructions: insns})
	if err != nil {
		return err
	}
	return prog.Close()
}

// asUser runs runOpen(spec) in a copy of this test binary as uid with only gid as its group, no capabilities,
// with mounted ("" none) open as fd 3.
func asUser(t *testing.T, uid, gid uint32, mounted, spec string) string {
	t.Helper()
	return asUserWithCaps(t, uid, gid, mounted, spec, nil)
}

// asUserWithCaps is asUser with ambient capabilities caps, so they are effective after exec.
func asUserWithCaps(t *testing.T, uid, gid uint32, mounted, spec string, caps []uintptr) string {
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
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uid, Gid: gid, Groups: []uint32{}}, AmbientCaps: caps}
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
			wantGID = uint32(os.Getegid()) // as created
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
	outsideGID, outsideMode := statOf(t, outside)
	if err := grantProcessor(dir, processorGID); err == nil {
		t.Fatal("followed a symlink")
	}
	if gid, mode := statOf(t, outside); gid != outsideGID || mode != outsideMode {
		t.Fatalf("symlink target changed: group %d mode %o, was %d %o", gid, mode, outsideGID, outsideMode)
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
	outsideGID, outsideMode := statOf(t, outside)
	if err := socketAccess(link, processorGID); err == nil {
		t.Fatal("followed a symlink")
	}
	if gid, mode := statOf(t, outside); gid != outsideGID || mode != outsideMode {
		t.Fatalf("symlink target changed: group %d mode %o, was %d %o", gid, mode, outsideGID, outsideMode)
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

// Group 0 is set on the socket, so a setgid directory's group does not get it.
func TestLookupSocketRootOnlyUnderSetgidDir(t *testing.T) {
	requireNetNSRoot(t)
	if os.Getegid() == processorGID {
		t.Skip("the setgid group must differ from the effective group")
	}
	dir, err := os.MkdirTemp("/tmp", "gwsgid")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	if err := errors.Join(os.Chown(dir, 0, processorGID), os.Chmod(dir, 0o755|os.ModeSetgid)); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "lookup.sock")
	l, err := ListenLookup(path, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	if gid, mode := statOf(t, path); gid != uint32(os.Getegid()) || mode != 0o660 {
		t.Fatalf("socket group %d mode %o, want %d 660", gid, mode, os.Getegid())
	}
	if got := asUser(t, processorUID, processorGID, "", "dial:"+path); !denied(got) {
		t.Fatalf("the setgid directory's group connected: %s", got)
	}
}

// A lookup directory node-agent creates lets the processor's group search it, and only search it.
func TestLookupDirCreatedForProcessor(t *testing.T) {
	requireNetNSRoot(t)
	parent, err := os.MkdirTemp("/tmp", "gwdir")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(parent) })
	if err := os.Chmod(parent, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		gid      int
		wantMode os.FileMode
		dial     string // "ok" or denied
	}{
		{processorGID, 0o710, "ok"},
		{0, 0o700, "denied"},
	} {
		dir := filepath.Join(parent, fmt.Sprintf("run-%d", c.gid))
		path := filepath.Join(dir, "lookup.sock")
		l, err := ListenLookup(path, c.gid)
		if err != nil {
			t.Fatal(err)
		}
		wantGID := c.gid
		if wantGID == 0 {
			wantGID = os.Getegid()
		}
		if gid, mode := statOf(t, dir); gid != uint32(wantGID) || mode != c.wantMode {
			t.Errorf("gid %d: directory group %d mode %o, want %d %o", c.gid, gid, mode, wantGID, c.wantMode)
		}
		got := asUser(t, processorUID, processorGID, "", "dial:"+path)
		if (c.dial == "ok") != (got == "ok") || (c.dial == "denied" && !denied(got)) {
			t.Errorf("gid %d: the processor dialed: %s, want %s", c.gid, got, c.dial)
		}
		_ = l.Close()
	}
	// A directory that exists is left alone.
	dir := filepath.Join(parent, "existing")
	if err := os.Mkdir(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	beforeGID, beforeMode := statOf(t, dir)
	l, err := ListenLookup(filepath.Join(dir, "lookup.sock"), processorGID)
	if err != nil {
		t.Fatal(err)
	}
	_ = l.Close()
	if gid, mode := statOf(t, dir); gid != beforeGID || mode != beforeMode {
		t.Errorf("an existing directory changed: group %d mode %o, was %d %o", gid, mode, beforeGID, beforeMode)
	}
}

// A directory whose access could not be set is removed, so the retry sets it.
func TestLookupDirAccessRetried(t *testing.T) {
	requireNetNSRoot(t)
	parent, err := os.MkdirTemp("/tmp", "gwdir")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(parent) })
	if err := os.Chmod(parent, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { setLookupDirAccess = lookupDirAccess })
	setLookupDirAccess = func(string, int) error {
		setLookupDirAccess = lookupDirAccess
		return unix.EMFILE
	}
	dir := filepath.Join(parent, "run")
	path := filepath.Join(dir, "lookup.sock")
	if l, err := ListenLookup(path, processorGID); err == nil {
		_ = l.Close()
		t.Fatal("ListenLookup succeeded although the directory access failed")
	}
	if _, err := os.Lstat(dir); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("the directory is still there after the failure: %v", err)
	}
	l, err := ListenLookup(path, processorGID)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	if gid, mode := statOf(t, dir); gid != processorGID || mode != 0o710 {
		t.Errorf("after the retry: directory group %d mode %o, want %d 710", gid, mode, processorGID)
	}
	if got := asUser(t, processorUID, processorGID, "", "dial:"+path); got != "ok" {
		t.Errorf("after the retry the processor dialed: %s", got)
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
	// The grant also lands on pins an earlier process left (root 0600 under a 0700 directory), as after an upgrade.
	inode := func(name string) uint64 {
		var st unix.Stat_t
		if err := unix.Stat(filepath.Join(e.pinDir, name), &st); err != nil {
			t.Fatal(err)
		}
		return st.Ino
	}
	before := map[string]uint64{}
	for _, name := range ProcessorMaps {
		before[name] = inode(name)
	}
	e.redirect.Close()
	r, err := Load(Options{PinDir: e.pinDir, CgroupRoot: testCgroupRoot, AttachCgroup: filepath.Base(e.cgroup), Gateway: gatewayAddr, ProcessorGID: processorGID})
	if err != nil {
		t.Fatal(err)
	}
	e.redirect = r
	for _, name := range ProcessorMaps {
		if inode(name) != before[name] {
			t.Errorf("%s was recreated, not reused", name)
		}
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

// With CAP_BPF effective (a file capability raises it from the bounding set even under no_new_privs), the
// processor's user can load a program that writes a map through its read-only fd. No program may write bindings;
// conns, which node-agent's sockops program writes, stays writable that way.
func TestProcessorProgramCannotWriteBindings(t *testing.T) {
	e := newEnv(t)
	e.redirect.Close()
	r, err := Load(Options{PinDir: e.pinDir, CgroupRoot: testCgroupRoot, AttachCgroup: filepath.Base(e.cgroup), Gateway: gatewayAddr, ProcessorGID: processorGID})
	if err != nil {
		t.Fatal(err)
	}
	e.redirect = r
	withBPF := func(spec string) string {
		return asUserWithCaps(t, processorUID, processorGID, e.pinDir, spec, []uintptr{unix.CAP_BPF})
	}
	// Positive control: the child can load a program, and the read-only fd does not stop it writing conns.
	if got := withBPF("progwrite:@/conns"); got != "ok" {
		t.Fatalf("conns: %s, want ok", got)
	}
	if got := withBPF("progwrite:@/bindings"); !strings.Contains(got, "write into map forbidden") {
		t.Fatalf("bindings: %s, want the verifier's refusal", got)
	}
}

const tcpMigrateReq = "/proc/sys/net/ipv4/tcp_migrate_req"

// The sysctl is written in the namespace named, not in the caller's. The caller is a copy of this test binary in a
// new namespace, so both values are known to start at 0.
func TestSetNetNSSysctl(t *testing.T) {
	requireNetNSRoot(t)
	if _, err := os.Stat(tcpMigrateReq); err != nil {
		t.Skipf("kernel has no %s: %v", tcpMigrateReq, err)
	}
	run := func(env string, args ...string) string {
		t.Helper()
		cmd := exec.Command(args[0], args[1:]...)
		if env != "" {
			cmd.Env = append(os.Environ(), env)
		}
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("%v: %v", args, err)
		}
		return strings.TrimSpace(string(out))
	}
	read := func(ns string) string { return run("", "ip", "netns", "exec", ns, "cat", tcpMigrateReq) }
	prefix := fmt.Sprintf("nasysctl-%d-", os.Getpid())
	target, caller := prefix+"target", prefix+"caller"
	realNetNS(t, target)
	realNetNS(t, caller)
	for _, ns := range []string{target, caller} {
		if got := read(ns); got != "0" {
			t.Fatalf("a new namespace starts with %s", got)
		}
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if got := run(openEnv+"=migrate:"+filepath.Join("/var/run/netns", target), "ip", "netns", "exec", caller, self); got != "ok" {
		t.Fatalf("set from the caller's namespace: %s", got)
	}
	if got := read(target); got != "1" {
		t.Fatalf("the namespace named has %s", got)
	}
	if got := read(caller); got != "0" {
		t.Fatalf("the caller's namespace changed to %s", got)
	}
	if err := SetNetNSSysctl(filepath.Join("/var/run/netns", target), "/proc/sys/net/ipv4/no_such_sysctl", "1"); err == nil {
		t.Fatal("a missing sysctl was not reported")
	}
}
