// Copyright 2026 The Kubescape Authors
// SPDX-License-Identifier: Apache-2.0

package httpgateway

// Kernel tests of the redirect. They need root, cgroup v2 at /sys/fs/cgroup,
// a bpffs at /sys/fs/bpf and the ip command, and are skipped without them.
// They must run in the initial pid namespace (in a container: --pid host),
// because conns holds the pid as the kernel's initial namespace sees it. Each
// test makes its own cgroups (the programs attach at their parent), pin
// directory, test addresses on a dummy interface and listeners, so nothing
// outside the test is redirected. Loopback is never redirected, so the
// destinations and the gateway are on the dummy interface.
//
// The clients are this test binary, started again inside a test cgroup
// (HTTPGW_TEST_CLIENT). Each connection sends the client's pid; the listener
// standing in for the gateway looks the connection up in `conns` by its remote
// address and compares.

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"
	"golang.org/x/sys/unix"
)

const (
	testCgroupRoot = "/sys/fs/cgroup"
	testBPFFS      = "/sys/fs/bpf"
	clientEnv      = "HTTPGW_TEST_CLIENT"
)

var (
	extHost     = netip.MustParseAddr("198.51.100.2")
	otherHost   = netip.MustParseAddr("198.51.100.4")
	gatewayAddr = netip.MustParseAddrPort("198.51.100.3:18443")
	loHost      = netip.MustParseAddr("127.0.0.6")
	// unspecifiedPort is a 127.0.0.1 listener that a connect to 0.0.0.0 reaches.
	unspecifiedPort uint16 = 18447
	llHost                 = netip.MustParseAddr("169.254.0.9")
	nearLLHost             = netip.MustParseAddr("169.253.255.9") // just outside 169.254.0.0/16
	ext6Host               = netip.MustParseAddr("2001:db8::2")
	// podIPHost and clusterIPHost stand in for a pod IP and a ClusterIP.
	podIPHost     = netip.MustParseAddr("10.244.250.5")
	clusterIPHost = netip.MustParseAddr("10.96.250.10")
	gateway6      = netip.MustParseAddr("2001:db8::3")
	// envSeq names each env's dummy interface.
	envSeq atomic.Int32
)

// clientResult is what one client process reports.
type clientResult struct {
	PID     int            `json:"pid"`
	Replies map[string]int `json:"replies"`
	Errors  []string       `json:"errors,omitempty"`
}

// TestMain runs the client when the binary was started as one.
func TestMain(m *testing.M) {
	if spec := os.Getenv(clientEnv); spec != "" {
		runClient(spec)
		return
	}
	if spec := os.Getenv(openEnv); spec != "" {
		runOpen(spec)
		return
	}
	code := m.Run()
	if sharedDir != "" {
		_ = os.RemoveAll(sharedDir)
	}
	os.Exit(code)
}

// runClient makes count connections to target, one at a time. spec is
// "<network>,<target>,<count>": network tcp4, mapped (an AF_INET6 socket to
// the IPv4-mapped form), udp4, tcp6, or hold4 (tcp4; print the reply, then
// keep the connection until the other side or the kernel ends it).
func runClient(spec string) {
	parts := strings.Split(spec, ",")
	if parts[0] == "serve" {
		serveHeld(parts[1], parts[2])
		return
	}
	count, _ := strconv.Atoi(parts[2])
	target := netip.MustParseAddrPort(parts[1])
	out := clientResult{PID: os.Getpid(), Replies: map[string]int{}}
	fail := func(err error) {
		if len(out.Errors) < 5 {
			out.Errors = append(out.Errors, err.Error())
		}
		out.Replies["error"]++
	}
	for i := 0; i < count; i++ {
		reply, err := dialOnce(parts[0], target, out.PID)
		if err != nil {
			fail(err)
			continue
		}
		out.Replies[reply]++
	}
	_ = json.NewEncoder(os.Stdout).Encode(out)
}

// serveHeld listens on addr, says "ready", and answers "served" to each
// connection, keeping it until the other side ends it. opts, joined by "+":
// v6only (a tcp6 listener), dual (a dual-stack one), once (close the listener
// after the first accept), unmark=<pinned passive map> (drop the accepted
// socket's passive mark, as for a socket accepted before the redirect loaded).
func serveHeld(addr, opts string) {
	network, once, unmark := "tcp4", false, ""
	for _, o := range strings.Split(opts, "+") {
		switch {
		case o == "v6only":
			network = "tcp6"
		case o == "dual":
			network = "tcp"
		case o == "once":
			once = true
		case strings.HasPrefix(o, "unmark="):
			unmark = strings.TrimPrefix(o, "unmark=")
		}
	}
	l, err := net.Listen(network, addr)
	if err != nil {
		fmt.Println("listen:", err)
		return
	}
	fmt.Println("ready")
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		if once {
			_ = l.Close()
		}
		go func() {
			defer func() { _ = c.Close() }()
			r := bufio.NewReader(c)
			_, _ = r.ReadString('\n')
			reply := "served"
			if unmark != "" {
				if err := dropPassiveMark(c, unmark); err != nil {
					reply = "unmark: " + err.Error()
				}
			}
			_, _ = c.Write([]byte(reply + "\n"))
			_, _ = r.ReadString('\n')
		}()
		if once {
			select {}
		}
	}
}

// dropPassiveMark deletes the accepted socket's entry in the pinned passive map.
func dropPassiveMark(c net.Conn, path string) error {
	m, err := ebpf.LoadPinnedMap(path, nil)
	if err != nil {
		return err
	}
	defer func() { _ = m.Close() }()
	rc, err := c.(*net.TCPConn).SyscallConn()
	if err != nil {
		return err
	}
	var derr error
	if err := rc.Control(func(fd uintptr) { derr = m.Delete(int32(fd)) }); err != nil {
		return err
	}
	return derr
}

func dialOnce(network string, target netip.AddrPort, pid int) (string, error) {
	family, typ := unix.AF_INET, unix.SOCK_STREAM
	var sa, src unix.Sockaddr
	if kind, rest, ok := strings.Cut(network, "@"); ok {
		// hold4@, hold6@ and holdmapped@ bind the socket to this local address first.
		ap := netip.MustParseAddrPort(rest)
		switch kind {
		case "hold4":
			src = &unix.SockaddrInet4{Port: int(ap.Port()), Addr: ap.Addr().As4()}
		case "hold6":
			src = &unix.SockaddrInet6{Port: int(ap.Port()), Addr: ap.Addr().As16()}
		case "holdmapped":
			src = &unix.SockaddrInet6{Port: int(ap.Port()), Addr: v4Mapped(ap.Addr())}
		}
		network = kind
	}
	switch network {
	case "mapped", "holdmapped":
		family = unix.AF_INET6
		sa = &unix.SockaddrInet6{Port: int(target.Port()), Addr: v4Mapped(target.Addr())}
	case "tcp6", "hold6":
		family = unix.AF_INET6
		sa = &unix.SockaddrInet6{Port: int(target.Port()), Addr: target.Addr().As16()}
	case "udp4":
		typ = unix.SOCK_DGRAM
		fallthrough
	default:
		sa = &unix.SockaddrInet4{Port: int(target.Port()), Addr: target.Addr().As4()}
	}
	fd, err := unix.Socket(family, typ|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return "", err
	}
	defer unix.Close(fd)
	if network == "udp4" {
		if err := unix.Sendto(fd, []byte("x"), 0, sa); err != nil {
			return "", fmt.Errorf("sendto: %w", err)
		}
		return "sent", nil
	}
	if src != nil {
		_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_REUSEADDR, 1)
		if err := unix.Bind(fd, src); err != nil {
			return "", fmt.Errorf("bind: %w", err)
		}
	}
	tv := unix.Timeval{Sec: 5}
	_ = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv)
	_ = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_SNDTIMEO, &tv)
	if err := unix.Connect(fd, sa); err != nil {
		return "", fmt.Errorf("connect: %w", err)
	}
	if _, err := unix.Write(fd, []byte(strconv.Itoa(pid)+"\n")); err != nil {
		return "", fmt.Errorf("write: %w", err)
	}
	buf := make([]byte, 64)
	n, err := unix.Read(fd, buf)
	if err != nil {
		return "", fmt.Errorf("read: %w", err)
	}
	reply := strings.TrimSpace(string(buf[:n]))
	if network != "hold4" && network != "hold6" && network != "holdmapped" {
		return reply, nil
	}
	// Say where the connection went, then wait for its end.
	fmt.Println(reply)
	tv = unix.Timeval{Sec: 30}
	_ = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv)
	_, err = unix.Read(fd, buf)
	switch {
	case err == nil:
		return "ended: closed", nil
	case errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EINTR):
		// The receive timeout, not something done to the socket.
		return "ended: timeout: " + err.Error(), nil
	case errors.Is(err, unix.ECONNABORTED) || errors.Is(err, unix.ECONNRESET):
		// bpf_sock_destroy aborts the socket.
		return resetReply, nil
	default:
		return "ended: " + err.Error(), nil
	}
}

// resetReply is what a held connection reports when the kernel reset it.
const resetReply = "ended: reset"

func v4Mapped(a netip.Addr) [16]byte {
	out := [16]byte{10: 0xff, 11: 0xff}
	v4 := a.As4()
	copy(out[12:], v4[:])
	return out
}

// env is one test's cgroups, listeners and loaded redirect.
type env struct {
	t        *testing.T
	pinDir   string
	cgroup   string // parent of the test's pod cgroups
	redirect *Redirect

	mu sync.Mutex
	// byPID is where the gateway listener saw each client pid: the cgroup and
	// original destination of the conns entry, or "miss".
	matched, missed, wrong int
	expect                 map[int]uint64 // client pid to the cgroup id its conns entries must carry
	lastOrigDst            netip.AddrPort
}

func newEnv(t *testing.T) *env {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	var st unix.Statfs_t
	if unix.Statfs(testCgroupRoot, &st) != nil || st.Type != unix.CGROUP2_SUPER_MAGIC {
		t.Skip("needs cgroup v2 at " + testCgroupRoot)
	}
	if unix.Statfs(testBPFFS, &st) != nil || uint32(st.Type) != unix.BPF_FS_MAGIC {
		t.Skip("needs a bpffs at " + testBPFFS)
	}
	if _, err := exec.LookPath("ip"); err != nil {
		t.Skip("needs the ip command")
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Fatal(err)
	}
	name := fmt.Sprintf("httpgw-test-%d-%d", os.Getpid(), time.Now().UnixNano())
	e := &env{t: t, pinDir: filepath.Join(testBPFFS, name), cgroup: filepath.Join(testCgroupRoot, name), expect: map[int]uint64{}}
	e.addresses()
	if err := os.Mkdir(e.cgroup, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if e.redirect != nil {
			e.redirect.Close()
		}
		// Cgroups first: Remove keeps a connector guard until the kernel releases its cgroup.
		removeCgroups(e.cgroup)
		if err := removePinsEventually(e.pinDir); err != nil {
			t.Errorf("remove pins: %v", err)
		}
	})
	e.load()
	e.serve(netip.AddrPortFrom(extHost, 443), "direct")
	e.serve(netip.AddrPortFrom(extHost, 8080), "direct-8080")
	e.serve(netip.AddrPortFrom(otherHost, 443), "direct-other")
	e.serve(netip.AddrPortFrom(loHost, 443), "loopback")
	e.serve(netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), unspecifiedPort), "unspecified")
	e.serve(netip.AddrPortFrom(llHost, 80), "link-local")
	e.serve(netip.AddrPortFrom(nearLLHost, 80), "near-link-local")
	e.serve(netip.AddrPortFrom(podIPHost, 8080), "direct-pod")
	e.serve(netip.AddrPortFrom(clusterIPHost, 80), "direct-service")
	e.serveGateway()
	return e
}

// addresses puts the test addresses on a dummy interface of the test's own.
func (e *env) addresses() {
	t := e.t
	t.Helper()
	dev := fmt.Sprintf("hgr%d-%d", os.Getpid()%10000, envSeq.Add(1))
	ip := func(args ...string) {
		t.Helper()
		if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
			t.Fatalf("ip %v: %v: %s", args, err, out)
		}
	}
	ip("link", "add", dev, "type", "dummy")
	t.Cleanup(func() { _ = exec.Command("ip", "link", "del", dev).Run() })
	ip("link", "set", dev, "up")
	for _, a := range []netip.Addr{extHost, otherHost, gatewayAddr.Addr(), llHost, nearLLHost, podIPHost, clusterIPHost} {
		ip("addr", "add", a.String()+"/32", "dev", dev)
	}
	for _, a := range []netip.Addr{ext6Host, gateway6} {
		// IPv6 tests skip when the address cannot be used.
		_ = exec.Command("ip", "-6", "addr", "add", a.String()+"/128", "dev", dev, "nodad").Run()
	}
}

// removePinsEventually runs Remove until dir is gone: a released cgroup's guard goes a moment later.
func removePinsEventually(dir string) error {
	deadline := time.Now().Add(5 * time.Second)
	for {
		err := Remove(dir)
		if _, serr := os.Stat(dir); err != nil || errors.Is(serr, fs.ErrNotExist) || time.Now().After(deadline) {
			return err
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func removeCgroups(dir string) {
	entries, _ := os.ReadDir(dir)
	for _, entry := range entries {
		if entry.IsDir() {
			removeCgroups(filepath.Join(dir, entry.Name()))
		}
	}
	_ = unix.Rmdir(dir)
}

func (e *env) load() {
	e.t.Helper()
	r, err := Load(Options{PinDir: e.pinDir, CgroupRoot: testCgroupRoot, AttachCgroup: filepath.Base(e.cgroup), Gateway: gatewayAddr})
	if err != nil {
		e.t.Fatalf("load: %v", err)
	}
	e.redirect = r
}

// mkcgroup creates a cgroup under the test's parent and returns its path and id.
func (e *env) mkcgroup(rel string) (string, uint64) {
	e.t.Helper()
	dir := filepath.Join(e.cgroup, rel)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		e.t.Fatal(err)
	}
	var st unix.Stat_t
	if err := unix.Stat(dir, &st); err != nil {
		e.t.Fatal(err)
	}
	return dir, st.Ino
}

// serve answers every connection to addr with reply.
func (e *env) serve(addr netip.AddrPort, reply string) {
	e.t.Helper()
	l, err := net.Listen("tcp4", addr.String())
	if err != nil {
		e.t.Fatalf("listen %s: %v", addr, err)
	}
	e.t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				r := bufio.NewReader(c)
				_, _ = r.ReadString('\n')
				_, _ = c.Write([]byte(reply + "\n"))
				// Keep the connection for as long as the client does.
				_, _ = r.ReadString('\n')
			}()
		}
	}()
}

// serveGateway stands in for the gateway listener: it looks each connection up
// in conns by its remote address, as the processor does, and checks the entry
// against the pid the client sent.
func (e *env) serveGateway() { e.serveGatewayOn(gatewayAddr) }

// serveGatewayOn is serveGateway on another listener address.
func (e *env) serveGatewayOn(addr netip.AddrPort) {
	e.t.Helper()
	l, err := net.Listen("tcp4", addr.String())
	if err != nil {
		e.t.Fatalf("listen %s: %v", addr, err)
	}
	e.t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go e.gatewayConn(c)
		}
	}()
}

func (e *env) gatewayConn(c net.Conn) {
	defer c.Close()
	r := bufio.NewReader(c)
	line, _ := r.ReadString('\n')
	pid, _ := strconv.Atoi(strings.TrimSpace(line))
	remote := c.RemoteAddr().(*net.TCPAddr).AddrPort()
	e.check(pid, ConnKey{Addr: remote.Addr().Unmap(), Port: remote.Port(), Listener: c.LocalAddr().(*net.TCPAddr).AddrPort().Port()})
	_, _ = c.Write([]byte("gateway\n"))
	// Keep the connection for as long as the client does.
	_, _ = r.ReadString('\n')
}

// check compares the conns entry of a connection with the client that made it.
func (e *env) check(pid int, k ConnKey) {
	key := EncodeConnKey(k)
	var value [ConnValueSize]byte
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.redirect == nil {
		// No loader is running (the restart test): nothing to read with.
		e.missed++
		return
	}
	err := e.redirect.coll.Maps[MapConns].Lookup(key, &value)
	conn, decodeErr := DecodeConn(value[:])
	switch {
	case err != nil || decodeErr != nil:
		e.missed++
	case int(conn.PID) == pid && conn.CgroupID == e.expect[pid] && conn.CgroupID != 0:
		e.matched++
		e.lastOrigDst = conn.OrigDst
	default:
		e.wrong++
		e.t.Logf("wrong entry for pid %d: %+v, want cgroup %d", pid, conn, e.expect[pid])
	}
}

// client starts a client in the cgroup at dir. Its conns entries must carry
// cgroup id wantCgroup.
func (e *env) client(dir string, wantCgroup uint64, network string, target netip.AddrPort, count int) (wait func() clientResult) {
	e.t.Helper()
	cg, err := os.Open(dir)
	if err != nil {
		e.t.Fatal(err)
	}
	cmd := exec.Command(os.Args[0])
	// The client makes blocking socket calls directly; without the runtime's
	// preemption signal they are never interrupted.
	cmd.Env = append(os.Environ(), fmt.Sprintf("%s=%s,%s,%d", clientEnv, network, target, count), "GODEBUG=asyncpreemptoff=1")
	cmd.SysProcAttr = &syscall.SysProcAttr{UseCgroupFD: true, CgroupFD: int(cg.Fd())}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		e.t.Fatal(err)
	}
	// The pid is known only after start, and the client connects at once: hold
	// the lock across start so the gateway listener sees the expectation.
	e.mu.Lock()
	err = cmd.Start()
	if err == nil {
		e.expect[cmd.Process.Pid] = wantCgroup
	}
	e.mu.Unlock()
	cg.Close()
	if err != nil {
		e.t.Fatalf("start client: %v", err)
	}
	return func() clientResult {
		var out clientResult
		decodeErr := json.NewDecoder(stdout).Decode(&out)
		if err := cmd.Wait(); err != nil {
			e.t.Errorf("client: %v", err)
		}
		if decodeErr != nil {
			e.t.Errorf("client output: %v", decodeErr)
		}
		return out
	}
}

func (e *env) counts() (matched, missed, wrong int) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.matched, e.missed, e.wrong
}

// waitConnsEmpty waits for the close callbacks of the last connections.
func (e *env) waitConnsEmpty() {
	e.t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		conns, err := e.redirect.Conns()
		if err != nil {
			e.t.Fatal(err)
		}
		if len(conns) == 0 {
			return
		}
		if time.Now().After(deadline) {
			e.t.Fatalf("conns still holds %d entries after the run: %v", len(conns), conns)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// TestAttributionUnderPortReuse is the PoC's attribution test: two pods, eight
// client processes each, 400 short connections per process, half of the
// processes on IPv4 sockets and half on dual-stack sockets. Every one of the
// 6,400 connections must reach the gateway with a conns entry that names the
// client's own pid and its bound cgroup, and conns must be empty afterwards.
// Pod a is bound by its container cgroup, pod b by the pod cgroup above it.
func TestAttributionUnderPortReuse(t *testing.T) {
	e := newEnv(t)
	const procs, perProc = 8, 400
	ctrA, idA := e.mkcgroup("pod-a/ctr")
	_, podB := e.mkcgroup("pod-b")
	ctrB, _ := e.mkcgroup("pod-b/ctr")
	for binding, cgroup := range map[uint32]uint64{1: idA, 2: podB} {
		if err := e.redirect.SetBinding(cgroup, Binding{ID: binding}); err != nil {
			t.Fatal(err)
		}
	}
	target := netip.AddrPortFrom(extHost, 443)
	var waits []func() clientResult
	for i := 0; i < procs; i++ {
		network := "tcp4"
		if i%2 == 1 {
			network = "mapped"
		}
		waits = append(waits, e.client(ctrA, idA, network, target, perProc), e.client(ctrB, podB, network, target, perProc))
	}
	total := map[string]int{}
	for _, wait := range waits {
		res := wait()
		for reply, n := range res.Replies {
			total[reply] += n
		}
		if len(res.Errors) > 0 {
			t.Errorf("client %d: %v", res.PID, res.Errors)
		}
	}
	want := 2 * procs * perProc
	if total["gateway"] != want || len(total) != 1 {
		t.Errorf("replies %v, want %d from the gateway and nothing else", total, want)
	}
	matched, missed, wrong := e.counts()
	if matched != want || missed != 0 || wrong != 0 {
		t.Errorf("attribution: %d matched, %d missed, %d wrong; want %d matched", matched, missed, wrong, want)
	}
	e.mu.Lock()
	if e.lastOrigDst != target {
		t.Errorf("original destination %s, want %s", e.lastOrigDst, target)
	}
	e.mu.Unlock()
	e.waitConnsEmpty()
	stats, err := e.redirect.Stats()
	if err != nil {
		t.Fatal(err)
	}
	if stats.Redirected != uint64(want) || stats.Established != uint64(want) || stats.Closed != uint64(want) {
		t.Errorf("stats %+v, want %d redirected, established and closed", stats, want)
	}
}

// reply runs one client and returns its only reply, or its errors.
func (e *env) reply(dir string, id uint64, network string, target netip.AddrPort) string {
	e.t.Helper()
	res := e.client(dir, id, network, target, 1)()
	for r := range res.Replies {
		if r == "error" {
			return "error: " + strings.Join(res.Errors, "; ")
		}
		return r
	}
	return "nothing"
}

// expectReply compares a reply; want "error" means the call was refused (EPERM).
func (e *env) expectReply(name, got, want string) {
	e.t.Helper()
	if got != want && (want != "error" || !strings.HasPrefix(got, "error") || !strings.Contains(got, "operation not permitted")) {
		e.t.Errorf("%s: %q, want %q", name, got, want)
	}
}

// TestSamePodPortOnBothListeners: during a handoff one pod address and port can hold a connection to each gateway
// listener at once; each keeps its own conns entry and original destination.
func TestSamePodPortOnBothListeners(t *testing.T) {
	e := newEnv(t)
	next := netip.AddrPortFrom(gatewayAddr.Addr(), gatewayAddr.Port()+2)
	e.serveGatewayOn(next)
	dir, id := e.mkcgroup("pod")
	if err := e.redirect.SetBinding(id, Binding{ID: 1, Posture: PostureDeny}); err != nil {
		t.Fatal(err)
	}
	src := netip.AddrPortFrom(otherHost, 18481)
	toOld, toNew := netip.AddrPortFrom(extHost, 443), netip.AddrPortFrom(extHost, 8080)
	e.holdFrom(dir, id, src, toOld, "gateway")
	if err := e.redirect.SetGatewayDraining(next, netip.Addr{}, 0, gatewayAddr.Port()); err != nil {
		t.Fatal(err)
	}
	e.holdFrom(dir, id, src, toNew, "gateway")

	conns, err := e.redirect.Conns()
	if err != nil {
		t.Fatal(err)
	}
	got := map[uint16]netip.AddrPort{}
	for k, c := range conns {
		if k.Addr == src.Addr() && k.Port == src.Port() {
			got[k.Listener] = c.OrigDst
		}
	}
	if want := map[uint16]netip.AddrPort{gatewayAddr.Port(): toOld, next.Port(): toNew}; !maps.Equal(got, want) {
		t.Errorf("conns entries of %s by listener: %v, want %v", src, got, want)
	}
	if matched, missed, wrong := e.counts(); matched != 2 || missed != 0 || wrong != 0 {
		t.Errorf("gateway lookups: %d matched, %d missed, %d wrong; want 2 matched", matched, missed, wrong)
	}
}

// TestRedirectAllTCP: a bound pod's TCP goes to the gateway on any port;
// loopback, an unbound pod and a failing-open binding keep their own route;
// UDP to port 443 is refused and other UDP is not.
func TestRedirectAllTCP(t *testing.T) {
	e := newEnv(t)
	bound, boundID := e.mkcgroup("bound/ctr")
	unbound, unboundID := e.mkcgroup("unbound/ctr")
	if err := e.redirect.SetBinding(boundID, Binding{ID: 7}); err != nil {
		t.Fatal(err)
	}
	ext, ext8080, other, lo := netip.AddrPortFrom(extHost, 443), netip.AddrPortFrom(extHost, 8080), netip.AddrPortFrom(otherHost, 443), netip.AddrPortFrom(loHost, 443)
	e.expectReply("bound pod, port 443", e.reply(bound, boundID, "tcp4", ext), "gateway")
	e.expectReply("bound pod, port 8080", e.reply(bound, boundID, "tcp4", ext8080), "gateway")
	e.expectReply("bound pod, another address", e.reply(bound, boundID, "tcp4", other), "gateway")
	e.expectReply("bound pod, dual-stack socket", e.reply(bound, boundID, "mapped", ext8080), "gateway")
	e.expectReply("bound pod, loopback", e.reply(bound, boundID, "tcp4", lo), "loopback")
	// The kernel connects 0.0.0.0 to loopback, so it goes direct too.
	e.expectReply("bound pod, unspecified", e.reply(bound, boundID, "tcp4", netip.AddrPortFrom(netip.IPv4Unspecified(), unspecifiedPort)), "unspecified")
	// Link-local (NodeLocal DNSCache, IMDS) goes direct; the address next to the range does not.
	e.expectReply("bound pod, link-local", e.reply(bound, boundID, "tcp4", netip.AddrPortFrom(llHost, 80)), "link-local")
	e.expectReply("bound pod, link-local, dual-stack socket", e.reply(bound, boundID, "mapped", netip.AddrPortFrom(llHost, 80)), "link-local")
	e.expectReply("bound pod, next to link-local", e.reply(bound, boundID, "tcp4", netip.AddrPortFrom(nearLLHost, 80)), "gateway")
	e.expectReply("bound pod, UDP to 443", e.reply(bound, boundID, "udp4", ext), "error")
	e.expectReply("bound pod, UDP to 8080", e.reply(bound, boundID, "udp4", ext8080), "sent")
	e.expectReply("unbound pod", e.reply(unbound, unboundID, "tcp4", ext), "direct")
	e.expectReply("unbound pod, port 8080", e.reply(unbound, unboundID, "tcp4", ext8080), "direct-8080")
	e.expectReply("unbound pod, UDP to 443", e.reply(unbound, unboundID, "udp4", ext), "sent")

	if err := e.redirect.SetBinding(boundID, Binding{ID: 7, Gate: GateFailingOpen}); err != nil {
		t.Fatal(err)
	}
	e.expectReply("failing open, TCP", e.reply(bound, boundID, "tcp4", ext), "direct")
	e.expectReply("failing open, UDP", e.reply(bound, boundID, "udp4", ext), "sent")
	if err := e.redirect.SetBinding(boundID, Binding{ID: 7, Gate: GateRecovering}); err != nil {
		t.Fatal(err)
	}
	e.expectReply("recovering", e.reply(bound, boundID, "tcp4", ext), "gateway")
	stats, err := e.redirect.Stats()
	if err != nil {
		t.Fatal(err)
	}
	if stats.UDPConnectRefused != 0 || stats.QUICRefused != 1 {
		t.Errorf("stats %+v, want one sendmsg refusal", stats)
	}
}

// TestInClusterRedirected: a bound pod's connections to a pod IP and to a
// ClusterIP go to the gateway like any other; only loopback and link-local
// keep their own route. An unbound pod reaches both directly (the control).
func TestInClusterRedirected(t *testing.T) {
	e := newEnv(t)
	dir, id := e.mkcgroup("pod/ctr")
	unbound, unboundID := e.mkcgroup("unbound/ctr")
	if err := e.redirect.SetBinding(id, Binding{ID: 7}); err != nil {
		t.Fatal(err)
	}
	pod, svc := netip.AddrPortFrom(podIPHost, 8080), netip.AddrPortFrom(clusterIPHost, 80)
	e.expectReply("unbound pod to a pod IP", e.reply(unbound, unboundID, "tcp4", pod), "direct-pod")
	e.expectReply("unbound pod to a ClusterIP", e.reply(unbound, unboundID, "tcp4", svc), "direct-service")
	e.expectReply("bound pod to a pod IP", e.reply(dir, id, "tcp4", pod), "gateway")
	e.expectReply("bound pod to a ClusterIP", e.reply(dir, id, "tcp4", svc), "gateway")
	e.expectReply("bound pod to a ClusterIP, dual-stack socket", e.reply(dir, id, "mapped", svc), "gateway")
	e.expectReply("bound pod to link-local", e.reply(dir, id, "tcp4", netip.AddrPortFrom(llHost, 80)), "link-local")
	e.mu.Lock()
	last := e.lastOrigDst
	e.mu.Unlock()
	if last != svc {
		t.Errorf("last original destination %s, want the ClusterIP %s", last, svc)
	}
	if matched, missed, wrong := e.counts(); matched != 3 || missed != 0 || wrong != 0 {
		t.Errorf("attribution: %d matched, %d missed, %d wrong", matched, missed, wrong)
	}
}

// bypassMap opens the pinned bypass map the redirect reads.
func (e *env) bypassMap() *BypassMap {
	e.t.Helper()
	bm, err := OpenBypassMap(e.pinDir)
	if err != nil {
		e.t.Fatal(err)
	}
	e.t.Cleanup(func() { _ = bm.Close() })
	return bm
}

func monotonicNow(t *testing.T) uint64 {
	t.Helper()
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts); err != nil {
		t.Fatal(err)
	}
	return uint64(ts.Nano())
}

// TestBypass: the connect hook reads the bypass map by its contract: the
// binding's entry on the port, then on every port, while it has not expired.
// Another binding's entry, another port and an expired entry miss.
func TestBypass(t *testing.T) {
	e := newEnv(t)
	dir, id := e.mkcgroup("pod/ctr")
	if err := e.redirect.SetBinding(id, Binding{ID: 7}); err != nil {
		t.Fatal(err)
	}
	bm := e.bypassMap()
	set := func(k BypassKey, expiry uint64) {
		t.Helper()
		if err := bm.SetBypass(k, BypassValue{Expiry: expiry, Source: BypassFromAddress}); err != nil {
			t.Fatal(err)
		}
	}
	del := func(k BypassKey) {
		t.Helper()
		if err := bm.DeleteBypass(k); err != nil {
			t.Fatal(err)
		}
	}
	ext, ext8080, other := netip.AddrPortFrom(extHost, 443), netip.AddrPortFrom(extHost, 8080), netip.AddrPortFrom(otherHost, 443)
	onPort := BypassKey{Binding: 7, Port: 443, Prefix: netip.PrefixFrom(extHost, 32)}
	set(onPort, 0)
	e.expectReply("entry on the port", e.reply(dir, id, "tcp4", ext), "direct")
	e.expectReply("entry on the port, dual-stack socket", e.reply(dir, id, "mapped", ext), "direct")
	e.expectReply("another port", e.reply(dir, id, "tcp4", ext8080), "gateway")
	e.expectReply("another address", e.reply(dir, id, "tcp4", other), "gateway")
	del(onPort)
	e.expectReply("entry removed", e.reply(dir, id, "tcp4", ext), "gateway")

	anyPort := BypassKey{Binding: 7, Prefix: netip.MustParsePrefix("198.51.100.4/31")}
	set(anyPort, 0)
	e.expectReply("range on every port", e.reply(dir, id, "tcp4", other), "direct-other")
	del(anyPort)

	foreign := BypassKey{Binding: 8, Prefix: netip.PrefixFrom(extHost, 32)}
	set(foreign, 0)
	e.expectReply("another binding's entry", e.reply(dir, id, "tcp4", ext), "gateway")
	del(foreign)

	expiring := BypassKey{Binding: 7, Prefix: netip.PrefixFrom(extHost, 32)}
	set(expiring, 1) // expired long ago
	e.expectReply("expired entry", e.reply(dir, id, "tcp4", ext), "gateway")
	set(expiring, monotonicNow(t)+uint64(time.Minute))
	e.expectReply("live entry", e.reply(dir, id, "tcp4", ext), "direct")
	e.expectReply("live entry on every port", e.reply(dir, id, "tcp4", ext8080), "direct-8080")
	// The port entry is looked up first: an expired one there does not hide the live one on every port.
	set(onPort, 1)
	e.expectReply("expired port entry, live every-port entry", e.reply(dir, id, "tcp4", ext), "direct")
	stats, err := e.redirect.Stats()
	if err != nil {
		t.Fatal(err)
	}
	if stats.Bypassed != 6 {
		t.Errorf("stats %+v, want 6 bypassed", stats)
	}
}

// TestSkip: a skipped container's own connections go direct, while another
// container of the same pod, covered through the pod cgroup, is redirected;
// removing the entry redirects the container again (negative control).
func TestSkip(t *testing.T) {
	e := newEnv(t)
	_, podID := e.mkcgroup("pod")
	proxyDir, proxyID := e.mkcgroup("pod/istio-proxy")
	appDir, _ := e.mkcgroup("pod/app")
	if err := e.redirect.SetBinding(podID, Binding{ID: 7}); err != nil {
		t.Fatal(err)
	}
	ext := netip.AddrPortFrom(extHost, 443)
	e.expectReply("proxy before the skip", e.reply(proxyDir, podID, "tcp4", ext), "gateway")
	if err := e.redirect.SetSkip(proxyID); err != nil {
		t.Fatal(err)
	}
	e.expectReply("skipped proxy", e.reply(proxyDir, podID, "tcp4", ext), "direct")
	e.expectReply("skipped proxy, UDP to 443", e.reply(proxyDir, podID, "udp4", ext), "sent")
	e.expectReply("app in the same pod", e.reply(appDir, podID, "tcp4", ext), "gateway")
	// A skip entry on the bound pod cgroup is not the task's own cgroup.
	if err := e.redirect.SetSkip(podID); err != nil {
		t.Fatal(err)
	}
	e.expectReply("skip on the pod cgroup", e.reply(appDir, podID, "tcp4", ext), "gateway")
	if err := e.redirect.DeleteSkip(proxyID); err != nil {
		t.Fatal(err)
	}
	e.expectReply("skip removed", e.reply(proxyDir, podID, "tcp4", ext), "gateway")
	if skips, err := e.redirect.Skips(); err != nil || len(skips) != 1 || !skips[podID] {
		t.Errorf("skips %v %v", skips, err)
	}
}

// TestRestartKeepsRedirecting: after Close the redirect still runs and conns
// keeps filling; the next Load adopts the links and the maps with their
// content. The pins come from an earlier object whose bindings map lacks
// BPF_F_RDONLY_PROG: a Load that cannot carry the bindings over fails and
// leaves the old map and programs enforcing, and the one that can carries
// every ID, posture and gate over before it switches the links, so bound pods
// stay redirected with no reconcile yet (the gateway has not answered).
func TestRestartKeepsRedirecting(t *testing.T) {
	e := newEnv(t)
	e.redirect.Close()
	e.redirect = nil
	if err := Remove(e.pinDir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { redirectSpec = loadRedirect })
	editSpec := func(edit func(*ebpf.MapSpec)) {
		redirectSpec = func() (*ebpf.CollectionSpec, error) {
			spec, err := loadRedirect()
			if err == nil {
				edit(spec.Maps[MapBindings])
			}
			return spec, err
		}
	}
	editSpec(func(ms *ebpf.MapSpec) { ms.Flags &^= unix.BPF_F_RDONLY_PROG })
	e.mu.Lock()
	e.load()
	e.mu.Unlock()
	dir, id := e.mkcgroup("pod/ctr")
	openDir, openID := e.mkcgroup("open/ctr")
	_, recoveringID := e.mkcgroup("recovering/ctr")
	want := map[uint64]Binding{
		id:           {ID: 3, Posture: PostureDeny},
		openID:       {ID: 4, Gate: GateFailingOpen},
		recoveringID: {ID: 5, Posture: PostureDeny, Gate: GateRecovering},
	}
	for cg, b := range want {
		if err := e.redirect.SetBinding(cg, b); err != nil {
			t.Fatal(err)
		}
	}
	pinnedFlags := func() uint32 {
		t.Helper()
		m, err := ebpf.LoadPinnedMap(filepath.Join(e.pinDir, MapBindings), nil)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = m.Close() }()
		return m.Flags()
	}
	if pinnedFlags()&unix.BPF_F_RDONLY_PROG != 0 {
		t.Fatal("the pre-upgrade bindings map is already read-only to programs")
	}
	target := netip.AddrPortFrom(extHost, 443)

	e.mu.Lock()
	e.redirect.Close()
	e.redirect = nil
	e.mu.Unlock()
	res := e.client(dir, id, "tcp4", target, 20)()
	if res.Replies["gateway"] != 20 {
		t.Fatalf("with no loader running: replies %v errors %v, want 20 from the gateway", res.Replies, res.Errors)
	}

	// A new map too small for the old entries: the copy fails.
	editSpec(func(ms *ebpf.MapSpec) { ms.MaxEntries = 1 })
	if r, err := Load(Options{PinDir: e.pinDir, CgroupRoot: testCgroupRoot, AttachCgroup: filepath.Base(e.cgroup), Gateway: gatewayAddr}); err == nil {
		r.Close()
		t.Fatal("Load succeeded with bindings it could not carry over")
	}
	if pinnedFlags()&unix.BPF_F_RDONLY_PROG != 0 {
		t.Error("a failed carry-over replaced the pinned bindings map")
	}
	e.expectReply("after a failed carry-over", e.reply(dir, id, "tcp4", target), "gateway")
	e.expectReply("failing open after a failed carry-over", e.reply(openDir, openID, "tcp4", target), "direct")

	// The upgrade, with a pod connecting all along and nothing reconciled after it.
	redirectSpec = loadRedirect
	during := e.client(dir, id, "tcp4", target, 400)
	r, err := Load(Options{PinDir: e.pinDir, CgroupRoot: testCgroupRoot, AttachCgroup: filepath.Base(e.cgroup), Gateway: gatewayAddr})
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	e.mu.Lock()
	e.redirect = r
	e.mu.Unlock()
	if res := during(); res.Replies["gateway"] != 400 {
		t.Errorf("during the upgrade: replies %v errors %v, want 400 from the gateway", res.Replies, res.Errors)
	}
	if !e.redirect.Adopted {
		t.Error("second Load did not adopt the pinned links")
	}
	if pinnedFlags()&unix.BPF_F_RDONLY_PROG == 0 {
		t.Error("the pinned bindings map is still writable by programs")
	}
	if _, err := os.Stat(filepath.Join(e.pinDir, MapBindings+"_new")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the temporary bindings pin is still there: %v", err)
	}
	got, err := e.redirect.Bindings()
	if err != nil || !maps.Equal(got, want) {
		t.Errorf("bindings after the upgrade: %v %v, want %v", got, err, want)
	}
	stats, err := e.redirect.Stats()
	if err != nil {
		t.Fatal(err)
	}
	if stats.Established < 20 || stats.Closed < 20 {
		t.Errorf("stats after restart %+v, want the connections made while no loader ran", stats)
	}
	before, _, _ := e.counts()
	res = e.client(dir, id, "tcp4", target, 20)()
	matched, missed, wrong := e.counts()
	if res.Replies["gateway"] != 20 || matched-before != 20 || wrong != 0 {
		t.Errorf("after restart: replies %v, %d matched %d missed %d wrong", res.Replies, matched-before, missed, wrong)
	}
	e.expectReply("failing open after the upgrade", e.reply(openDir, openID, "tcp4", target), "direct")
}

// TestUpgradeDropsOldConns: a pinned conns map with the earlier 18-byte key is replaced by an empty one, and the
// loader reports the drop; the next Load drops nothing.
func TestUpgradeDropsOldConns(t *testing.T) {
	e := newEnv(t)
	e.mu.Lock()
	e.redirect.Close()
	e.redirect = nil
	e.mu.Unlock()
	path := filepath.Join(e.pinDir, MapConns)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	old, err := ebpf.NewMap(&ebpf.MapSpec{Type: ebpf.LRUHash, KeySize: 18, ValueSize: ConnValueSize, MaxEntries: 65536})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = old.Close() }()
	if err := old.Pin(path); err != nil {
		t.Fatal(err)
	}
	load := func() []string {
		t.Helper()
		var dropped []string
		r, err := Load(Options{PinDir: e.pinDir, CgroupRoot: testCgroupRoot, AttachCgroup: filepath.Base(e.cgroup), Gateway: gatewayAddr,
			OnPinDropped: func(name string) { dropped = append(dropped, name) }})
		if err != nil {
			t.Fatalf("load: %v", err)
		}
		e.mu.Lock()
		if e.redirect != nil {
			e.redirect.Close()
		}
		e.redirect = r
		e.mu.Unlock()
		return dropped
	}
	if got := load(); !reflect.DeepEqual(got, []string{MapConns}) {
		t.Errorf("dropped %v, want [%s]", got, MapConns)
	}
	m, err := ebpf.LoadPinnedMap(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	if m.KeySize() != ConnKeySize {
		t.Errorf("pinned conns key is %d bytes, want %d", m.KeySize(), ConnKeySize)
	}
	_ = m.Close()
	if got := load(); len(got) != 0 {
		t.Errorf("second load dropped %v, want nothing", got)
	}
}

// TestCarryOverOpenErrorKeepsOldPin: an error other than a missing pin when
// carryOver opens the old bindings fails the load and leaves the old pin, its
// bindings and its programs; the retry carries them over.
func TestCarryOverOpenErrorKeepsOldPin(t *testing.T) {
	e := newEnv(t)
	e.redirect.Close()
	e.redirect = nil
	if err := Remove(e.pinDir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { redirectSpec, openPinnedMap = loadRedirect, ebpf.LoadPinnedMap })
	redirectSpec = func() (*ebpf.CollectionSpec, error) {
		spec, err := loadRedirect()
		if err == nil {
			spec.Maps[MapBindings].Flags &^= unix.BPF_F_RDONLY_PROG
		}
		return spec, err
	}
	e.mu.Lock()
	e.load()
	e.mu.Unlock()
	dir, id := e.mkcgroup("pod/ctr")
	want := map[uint64]Binding{id: {ID: 3, Posture: PostureDeny}}
	if err := e.redirect.SetBinding(id, want[id]); err != nil {
		t.Fatal(err)
	}
	e.mu.Lock()
	e.redirect.Close()
	e.redirect = nil
	e.mu.Unlock()
	pinned := func() (uint32, map[uint64]Binding) {
		t.Helper()
		m, err := ebpf.LoadPinnedMap(filepath.Join(e.pinDir, MapBindings), nil)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = m.Close() }()
		got, err := (&Redirect{coll: &ebpf.Collection{Maps: map[string]*ebpf.Map{MapBindings: m}}}).Bindings()
		if err != nil {
			t.Fatal(err)
		}
		return m.Flags(), got
	}
	target := netip.AddrPortFrom(extHost, 443)

	redirectSpec = loadRedirect
	openPinnedMap = func(path string, opts *ebpf.LoadPinOptions) (*ebpf.Map, error) {
		openPinnedMap = ebpf.LoadPinnedMap
		return nil, unix.EMFILE
	}
	if r, err := Load(Options{PinDir: e.pinDir, CgroupRoot: testCgroupRoot, AttachCgroup: filepath.Base(e.cgroup), Gateway: gatewayAddr}); err == nil {
		r.Close()
		t.Fatal("Load succeeded although the old bindings could not be opened")
	}
	if flags, got := pinned(); flags&unix.BPF_F_RDONLY_PROG != 0 || !maps.Equal(got, want) {
		t.Errorf("after the failed open: pinned flags %#x bindings %v, want the old map with %v", flags, got, want)
	}
	e.expectReply("after the failed open", e.reply(dir, id, "tcp4", target), "gateway")

	r, err := Load(Options{PinDir: e.pinDir, CgroupRoot: testCgroupRoot, AttachCgroup: filepath.Base(e.cgroup), Gateway: gatewayAddr})
	if err != nil {
		t.Fatalf("retry: %v", err)
	}
	e.mu.Lock()
	e.redirect = r
	e.mu.Unlock()
	if flags, got := pinned(); flags&unix.BPF_F_RDONLY_PROG == 0 || !maps.Equal(got, want) {
		t.Errorf("after the retry: pinned flags %#x bindings %v, want the new map with %v", flags, got, want)
	}
	e.expectReply("after the retry", e.reply(dir, id, "tcp4", target), "gateway")
}

// TestAttachMoves: links pinned at another cgroup (the cgroup root before the
// attach moved) are replaced by links at the new one, an incompatible pinned
// map is replaced, and a stale pin is removed.
func TestAttachMoves(t *testing.T) {
	e := newEnv(t)
	e.redirect.Close()
	e.redirect = nil
	if err := Remove(e.pinDir); err != nil {
		t.Fatal(err)
	}
	// An earlier version's pins: links at a narrower cgroup, a smaller stats map, and the exempt and ai_dsts maps.
	narrow, _ := e.mkcgroup("narrow")
	old, err := Load(Options{PinDir: e.pinDir, CgroupRoot: testCgroupRoot, AttachCgroup: rel(narrow), Gateway: gatewayAddr})
	if err != nil {
		t.Fatal(err)
	}
	old.Close()
	if err := os.Remove(filepath.Join(e.pinDir, "stats")); err != nil {
		t.Fatal(err)
	}
	for _, spec := range []*ebpf.MapSpec{
		{Name: "stats", Type: ebpf.PerCPUArray, KeySize: 4, ValueSize: 8, MaxEntries: 10},
		{Name: "exempt", Type: ebpf.LPMTrie, KeySize: prefixKeySize, ValueSize: 1, MaxEntries: 1024, Flags: 1},
		{Name: "ai_dsts", Type: ebpf.LPMTrie, KeySize: prefixKeySize, ValueSize: 1, MaxEntries: 16, Flags: 1},
	} {
		spec.Pinning = ebpf.PinByName
		m, err := ebpf.NewMapWithOptions(spec, ebpf.MapOptions{PinPath: e.pinDir})
		if err != nil {
			t.Fatal(err)
		}
		_ = m.Close()
	}
	dir, id := e.mkcgroup("pod/ctr")
	e.mu.Lock()
	e.load()
	e.mu.Unlock()
	if !e.redirect.Adopted {
		t.Error("the moved links were not reported as adopted")
	}
	if err := e.redirect.SetBinding(id, Binding{ID: 1}); err != nil {
		t.Fatal(err)
	}
	e.expectReply("a pod outside the old cgroup", e.reply(dir, id, "tcp4", netip.AddrPortFrom(extHost, 443)), "gateway")
	for _, a := range attachments {
		l, err := link.LoadPinnedLink(linkPin(e.pinDir, a.program), nil)
		if err != nil {
			t.Fatal(err)
		}
		var st unix.Stat_t
		_ = unix.Stat(e.cgroup, &st)
		if got := linkCgroup(l); got != st.Ino {
			t.Errorf("%s attached at cgroup %d, want %d", a.program, got, st.Ino)
		}
		_ = l.Close()
	}
	if info, err := e.redirect.coll.Maps["stats"].Info(); err != nil || info.MaxEntries == 10 {
		t.Errorf("stats map %+v %v: the old definition was kept", info, err)
	}
	for _, name := range staleMaps {
		if _, err := os.Stat(filepath.Join(e.pinDir, name)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("the %s pin is still there: %v", name, err)
		}
	}
}

// TestLSMSeesOriginalDestination checks the hook order the network section
// relies on: a BPF LSM socket_connect program runs before the redirect, sees
// the destination the pod asked for, and its deny stops the connection before
// anything is rewritten or recorded.
func TestLSMSeesOriginalDestination(t *testing.T) {
	lsms, _ := os.ReadFile("/sys/kernel/security/lsm")
	if !strings.Contains(","+strings.TrimSpace(string(lsms))+",", ",bpf,") {
		t.Skip("BPF LSM is not active on this kernel")
	}
	e := newEnv(t)
	dir, id := e.mkcgroup("pod/ctr")
	if err := e.redirect.SetBinding(id, Binding{ID: 5}); err != nil {
		t.Fatal(err)
	}
	spec, err := ebpf.LoadCollectionSpec("testdata/lsmprobe.bpfel.o")
	if err != nil {
		t.Fatal(err)
	}
	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		var verr *ebpf.VerifierError
		if errors.As(err, &verr) {
			t.Fatalf("%+v", verr)
		}
		t.Fatal(err)
	}
	defer coll.Close()
	if err := coll.Variables["watch_cgroup"].Set(id); err != nil {
		t.Fatal(err)
	}
	l, err := link.AttachLSM(link.LSMOptions{Program: coll.Programs["probe_connect"]})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()

	target := netip.AddrPortFrom(extHost, 443)
	res := e.client(dir, id, "tcp4", target, 1)()
	if res.Replies["gateway"] != 1 {
		t.Fatalf("replies %v errors %v, want the gateway", res.Replies, res.Errors)
	}
	var seenAddr uint32
	var seenPort uint16
	if err := coll.Variables["seen_addr"].Get(&seenAddr); err != nil {
		t.Fatal(err)
	}
	if err := coll.Variables["seen_port"].Get(&seenPort); err != nil {
		t.Fatal(err)
	}
	// Both are in network order in memory.
	var rawAddr [4]byte
	var rawPort [2]byte
	binary.NativeEndian.PutUint32(rawAddr[:], seenAddr)
	binary.NativeEndian.PutUint16(rawPort[:], seenPort)
	if got := netip.AddrPortFrom(netip.AddrFrom4(rawAddr), binary.BigEndian.Uint16(rawPort[:])); got != target {
		t.Errorf("LSM saw %s, want the original destination %s", got, target)
	}

	before, err := e.redirect.Stats()
	if err != nil {
		t.Fatal(err)
	}
	a := extHost.As4()
	if err := coll.Variables["deny_addr"].Set(binary.NativeEndian.Uint32(a[:])); err != nil {
		t.Fatal(err)
	}
	res = e.client(dir, id, "tcp4", target, 1)()
	if res.Replies["error"] != 1 || len(res.Errors) != 1 || !strings.Contains(res.Errors[0], "operation not permitted") {
		t.Errorf("with the LSM deny: replies %v errors %v, want EPERM", res.Replies, res.Errors)
	}
	after, err := e.redirect.Stats()
	if err != nil {
		t.Fatal(err)
	}
	if after.Redirected != before.Redirected {
		t.Errorf("the redirect ran for a connection the LSM denied: %d redirected before, %d after", before.Redirected, after.Redirected)
	}
}

// TestKillDirect: a connection opened before the bind is direct and stays so;
// the kill resets it, and connections to a pod IP and a ClusterIP, and leaves
// alone connections to a bypassed address, to loopback and to link-local, a
// skipped container's connection, the pod's connection that went through the
// gateway, and the listeners' accepted sockets in the same namespace.
func TestKillDirect(t *testing.T) {
	e := newEnv(t)
	_, podID := e.mkcgroup("pod")
	dir, id := e.mkcgroup("pod/ctr")
	proxyDir, proxyID := e.mkcgroup("pod/istio-proxy")
	ext, ext8080, lo := netip.AddrPortFrom(extHost, 443), netip.AddrPortFrom(extHost, 8080), netip.AddrPortFrom(loHost, 443)

	hold := func(target netip.AddrPort, wantReply string) func() string { return e.hold(dir, id, target, wantReply) }

	// Connections that came and went leave TIME_WAIT sockets behind, with the
	// same destination. They are not connections any more and are not counted.
	if res := e.client(dir, id, "tcp4", ext, 20)(); res.Replies["direct"] != 20 {
		t.Fatalf("before the bind: replies %v errors %v", res.Replies, res.Errors)
	}
	beforeBind := hold(ext, "direct")
	toPod := hold(netip.AddrPortFrom(podIPHost, 8080), "direct-pod")
	toService := hold(netip.AddrPortFrom(clusterIPHost, 80), "direct-service")
	toBypassed := hold(ext8080, "direct-8080")
	toLoopback := hold(lo, "loopback")
	toLinkLocal := hold(netip.AddrPortFrom(llHost, 80), "link-local")
	fromProxy := e.hold(proxyDir, podID, ext, "direct")
	// An outbound connection from a port a listener on another address has.
	e.serve(netip.AddrPortFrom(loHost, 18460), "loopback-18460")
	fromListenedPort := e.holdFrom(dir, id, netip.AddrPortFrom(otherHost, 18460), ext, "direct")
	// Connections the pod accepted, on a wildcard and on an address listener.
	wildcard := e.serveIn(dir, netip.MustParseAddrPort("0.0.0.0:18461"))(netip.AddrPortFrom(extHost, 18461))
	exact := e.serveIn(dir, netip.AddrPortFrom(otherHost, 18462))(netip.AddrPortFrom(otherHost, 18462))
	// Another binding's pod and an unbound pod in the same namespace.
	otherDir, otherID := e.mkcgroup("other/ctr")
	fromOtherBinding := e.hold(otherDir, otherID, ext, "direct")
	unboundDir, unboundID := e.mkcgroup("unbound/ctr")
	fromUnbound := e.hold(unboundDir, unboundID, ext, "direct")
	if err := e.redirect.SetBinding(otherID, Binding{ID: 10}); err != nil {
		t.Fatal(err)
	}
	if err := e.bypassMap().SetBypass(BypassKey{Binding: 9, Port: 8080, Prefix: netip.PrefixFrom(extHost, 32)}, BypassValue{Source: BypassFromAddress}); err != nil {
		t.Fatal(err)
	}
	if err := e.redirect.SetSkip(proxyID); err != nil {
		t.Fatal(err)
	}
	if err := e.redirect.SetBinding(podID, Binding{ID: 9}); err != nil {
		t.Fatal(err)
	}
	afterBind := e.hold(dir, podID, ext, "gateway")
	if got := beforeBind(); got != "still open" {
		t.Fatalf("before the kill, the pre-bind connection: %s", got)
	}

	res, err := e.redirect.KillDirect(9)
	if errors.Is(err, ErrKillUnsupported) {
		t.Skip(err)
	}
	if err != nil {
		t.Fatal(err)
	}
	if res.Destroyed != 4 {
		t.Errorf("destroyed %d sockets of %d seen, want 4", res.Destroyed, res.Seen)
	}
	for name, ended := range map[string]func() string{"pre-bind": beforeBind, "to a pod IP": toPod, "to a ClusterIP": toService, "from a listened port on another address": fromListenedPort} {
		if got := ended(); got != resetReply {
			t.Errorf("%s connection after the kill: %q, want a reset", name, got)
		}
	}
	for name, ended := range map[string]func() string{"another binding's": fromOtherBinding, "unbound pod's": fromUnbound, "accepted on a wildcard listener": wildcard, "accepted on an address listener": exact, "bypassed": toBypassed, "loopback": toLoopback, "link-local": toLinkLocal, "skipped container": fromProxy, "through the gateway": afterBind} {
		if got := ended(); got != "still open" {
			t.Errorf("%s connection after the kill: %q", name, got)
		}
	}
	// Negative control: the same kill with the skip gone resets the proxy's connection.
	if err := e.redirect.DeleteSkip(proxyID); err != nil {
		t.Fatal(err)
	}
	if res, err := e.redirect.KillDirect(9); err != nil || res.Destroyed != 1 {
		t.Errorf("kill without the skip: %+v %v, want 1 destroyed", res, err)
	}
	if got := fromProxy(); got != resetReply {
		t.Errorf("unskipped proxy connection: %q, want a reset", got)
	}
}

// ipv6Ready reports whether the test's IPv6 addresses can be listened on.
func ipv6Ready(t *testing.T) bool {
	t.Helper()
	l, err := net.Listen("tcp6", netip.AddrPortFrom(ext6Host, 0).String())
	if err != nil {
		return false
	}
	_ = l.Close()
	return true
}

// serve6 answers connections to addr with reply and keeps them open.
func (e *env) serve6(addr netip.AddrPort, reply string) {
	e.t.Helper()
	l, err := net.Listen("tcp6", addr.String())
	if err != nil {
		e.t.Fatal(err)
	}
	e.t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = c.Close() }()
				r := bufio.NewReader(c)
				line, _ := r.ReadString('\n')
				if reply == "gateway6" {
					pid, _ := strconv.Atoi(strings.TrimSpace(line))
					remote := c.RemoteAddr().(*net.TCPAddr).AddrPort()
					e.check(pid, ConnKey{Addr: remote.Addr().Unmap(), Port: remote.Port(), Listener: c.LocalAddr().(*net.TCPAddr).AddrPort().Port()})
				}
				_, _ = c.Write([]byte(reply + "\n"))
				_, _ = r.ReadString('\n')
			}()
		}
	}()
}

// TestRealIPv6: without an IPv6 gateway, real IPv6 leaving the cluster is
// refused so the client falls back to IPv4; with one, it is redirected to it
// and recorded under the real IPv6 local address. IPv6 loopback keeps its own route.
func TestRealIPv6(t *testing.T) {
	e := newEnv(t)
	if !ipv6Ready(t) {
		t.Skip("no IPv6")
	}
	ext6 := netip.AddrPortFrom(ext6Host, 443)
	e.serve6(ext6, "direct6")
	e.serve6(netip.AddrPortFrom(gateway6, gatewayAddr.Port()), "gateway6")
	lo6 := netip.MustParseAddrPort("[::1]:443")
	if l, err := net.Listen("tcp6", lo6.String()); err == nil {
		_ = l.Close()
		e.serve6(lo6, "loopback6")
	} else {
		lo6 = netip.AddrPort{}
	}
	dir, id := e.mkcgroup("pod/ctr")
	unbound, unboundID := e.mkcgroup("unbound/ctr")
	if err := e.redirect.SetBinding(id, Binding{ID: 4}); err != nil {
		t.Fatal(err)
	}
	e.expectReply("unbound pod", e.reply(unbound, unboundID, "tcp6", ext6), "direct6")
	got := e.reply(dir, id, "tcp6", ext6)
	if !strings.Contains(got, "operation not permitted") {
		t.Errorf("no IPv6 gateway: %q, want EPERM", got)
	}
	if lo6.IsValid() {
		e.expectReply("IPv6 loopback", e.reply(dir, id, "tcp6", lo6), "loopback6")
	}
	if err := e.redirect.SetGateway(gatewayAddr, gateway6); err != nil {
		t.Fatal(err)
	}
	e.expectReply("IPv6 gateway", e.reply(dir, id, "tcp6", ext6), "gateway6")
	e.expectReply("IPv4 still to the IPv4 gateway", e.reply(dir, id, "mapped", netip.AddrPortFrom(extHost, 443)), "gateway")
	if matched, missed, wrong := e.counts(); matched != 2 || missed != 0 || wrong != 0 {
		t.Errorf("attribution: %d matched, %d missed, %d wrong", matched, missed, wrong)
	}
	e.mu.Lock()
	if e.lastOrigDst.Addr() != extHost {
		t.Errorf("last original destination %s", e.lastOrigDst)
	}
	e.mu.Unlock()
	stats, err := e.redirect.Stats()
	if err != nil {
		t.Fatal(err)
	}
	if stats.IPv6Refused != 1 || stats.Redirected6 != 1 {
		t.Errorf("stats %+v, want 1 IPv6 refusal and 1 IPv6 redirect", stats)
	}
}

var _ Maps = (*Redirect)(nil)

// TestReconcilerOnKernelMaps runs the reconciler against the real maps: the
// entries it writes are the ones the programs read, and the listings decode
// what was written. A pod whose prepared annotation lacks the node's root is
// not bound and keeps its own route; a pod that has it is (negative control).
func TestReconcilerOnKernelMaps(t *testing.T) {
	e := newEnv(t)
	dir, id := e.mkcgroup("pod/ctr")
	_, podID := e.mkcgroup("pod")
	otherDir, otherID := e.mkcgroup("other/ctr")
	_, otherPodID := e.mkcgroup("other")
	r := NewReconciler(e.redirect)
	p := Pod{UID: "u", Namespace: "ns", Name: "pod", Prepared: "aa11", PodCgroup: podID, Containers: map[string]uint64{"ctr": id},
		Policies: []Policy{{Ref: PolicyRef{UID: "p", Generation: 1}, Deny: true}}}
	wrongRoot := Pod{UID: "w", Namespace: "ns", Name: "old-root", Prepared: "bb22", PodCgroup: otherPodID, Containers: map[string]uint64{"ctr": otherID},
		Policies: []Policy{{Ref: PolicyRef{UID: "p", Generation: 1}}}}
	states, err := r.Apply([]Pod{p, wrongRoot}, "aa11", Rotation{}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	binding := states[0].BindingID
	if states[1].Decision.Bound || !states[1].Decision.NeedRestart || states[1].Decision.Reason != ReasonNodeRootAbsent {
		t.Errorf("pod without the node's root: %+v", states[1].Decision)
	}
	if st, _ := PolicyStatus("p", states, GateStatus{}); len(st.NeedRestart) != 1 || st.NeedRestart[0] != "ns/old-root" {
		t.Errorf("status %+v, want the refused pod in needRestart", st)
	}
	bindings, err := e.redirect.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	want := Binding{ID: binding, Posture: PostureDeny}
	if len(bindings) != 2 || bindings[id] != want || bindings[podID] != want {
		t.Errorf("bindings %+v, want %+v for the pod and the container cgroup only", bindings, want)
	}
	ext := netip.AddrPortFrom(extHost, 443)
	e.expectReply("a pod the reconciler bound", e.reply(dir, id, "tcp4", ext), "gateway")
	e.expectReply("the refused pod", e.reply(otherDir, otherID, "tcp4", ext), "direct")
	if matched, missed, wrong := e.counts(); matched != 1 || missed != 0 || wrong != 0 {
		t.Errorf("attribution: %d matched, %d missed, %d wrong", matched, missed, wrong)
	}
	// The same pod with the node's root added is bound.
	wrongRoot.Prepared = "bb22,aa11"
	states, err = r.Apply([]Pod{p, wrongRoot}, "aa11", Rotation{}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if !states[1].Decision.Bound {
		t.Errorf("pod with the node's root: %+v", states[1].Decision)
	}
	e.expectReply("the pod once it trusts the root", e.reply(otherDir, otherID, "tcp4", ext), "gateway")

	if _, err := r.Apply(nil, "aa11", Rotation{}, time.Now()); err != nil {
		t.Fatal(err)
	}
	if bindings, _ = e.redirect.Bindings(); len(bindings) != 0 {
		t.Errorf("after the pods went: bindings %+v", bindings)
	}

}

// hold starts a client that keeps one connection open; it returns once
// the client said where the connection went. ended reports "still open" or
// how the connection ended.
func (e *env) hold(dir string, id uint64, target netip.AddrPort, wantReply string) (ended func() string) {
	e.t.Helper()
	network := "hold4"
	if target.Addr().Is6() && !target.Addr().Is4In6() {
		network = "hold6"
	}
	return e.holdNet(dir, id, network, target, wantReply)
}

// serveIn runs a listener on addr in the cgroup at dir; connect opens a
// connection to it from the test process and returns whether it is still open.
func (e *env) serveIn(dir string, addr netip.AddrPort) (connect func(netip.AddrPort) func() string) {
	e.t.Helper()
	return e.serveInWith(dir, addr, "")
}

// serveInWith is serveIn with serveHeld's options.
func (e *env) serveInWith(dir string, addr netip.AddrPort, opts string) (connect func(netip.AddrPort) func() string) {
	t := e.t
	t.Helper()
	cg, err := os.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cg.Close() }()
	cmd := exec.Command(os.Args[0])
	cmd.Env = append(os.Environ(), fmt.Sprintf("%s=serve,%s,%s", clientEnv, addr, opts), "GODEBUG=asyncpreemptoff=1")
	cmd.SysProcAttr = &syscall.SysProcAttr{UseCgroupFD: true, CgroupFD: int(cg.Fd())}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	if line, _ := bufio.NewReader(stdout).ReadString('\n'); strings.TrimSpace(line) != "ready" {
		t.Fatalf("server on %s: %q", addr, line)
	}
	return func(to netip.AddrPort) func() string {
		t.Helper()
		c, err := net.Dial("tcp4", to.String())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Close() })
		_, _ = c.Write([]byte("0\n"))
		r := bufio.NewReader(c)
		if line, _ := r.ReadString('\n'); strings.TrimSpace(line) != "served" {
			t.Fatalf("connection to %s: %q", to, line)
		}
		return func() string {
			_ = c.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
			_, err := r.ReadByte()
			if errors.Is(err, os.ErrDeadlineExceeded) {
				return "still open"
			}
			return fmt.Sprintf("ended: %v", err)
		}
	}
}

// holdFrom is hold from the IPv4 source address and port src.
func (e *env) holdFrom(dir string, id uint64, src, target netip.AddrPort, wantReply string) (ended func() string) {
	e.t.Helper()
	return e.holdNet(dir, id, "hold4@"+src.String(), target, wantReply)
}

func (e *env) holdNet(dir string, id uint64, network string, target netip.AddrPort, wantReply string) (ended func() string) {
	t := e.t
	t.Helper()
	cg, err := os.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer cg.Close()
	cmd := exec.Command(os.Args[0])
	cmd.Env = append(os.Environ(), fmt.Sprintf("%s=%s,%s,1", clientEnv, network, target), "GODEBUG=asyncpreemptoff=1")
	cmd.SysProcAttr = &syscall.SysProcAttr{UseCgroupFD: true, CgroupFD: int(cg.Fd())}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	e.mu.Lock()
	err = cmd.Start()
	if err == nil {
		e.expect[cmd.Process.Pid] = id
	}
	e.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	out := bufio.NewReader(stdout)
	line, err := out.ReadString('\n')
	if err != nil || strings.TrimSpace(line) != wantReply {
		t.Fatalf("held connection to %s went to %q (%v), want %q", target, strings.TrimSpace(line), err, wantReply)
	}
	result := make(chan string, 1)
	go func() {
		var res clientResult
		if err := json.NewDecoder(out).Decode(&res); err != nil {
			result <- "no result: " + err.Error()
			return
		}
		for reply := range res.Replies {
			result <- reply
			return
		}
		result <- "no reply"
	}()
	last := ""
	return func() string {
		if last != "" {
			return last
		}
		select {
		case last = <-result:
			return last
		case <-time.After(500 * time.Millisecond):
			return "still open"
		}
	}
}

// gateEnv is a health gate over the real maps, with a clock the test moves and
// the kill running in the test's own network namespace.
type gateEnv struct {
	*env
	rec   *Reconciler
	gate  *HealthGate
	clock time.Time
	// duringKill is the node state Status would report while a kill runs,
	// read from the map: the gate value of the pod's bindings.
	duringKill []Gate
}

func (g *gateEnv) Kill(ctx context.Context, pod PodState) (KillResult, error) {
	bindings, err := g.redirect.Bindings()
	if err != nil {
		return KillResult{}, err
	}
	for _, b := range bindings {
		if b.ID == pod.BindingID {
			g.duringKill = append(g.duringKill, b.Gate)
			break
		}
	}
	return NetNSKiller{Redirect: g.redirect}.Kill(ctx, pod)
}

func newGateEnv(t *testing.T) *gateEnv {
	g := &gateEnv{env: newEnv(t), clock: time.Now()}
	g.rec = NewReconciler(g.redirect)
	g.gate = NewHealthGate(DefaultGateConfig(), g.redirect, g, g.rec.States, func() time.Time { return g.clock })
	g.gate.SetRowLock(g.rec.Rows)
	g.rec.InitialGate = g.gate.InitialGate
	return g
}

func (g *gateEnv) observe(d time.Duration, up bool) {
	g.t.Helper()
	g.clock = g.clock.Add(d)
	h := Health{Envoy: up, Processor: up, CertsAnswered: true, CanDecrypt: true, DecryptValidUntil: g.clock.Add(time.Hour), RootFingerprint: "aa11"}
	if err := g.gate.Observe(context.Background(), h); err != nil {
		g.t.Fatalf("observe: %v", err)
	}
}

// testPod makes a pod with one container cgroup and returns it with the
// container cgroup's path and id.
func (g *gateEnv) testPod(name string, deny bool) (Pod, string, uint64) {
	g.t.Helper()
	_, podID := g.mkcgroup(name)
	dir, id := g.mkcgroup(name + "/ctr")
	return Pod{UID: name, Namespace: "ns", Name: name, Prepared: "aa11", PodCgroup: podID, Containers: map[string]uint64{"ctr": id}, NetNS: "/proc/self/ns/net",
		Policies: []Policy{{Ref: PolicyRef{UID: "p-" + name, Generation: 1}, Deny: deny}}}, dir, id
}

// TestGatePerPodPosture: on one node, while the gateway is down, a pod with
// posture deny keeps redirecting and a pod with posture allow goes direct.
func TestGatePerPodPosture(t *testing.T) {
	g := newGateEnv(t)
	allow, allowDir, allowID := g.testPod("allow", false)
	deny, denyDir, denyID := g.testPod("deny", true)
	if _, err := g.rec.Apply([]Pod{allow, deny}, "aa11", Rotation{}, g.clock); err != nil {
		t.Fatal(err)
	}
	target := netip.AddrPortFrom(extHost, 443)
	reply := func(dir string, id uint64) string {
		t.Helper()
		res := g.client(dir, id, "tcp4", target, 1)()
		for r := range res.Replies {
			return r
		}
		return fmt.Sprint(res.Errors)
	}
	g.observe(0, true)
	if a, d := reply(allowDir, allowID), reply(denyDir, denyID); a != "gateway" || d != "gateway" {
		t.Fatalf("healthy: allow pod went to %q, deny pod to %q", a, d)
	}
	g.observe(500*time.Millisecond, false)
	if a, d := reply(allowDir, allowID), reply(denyDir, denyID); a != "direct" || d != "gateway" {
		t.Errorf("gateway down: allow pod went to %q (want direct), deny pod to %q (want the gateway)", a, d)
	}
	// A pod bound while the gateway is down follows its posture at once.
	late, lateDir, lateID := g.testPod("late", false)
	if _, err := g.rec.Apply([]Pod{allow, deny, late}, "aa11", Rotation{}, g.clock); err != nil {
		t.Fatal(err)
	}
	if got := reply(lateDir, lateID); got != "direct" {
		t.Errorf("gateway down: a pod bound now went to %q, want direct", got)
	}
}

// TestGateRecoveryResetsWindowConnections: a connection opened while the gate
// failed open is direct. On recovery it is reset, and the reset happens while
// the pod's bindings still say recovering: before the gate reports the node
// as redirecting again. A flap shorter than the healthy time resets nothing.
func TestGateRecoveryResetsWindowConnections(t *testing.T) {
	g := newGateEnv(t)
	pod, dir, id := g.testPod("allow", false)
	states, err := g.rec.Apply([]Pod{pod}, "aa11", Rotation{}, g.clock)
	if err != nil {
		t.Fatal(err)
	}
	if err := g.gate.Bound(context.Background(), states); errors.Is(err, ErrKillUnsupported) {
		t.Skip(err)
	} else if err != nil {
		t.Fatal(err)
	}
	if st := g.gate.Status(); len(st.PreAttachBypass) != 0 {
		t.Skipf("the kill cannot run on this kernel: %+v", st.PreAttachBypass)
	}
	g.duringKill = nil
	target := netip.AddrPortFrom(extHost, 443)
	g.observe(0, true)
	g.observe(500*time.Millisecond, false)
	inWindow := g.hold(dir, id, target, "direct")

	// A flap: healthy for nine seconds, down again.
	g.observe(500*time.Millisecond, true)
	g.observe(9*time.Second, true)
	g.observe(500*time.Millisecond, false)
	if got := inWindow(); got != "still open" || len(g.duringKill) != 0 {
		t.Fatalf("after a flap shorter than the healthy time: connection %q, kills %v", got, g.duringKill)
	}

	g.observe(500*time.Millisecond, true)
	g.observe(10*time.Second, true)
	if got := g.gate.Status().State; got != GateRedirecting {
		t.Fatalf("state %d after the recovery", got)
	}
	if !reflect.DeepEqual(g.duringKill, []Gate{GateRecovering}) {
		t.Errorf("gate values during the kill %v, want one kill at recovering", g.duringKill)
	}
	if got := inWindow(); got != resetReply {
		t.Errorf("the connection opened in the window: %q, want a reset", got)
	}
	res := g.client(dir, id, "tcp4", target, 1)()
	if res.Replies["gateway"] != 1 {
		t.Errorf("after the recovery: replies %v errors %v, want the gateway", res.Replies, res.Errors)
	}
}

// TestKillFollowsTheRedirectsTest: the kill leaves alone what the redirect
// would leave direct (a live bypass entry), and resets the same connection
// once the entry has expired.
func TestKillFollowsTheRedirectsTest(t *testing.T) {
	e := newEnv(t)
	dir, id := e.mkcgroup("pod/ctr")
	ext := netip.AddrPortFrom(extHost, 443)
	held := e.hold(dir, id, ext, "direct")
	if err := e.redirect.SetBinding(id, Binding{ID: 9}); err != nil {
		t.Fatal(err)
	}
	kill := func() KillResult {
		t.Helper()
		res, err := e.redirect.KillDirect(9)
		if errors.Is(err, ErrKillUnsupported) {
			t.Skip(err)
		}
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	bm := e.bypassMap()
	key := BypassKey{Binding: 9, Prefix: netip.PrefixFrom(extHost, 32)}
	if err := bm.SetBypass(key, BypassValue{Expiry: monotonicNow(t) + uint64(time.Minute)}); err != nil {
		t.Fatal(err)
	}
	if res := kill(); res.Destroyed != 0 {
		t.Errorf("live bypass entry: destroyed %d", res.Destroyed)
	}
	if got := held(); got != "still open" {
		t.Fatalf("the connection after a kill that must not touch it: %q", got)
	}
	if err := bm.SetBypass(key, BypassValue{Expiry: 1}); err != nil { // expired long ago
		t.Fatal(err)
	}
	if res := kill(); res.Destroyed != 1 {
		t.Errorf("expired entry: destroyed %d, want 1", res.Destroyed)
	}
	if got := held(); got != resetReply {
		t.Errorf("the connection after the kill: %q, want a reset", got)
	}
}

// TestKillNativeIPv6: while the gate fails open, real IPv6 is let through;
// the recovery's kill resets that connection too.
func TestKillNativeIPv6(t *testing.T) {
	e := newEnv(t)
	if !ipv6Ready(t) {
		t.Skip("no IPv6")
	}
	ext6 := netip.AddrPortFrom(ext6Host, 443)
	e.serve6(ext6, "direct6")
	dir, id := e.mkcgroup("pod/ctr")
	if err := e.redirect.SetBinding(id, Binding{ID: 4, Gate: GateFailingOpen}); err != nil {
		t.Fatal(err)
	}
	held := e.hold(dir, id, ext6, "direct6")
	if err := e.redirect.SetBinding(id, Binding{ID: 4, Gate: GateRecovering}); err != nil {
		t.Fatal(err)
	}
	res, err := e.redirect.KillDirect(4)
	if errors.Is(err, ErrKillUnsupported) {
		t.Skip(err)
	}
	if err != nil {
		t.Fatal(err)
	}
	if res.Destroyed != 1 {
		t.Errorf("destroyed %d, want the IPv6 connection", res.Destroyed)
	}
	if got := held(); got != resetReply {
		t.Errorf("the IPv6 connection after the kill: %q, want a reset", got)
	}
}

// TestKillAcceptedAfterListenerCloses: a connection the pod accepted stays
// open after its listener is closed, while the pod's outbound connection is reset.
func TestKillAcceptedAfterListenerCloses(t *testing.T) {
	e := newEnv(t)
	_, podID := e.mkcgroup("pod")
	dir, id := e.mkcgroup("pod/ctr")
	at := netip.AddrPortFrom(otherHost, 18470)
	accepted := e.serveInWith(dir, at, "once")(at)
	outbound := e.hold(dir, id, netip.AddrPortFrom(extHost, 443), "direct")
	if err := e.redirect.SetBinding(podID, Binding{ID: 9}); err != nil {
		t.Fatal(err)
	}
	res, err := e.redirect.KillDirect(9)
	if errors.Is(err, ErrKillUnsupported) {
		t.Skip(err)
	}
	if err != nil {
		t.Fatal(err)
	}
	if got := accepted(); got != "still open" {
		t.Errorf("accepted connection with its listener closed: %q", got)
	}
	if got := outbound(); got != resetReply {
		t.Errorf("outbound connection: %q, want a reset", got)
	}
	if res.Destroyed != 1 {
		t.Errorf("destroyed %d of %d seen, want 1", res.Destroyed, res.Seen)
	}
}

// TestKillListenerFamilies: for sockets with no passive mark (accepted before
// the redirect loaded), a listener protects only the sockets it can have
// accepted. A dual-stack [::] listener's IPv4 connection and a 0.0.0.0
// listener's stay open; an outbound IPv4 or IPv4-mapped socket on a V6ONLY
// [::] listener's port, and an outbound IPv6 socket on a 0.0.0.0 listener's
// port, are reset.
func TestKillListenerFamilies(t *testing.T) {
	e := newEnv(t)
	_, podID := e.mkcgroup("pod")
	dir, id := e.mkcgroup("pod/ctr")
	unmark := "unmark=" + filepath.Join(e.pinDir, "passive")
	ext := netip.AddrPortFrom(extHost, 443)
	wild6 := func(port uint16) netip.AddrPort { return netip.AddrPortFrom(netip.IPv6Unspecified(), port) }
	wild4 := func(port uint16) netip.AddrPort { return netip.AddrPortFrom(netip.IPv4Unspecified(), port) }
	other := func(port uint16) netip.AddrPort { return netip.AddrPortFrom(otherHost, port) }
	// Outbound connections go direct while the gate fails open.
	if err := e.redirect.SetBinding(podID, Binding{ID: 9, Gate: GateFailingOpen}); err != nil {
		t.Fatal(err)
	}
	dual := e.serveInWith(dir, wild6(18471), "dual+"+unmark)(other(18471))
	v4 := e.serveInWith(dir, wild4(18472), unmark)(other(18472))
	// Positive control: an unmarked connection whose listener closed is reset.
	orphan := e.serveInWith(dir, other(18476), "once+"+unmark)(other(18476))
	e.serveInWith(dir, wild6(18473), "v6only")
	from4 := e.holdFrom(dir, id, other(18473), ext, "direct")
	e.serveInWith(dir, wild6(18474), "v6only")
	fromMapped := e.holdNet(dir, id, "holdmapped@"+other(18474).String(), ext, "direct")
	reset := map[string]func() string{"IPv4 on a V6ONLY listener's port": from4, "IPv4-mapped on a V6ONLY listener's port": fromMapped}
	if ipv6Ready(t) {
		ext6 := netip.AddrPortFrom(ext6Host, 443)
		e.serve6(ext6, "direct6")
		e.serveInWith(dir, wild4(18475), "")
		reset["IPv6 on a 0.0.0.0 listener's port"] = e.holdNet(dir, id, "hold6@"+netip.AddrPortFrom(ext6Host, 18475).String(), ext6, "direct6")
	}
	if err := e.redirect.SetBinding(podID, Binding{ID: 9, Gate: GateRecovering}); err != nil {
		t.Fatal(err)
	}
	res, err := e.redirect.KillDirect(9)
	if errors.Is(err, ErrKillUnsupported) {
		t.Skip(err)
	}
	if err != nil {
		t.Fatal(err)
	}
	for name, ended := range map[string]func() string{"dual-stack listener's IPv4": dual, "0.0.0.0 listener's": v4} {
		if got := ended(); got != "still open" {
			t.Errorf("%s accepted connection: %q", name, got)
		}
	}
	for name, ended := range reset {
		if got := ended(); got != resetReply {
			t.Errorf("%s: %q, want a reset", name, got)
		}
	}
	// Seen from the peer: the destroyed accepted socket sent a reset.
	if got := orphan(); !strings.Contains(got, "reset by peer") {
		t.Errorf("unmarked accepted connection with its listener closed: %q, want a reset", got)
	}
	if int(res.Destroyed) != len(reset)+1 {
		t.Errorf("destroyed %d of %d seen, want %d", res.Destroyed, res.Seen, len(reset)+1)
	}
}

// setLease writes the lease, keeping the gateway.
func (e *env) setLease(until uint64) {
	e.t.Helper()
	if err := e.redirect.writeConfig(gatewayAddr, netip.Addr{}, nil, &leaseState{until: until}); err != nil {
		e.t.Fatal(err)
	}
}

// TestLeaseFailsAllowOpen: while node-agent's lease has run out, an allow
// binding's connections keep their own route, whatever its gate value, and a
// deny binding keeps redirecting. A renewal reports the lapse, sets the
// recovery flag in the same write and redirects the allow binding again.
func TestLeaseFailsAllowOpen(t *testing.T) {
	e := newEnv(t)
	allowDir, allowID := e.mkcgroup("allow/ctr")
	denyDir, denyID := e.mkcgroup("deny/ctr")
	if err := e.redirect.SetBinding(allowID, Binding{ID: 7}); err != nil {
		t.Fatal(err)
	}
	if err := e.redirect.SetBinding(denyID, Binding{ID: 8, Posture: PostureDeny}); err != nil {
		t.Fatal(err)
	}
	if st, err := e.redirect.leaseNow(); err != nil || st.until <= monotonicNow(t)+uint64(LeaseLifetime-5*time.Second) || st.pending {
		t.Fatalf("lease after the first Load: %+v %v, want about LeaseLifetime from now, no recovery pending", st, err)
	}
	ext := netip.AddrPortFrom(extHost, 443)
	e.expectReply("fresh lease, allow", e.reply(allowDir, allowID, "tcp4", ext), "gateway")
	e.expectReply("fresh lease, deny", e.reply(denyDir, denyID, "tcp4", ext), "gateway")

	e.setLease(monotonicNow(t) - 1)
	e.expectReply("lapsed, allow", e.reply(allowDir, allowID, "tcp4", ext), "direct")
	e.expectReply("lapsed, allow, dual-stack socket", e.reply(allowDir, allowID, "mapped", ext), "direct")
	e.expectReply("lapsed, allow, UDP to 443", e.reply(allowDir, allowID, "udp4", ext), "sent")
	e.expectReply("lapsed, deny", e.reply(denyDir, denyID, "tcp4", ext), "gateway")
	e.expectReply("lapsed, deny, UDP to 443", e.reply(denyDir, denyID, "udp4", ext), "error")
	if err := e.redirect.SetBinding(allowID, Binding{ID: 7, Gate: GateRecovering}); err != nil {
		t.Fatal(err)
	}
	e.expectReply("lapsed, allow recovering", e.reply(allowDir, allowID, "tcp4", ext), "direct")
	e.setLease(0)
	e.expectReply("never renewed, allow", e.reply(allowDir, allowID, "tcp4", ext), "direct")

	lapsed, pending, err := e.redirect.RenewLease()
	if err != nil || !lapsed || !pending {
		t.Errorf("renewal after the lapse: lapsed %v pending %v %v, want both", lapsed, pending, err)
	}
	e.expectReply("renewed, allow", e.reply(allowDir, allowID, "tcp4", ext), "gateway")
	if lapsed, pending, err := e.redirect.RenewLease(); err != nil || lapsed || !pending {
		t.Errorf("renewal of a fresh lease: lapsed %v pending %v %v, want only the flag, kept", lapsed, pending, err)
	}
	if err := e.redirect.ClearRecoveryPending(); err != nil {
		t.Fatal(err)
	}
	if lapsed, pending, err := e.redirect.RenewLease(); err != nil || lapsed || pending {
		t.Errorf("renewal after the clear: lapsed %v pending %v %v, want neither", lapsed, pending, err)
	}
	stats, err := e.redirect.Stats()
	if err != nil {
		t.Fatal(err)
	}
	if stats.LeaseOpen != 5 {
		t.Errorf("stats %+v, want 5 connections left alone for the lease", stats)
	}
}

// TestSetGatewayKeepsLease: a gateway change does not renew or clear the lease or the recovery flag.
func TestSetGatewayKeepsLease(t *testing.T) {
	e := newEnv(t)
	want := leaseState{until: 12345, pending: true}
	if err := e.redirect.writeConfig(gatewayAddr, netip.Addr{}, nil, &want); err != nil {
		t.Fatal(err)
	}
	if err := e.redirect.SetGateway(netip.AddrPortFrom(gatewayAddr.Addr(), gatewayAddr.Port()+1), netip.Addr{}); err != nil {
		t.Fatal(err)
	}
	if st, err := e.redirect.leaseNow(); err != nil || st != want {
		t.Errorf("lease after SetGateway: %+v %v, want %+v", st, err, want)
	}
}

// pinCfg replaces the pinned cfg with an array map of valueSize bytes holding value.
func (e *env) pinCfg(valueSize uint32, value []byte) {
	e.t.Helper()
	m, err := ebpf.NewMap(&ebpf.MapSpec{Type: ebpf.Array, KeySize: 4, ValueSize: valueSize, MaxEntries: 1})
	if err != nil {
		e.t.Fatal(err)
	}
	defer func() { _ = m.Close() }()
	if err := m.Put(uint32(0), value); err != nil {
		e.t.Fatal(err)
	}
	path := filepath.Join(e.pinDir, "cfg")
	if err := os.Remove(path); err != nil {
		e.t.Fatal(err)
	}
	if err := m.Pin(path); err != nil {
		e.t.Fatal(err)
	}
}

// TestLoadKeepsLease: a restart keeps a lapsed lease, so the gate finds the
// lapse, and the recovery flag a renewal set; a cfg from before the lease (24
// bytes) starts with a fresh one; a layout with the lease and no flag carries
// the lease, and a later one carries both.
func TestLoadKeepsLease(t *testing.T) {
	e := newEnv(t)
	dir, id := e.mkcgroup("allow/ctr")
	if err := e.redirect.SetBinding(id, Binding{ID: 7}); err != nil {
		t.Fatal(err)
	}
	ext := netip.AddrPortFrom(extHost, 443)
	// restart runs between with no process, then loads again.
	restart := func(between func()) {
		t.Helper()
		e.mu.Lock()
		defer e.mu.Unlock()
		e.redirect.Close()
		e.redirect = nil
		between()
		e.load()
	}

	e.setLease(1)
	restart(func() {})
	if st, err := e.redirect.leaseNow(); err != nil || st.until != 1 {
		t.Errorf("lease after a restart: %+v %v, want the lapsed one kept", st, err)
	}
	e.expectReply("lapsed across a restart", e.reply(dir, id, "tcp4", ext), "direct")
	if lapsed, pending, err := e.redirect.RenewLease(); err != nil || !lapsed || !pending {
		t.Errorf("first renewal after the restart: lapsed %v pending %v %v, want both", lapsed, pending, err)
	}
	// A process that stops right after that renewal leaves the recovery to the next one.
	restart(func() {})
	if lapsed, pending, err := e.redirect.RenewLease(); err != nil || lapsed || !pending {
		t.Errorf("first renewal of the next process: lapsed %v pending %v %v, want the flag kept", lapsed, pending, err)
	}

	gw := gatewayAddr.Addr().As4()
	legacy := make([]byte, 24)
	copy(legacy, gw[:])
	binary.BigEndian.PutUint16(legacy[4:], gatewayAddr.Port())
	before := monotonicNow(t)
	restart(func() { e.pinCfg(24, legacy) })
	if st, err := e.redirect.leaseNow(); err != nil || st.until < before+uint64(LeaseLifetime) || st.pending {
		t.Errorf("lease after an upgrade from a cfg without one: %+v %v, want fresh, no recovery", st, err)
	}
	e.expectReply("upgraded from a cfg without a lease", e.reply(dir, id, "tcp4", ext), "gateway")
	if lapsed, pending, err := e.redirect.RenewLease(); err != nil || lapsed || pending {
		t.Errorf("first renewal after the upgrade: lapsed %v pending %v %v, want neither", lapsed, pending, err)
	}

	leaseOnly := make([]byte, 32)
	copy(leaseOnly, legacy)
	binary.NativeEndian.PutUint64(leaseOnly[24:], 1)
	restart(func() { e.pinCfg(32, leaseOnly) })
	if st, err := e.redirect.leaseNow(); err != nil || st != (leaseState{until: 1}) {
		t.Errorf("lease after a layout with no flag: %+v %v, want the lease carried", st, err)
	}

	later := make([]byte, 48)
	copy(later, leaseOnly)
	binary.NativeEndian.PutUint32(later[32:], 1)
	restart(func() { e.pinCfg(48, later) })
	if st, err := e.redirect.leaseNow(); err != nil || st != (leaseState{until: 1, pending: true}) {
		t.Errorf("lease after a later layout: %+v %v, want the lease and the flag carried", st, err)
	}
	m, err := ebpf.LoadPinnedMap(filepath.Join(e.pinDir, "cfg"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = m.Close() }()
	if m.ValueSize() != configSize {
		t.Errorf("pinned cfg value size %d, want %d", m.ValueSize(), configSize)
	}
	e.expectReply("lapsed lease carried", e.reply(dir, id, "tcp4", ext), "direct")
}

// TestGateAdoptsLapsedLease: node-agent goes away, its lease runs out and an
// allow pod opens a direct connection while a deny pod keeps redirecting. The
// next process's gate finds the lapse at its first round and redirects new
// connections at once, then stops before the recovery. The process after it
// adopts the recovery from the pinned flag and resets the connection once the
// gateway has been healthy for HealthyFor.
func TestGateAdoptsLapsedLease(t *testing.T) {
	g := newGateEnv(t)
	allow, allowDir, allowID := g.testPod("allow", false)
	deny, denyDir, denyID := g.testPod("deny", true)
	states, err := g.rec.Apply([]Pod{allow, deny}, "aa11", Rotation{}, g.clock)
	if err != nil {
		t.Fatal(err)
	}
	if err := g.gate.Bound(context.Background(), states); errors.Is(err, ErrKillUnsupported) {
		t.Skip(err)
	} else if err != nil {
		t.Fatal(err)
	}
	if st := g.gate.Status(); len(st.PreAttachBypass) != 0 {
		t.Skipf("the kill cannot run on this kernel: %+v", st.PreAttachBypass)
	}
	target := netip.AddrPortFrom(extHost, 443)
	g.observe(0, true)

	// node-agent is gone and its lease ran out.
	g.setLease(1)
	inLapse := g.hold(allowDir, allowID, target, "direct")
	res := g.client(denyDir, denyID, "tcp4", target, 1)()
	if res.Replies["gateway"] != 1 {
		t.Fatalf("lapsed: deny pod replies %v errors %v, want the gateway", res.Replies, res.Errors)
	}

	// The next process, twice: the first stops after its first round.
	for i := range 2 {
		g.rec = NewReconciler(g.redirect)
		g.gate = NewHealthGate(DefaultGateConfig(), g.redirect, g, g.rec.States, func() time.Time { return g.clock })
		g.gate.SetRowLock(g.rec.Rows)
		g.rec.InitialGate = g.gate.InitialGate
		if _, err := g.rec.Apply([]Pod{allow, deny}, "aa11", Rotation{}, g.clock); err != nil {
			t.Fatal(err)
		}
		g.duringKill = nil
		g.observe(500*time.Millisecond, true)
		if got := g.gate.Status().State; got != GateFailingOpen {
			t.Fatalf("process %d: state %d after the first round, want the lapse adopted as an open window", i, got)
		}
		res = g.client(allowDir, allowID, "tcp4", target, 1)()
		if res.Replies["gateway"] != 1 {
			t.Errorf("process %d: after the renewal: allow pod replies %v errors %v, want the gateway", i, res.Replies, res.Errors)
		}
		if got := inLapse(); got != "still open" {
			t.Fatalf("process %d: the connection opened in the lapse: %q before the recovery", i, got)
		}
	}
	g.observe(10*time.Second, true)
	if got := g.gate.Status().State; got != GateRedirecting {
		t.Fatalf("state %d after the recovery", got)
	}
	if got := inLapse(); got != resetReply {
		t.Errorf("the connection opened in the lapse: %q, want a reset", got)
	}
	if st, err := g.redirect.leaseNow(); err != nil || st.pending {
		t.Errorf("lease after the recovery: %+v %v, want the flag cleared", st, err)
	}
}

// TestRenewLeaseWritesLapseProvisionally: the write that replaces the old
// deadline already carries the recovery flag, so a process that stops before
// the clock is read again loses no lapse. The flag is cleared after only when
// the old lease was still running and no recovery was pending; a lease that
// runs out between the two clock reads is a lapse.
func TestRenewLeaseWritesLapseProvisionally(t *testing.T) {
	e := newEnv(t)
	t.Cleanup(func() { betweenLeaseWrites = func() {} })
	var seen leaseState
	betweenLeaseWrites = func() {
		var err error
		if seen, err = e.redirect.leaseNow(); err != nil {
			t.Error(err)
		}
	}
	e.setLease(monotonicNow(t) + uint64(time.Minute))
	if lapsed, pending, err := e.redirect.RenewLease(); err != nil || lapsed || pending {
		t.Errorf("renewal of a running lease: lapsed %v pending %v %v, want neither", lapsed, pending, err)
	}
	if !seen.pending {
		t.Errorf("between the writes: %+v, want the flag set provisionally", seen)
	}
	if st, err := e.redirect.leaseNow(); err != nil || st.pending {
		t.Errorf("after the renewal: %+v %v, want the flag cleared", st, err)
	}

	// The old lease runs out between the write and the second clock read.
	old := monotonicNow(t) + uint64(20*time.Millisecond)
	e.setLease(old)
	betweenLeaseWrites = func() {
		for monotonicNow(t) <= old {
			runtime.Gosched()
		}
	}
	if lapsed, pending, err := e.redirect.RenewLease(); err != nil || !lapsed || !pending {
		t.Errorf("renewal of a lease that ran out meanwhile: lapsed %v pending %v %v, want both", lapsed, pending, err)
	}
	if st, err := e.redirect.leaseNow(); err != nil || !st.pending {
		t.Errorf("after that renewal: %+v %v, want the flag kept", st, err)
	}
}
