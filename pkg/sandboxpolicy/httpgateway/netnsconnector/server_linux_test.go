// Copyright 2026 The Kubescape Authors
// SPDX-License-Identifier: Apache-2.0

package netnsconnector

// End-to-end kernel test of the connector: root, cgroup v2 at /sys/fs/cgroup in the host's cgroup
// namespace, a bpffs at /sys/fs/bpf, the host pid namespace and the ip command; skipped otherwise.
// In a container: --privileged --pid=host --cgroupns=host -v /sys/fs/bpf:/sys/fs/bpf.
//
// A pod namespace (10.99.0.2, fd00:99::2) hangs off this namespace, which stands in for the node
// and holds the destinations (10.99.1.2, 10.99.1.3, fd00:99:1::2) on a dummy interface. A client in a bound cgroup
// and the pod namespace connects out and is redirected to a listener here; the connector (this
// binary, in its own cgroup with node-agent's guard) answers the gateway (this binary, uid 101 with
// no capability, in a gateway pod cgroup with node-agent's limit), and the destination answers with
// the address it saw.

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/rlimit"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy/httpgateway"
	"golang.org/x/sys/unix"
)

const roleEnv = "NETNSCONN_TEST_ROLE"

var (
	podIP      = netip.MustParseAddr("10.99.0.2")
	podIP6     = netip.MustParseAddr("fd00:99::2")
	gw4        = netip.MustParseAddrPort("10.99.0.1:18500")
	gw6        = netip.MustParseAddr("fd00:99::1")
	dstOK      = netip.MustParseAddrPort("10.99.1.2:8080")
	dstDenied  = netip.MustParseAddrPort("10.99.1.3:8080")
	dstOK6     = netip.MustParseAddrPort("[fd00:99:1::2]:8080")
	gatewayUID = 101
)

func TestMain(m *testing.M) {
	if role := os.Getenv(roleEnv); role != "" {
		runRole(role)
		return
	}
	code := m.Run()
	if sharedDir != "" {
		_ = os.RemoveAll(sharedDir)
	}
	os.Exit(code)
}

func runRole(role string) {
	kind, arg, _ := strings.Cut(role, ",")
	switch kind {
	case "server":
		// Answer every connection with the address it came from.
		for _, a := range strings.Split(arg, ",") {
			l, err := net.Listen("tcp", a)
			if err != nil {
				fmt.Println("listen:", err)
				return
			}
			go func() {
				for {
					c, err := l.Accept()
					if err != nil {
						return
					}
					go func() {
						defer func() { _ = c.Close() }()
						_, _ = bufio.NewReader(c).ReadString('\n')
						_, _ = fmt.Fprintf(c, "peer=%s\n", c.RemoteAddr())
					}()
				}
			}()
		}
		fmt.Println("ready")
		select {}
	case "hold":
		// Connect (the redirect sends it to the gateway listener), print the local address, hold.
		c, err := net.DialTimeout("tcp", arg, 3*time.Second)
		if err != nil {
			fmt.Println("dial:", err)
			return
		}
		fmt.Println(c.LocalAddr())
		_, _ = io.Copy(io.Discard, os.Stdin)
	case "dial":
		// Connect, send a line, print the reply.
		c, err := net.DialTimeout("tcp", arg, 3*time.Second)
		if err != nil {
			fmt.Println("dial:", err)
			return
		}
		defer func() { _ = c.Close() }()
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		_, _ = fmt.Fprintln(c, "hello")
		reply, err := bufio.NewReader(c).ReadString('\n')
		if err != nil {
			fmt.Println("reply:", err)
			return
		}
		fmt.Println(strings.TrimSpace(reply))
	case "connector":
		var cfg Config
		if err := json.Unmarshal([]byte(arg), &cfg); err != nil {
			fmt.Println(err)
			os.Exit(2)
		}
		s, err := New(cfg)
		if err != nil {
			fmt.Println("new:", err)
			os.Exit(1)
		}
		l, err := s.Listen()
		if err != nil {
			fmt.Println("listen:", err)
			os.Exit(1)
		}
		fmt.Println("ready")
		_ = s.Serve(context.Background(), l)
	case "gateway":
		sock, src, _ := strings.Cut(arg, ",")
		if src == "check" {
			fmt.Println(checkConnector(sock))
			return
		}
		fmt.Println(askConnector(sock, src))
	}
}

// checkConnector sends a check request and returns the reply line.
func checkConnector(sock string) string {
	c, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: sock, Net: "unix"})
	if err != nil {
		return "dial: " + err.Error()
	}
	defer func() { _ = c.Close() }()
	if _, err := fmt.Fprint(c, "check\n"); err != nil {
		return "write: " + err.Error()
	}
	line, err := bufio.NewReader(c).ReadString('\n')
	if err != nil {
		return "read: " + err.Error()
	}
	return strings.TrimSpace(line)
}

// askConnector requests a socket for src and, on success, reports the destination, the socket's
// owner and what the destination answered over it.
func askConnector(sock, src string) string {
	c, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: sock, Net: "unix"})
	if err != nil {
		return "dial: " + err.Error()
	}
	defer func() { _ = c.Close() }()
	// "slow:" waits before writing, as a client scheduled late does: the answer must still come.
	if rest, ok := strings.CutPrefix(src, "slow:"); ok {
		src = rest
		time.Sleep(300 * time.Millisecond)
	}
	if _, err := fmt.Fprintf(c, "socket %s\n", src); err != nil {
		return "write: " + err.Error()
	}
	buf, oob := make([]byte, 128), make([]byte, unix.CmsgSpace(4))
	n, oobn, _, _, err := c.ReadMsgUnix(buf, oob)
	if err != nil {
		return "read: " + err.Error()
	}
	dst, err := ParseReply(string(buf[:n]))
	if err != nil {
		if errno, ok := err.(syscall.Errno); ok {
			return "err " + strconv.Itoa(int(errno))
		}
		return err.Error()
	}
	msgs, _ := unix.ParseSocketControlMessage(oob[:oobn])
	if len(msgs) != 1 {
		return "no fd"
	}
	fds, err := unix.ParseUnixRights(&msgs[0])
	if err != nil || len(fds) != 1 {
		return "no fd"
	}
	fd := fds[0]
	var st unix.Stat_t
	_ = unix.Fstat(fd, &st)
	pfd := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLOUT}}
	if n, err := unix.Poll(pfd, 3000); err != nil || n == 0 {
		return fmt.Sprintf("connect: not established in 3 s (%v)", err)
	}
	if soErr, _ := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_ERROR); soErr != 0 {
		return "connect: " + syscall.Errno(soErr).Error()
	}
	f := os.NewFile(uintptr(fd), "upstream")
	conn, err := net.FileConn(f)
	_ = f.Close()
	if err != nil {
		return "fileconn: " + err.Error()
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	_, _ = fmt.Fprintln(conn, "hello")
	reply, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil {
		return "reply: " + err.Error()
	}
	return fmt.Sprintf("ok %s uid=%d %s", dst, st.Uid, strings.TrimSpace(reply))
}

// world is one test's namespaces, cgroups, redirect and connector.
type world struct {
	t                                       *testing.T
	redirect                                *httpgateway.Redirect
	parent, pod, gwCtr, outsider, connector string
	podID                                   uint64
	pinDir, linkDir, sockDir                string
	sock                                    string
}

func run(t *testing.T, name string, args ...string) {
	t.Helper()
	if out, err := exec.Command(name, args...).CombinedOutput(); err != nil {
		t.Fatalf("%s %v: %v: %s", name, args, err, out)
	}
}

func newWorld(t *testing.T) *world { return newWorldWith(t, true) }

// newWorldWith builds the world; without goGateway nothing listens on the gateway address.
func newWorldWith(t *testing.T, goGateway bool) *world {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	var st unix.Statfs_t
	if unix.Statfs("/sys/fs/cgroup", &st) != nil || st.Type != unix.CGROUP2_SUPER_MAGIC {
		t.Skip("needs cgroup v2")
	}
	if unix.Statfs("/sys/fs/bpf", &st) != nil || uint32(st.Type) != unix.BPF_FS_MAGIC {
		t.Skip("needs a bpffs")
	}
	if _, err := exec.LookPath("ip"); err != nil {
		t.Skip("needs the ip command")
	}
	if same, err := sameNamespace("/proc/self/ns/cgroup", "/proc/1/ns/cgroup"); err != nil || !same {
		t.Skip("needs the host's cgroup and pid namespaces")
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Fatal(err)
	}
	w := &world{t: t}
	tag := fmt.Sprintf("nc%d", os.Getpid()%100000)
	w.parent = filepath.Join("/sys/fs/cgroup", "netnsconn-"+tag)
	w.pinDir = filepath.Join("/sys/fs/bpf", "netnsconn-"+tag)
	t.Cleanup(func() {
		if w.redirect != nil {
			w.redirect.Close()
		}
		// Cgroups first: Remove keeps the connector's guard until the kernel releases its cgroup.
		removeCgroups(w.parent)
		for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
			if _ = httpgateway.Remove(w.pinDir); !exists(w.pinDir) {
				break
			}
		}
	})
	for _, ns := range []string{"ncpod", "ncother"} {
		_ = exec.Command("ip", "netns", "del", ns).Run()
		run(t, "ip", "netns", "add", ns)
		t.Cleanup(func() { _ = exec.Command("ip", "netns", "del", ns).Run() })
	}
	run(t, "ip", "link", "add", "ncvpod", "type", "veth", "peer", "name", "eth0", "netns", "ncpod")
	// The destinations are local addresses here, so nothing is forwarded (a CI host's FORWARD policy may drop it).
	run(t, "ip", "link", "add", "ncdst0", "type", "dummy")
	t.Cleanup(func() {
		_ = exec.Command("ip", "link", "del", "ncvpod").Run()
		_ = exec.Command("ip", "link", "del", "ncdst0").Run()
	})
	for _, c := range [][]string{
		{"addr", "add", "10.99.0.1/24", "dev", "ncvpod"}, {"-6", "addr", "add", "fd00:99::1/64", "dev", "ncvpod", "nodad"}, {"link", "set", "ncvpod", "up"},
		{"addr", "add", "10.99.1.2/32", "dev", "ncdst0"}, {"addr", "add", "10.99.1.3/32", "dev", "ncdst0"},
		{"-6", "addr", "add", "fd00:99:1::2/128", "dev", "ncdst0", "nodad"}, {"link", "set", "ncdst0", "up"},
		{"-n", "ncpod", "addr", "add", "10.99.0.2/24", "dev", "eth0"}, {"-n", "ncpod", "-6", "addr", "add", "fd00:99::2/64", "dev", "eth0", "nodad"},
		{"-n", "ncpod", "link", "set", "eth0", "up"}, {"-n", "ncpod", "link", "set", "lo", "up"},
		{"-n", "ncpod", "route", "add", "default", "via", "10.99.0.1"}, {"-n", "ncpod", "-6", "route", "add", "default", "via", "fd00:99::1"},
	} {
		run(t, "ip", c...)
	}

	// Cgroups: the bound pod, a gateway pod and its container, a sibling, node-agent's pod and its connector.
	mk := func(rel string) (string, uint64) {
		dir := filepath.Join(w.parent, rel)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		var st unix.Stat_t
		if err := unix.Stat(dir, &st); err != nil {
			t.Fatal(err)
		}
		return dir, st.Ino
	}
	if err := os.MkdirAll(w.parent, 0o755); err != nil {
		t.Fatal(err)
	}
	w.pod, w.podID = mk("pod")
	_, _ = mk("gwpod")
	w.gwCtr, _ = mk("gwpod/envoy")
	w.outsider, _ = mk("other/ctr")
	_, _ = mk("agent")
	for _, d := range []string{w.parent, filepath.Join(w.parent, "agent")} {
		if err := os.WriteFile(filepath.Join(d, "cgroup.subtree_control"), []byte("+memory"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	w.connector, _ = mk("agent/connector")
	if err := os.WriteFile(filepath.Join(w.connector, "memory.max"), []byte("268435456"), 0o644); err != nil {
		t.Fatal(err)
	}

	w.load()
	r := w.redirect
	if err := r.SetBinding(w.podID, httpgateway.Binding{ID: 9, Posture: httpgateway.PostureDeny}); err != nil {
		t.Fatal(err)
	}
	deny, _ := httpgateway.ProxyDenySet([]string{dstDenied.Addr().String()})
	if err := r.ReplaceProxyLimit(httpgateway.ProxySpec{Deny: deny}); err != nil {
		t.Fatal(err)
	}
	if err := r.ReplaceProxyCgroups([]string{rel(filepath.Dir(w.gwCtr))}); err != nil {
		t.Fatal(err)
	}

	// The gateway listener: accepts redirected connections and holds them.
	for _, a := range []string{gw4.String(), netip.AddrPortFrom(gw6, gw4.Port()).String()} {
		if !goGateway {
			break
		}
		l, err := net.Listen("tcp", a)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = l.Close() })
		go func() {
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}
				t.Cleanup(func() { _ = c.Close() })
			}
		}()
	}
	w.startIn("", "", "server,"+strings.Join([]string{dstOK.String(), dstDenied.String(), dstOK6.String()}, ","), true)

	// node-agent's links, and the socket directory (root-owned 0755).
	w.linkDir = t.TempDir()
	w.relink(podIP, "ncpod")
	w.relink(podIP6, "ncpod")
	// The gateway's uid must reach the socket: a 0755 directory straight under /tmp.
	sockDir, err := os.MkdirTemp("/tmp", "netnsconn")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	if err := os.Chmod(sockDir, 0o755); err != nil {
		t.Fatal(err)
	}
	w.sockDir = sockDir
	w.sock = filepath.Join(w.sockDir, "connector.sock")
	return w
}

func rel(dir string) string { return strings.TrimPrefix(dir, "/sys/fs/cgroup") }

func exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// load starts node-agent's redirect, or restarts it.
func (w *world) load() {
	w.t.Helper()
	if w.redirect != nil {
		w.redirect.Close()
	}
	r, err := httpgateway.Load(httpgateway.Options{PinDir: w.pinDir, CgroupRoot: "/sys/fs/cgroup", AttachCgroup: rel(w.parent), Gateway: gw4, Gateway6: gw6})
	if err != nil {
		w.t.Fatal(err)
	}
	w.redirect = r
}

func removeCgroups(dir string) {
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if e.IsDir() {
			removeCgroups(filepath.Join(dir, e.Name()))
		}
	}
	_ = unix.Rmdir(dir)
}

func (w *world) relink(a netip.Addr, ns string) {
	w.t.Helper()
	l := filepath.Join(w.linkDir, a.String())
	_ = os.Remove(l)
	if err := os.Symlink("/var/run/netns/"+ns, l); err != nil {
		w.t.Fatal(err)
	}
}

// startIn starts a role in the namespace ns ("": this one) and the cgroup dir ("": this one); with
// wait it waits for the first line, else returns it. The process lives until the test ends.
func (w *world) startIn(ns, dir, role string, wait bool) (first string, stdin io.WriteCloser) {
	w.t.Helper()
	args := []string{sharedBinary(w.t), "-test.run=^$"}
	if ns != "" {
		args = append([]string{"ip", "netns", "exec", ns}, args...)
	}
	cmd := exec.Command(args[0], args[1:]...)
	cmd.Env = append(os.Environ(), roleEnv+"="+role)
	if dir != "" {
		cg, err := os.Open(dir)
		if err != nil {
			w.t.Fatal(err)
		}
		defer func() { _ = cg.Close() }()
		cmd.SysProcAttr = &syscall.SysProcAttr{UseCgroupFD: true, CgroupFD: int(cg.Fd())}
	}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		w.t.Fatal(err)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		w.t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		w.t.Fatal(err)
	}
	w.t.Cleanup(func() { _ = stdin.Close(); _ = cmd.Process.Kill(); _ = cmd.Wait() })
	line, _ := bufio.NewReader(out).ReadString('\n')
	line = strings.TrimSpace(line)
	if wait && line != "ready" {
		w.t.Fatalf("%s: %q", role, line)
	}
	return line, stdin
}

// startConnector runs the connector in its cgroup, as root.
func (w *world) startConnector(limits Limits) {
	w.t.Helper()
	_ = os.Remove(w.sock)
	cfg, _ := json.Marshal(Config{Socket: w.sock, SocketGID: gatewayUID, GatewayUID: uint32(gatewayUID), SocketUID: gatewayUID, PinDir: w.pinDir, LinkDir: w.linkDir,
		CgroupRoot: "/sys/fs/cgroup", ProcRoot: "/proc", MaxInflight: 8, Timeout: 2 * time.Second, Limits: limits})
	w.startIn("", w.connector, "connector,"+string(cfg), true)
}

func (w *world) guard() {
	w.t.Helper()
	if err := w.redirect.ReplaceConnectorCgroups([]string{rel(w.connector)}); err != nil {
		w.t.Fatal(err)
	}
}

// client connects from the pod to dst and returns its address, the conns key.
func (w *world) client(dst netip.AddrPort) netip.AddrPort {
	w.t.Helper()
	line, _ := w.startIn("ncpod", w.pod, "hold,"+dst.String(), false)
	src, err := netip.ParseAddrPort(line)
	if err != nil {
		w.t.Fatalf("client to %s: %q", dst, line)
	}
	return src
}

// ask runs the gateway in dir as uid and returns what the connector gave it.
func (w *world) ask(dir string, uid int, src string) string {
	w.t.Helper()
	cg, err := os.Open(dir)
	if err != nil {
		w.t.Fatal(err)
	}
	defer func() { _ = cg.Close() }()
	cmd := exec.Command(sharedBinary(w.t), "-test.run=^$")
	cmd.Env = append(os.Environ(), roleEnv+"=gateway,"+w.sock+","+src)
	cmd.SysProcAttr = &syscall.SysProcAttr{UseCgroupFD: true, CgroupFD: int(cg.Fd()), Credential: &syscall.Credential{Uid: uint32(uid), Gid: uint32(gatewayUID), Groups: []uint32{}}}
	out, err := cmd.CombinedOutput()
	if err != nil {
		w.t.Fatalf("gateway: %v: %s", err, out)
	}
	return strings.TrimSpace(string(out))
}

// expectPrefix checks got starts with want; an "err N" answer must match exactly.
func expectPrefix(t *testing.T, what, got, want string) {
	t.Helper()
	if strings.HasPrefix(want, "err ") && got != want || !strings.HasPrefix(got, want) {
		t.Errorf("%s: %q, want %q", what, got, want)
	}
}

// TestConnectorKeepsThePodsAddress: the destination sees the pod, over IPv4 and IPv6, and the
// socket is owned by the gateway's uid.
func TestConnectorKeepsThePodsAddress(t *testing.T) {
	w := newWorld(t)
	w.startConnector(DefaultLimits)
	w.guard()
	src := w.client(dstOK)
	expectPrefix(t, "ipv4", w.ask(w.gwCtr, gatewayUID, src.String()), fmt.Sprintf("ok %s uid=%d peer=%s:", dstOK, gatewayUID, podIP))
	src6 := w.client(dstOK6)
	expectPrefix(t, "ipv6", w.ask(w.gwCtr, gatewayUID, src6.String()), fmt.Sprintf("ok %s uid=%d peer=[%s]:", dstOK6, gatewayUID, podIP6))
}

// TestConnectorRefuses: everything the connector must not serve, each next to an accepted request.
func TestConnectorRefuses(t *testing.T) {
	w := newWorld(t)
	w.startConnector(Limits{PodRate: 0.001, PodBurst: 100, ConnRate: 0.001, ConnBurst: 2})
	src := w.client(dstOK)
	ok := fmt.Sprintf("ok %s", dstOK)
	errno := func(e syscall.Errno) string { return "err " + strconv.Itoa(int(e)) }

	// Before node-agent attaches the guard, nothing is served.
	expectPrefix(t, "unguarded", w.ask(w.gwCtr, gatewayUID, src.String()), errno(unix.ENOLINK))
	expectPrefix(t, "check unguarded", w.ask(w.gwCtr, gatewayUID, "check"), errno(unix.ENOLINK))
	w.guard()
	expectPrefix(t, "guarded", w.ask(w.gwCtr, gatewayUID, src.String()), ok)
	expectPrefix(t, "check guarded", w.ask(w.gwCtr, gatewayUID, "check"), "ok")
	expectPrefix(t, "check from outside a gateway pod", w.ask(w.outsider, gatewayUID, "check"), errno(unix.EACCES))

	// A connection straight to the gateway listener is recorded, not redirected: never forwarded.
	direct := w.client(gw4)
	expectPrefix(t, "straight to the gateway", w.ask(w.gwCtr, gatewayUID, direct.String()), errno(unix.EPERM))

	expectPrefix(t, "another uid", w.ask(w.gwCtr, 65532, src.String()), errno(unix.EACCES))
	expectPrefix(t, "not a gateway pod", w.ask(w.outsider, gatewayUID, src.String()), errno(unix.EACCES))
	expectPrefix(t, "not a gateway pod, writing late", w.ask(w.outsider, gatewayUID, "slow:"+src.String()), errno(unix.EACCES))
	expectPrefix(t, "no conns entry", w.ask(w.gwCtr, gatewayUID, netip.AddrPortFrom(podIP, 1).String()), errno(unix.EPERM))
	expectPrefix(t, "bad request", w.ask(w.gwCtr, gatewayUID, "10.99.0.2"), errno(unix.EINVAL))

	denied := w.client(dstDenied)
	expectPrefix(t, "denied destination", w.ask(w.gwCtr, gatewayUID, denied.String()), errno(unix.EPERM))

	// The connection's burst (2) is used up: one accepted above, this one, then refused.
	expectPrefix(t, "within the burst", w.ask(w.gwCtr, gatewayUID, src.String()), ok)
	expectPrefix(t, "past the burst", w.ask(w.gwCtr, gatewayUID, src.String()), errno(unix.EPERM))

	other := w.client(dstOK)
	w.relink(podIP, "ncother")
	expectPrefix(t, "link to another namespace", w.ask(w.gwCtr, gatewayUID, other.String()), errno(unix.EPERM))
	w.relink(podIP, "ncpod")
	expectPrefix(t, "link back", w.ask(w.gwCtr, gatewayUID, other.String()), ok)
	if err := w.redirect.DeleteBinding(w.podID); err != nil {
		t.Fatal(err)
	}
	expectPrefix(t, "unbound pod", w.ask(w.gwCtr, gatewayUID, other.String()), errno(unix.EPERM))
}

// TestConnectorListenerAndErrnos: the listener field is accepted, and EINVAL means only a request not understood,
// even when the upstream connect itself fails with EINVAL (an IPv6 link-local destination without a scope).
func TestConnectorListenerAndErrnos(t *testing.T) {
	w := newWorld(t)
	w.startConnector(DefaultLimits)
	w.guard()
	errno := func(e syscall.Errno) string { return "err " + strconv.Itoa(int(e)) }
	src := w.client(dstOK)
	expectPrefix(t, "with the listener", w.ask(w.gwCtr, gatewayUID, src.String()+" "+strconv.Itoa(int(gw4.Port()))), fmt.Sprintf("ok %s", dstOK))
	expectPrefix(t, "without the listener", w.ask(w.gwCtr, gatewayUID, src.String()), fmt.Sprintf("ok %s", dstOK))
	expectPrefix(t, "a malformed listener", w.ask(w.gwCtr, gatewayUID, src.String()+" 0"+strconv.Itoa(int(gw4.Port()))), errno(unix.EINVAL))

	src6 := w.client(dstOK6)
	expectPrefix(t, "before the rewrite", w.ask(w.gwCtr, gatewayUID, src6.String()), fmt.Sprintf("ok %s", dstOK6))
	conns, err := ebpf.LoadPinnedMap(filepath.Join(w.pinDir, httpgateway.MapConns), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conns.Close() }()
	key := httpgateway.EncodeConnKey(httpgateway.ConnKey{Addr: src6.Addr(), Port: src6.Port()})
	var value [httpgateway.ConnValueSize]byte
	if err := conns.Lookup(key, &value); err != nil {
		t.Fatal(err)
	}
	ll := netip.MustParseAddr("fe80::1").As16()
	copy(value[16:32], ll[:])
	if err := conns.Update(key, value, ebpf.UpdateExist); err != nil {
		t.Fatal(err)
	}
	req := src6.String() + " " + strconv.Itoa(int(gw4.Port()))
	// fe80::/10 is in the fixed deny list: the guard refuses the connect.
	expectPrefix(t, "denied link-local", w.ask(w.gwCtr, gatewayUID, req), errno(unix.EPERM))
	allow, err := httpgateway.ParseProxyAllow("[fe80::1]:" + strconv.Itoa(int(dstOK6.Port())))
	if err != nil {
		t.Fatal(err)
	}
	deny, _ := httpgateway.ProxyDenySet([]string{dstDenied.Addr().String()})
	if err := w.redirect.ReplaceProxyLimit(httpgateway.ProxySpec{Deny: deny, Allow: []httpgateway.ProxyAllow{allow}}); err != nil {
		t.Fatal(err)
	}
	expectPrefix(t, "upstream EINVAL", w.ask(w.gwCtr, gatewayUID, req), errno(unix.EHOSTUNREACH))
}

// TestConnectorServesOnlyAPinnedGuard: a guard attached but not pinned (node-agent's pin failed) is
// not enough, nor after node-agent restarts without retrying it; once pinned, the connector serves.
func TestConnectorServesOnlyAPinnedGuard(t *testing.T) {
	w := newWorld(t)
	w.startConnector(DefaultLimits)
	src := w.client(dstOK)
	var st unix.Stat_t
	if err := unix.Stat(w.connector, &st); err != nil {
		t.Fatal(err)
	}
	// A symlink where one pin goes makes that pin fail; the link stays attached through node-agent's handle.
	blocker := filepath.Join(w.pinDir, fmt.Sprintf("link_connector_%d_guard_ingress", st.Ino))
	if err := os.Symlink("blocked", blocker); err != nil {
		t.Fatal(err)
	}
	connector := []string{rel(w.connector)}
	if err := w.redirect.ReplaceConnectorCgroups(connector); err == nil {
		t.Fatal("a failed pin is not reported")
	}
	expectPrefix(t, "attached, not pinned", w.ask(w.gwCtr, gatewayUID, src.String()), "err "+strconv.Itoa(int(unix.ENOLINK)))
	expectPrefix(t, "check, not pinned", w.ask(w.gwCtr, gatewayUID, "check"), "err "+strconv.Itoa(int(unix.ENOLINK)))

	// node-agent restarts before the retry: the unpinned link is gone with it.
	w.load()
	if w.redirect.ConnectorAttached(connector) {
		t.Fatal("the guard is complete after the restart")
	}
	expectPrefix(t, "after the restart", w.ask(w.gwCtr, gatewayUID, src.String()), "err "+strconv.Itoa(int(unix.ENOLINK)))

	if err := os.Remove(blocker); err != nil {
		t.Fatal(err)
	}
	w.guard()
	expectPrefix(t, "pinned", w.ask(w.gwCtr, gatewayUID, src.String()), fmt.Sprintf("ok %s", dstOK))
	expectPrefix(t, "check, pinned", w.ask(w.gwCtr, gatewayUID, "check"), "ok")
}

// TestConnectorNeedsAMemoryLimit: without memory.max on its cgroup the connector does not start.
func TestConnectorNeedsAMemoryLimit(t *testing.T) {
	w := newWorld(t)
	if err := os.WriteFile(filepath.Join(w.connector, "memory.max"), []byte("max"), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, _ := json.Marshal(Config{Socket: w.sock, SocketUID: gatewayUID, GatewayUID: uint32(gatewayUID), PinDir: w.pinDir, LinkDir: w.linkDir, CgroupRoot: "/sys/fs/cgroup", ProcRoot: "/proc", MaxInflight: 1, Timeout: time.Second})
	line, _ := w.startIn("", w.connector, "connector,"+string(cfg), false)
	expectPrefix(t, "no memory.max", line, "new: the connector's container needs a memory limit")
}

// envoyConfig is the gateway's netns upstream shape: original destination, filter state naming
// <prefix>/<pod ip:port>, per-downstream pools, the filter state address selector.
const envoyConfig = `
node: { id: test, cluster: test }
static_resources:
  listeners:
  - name: l4
    address: { socket_address: { address: "::", port_value: 18500, ipv4_compat: true } }
    listener_filters:
    - name: envoy.filters.listener.original_dst
      typed_config: { "@type": type.googleapis.com/envoy.extensions.filters.listener.original_dst.v3.OriginalDst }
    filter_chains:
    - filters:
      - name: envoy.filters.network.set_filter_state
        typed_config:
          "@type": type.googleapis.com/envoy.extensions.filters.network.set_filter_state.v3.Config
          on_new_connection:
          - object_key: envoy.network.upstream_bind_override.network_namespace
            factory_key: envoy.hashable_string
            format_string: { text_format_source: { inline_string: "/run/kubescape-sandbox/netns/%DOWNSTREAM_REMOTE_ADDRESS%" } }
            shared_with_upstream: ONCE
      - name: envoy.filters.network.tcp_proxy
        typed_config: { "@type": type.googleapis.com/envoy.extensions.filters.network.tcp_proxy.v3.TcpProxy, stat_prefix: l4, cluster: orig_dst_netns }
  clusters:
  - name: orig_dst_netns
    type: ORIGINAL_DST
    lb_policy: CLUSTER_PROVIDED
    connect_timeout: 5s
    connection_pool_per_downstream_connection: true
    upstream_connection_options: { tcp_keepalive: { keepalive_time: 10, keepalive_interval: 5, keepalive_probes: 2 } }
    upstream_bind_config:
      source_address: { address: 0.0.0.0, port_value: 0 }
      extra_source_addresses: [{ address: { address: "::", port_value: 0 } }]
      local_address_selector:
        name: envoy.upstream.local_address_selector.filter_state_override
        typed_config: { "@type": type.googleapis.com/envoy.extensions.local_address_selectors.filter_state_override.v3.Config }
`

// TestConnectorThroughEnvoy runs stock Envoy as uid 101 with no capability and the gateway's
// LD_PRELOAD shim, against the real connector and guard: the destination sees the pod. It runs
// only when NETNSCONN_TEST_ENVOY names an Envoy binary and NETNSCONN_TEST_SHIM the shim.
func TestConnectorThroughEnvoy(t *testing.T) {
	envoy, shim := os.Getenv("NETNSCONN_TEST_ENVOY"), os.Getenv("NETNSCONN_TEST_SHIM")
	if envoy == "" || shim == "" {
		t.Skip("NETNSCONN_TEST_ENVOY and NETNSCONN_TEST_SHIM are not set")
	}
	w := newWorldWith(t, false)
	w.startConnector(DefaultLimits)
	w.guard()
	dir, err := os.MkdirTemp("/tmp", "netnsenvoy")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	cfg := filepath.Join(dir, "envoy.yaml")
	if err := errors.Join(os.WriteFile(cfg, []byte(envoyConfig), 0o644), os.Chmod(cfg, 0o644)); err != nil {
		t.Fatal(err)
	}
	cg, err := os.Open(w.gwCtr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cg.Close() }()
	logFile, err := os.Create(filepath.Join(dir, "envoy.log"))
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(envoy, "-c", cfg, "--disable-hot-restart", "-l", "warn", "--base-id", "7")
	cmd.Env = []string{"LD_PRELOAD=" + shim, "NETNS_SHIM_PREFIX=/run/kubescape-sandbox/netns", "NETNS_SHIM_CONNECTOR=" + w.sock}
	cmd.Stdout, cmd.Stderr = logFile, logFile
	cmd.SysProcAttr = &syscall.SysProcAttr{UseCgroupFD: true, CgroupFD: int(cg.Fd()), Credential: &syscall.Credential{Uid: uint32(gatewayUID), Gid: uint32(gatewayUID), Groups: []uint32{}}}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		if t.Failed() {
			out, _ := os.ReadFile(logFile.Name())
			t.Logf("envoy log:\n%s", out)
		}
	})
	for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(200 * time.Millisecond) {
		c, err := net.DialTimeout("tcp", gw4.String(), time.Second)
		if err == nil {
			_ = c.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("envoy did not listen: %v", err)
		}
	}
	status, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", cmd.Process.Pid))
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range strings.Split(string(status), "\n") {
		if strings.HasPrefix(l, "CapEff:") || strings.HasPrefix(l, "CapPrm:") || strings.HasPrefix(l, "CapAmb:") {
			if !strings.HasSuffix(l, "0000000000000000") {
				t.Errorf("envoy holds a capability: %s", l)
			}
		}
	}
	dial := func(dst netip.AddrPort) string {
		line, _ := w.startIn("ncpod", w.pod, "dial,"+dst.String(), false)
		return line
	}
	expectPrefix(t, "ipv4 through envoy", dial(dstOK), fmt.Sprintf("peer=%s:", podIP))
	expectPrefix(t, "ipv6 through envoy", dial(dstOK6), fmt.Sprintf("peer=[%s]:", podIP6))
	denied := dial(dstDenied)
	expectPrefix(t, "denied destination through envoy", denied, "reply: ")
	if strings.Contains(denied, "timeout") {
		t.Errorf("denied destination through envoy: %q, want the connection closed, not a hang", denied)
	}
	expectPrefix(t, "again after a refusal", dial(dstOK), fmt.Sprintf("peer=%s:", podIP))
}

// sharedBinary is a copy of this test binary that other users can run: the go test build
// directory is private to the user that ran go test.
func sharedBinary(t *testing.T) string {
	t.Helper()
	sharedOnce.Do(func() {
		dir, err := os.MkdirTemp("/tmp", "sharedtest")
		if err != nil {
			sharedErr = err
			return
		}
		sharedDir = dir
		self, err := os.Open(os.Args[0])
		if err != nil {
			sharedErr = err
			return
		}
		defer func() { _ = self.Close() }()
		sharedPath = filepath.Join(dir, "test")
		dst, err := os.OpenFile(sharedPath, os.O_CREATE|os.O_WRONLY, 0o755)
		if err != nil {
			sharedErr = err
			return
		}
		_, err = io.Copy(dst, self)
		sharedErr = errors.Join(err, dst.Close(), os.Chmod(sharedPath, 0o755), os.Chmod(dir, 0o755))
	})
	if sharedErr != nil {
		t.Fatal(sharedErr)
	}
	return sharedPath
}

var (
	sharedOnce sync.Once
	sharedPath string
	sharedErr  error
	// sharedDir is removed when the package's tests end.
	sharedDir string
)

func TestCheckSocketDir(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	sticky, err := os.MkdirTemp("/tmp", "sockdir") // /tmp is sticky
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sticky) })
	ok := filepath.Join(sticky, "ok")
	open := filepath.Join(sticky, "open")
	under := filepath.Join(open, "sock")
	for _, d := range []string{ok, open, under} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := errors.Join(os.Chmod(sticky, 0o755), os.Chmod(open, 0o777)); err != nil {
		t.Fatal(err)
	}
	if err := checkSocketDir(ok); err != nil {
		t.Errorf("root-owned path: %v", err)
	}
	if err := checkSocketDir(open); err == nil {
		t.Error("a world-writable directory was accepted")
	}
	if err := checkSocketDir(under); err == nil {
		t.Error("a directory below a world-writable one was accepted")
	}
	if err := os.Chmod(open, os.ModeSticky|0o777); err != nil {
		t.Fatal(err)
	}
	if err := checkSocketDir(under); err != nil {
		t.Errorf("below a sticky directory: %v", err)
	}
}
