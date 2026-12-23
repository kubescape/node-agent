// Copyright 2026 The Kubescape Authors
// SPDX-License-Identifier: Apache-2.0

package httpgateway

// Kernel tests of the netns connector's guard: the proxy tests' needs. A connector (this binary, as
// root, in its own cgroup) hands sockets to a gateway (this binary, uid 65532 with no capability,
// in the proxy pod's container cgroup), which then tries what a compromised Envoy would.

import (
	"bufio"
	"context"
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
	"unsafe"

	"golang.org/x/sys/unix"
)

const guardRoleEnv = "HTTPGW_TEST_GUARD_ROLE"

func init() {
	if role := os.Getenv(guardRoleEnv); role != "" {
		kind, sock, _ := strings.Cut(role, ",")
		if kind == "connector" {
			runGuardConnector(sock)
		} else {
			runGuardGateway(sock)
		}
		os.Exit(0)
	}
}

// runGuardConnector serves "plain 4|6" (an unconnected socket) and "via <dst>" (connected by the
// connector itself) on sock, with the socket in SCM_RIGHTS.
func runGuardConnector(sock string) {
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: sock, Net: "unix"})
	if err != nil {
		fmt.Println("listen:", err)
		return
	}
	_ = os.Chmod(sock, 0o777)
	fmt.Println("ready")
	for {
		c, err := l.AcceptUnix()
		if err != nil {
			return
		}
		line, _ := bufio.NewReader(c).ReadString('\n')
		verb, arg, _ := strings.Cut(strings.TrimSpace(line), " ")
		fd, err := guardSocket(verb, arg)
		if err != nil {
			_, _ = fmt.Fprintf(c, "err %v\n", err)
		} else {
			_, _, _ = c.WriteMsgUnix([]byte("ok\n"), unix.UnixRights(fd), nil)
			_ = unix.Close(fd)
		}
		_ = c.Close()
	}
}

func guardSocket(verb, arg string) (int, error) {
	family := unix.AF_INET
	var dst netip.AddrPort
	switch verb {
	case "plain":
		if arg == "6" {
			family = unix.AF_INET6
		}
	case "via":
		dst = netip.MustParseAddrPort(arg)
		if dst.Addr().Is6() {
			family = unix.AF_INET6
		}
	default:
		return -1, fmt.Errorf("bad verb %q", verb)
	}
	fd, err := unix.Socket(family, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil || verb == "plain" {
		return fd, err
	}
	if err := unix.Connect(fd, sockaddrOf(dst)); err != nil {
		_ = unix.Close(fd)
		return -1, err
	}
	return fd, nil
}

func sockaddrOf(a netip.AddrPort) unix.Sockaddr {
	if a.Addr().Is4() {
		return &unix.SockaddrInet4{Port: int(a.Port()), Addr: a.Addr().As4()}
	}
	return &unix.SockaddrInet6{Port: int(a.Port()), Addr: a.Addr().As16()}
}

// runGuardGateway reads one command a line and prints one result a line, on the socket it holds:
//
//	get plain 4|6 / get via <dst>   a socket from the connector
//	own <dst>                       a socket of its own, connected to dst
//	connect <dst>                   connect it, send a line, print the reply
//	talk                            send a line on the connected socket, print the reply
//	disconnect                      connect(AF_UNSPEC)
//	bind <addr:port>                bind it
//	sockopt <level> <name> <int>    setsockopt with an int value
//	device <name>                   SO_BINDTODEVICE
//	listen                          listen, print the port
//	accept                          wait up to 2 s for a connection
//	close
func runGuardGateway(sock string) {
	in := bufio.NewScanner(os.Stdin)
	fd := -1
	say := func(err error, ok string) {
		if err != nil {
			fmt.Println("err", err)
			return
		}
		fmt.Println(ok)
	}
	for in.Scan() {
		f := strings.Fields(in.Text())
		switch f[0] {
		case "get":
			if fd >= 0 {
				_ = unix.Close(fd)
			}
			var err error
			fd, err = fetchSocket(sock, strings.Join(f[1:], " "))
			say(err, "ok")
		case "own":
			if fd >= 0 {
				_ = unix.Close(fd)
			}
			dst := netip.MustParseAddrPort(f[1])
			family := unix.AF_INET
			if dst.Addr().Is6() {
				family = unix.AF_INET6
			}
			fd, _ = unix.Socket(family, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
			if err := unix.Connect(fd, sockaddrOf(dst)); err != nil {
				say(err, "")
				continue
			}
			reply, err := talk(fd)
			say(err, reply)
		case "connect":
			if err := unix.Connect(fd, sockaddrOf(netip.MustParseAddrPort(f[1]))); err != nil {
				say(err, "")
				continue
			}
			reply, err := talk(fd)
			say(err, reply)
		case "talk":
			reply, err := talk(fd)
			say(err, reply)
		case "disconnect":
			say(disconnect(fd), "ok")
		case "bind":
			say(unix.Bind(fd, sockaddrOf(netip.MustParseAddrPort(f[1]))), "ok")
		case "sockopt":
			level, _ := strconv.Atoi(f[1])
			name, _ := strconv.Atoi(f[2])
			v, _ := strconv.Atoi(f[3])
			say(unix.SetsockoptInt(fd, level, name, v), "ok")
		case "device":
			say(unix.SetsockoptString(fd, unix.SOL_SOCKET, unix.SO_BINDTODEVICE, f[1]), "ok")
		case "listen":
			if err := unix.Listen(fd, 4); err != nil {
				say(err, "")
				continue
			}
			sa, err := unix.Getsockname(fd)
			port := 0
			switch a := sa.(type) {
			case *unix.SockaddrInet4:
				port = a.Port
			case *unix.SockaddrInet6:
				port = a.Port
			}
			say(err, "port "+strconv.Itoa(port))
		case "accept":
			pfd := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
			n, err := unix.Poll(pfd, 2000)
			if err == nil && n == 0 {
				fmt.Println("none")
				continue
			}
			say(err, "accepted")
		case "close":
			say(unix.Close(fd), "ok")
			fd = -1
		}
	}
}

// disconnect is connect(AF_UNSPEC): a zeroed address of family 0.
func disconnect(fd int) error {
	var sa [16]byte
	if _, _, errno := unix.Syscall(unix.SYS_CONNECT, uintptr(fd), uintptr(unsafe.Pointer(&sa[0])), uintptr(len(sa))); errno != 0 {
		return errno
	}
	return nil
}

func fetchSocket(sock, req string) (int, error) {
	c, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: sock, Net: "unix"})
	if err != nil {
		return -1, err
	}
	defer func() { _ = c.Close() }()
	if _, err := fmt.Fprintf(c, "%s\n", req); err != nil {
		return -1, err
	}
	buf, oob := make([]byte, 128), make([]byte, unix.CmsgSpace(4))
	n, oobn, _, _, err := c.ReadMsgUnix(buf, oob)
	if err != nil {
		return -1, err
	}
	if line := strings.TrimSpace(string(buf[:n])); line != "ok" {
		return -1, errors.New(strings.TrimPrefix(line, "err "))
	}
	msgs, err := unix.ParseSocketControlMessage(oob[:oobn])
	if err != nil || len(msgs) != 1 {
		return -1, fmt.Errorf("no fd: %v", err)
	}
	fds, err := unix.ParseUnixRights(&msgs[0])
	if err != nil || len(fds) != 1 {
		return -1, fmt.Errorf("no fd: %v", err)
	}
	return fds[0], nil
}

// talk sends a line on a connected socket and returns the reply line.
func talk(fd int) (string, error) {
	_ = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Sec: 3})
	if _, err := unix.Write(fd, []byte("hello\n")); err != nil {
		return "", err
	}
	buf := make([]byte, 256)
	n, err := unix.Read(fd, buf)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(buf[:n])), nil
}

// guardEnv is a proxy env with a connector cgroup and a running connector.
type guardEnv struct {
	*proxyEnv
	connector     string
	sock          string
	stopConnector func()
}

func newGuardEnv(t *testing.T) *guardEnv {
	t.Helper()
	g := &guardEnv{proxyEnv: newProxyEnv(t)}
	g.connector, _ = g.mkcgroup("agent/connector")
	dir, err := os.MkdirTemp("/tmp", "gwguard")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	g.sock = filepath.Join(dir, "connector.sock")
	g.limit()
	g.startConnector()
	return g
}

// startConnector runs the stand-in connector in the connector cgroup.
func (g *guardEnv) startConnector() {
	g.t.Helper()
	_ = os.Remove(g.sock)
	cmd := g.guardCmd(g.connector, "connector,"+g.sock, nil)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		g.t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		g.t.Fatal(err)
	}
	stop := func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }
	g.stopConnector = stop
	g.t.Cleanup(stop)
	if line, _ := bufio.NewReader(stdout).ReadString('\n'); strings.TrimSpace(line) != "ready" {
		g.t.Fatalf("connector: %q", line)
	}
}

func (g *guardEnv) guardCmd(dir, role string, cred *syscall.Credential) *exec.Cmd {
	g.t.Helper()
	cg, err := os.Open(dir)
	if err != nil {
		g.t.Fatal(err)
	}
	g.t.Cleanup(func() { _ = cg.Close() })
	cmd := exec.Command(sharedBinary(g.t), "-test.run=^$")
	cmd.Env = append(os.Environ(), guardRoleEnv+"="+role)
	cmd.SysProcAttr = &syscall.SysProcAttr{UseCgroupFD: true, CgroupFD: int(cg.Fd()), Credential: cred}
	return cmd
}

// shell is a running gateway: do sends one command and returns its result.
type shell struct {
	t   *testing.T
	in  io.WriteCloser
	out *bufio.Reader
}

// gateway starts the stand-in gateway in the proxy pod's container cgroup, as uid 65532 with no capability.
func (g *guardEnv) gateway() *shell {
	g.t.Helper()
	cmd := g.guardCmd(g.proxyCtr, "gateway,"+g.sock, &syscall.Credential{Uid: 65532, Gid: 65532, Groups: []uint32{}})
	in, err := cmd.StdinPipe()
	if err != nil {
		g.t.Fatal(err)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		g.t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		g.t.Fatal(err)
	}
	g.t.Cleanup(func() { _ = in.Close(); _ = cmd.Process.Kill(); _ = cmd.Wait() })
	return &shell{t: g.t, in: in, out: bufio.NewReader(out)}
}

func (s *shell) do(cmd string) string {
	s.t.Helper()
	if _, err := fmt.Fprintln(s.in, cmd); err != nil {
		s.t.Fatal(err)
	}
	line, err := s.out.ReadString('\n')
	if err != nil {
		s.t.Fatalf("%s: %v", cmd, err)
	}
	return strings.TrimSpace(line)
}

// expect runs cmd and checks the result starts with want.
func (s *shell) expect(cmd, want string) {
	s.t.Helper()
	if got := s.do(cmd); !strings.HasPrefix(got, want) {
		s.t.Errorf("%s: got %q, want %q", cmd, got, want)
	}
}

func (g *guardEnv) guard() {
	g.t.Helper()
	if err := g.redirect.ReplaceConnectorCgroups([]string{rel(g.connector)}); err != nil {
		g.t.Fatal(err)
	}
	if !g.redirect.ConnectorAttached([]string{rel(g.connector)}) {
		g.t.Fatal("the guard is not attached")
	}
}

const errPerm = "err " + eperm

// TestPassedSocketSkipsTheGatewayLimit is the negative control the guard exists for: a socket the
// connector made keeps the connector's cgroup, so the limit on the gateway's cgroup never runs for it.
func TestPassedSocketSkipsTheGatewayLimit(t *testing.T) {
	g := newGuardEnv(t)
	gw := g.gateway()
	denied, allowed := netip.AddrPortFrom(clusterIP, 443), netip.AddrPortFrom(publicHost, 443)
	gw.expect("own "+denied.String(), errPerm)
	gw.expect("own "+allowed.String(), "reached "+allowed.String())
	gw.expect("get plain 4", "ok")
	gw.expect("connect "+denied.String(), "reached "+denied.String())
}

// TestGuardOnTheConnectorsCgroup: only the connector connects its sockets, within the limit; the
// gateway may not reconnect, bind an address, bind a device, set other options or listen.
func TestGuardOnTheConnectorsCgroup(t *testing.T) {
	g := newGuardEnv(t)
	g.guard()
	gw := g.gateway()
	denied, allowed := netip.AddrPortFrom(clusterIP, 443), netip.AddrPortFrom(publicHost, 443)

	gw.expect("get plain 4", "ok")
	gw.expect("connect "+allowed.String(), errPerm)
	gw.expect("get via "+denied.String(), "err "+eperm)
	gw.expect("get via "+allowed.String(), "ok")
	gw.expect("talk", "reached "+allowed.String())
	gw.expect("disconnect", "ok")
	gw.expect("connect "+denied.String(), errPerm)
	gw.expect("connect "+allowed.String(), errPerm)

	gw.expect("get plain 4", "ok")
	gw.expect("bind "+publicHost.String()+":5555", errPerm)
	gw.expect("bind 0.0.0.0:5556", errPerm)
	gw.expect("bind 0.0.0.0:0", "ok")
	gw.expect("get plain 6", "ok")
	gw.expect("bind [::]:0", "ok")
	gw.expect("bind ["+public6Host.String()+"]:5555", errPerm)

	gw.expect("get via "+allowed.String(), "ok")
	for _, o := range [][3]int{{unix.SOL_SOCKET, unix.SO_KEEPALIVE, 1}, {unix.SOL_TCP, unix.TCP_NODELAY, 1}, {unix.SOL_TCP, unix.TCP_KEEPIDLE, 10}, {unix.SOL_TCP, unix.TCP_KEEPINTVL, 5}, {unix.SOL_TCP, unix.TCP_KEEPCNT, 2}, {unix.SOL_IP, unix.IP_BIND_ADDRESS_NO_PORT, 1}} {
		gw.expect(fmt.Sprintf("sockopt %d %d %d", o[0], o[1], o[2]), "ok")
	}
	for _, o := range [][3]int{{unix.SOL_IP, unix.IP_OPTIONS, 0}, {unix.SOL_SOCKET, unix.SO_RESERVE_MEM, 1 << 20}, {unix.SOL_SOCKET, unix.SO_RCVBUF, 1 << 20}, {unix.SOL_SOCKET, unix.SO_BINDTOIFINDEX, 1}, {unix.SOL_TCP, unix.TCP_CONGESTION, 0}} {
		gw.expect(fmt.Sprintf("sockopt %d %d %d", o[0], o[1], o[2]), errPerm)
	}
	gw.expect("device lo", errPerm)

	t.Run("ipv6", func(t *testing.T) {
		gw.t = t
		gw.expect("get plain 6", "ok")
		gw.expect("connect ["+public6Host.String()+"]:443", errPerm)
		gw.expect("get via ["+node6Host.String()+"]:443", "err "+eperm)
		gw.expect("get via ["+public6Host.String()+"]:443", "ok")
		gw.expect("talk", "reached ["+public6Host.String()+"]:443")
		gw.expect("disconnect", "ok")
		gw.expect("connect ["+public6Host.String()+"]:443", errPerm)
	})
}

// TestGuardDropsListeners: a gateway that listens on a handed-out socket (listen has no cgroup hook)
// gets no connection; without the guard it does.
func TestGuardDropsListeners(t *testing.T) {
	g := newGuardEnv(t)
	gw := g.gateway()
	listen := func() (accepted string) {
		t.Helper()
		gw.expect("get plain 4", "ok")
		port := strings.TrimPrefix(gw.do("listen"), "port ")
		if _, err := strconv.Atoi(port); err != nil {
			t.Fatalf("listen: %s", port)
		}
		c, err := net.DialTimeout("tcp4", net.JoinHostPort(publicHost.String(), port), time.Second)
		if err == nil {
			_ = c.Close()
		}
		return gw.do("accept")
	}
	if got := listen(); got != "accepted" {
		t.Fatalf("without the guard: %q, want accepted (control)", got)
	}
	g.guard()
	if got := listen(); got != "none" {
		t.Errorf("with the guard: %q, want none", got)
	}
}

// TestGuardOutlivesTheConnector: when the connector's container is replaced, its old cgroup keeps
// the guard for as long as a socket it made lives, across a node-agent restart, and loses it only
// once the kernel releases the cgroup.
func TestGuardOutlivesTheConnector(t *testing.T) {
	g := newGuardEnv(t)
	g.guard()
	_, oldID := g.mkcgroup("agent/connector")
	gw := g.gateway()
	allowed := netip.AddrPortFrom(publicHost, 443)
	gw.expect("get via "+allowed.String(), "ok")

	// The container is replaced: the connector exits and its cgroup is removed while the socket lives.
	g.stopConnector()
	if err := unix.Rmdir(g.connector); err != nil {
		t.Fatal(err)
	}
	g.connector, _ = g.mkcgroup("agent/connector2")
	g.startConnector()
	g.guard()
	pins := func() int {
		got, _ := filepath.Glob(filepath.Join(g.pinDir, connectorPinPrefix+strconv.FormatUint(oldID, 10)+"_*"))
		return len(got)
	}
	if pins() != len(connectorAttachments) {
		t.Fatalf("the old cgroup's guard was released while its socket lives: %d pins", pins())
	}
	// node-agent restarts: the old guard is adopted and kept.
	g.redirect.Close()
	g.load()
	g.guard()
	if pins() != len(connectorAttachments) {
		t.Fatalf("after a restart: %d pins of the old cgroup", pins())
	}
	gw.expect("disconnect", "ok")
	gw.expect("connect "+allowed.String(), errPerm)

	gw.expect("close", "ok")
	deadline := time.Now().Add(30 * time.Second)
	for pins() != 0 && time.Now().Before(deadline) {
		time.Sleep(200 * time.Millisecond)
		if err := g.redirect.ReplaceConnectorCgroups([]string{rel(g.connector)}); err != nil {
			t.Fatal(err)
		}
	}
	if pins() != 0 {
		t.Errorf("the old cgroup's guard stays after its last socket closed")
	}
	if !g.redirect.ConnectorAttached([]string{rel(g.connector)}) {
		t.Error("the current connector lost its guard")
	}
}

// TestRemoveKeepsALiveConnectorGuard: node-agent starting with the gateway off removes the redirect,
// but a connector cgroup's guard stays pinned while a socket it handed out lives, and goes after.
func TestRemoveKeepsALiveConnectorGuard(t *testing.T) {
	g := newGuardEnv(t)
	g.guard()
	_, oldID := g.mkcgroup("agent/connector")
	gw := g.gateway()
	allowed := netip.AddrPortFrom(publicHost, 443)
	gw.expect("get via "+allowed.String(), "ok")
	g.stopConnector()
	if err := unix.Rmdir(g.connector); err != nil {
		t.Fatal(err)
	}
	pins := func() int {
		got, _ := filepath.Glob(filepath.Join(g.pinDir, connectorPinPrefix+strconv.FormatUint(oldID, 10)+"_*"))
		return len(got)
	}

	// node-agent restarts with the gateway disabled.
	g.redirect.Close()
	g.redirect = nil
	if err := Remove(g.pinDir); err != nil {
		t.Fatal(err)
	}
	if pins() != len(connectorAttachments) {
		t.Fatalf("Remove took the guard of a cgroup whose socket lives: %d pins left", pins())
	}
	gw.expect("disconnect", "ok")
	gw.expect("connect "+allowed.String(), errPerm)

	gw.expect("close", "ok")
	if err := removePinsEventually(g.pinDir); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(g.pinDir); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("pins left after the last socket closed: %v", err)
	}
}

// TestConnectorOwnerEntries: the connector's entry says pinned only once every link is; an entry no
// link holds (node-agent stopped between writing and pinning) is dropped, also after a restart.
func TestConnectorOwnerEntries(t *testing.T) {
	g := newGuardEnv(t)
	owners := g.redirect.coll.Maps[MapConnectorCgroups]
	const orphan = uint64(1) << 40
	if err := owners.Put(orphan, connectorOwner); err != nil {
		t.Fatal(err)
	}
	_, id := g.mkcgroup("agent/connector")
	// A symlink where one pin goes makes that pin fail: the link is held by this process only.
	blocker := filepath.Join(g.pinDir, connectorPinPrefix+strconv.FormatUint(id, 10)+"_guard_ingress")
	if err := os.Symlink("blocked", blocker); err != nil {
		t.Fatal(err)
	}
	value := func(id uint64) string {
		var v uint8
		if err := owners.Lookup(id, &v); err != nil {
			return "none"
		}
		return strconv.Itoa(int(v))
	}
	if err := g.redirect.ReplaceConnectorCgroups([]string{rel(g.connector)}); err == nil {
		t.Fatal("a failed pin is not reported")
	}
	if got := value(id); got != "1" {
		t.Errorf("with a link not pinned the entry is %s, want 1", got)
	}
	if g.redirect.ConnectorAttached([]string{rel(g.connector)}) {
		t.Error("ready with a link not pinned")
	}
	if ok, err := ConnectorGuardPinned(g.pinDir, id); err != nil || ok {
		t.Errorf("ConnectorGuardPinned = %v, %v with a link not pinned", ok, err)
	}
	if got := value(orphan); got != "none" {
		t.Errorf("orphan entry is %s, want none", got)
	}

	// node-agent restarts before the pin is retried: the unpinned link goes with it; then it pins.
	if err := owners.Put(orphan, connectorOwnerPinned); err != nil {
		t.Fatal(err)
	}
	g.redirect.Close()
	g.load()
	owners = g.redirect.coll.Maps[MapConnectorCgroups]
	if err := os.Remove(blocker); err != nil {
		t.Fatal(err)
	}
	g.guard()
	if got := value(id); got != "2" {
		t.Errorf("guarded and pinned, the entry is %s, want 2", got)
	}
	if ok, err := ConnectorGuardPinned(g.pinDir, id); err != nil || !ok {
		t.Errorf("ConnectorGuardPinned = %v, %v once pinned", ok, err)
	}
	if got := value(orphan); got != "none" {
		t.Errorf("orphan entry after a restart is %s, want none", got)
	}
}

// TestGuardDetachedEarlyIsABypass is the negative control of the test above: detaching the old
// cgroup's guard while its socket lives lets the gateway reconnect it anywhere.
func TestGuardDetachedEarlyIsABypass(t *testing.T) {
	g := newGuardEnv(t)
	g.guard()
	gw := g.gateway()
	denied := netip.AddrPortFrom(clusterIP, 443)
	gw.expect("get via "+netip.AddrPortFrom(publicHost, 443).String(), "ok")
	g.stopConnector()
	g.redirect.proxyMu.Lock()
	for _, links := range g.redirect.connectorLinks {
		for _, l := range links {
			_ = l.Unpin()
			_ = l.Close()
		}
	}
	clear(g.redirect.connectorLinks)
	g.redirect.proxyMu.Unlock()
	gw.expect("disconnect", "ok")
	// A link is released by a deferred kernel work item after its last reference goes.
	got := ""
	for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); time.Sleep(100 * time.Millisecond) {
		if got = gw.do("connect " + denied.String()); strings.HasPrefix(got, "reached") {
			break
		}
	}
	if got != "reached "+denied.String() {
		t.Errorf("connect %s with the guard detached: %q, want reached", denied, got)
	}
}

// TestGatewayRefusesSourceRouting: the gateway pod's own sockets may not set IP options or IPv6 routing headers.
func TestGatewayRefusesSourceRouting(t *testing.T) {
	g := newGuardEnv(t)
	gw := g.gateway()
	allowed := netip.AddrPortFrom(publicHost, 443)
	gw.expect("own "+allowed.String(), "reached")
	gw.expect(fmt.Sprintf("sockopt %d %d 0", unix.SOL_IP, unix.IP_OPTIONS), errPerm)
	gw.expect(fmt.Sprintf("sockopt %d %d 1", unix.SOL_TCP, unix.TCP_NODELAY), "ok")
	gw.expect("own ["+public6Host.String()+"]:443", "reached")
	gw.expect(fmt.Sprintf("sockopt %d %d 0", unix.SOL_IPV6, unix.IPV6_RTHDR), errPerm)
	stats, err := g.redirect.ProxyStats()
	if err != nil {
		t.Fatal(err)
	}
	if stats.SockoptRefused < 2 {
		t.Errorf("SockoptRefused = %d, want 2", stats.SockoptRefused)
	}
}

// TestConnectorReadiness: with the netns upstream wanted, the gateway counts as down until the
// connector's cgroup is guarded, while no connector runs, and once its guard goes.
func TestConnectorReadiness(t *testing.T) {
	grace := ConnectorGrace
	ConnectorGrace = 0
	t.Cleanup(func() { ConnectorGrace = grace })
	g := newGuardEnv(t)
	deny, _ := ProxyDenySet(nil)
	connector := []string{rel(g.connector)}
	m := &Manager{redirect: g.redirect, kick: make(chan struct{}, 1), opts: ManagerOptions{Proxy: func(context.Context) (ProxySpec, error) {
		return ProxySpec{Cgroups: []string{rel(g.proxy)}, Deny: deny, Connector: connector, ConnectorWanted: true}, nil
	}}}
	probe := limitedProber{Prober: proberFunc(func(context.Context) Health { return Health{Envoy: true, Processor: true} }), m: m}
	if err := m.refreshProxy(context.Background()); err != nil {
		t.Fatal(err)
	}
	if h := probe.Probe(context.Background()); h.ProxyUnlimited {
		t.Error("down with the connector guarded")
	}
	ids := g.redirect.ConnectorCgroups()
	if len(ids) != 1 {
		t.Fatalf("guarded cgroups %v", ids)
	}
	var owner uint8
	if err := g.redirect.coll.Maps["connector_cgroups"].Lookup(ids[0], &owner); err != nil {
		t.Errorf("the connector's cgroup is not an owner: %v", err)
	}
	// The guard goes (a test stands in for a lost link): the next probe sees it.
	g.redirect.proxyMu.Lock()
	links := g.redirect.connectorLinks[ids[0]]
	g.redirect.connectorLinks[ids[0]] = links[:len(links)-1]
	g.redirect.proxyMu.Unlock()
	if h := probe.Probe(context.Background()); !h.ProxyUnlimited {
		t.Error("healthy with part of the guard")
	}
	connector = nil
	if err := m.refreshProxy(context.Background()); err == nil || !strings.Contains(err.Error(), "netns connector is not running") {
		t.Errorf("refresh with no connector: %v", err)
	}
	if h := probe.Probe(context.Background()); !h.ProxyUnlimited {
		t.Error("healthy with no connector")
	}
}

// TestConnectorGrace: a connector missing for less than ConnectorGrace after it was last seen guarded
// (node-agent's pod replaced) leaves the gateway up, its netns connections failing closed; past the
// grace, or before any connector was guarded, it counts as down. The grace renews only while the
// connector can serve (its entry at 2), and a restart keeps its original end (the pinned mark).
func TestConnectorGrace(t *testing.T) {
	g := newGuardEnv(t)
	deny, _ := ProxyDenySet(nil)
	var connector []string
	newManager := func() (*Manager, limitedProber) {
		m := &Manager{redirect: g.redirect, kick: make(chan struct{}, 1), opts: ManagerOptions{Proxy: func(context.Context) (ProxySpec, error) {
			return ProxySpec{Cgroups: []string{rel(g.proxy)}, Deny: deny, Connector: connector, ConnectorWanted: true}, nil
		}}}
		return m, limitedProber{Prober: proberFunc(func(context.Context) Health { return Health{Envoy: true, Processor: true} }), m: m}
	}
	m, probe := newManager()
	// Never guarded yet: no grace.
	if err := m.refreshProxy(context.Background()); err == nil || !strings.Contains(err.Error(), "counts as down") {
		t.Errorf("no connector ever guarded: %v", err)
	}
	if h := probe.Probe(context.Background()); !h.ProxyUnlimited {
		t.Error("healthy before any connector was guarded")
	}
	connector = []string{rel(g.connector)}
	if err := m.refreshProxy(context.Background()); err != nil {
		t.Fatal(err)
	}
	if h := probe.Probe(context.Background()); h.ProxyUnlimited {
		t.Error("down with the connector guarded")
	}
	// The connector goes: within the grace the gateway stays up.
	connector = nil
	if err := m.refreshProxy(context.Background()); err == nil {
		t.Error("a missing connector is not reported")
	}
	if h := probe.Probe(context.Background()); h.ProxyUnlimited {
		t.Error("down within the grace")
	}
	// node-agent restarts within the grace: the pinned mark keeps its end.
	g.redirect.Close()
	g.load()
	m, probe = newManager()
	if err := m.refreshProxy(context.Background()); err == nil {
		t.Error("a missing connector is not reported after a restart")
	}
	if h := probe.Probe(context.Background()); h.ProxyUnlimited {
		t.Error("down within the grace after a restart")
	}
	connector = []string{rel(g.connector)}
	if err := m.refreshProxy(context.Background()); err != nil {
		t.Fatal(err)
	}
	// Every link pinned but the entry stuck at 1 (its last write failed): the connector refuses, so
	// probes must not renew the grace.
	ids := g.redirect.ConnectorCgroups()
	if err := g.redirect.coll.Maps[MapConnectorCgroups].Put(ids[0], connectorOwner); err != nil {
		t.Fatal(err)
	}
	g.redirect.connectorGuardedAt.Store(int64(pastGrace(t)))
	for i := 0; i < 3; i++ {
		if h := probe.Probe(context.Background()); !h.ProxyUnlimited {
			t.Errorf("probe %d: healthy with the entry at 1 past the grace", i)
		}
	}
	if err := g.redirect.coll.Maps[MapConnectorCgroups].Put(ids[0], connectorOwnerPinned); err != nil {
		t.Fatal(err)
	}
	if h := probe.Probe(context.Background()); h.ProxyUnlimited {
		t.Error("down with the entry back at 2")
	}
	// The connector goes and the grace runs out.
	connector = nil
	g.redirect.connectorGuardedAt.Store(int64(pastGrace(t)))
	if err := m.refreshProxy(context.Background()); err == nil || !strings.Contains(err.Error(), "counts as down") {
		t.Errorf("refresh past the grace: %v", err)
	}
	if h := probe.Probe(context.Background()); !h.ProxyUnlimited {
		t.Error("healthy past the grace")
	}
	// node-agent restarts after the grace ran out: the restart does not start it again.
	if err := writeConnectorSeen(g.pinDir, pastGrace(t)); err != nil {
		t.Fatal(err)
	}
	g.redirect.Close()
	g.load()
	m, probe = newManager()
	if err := m.refreshProxy(context.Background()); err == nil || !strings.Contains(err.Error(), "counts as down") {
		t.Errorf("refresh after a restart past the grace: %v", err)
	}
	if h := probe.Probe(context.Background()); !h.ProxyUnlimited {
		t.Error("a restart past the grace started it again")
	}
}

// pastGrace is a CLOCK_MONOTONIC time just over ConnectorGrace ago.
func pastGrace(t *testing.T) uint64 {
	t.Helper()
	now, err := monoNow()
	if err != nil {
		t.Fatal(err)
	}
	return now - uint64(ConnectorGrace) - uint64(time.Second)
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
