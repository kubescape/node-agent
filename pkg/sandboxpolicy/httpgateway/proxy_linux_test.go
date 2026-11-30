// Copyright 2026 The Kubescape Authors
// SPDX-License-Identifier: Apache-2.0

package httpgateway

// Kernel tests of the gateway pod programs. Same needs as the redirect's
// tests, plus the `ip` command: the test addresses (a public address, a link
// local one, a ClusterIP, a pod address, a node address) live on a dummy
// interface the test creates and removes. The processes in the test cgroups
// are this binary again, in the role named by HTTPGW_TEST_PROXY_ROLE.

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

const proxyRoleEnv = "HTTPGW_TEST_PROXY_ROLE"

var (
	publicHost    = netip.MustParseAddr("198.51.100.10")
	linkLocalHost = netip.MustParseAddr("169.254.0.77")
	clusterIP     = netip.MustParseAddr("10.250.0.1")
	dnsClusterIP  = netip.MustParseAddr("10.250.0.10")
	podHost       = netip.MustParseAddr("10.251.0.5")
	allowedPod    = netip.MustParseAddr("10.251.1.7")
	nodeHost      = netip.MustParseAddr("192.0.2.10")
	loopbackHost  = netip.MustParseAddr("127.0.0.5")
	metadataHost  = netip.MustParseAddr("169.254.169.254")
	proxyListen   = netip.MustParseAddrPort("127.0.0.3:18450")
	proxyOther    = netip.MustParseAddrPort("127.0.0.3:18451")
)

func init() {
	if role := os.Getenv(proxyRoleEnv); role != "" {
		runProxyRole(role)
		os.Exit(0)
	}
}

// runProxyRole runs one role:
//
//	passthrough        listen on proxyListen and proxyOther; for each
//	                   connection ask SO_ORIGINAL_DST and splice to the answer
//	dial,<src>,<dst>   connect (from src unless "-"), send a line, print the reply
//	udp,<dst>          send one unconnected datagram, print "sent" or the error
//	tls,<sni>,<dst>    start a TLS handshake naming sni, print how it ended
func runProxyRole(role string) {
	parts := strings.Split(role, ",")
	switch parts[0] {
	case "passthrough":
		for _, addr := range []netip.AddrPort{proxyListen, proxyOther} {
			l, err := net.Listen("tcp4", addr.String())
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
					go passthrough(c.(*net.TCPConn))
				}
			}()
		}
		fmt.Println("ready")
		select {}
	case "dial":
		fmt.Println(proxyDial(parts[1], parts[2]))
	case "udp":
		c, err := net.ListenUDP("udp4", nil)
		if err != nil {
			fmt.Println(err)
			return
		}
		defer func() { _ = c.Close() }()
		if _, err := c.WriteToUDPAddrPort([]byte("x"), netip.MustParseAddrPort(parts[1])); err != nil {
			fmt.Println(err)
			return
		}
		fmt.Println("sent")
	case "tls":
		c, err := net.DialTimeout("tcp", parts[2], 3*time.Second)
		if err != nil {
			fmt.Println("error:", err)
			return
		}
		defer func() { _ = c.Close() }()
		_ = c.SetDeadline(time.Now().Add(3 * time.Second))
		err = tls.Client(c, &tls.Config{ServerName: parts[1], InsecureSkipVerify: true}).Handshake() //nolint:gosec // the peer is a test listener
		fmt.Println("handshake:", err)
	}
}

// passthrough is what Envoy's original_dst filter, tcp_proxy and ORIGINAL_DST
// cluster do, without looking at the bytes: the destination is only the
// answer to SO_ORIGINAL_DST.
func passthrough(c *net.TCPConn) {
	defer func() { _ = c.Close() }()
	dst, err := originalDst(c)
	if err != nil {
		_, _ = fmt.Fprintf(c, "origdst: %v\n", err)
		return
	}
	up, err := net.DialTimeout("tcp4", dst.String(), 3*time.Second)
	if err != nil {
		_, _ = fmt.Fprintf(c, "dial: %v\n", err)
		return
	}
	defer func() { _ = up.Close() }()
	go func() { _, _ = io.Copy(up, c) }()
	_, _ = io.Copy(c, up)
}

func originalDst(c *net.TCPConn) (netip.AddrPort, error) {
	raw, err := c.SyscallConn()
	if err != nil {
		return netip.AddrPort{}, err
	}
	var sa unix.RawSockaddrInet4
	var sysErr error
	err = raw.Control(func(fd uintptr) {
		size := uint32(unsafe.Sizeof(sa))
		_, _, errno := unix.Syscall6(unix.SYS_GETSOCKOPT, fd, unix.SOL_IP, 80, uintptr(unsafe.Pointer(&sa)), uintptr(unsafe.Pointer(&size)), 0)
		if errno != 0 {
			sysErr = errno
		}
	})
	if err != nil {
		return netip.AddrPort{}, err
	}
	if sysErr != nil {
		return netip.AddrPort{}, sysErr
	}
	port := binary.BigEndian.Uint16((*[2]byte)(unsafe.Pointer(&sa.Port))[:])
	return netip.AddrPortFrom(netip.AddrFrom4(sa.Addr), port), nil
}

func proxyDial(src, dst string) string {
	d := net.Dialer{Timeout: 3 * time.Second}
	if src != "-" {
		d.LocalAddr = net.TCPAddrFromAddrPort(netip.MustParseAddrPort(src))
		d.Control = func(_, _ string, c syscall.RawConn) error {
			return c.Control(func(fd uintptr) { _ = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEADDR, 1) })
		}
	}
	c, err := d.Dial("tcp", dst)
	if err != nil {
		return "error: " + err.Error()
	}
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := fmt.Fprintf(c, "%d\n", os.Getpid()); err != nil {
		return "error: " + err.Error()
	}
	line, err := bufio.NewReader(c).ReadString('\n')
	if err != nil && line == "" {
		return "error: " + err.Error()
	}
	return strings.TrimSpace(line)
}

const eperm = "operation not permitted"

// proxyEnv is a redirect env with the dummy addresses and test cgroups.
type proxyEnv struct {
	*env
	proxy, proxyCtr, sibling string
	proxyID                  uint64
	hits                     map[netip.AddrPort]*int
}

func newProxyEnv(t *testing.T) *proxyEnv {
	t.Helper()
	e := newEnv(t)
	if _, err := exec.LookPath("ip"); err != nil {
		t.Skip("needs the ip command")
	}
	dev := fmt.Sprintf("hgw%d", os.Getpid()%100000)
	ip := func(args ...string) {
		t.Helper()
		if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
			t.Fatalf("ip %v: %v: %s", args, err, out)
		}
	}
	ip("link", "add", dev, "type", "dummy")
	t.Cleanup(func() { _ = exec.Command("ip", "link", "del", dev).Run() })
	ip("link", "set", dev, "up")
	for _, a := range []netip.Addr{publicHost, linkLocalHost, clusterIP, dnsClusterIP, podHost, allowedPod, nodeHost} {
		ip("addr", "add", a.String()+"/32", "dev", dev)
	}
	p := &proxyEnv{env: e, hits: map[netip.AddrPort]*int{}}
	p.proxy, p.proxyID = e.mkcgroup("proxy")
	p.proxyCtr, _ = e.mkcgroup("proxy/ctr")
	p.sibling, _ = e.mkcgroup("sibling")
	for _, a := range []netip.AddrPort{
		netip.AddrPortFrom(publicHost, 443), netip.AddrPortFrom(linkLocalHost, 443), netip.AddrPortFrom(clusterIP, 443),
		netip.AddrPortFrom(dnsClusterIP, 53), netip.AddrPortFrom(dnsClusterIP, 54), netip.AddrPortFrom(podHost, 443),
		netip.AddrPortFrom(allowedPod, 8080), netip.AddrPortFrom(nodeHost, 10250), netip.AddrPortFrom(loopbackHost, 443),
	} {
		p.serveCounted(a)
	}
	return p
}

// serveCounted answers "reached <addr>" and counts the connections.
func (p *proxyEnv) serveCounted(addr netip.AddrPort) {
	p.t.Helper()
	l, err := net.Listen("tcp4", addr.String())
	if err != nil {
		p.t.Fatalf("listen %s: %v", addr, err)
	}
	p.t.Cleanup(func() { _ = l.Close() })
	n := new(int)
	p.hits[addr] = n
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			p.mu.Lock()
			*n++
			p.mu.Unlock()
			go func() {
				defer func() { _ = c.Close() }()
				_, _ = bufio.NewReader(c).ReadString('\n')
				_, _ = fmt.Fprintf(c, "reached %s\n", addr)
			}()
		}
	}()
}

func (p *proxyEnv) hitCount(addr netip.AddrPort) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return *p.hits[addr]
}

// rel is a test cgroup's path relative to the cgroup root.
func rel(dir string) string { return strings.TrimPrefix(dir, testCgroupRoot) }

// limit writes the test's deny and allow sets and attaches to the proxy cgroup.
func (p *proxyEnv) limit() {
	p.t.Helper()
	deny, bad := ProxyDenySet([]string{"10.251.0.0/16"}, []string{"10.250.0.0/16"}, []string{nodeHost.String()})
	if len(bad) > 0 {
		p.t.Fatal(bad)
	}
	var allow []ProxyAllow
	for _, s := range []string{"10.250.0.10:53", "10.251.1.0/24"} {
		a, err := ParseProxyAllow(s)
		if err != nil {
			p.t.Fatal(err)
		}
		allow = append(allow, a)
	}
	if err := p.redirect.ReplaceProxyLimit(deny, allow); err != nil {
		p.t.Fatal(err)
	}
	if err := p.redirect.ReplaceProxyCgroups([]string{rel(p.proxy)}); err != nil {
		p.t.Fatal(err)
	}
}

// role runs this binary in the cgroup at dir and returns what it printed.
func (p *proxyEnv) role(dir, role string) string {
	p.t.Helper()
	cmd := p.roleCmd(dir, role)
	out, err := cmd.CombinedOutput()
	if err != nil {
		p.t.Fatalf("role %s: %v: %s", role, err, out)
	}
	return strings.TrimSpace(string(out))
}

func (p *proxyEnv) roleCmd(dir, role string) *exec.Cmd {
	p.t.Helper()
	cg, err := os.Open(dir)
	if err != nil {
		p.t.Fatal(err)
	}
	p.t.Cleanup(func() { _ = cg.Close() })
	cmd := exec.Command(os.Args[0], "-test.run=^$")
	cmd.Env = append(os.Environ(), proxyRoleEnv+"="+role)
	cmd.SysProcAttr = &syscall.SysProcAttr{UseCgroupFD: true, CgroupFD: int(cg.Fd())}
	return cmd
}

// startPassthrough runs the stand-in gateway in the proxy cgroup.
func (p *proxyEnv) startPassthrough() {
	p.t.Helper()
	cmd := p.roleCmd(p.proxyCtr, "passthrough")
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		p.t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		p.t.Fatal(err)
	}
	p.t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	line, _ := bufio.NewReader(stdout).ReadString('\n')
	if strings.TrimSpace(line) != "ready" {
		p.t.Fatalf("passthrough: %q", line)
	}
}

// putConn writes a conns entry by hand, as the sockops program would.
func (p *proxyEnv) putConn(src netip.AddrPort, orig netip.AddrPort) {
	p.t.Helper()
	var value [ConnValueSize]byte
	binary.NativeEndian.PutUint64(value[0:], p.proxyID)
	a := orig.Addr().As16()
	if orig.Addr().Is4() {
		a = v4Mapped(orig.Addr())
	}
	copy(value[16:32], a[:])
	binary.NativeEndian.PutUint16(value[32:], orig.Port())
	if err := p.redirect.coll.Maps[MapConns].Put(encodeConnKey(ConnKey{Addr: src.Addr(), Port: src.Port()}), value); err != nil {
		p.t.Fatal(err)
	}
}

// TestProxyOriginalDst: SO_ORIGINAL_DST on the gateway listener is answered
// from the conns entry of the accepted socket's peer, and fails with no entry,
// on another port, and for an entry that points back at the gateway. A
// passthrough connection whose recorded destination is link-local, a
// ClusterIP, a pod or a node never reaches it.
func TestProxyOriginalDst(t *testing.T) {
	p := newProxyEnv(t)
	if err := p.redirect.SetGateway(proxyListen); err != nil {
		t.Fatal(err)
	}
	p.limit()
	p.startPassthrough()

	// A redirected connection reaches its original destination, unless the
	// limit refuses it.
	{
		bound, id := p.mkcgroup("bound/ctr")
		if err := p.redirect.SetBinding(id, Binding{ID: 5}); err != nil {
			t.Fatal(err)
		}
		for _, a := range []netip.Addr{publicHost, linkLocalHost, clusterIP, podHost, nodeHost} {
			if err := p.redirect.SetAIDst(5, a, 0); err != nil {
				t.Fatal(err)
			}
		}
		pub := netip.AddrPortFrom(publicHost, 443)
		if got := p.role(bound, "dial,-,"+pub.String()); got != "reached "+pub.String() {
			t.Errorf("bound pod to %s: %q", pub, got)
		}
		for _, dst := range []netip.AddrPort{
			netip.AddrPortFrom(linkLocalHost, 443), netip.AddrPortFrom(clusterIP, 443),
			netip.AddrPortFrom(podHost, 443), netip.AddrPortFrom(nodeHost, 443),
		} {
			before := 0
			if p.hits[dst] != nil {
				before = p.hitCount(dst)
			}
			if got := p.role(bound, "dial,-,"+dst.String()); !strings.HasPrefix(got, "dial: ") || !strings.Contains(got, eperm) {
				t.Errorf("bound pod to %s through the gateway: %q, want the gateway's dial refused", dst, got)
			}
			if p.hits[dst] != nil && p.hitCount(dst) != before {
				t.Errorf("%s was reached through the gateway", dst)
			}
		}
		if got := p.role(bound, "dial,-,"+proxyListen.String()); !strings.HasPrefix(got, "origdst: ") || !strings.Contains(got, eperm) {
			t.Errorf("bound pod straight to the gateway: %q, want SO_ORIGINAL_DST refused", got)
		}
	}

	// The key is the accepted socket's peer address and port.
	{
		pub := netip.AddrPortFrom(publicHost, 443)
		src := netip.MustParseAddrPort("127.0.0.1:40001")
		p.putConn(src, pub)
		if got := p.role(p.sibling, "dial,"+src.String()+","+proxyListen.String()); got != "reached "+pub.String() {
			t.Errorf("entry for %s: %q", src, got)
		}
		if got := p.role(p.sibling, "dial,127.0.0.1:40002,"+proxyListen.String()); !strings.HasPrefix(got, "origdst: ") || !strings.Contains(got, eperm) {
			t.Errorf("no entry: %q, want SO_ORIGINAL_DST refused", got)
		}
		other := netip.MustParseAddrPort("127.0.0.1:40003")
		p.putConn(other, pub)
		if got := p.role(p.sibling, "dial,"+other.String()+","+proxyOther.String()); !strings.HasPrefix(got, "origdst: ") || !strings.Contains(got, eperm) {
			t.Errorf("entry, but another listener port: %q, want SO_ORIGINAL_DST refused", got)
		}
		v6 := netip.MustParseAddrPort("127.0.0.1:40004")
		p.putConn(v6, netip.MustParseAddrPort("[2001:db8::1]:443"))
		if got := p.role(p.sibling, "dial,"+v6.String()+","+proxyListen.String()); !strings.HasPrefix(got, "origdst: ") || !strings.Contains(got, eperm) {
			t.Errorf("entry with an IPv6 destination: %q, want SO_ORIGINAL_DST refused", got)
		}
	}

	stats, err := p.redirect.ProxyStats()
	if err != nil {
		t.Fatal(err)
	}
	if stats.OrigDstAnswered == 0 || stats.OrigDstRefused == 0 || stats.ConnectRefused == 0 {
		t.Errorf("stats %+v, want every counter moved", stats)
	}
}

// TestProxyOutboundLimit: the proxy cgroup, and a container cgroup below it,
// cannot reach metadata, a ClusterIP, a pod, a node or loopback; it can reach
// a public address and the allowed exceptions. Nothing changes for a sibling
// cgroup or for the test process.
func TestProxyOutboundLimit(t *testing.T) {
	p := newProxyEnv(t)
	p.limit()
	reached := func(a netip.AddrPort) string { return "reached " + a.String() }
	cases := []struct {
		name    string
		dst     netip.AddrPort
		refused bool
	}{
		{"metadata", netip.AddrPortFrom(metadataHost, 443), true},
		{"link-local", netip.AddrPortFrom(linkLocalHost, 443), true},
		{"ClusterIP", netip.AddrPortFrom(clusterIP, 443), true},
		{"pod", netip.AddrPortFrom(podHost, 443), true},
		{"node", netip.AddrPortFrom(nodeHost, 10250), true},
		{"loopback", netip.AddrPortFrom(loopbackHost, 443), true},
		{"allowed DNS ClusterIP on another port", netip.AddrPortFrom(dnsClusterIP, 54), true},
		{"public AI host", netip.AddrPortFrom(publicHost, 443), false},
		{"allowed DNS ClusterIP", netip.AddrPortFrom(dnsClusterIP, 53), false},
		{"allowed pod range", netip.AddrPortFrom(allowedPod, 8080), false},
	}
	for _, c := range cases {
		for _, dir := range []string{p.proxy, p.proxyCtr} {
			got := p.role(dir, "dial,-,"+c.dst.String())
			switch {
			case c.refused && (!strings.HasPrefix(got, "error: ") || !strings.Contains(got, eperm)):
				t.Errorf("%s from %s: %q, want refused", c.name, rel(dir), got)
			case !c.refused && got != reached(c.dst):
				t.Errorf("%s from %s: %q, want reached", c.name, rel(dir), got)
			}
		}
		// Controls: the same destination from outside the proxy cgroup.
		got := p.role(p.sibling, "dial,-,"+c.dst.String())
		if strings.Contains(got, eperm) {
			t.Errorf("%s from a sibling cgroup: %q, want not refused", c.name, got)
		}
		if c.dst.Addr() != metadataHost {
			if got != reached(c.dst) {
				t.Errorf("%s from a sibling cgroup: %q, want reached", c.name, got)
			}
			if got := proxyDial("-", c.dst.String()); got != reached(c.dst) {
				t.Errorf("%s from the test process: %q, want reached", c.name, got)
			}
		}
	}
	if got := p.role(p.proxy, "udp,"+netip.AddrPortFrom(metadataHost, 53).String()); !strings.Contains(got, eperm) {
		t.Errorf("unconnected UDP to metadata from the proxy: %q, want refused", got)
	}
	if got := p.role(p.proxy, "udp,"+netip.AddrPortFrom(dnsClusterIP, 53).String()); got != "sent" {
		t.Errorf("unconnected UDP to the allowed DNS address: %q, want sent", got)
	}
	if got := p.role(p.sibling, "udp,"+netip.AddrPortFrom(metadataHost, 53).String()); got != "sent" {
		t.Errorf("unconnected UDP to metadata from a sibling: %q, want sent", got)
	}
}

// TestProxyCgroupsLifecycle: the root and paths outside it are refused; a
// cgroup that is no longer wanted is released; a second Load adopts the links
// and they keep refusing; Remove detaches them.
func TestProxyCgroupsLifecycle(t *testing.T) {
	p := newProxyEnv(t)
	for _, bad := range []string{"", "/", ".", "..", "../..", "/../" + filepath.Base(testCgroupRoot)} {
		if err := p.redirect.ReplaceProxyCgroups([]string{bad}); err == nil {
			t.Errorf("path %q was accepted", bad)
		}
	}
	if len(p.redirect.ProxyCgroups()) != 0 {
		t.Fatalf("attached after refused paths: %v", p.redirect.ProxyCgroups())
	}
	meta := netip.AddrPortFrom(linkLocalHost, 443)
	refused := func(dir string) bool {
		t.Helper()
		return strings.Contains(p.role(dir, "dial,-,"+meta.String()), eperm)
	}
	// The kernel releases an unpinned link after an RCU grace period.
	released := func(dir string) bool {
		t.Helper()
		for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
			if !refused(dir) {
				return true
			}
		}
		return false
	}
	p.limit()
	if !refused(p.proxy) || refused(p.sibling) {
		t.Fatal("limit not in place after attach")
	}
	if err := p.redirect.ReplaceProxyCgroups([]string{rel(p.proxy)}); err != nil {
		t.Fatal(err)
	}
	if got := p.redirect.ProxyCgroups(); !slices.Equal(got, []uint64{p.proxyID}) {
		t.Errorf("cgroups %v, want [%d]", got, p.proxyID)
	}
	// A wanted path that fails releases nothing.
	if err := p.redirect.ReplaceProxyCgroups([]string{rel(p.cgroup) + "/missing"}); err == nil {
		t.Error("a missing cgroup was accepted")
	}
	if got := p.redirect.ProxyCgroups(); !slices.Equal(got, []uint64{p.proxyID}) || !refused(p.proxy) {
		t.Errorf("limit released while another wanted path failed: cgroups %v", got)
	}

	p.redirect.Close()
	p.redirect = nil
	if !refused(p.proxy) {
		t.Error("limit gone while no loader runs")
	}
	p.load()
	if got := p.redirect.ProxyCgroups(); !slices.Equal(got, []uint64{p.proxyID}) {
		t.Errorf("adopted cgroups %v, want [%d]", got, p.proxyID)
	}
	if !refused(p.proxy) {
		t.Error("limit gone after a second Load")
	}

	if err := p.redirect.ReplaceProxyCgroups(nil); err != nil {
		t.Fatal(err)
	}
	if !released(p.proxy) {
		t.Error("limit still in place after the cgroup was released")
	}
	if entries, _ := filepath.Glob(filepath.Join(p.pinDir, proxyPinPrefix+"*")); len(entries) != 0 {
		t.Errorf("pins left: %v", entries)
	}

	p.limit()
	p.redirect.Close()
	p.redirect = nil
	if err := Remove(p.pinDir); err != nil {
		t.Fatal(err)
	}
	if !released(p.proxy) {
		t.Error("limit still in place after Remove")
	}
	p.load()
}

// TestProxyPassthroughThroughEnvoy runs a real Envoy with the gateway's
// passthrough listener filters, tcp_proxy and ORIGINAL_DST cluster in the
// proxy cgroup. HTTPGW_TEST_ENVOY names the Envoy binary.
func TestProxyPassthroughThroughEnvoy(t *testing.T) {
	bin := os.Getenv("HTTPGW_TEST_ENVOY")
	if bin == "" {
		t.Skip("HTTPGW_TEST_ENVOY is not set")
	}
	p := newProxyEnv(t)
	gw := netip.MustParseAddrPort("127.0.0.3:18452")
	if err := p.redirect.SetGateway(gw); err != nil {
		t.Fatal(err)
	}
	p.limit()
	cfg := filepath.Join(t.TempDir(), "envoy.yaml")
	if err := os.WriteFile(cfg, []byte(fmt.Sprintf(envoyPassthroughConfig, gw.Addr(), gw.Port())), 0o600); err != nil {
		t.Fatal(err)
	}
	cg, err := os.Open(p.proxyCtr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cg.Close() }()
	ctx, cancel := context.WithCancel(context.Background())
	envoy := exec.CommandContext(ctx, bin, "-c", cfg, "--base-id", fmt.Sprint(os.Getpid()%1000), "-l", "warning")
	envoy.SysProcAttr = &syscall.SysProcAttr{UseCgroupFD: true, CgroupFD: int(cg.Fd())}
	envoy.Stdout, envoy.Stderr = os.Stderr, os.Stderr
	if err := envoy.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cancel(); _ = envoy.Wait() })
	deadline := time.Now().Add(20 * time.Second)
	for {
		c, err := net.Dial("tcp4", gw.String())
		if err == nil {
			_ = c.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("Envoy is not listening on %s: %v", gw, err)
		}
		time.Sleep(100 * time.Millisecond)
	}

	bound, id := p.mkcgroup("bound/ctr")
	if err := p.redirect.SetBinding(id, Binding{ID: 9}); err != nil {
		t.Fatal(err)
	}
	for _, a := range []netip.Addr{publicHost, linkLocalHost, clusterIP, podHost, nodeHost} {
		if err := p.redirect.SetAIDst(9, a, 0); err != nil {
			t.Fatal(err)
		}
	}
	pub := netip.AddrPortFrom(publicHost, 443)
	if got := p.role(bound, "dial,-,"+pub.String()); got != "reached "+pub.String() {
		t.Errorf("through Envoy to %s: %q", pub, got)
	}
	// The ClientHello's server name never picks the destination: whatever it
	// names, the bytes go to the recorded one.
	watched := []netip.AddrPort{netip.AddrPortFrom(linkLocalHost, 443), netip.AddrPortFrom(clusterIP, 443), netip.AddrPortFrom(podHost, 443), netip.AddrPortFrom(nodeHost, 10250), netip.AddrPortFrom(loopbackHost, 443)}
	counts := func() []int {
		var out []int
		for _, a := range watched {
			out = append(out, p.hitCount(a))
		}
		return out
	}
	for _, sni := range []string{"metadata.google.internal", "kubernetes.default.svc.cluster.local", "ip-192-0-2-10.ec2.internal", "localhost"} {
		before, pubBefore := counts(), p.hitCount(pub)
		got := p.role(bound, "tls,"+sni+","+pub.String())
		if p.hitCount(pub) != pubBefore+1 {
			t.Errorf("ClientHello for %s: %q, and %s was not reached", sni, got, pub)
		}
		if after := counts(); !slices.Equal(before, after) {
			t.Errorf("ClientHello for %s reached another destination: %v -> %v", sni, before, after)
		}
	}
	for _, dst := range []netip.AddrPort{netip.AddrPortFrom(linkLocalHost, 443), netip.AddrPortFrom(clusterIP, 443), netip.AddrPortFrom(podHost, 443)} {
		before := p.hitCount(dst)
		if got := p.role(bound, "dial,-,"+dst.String()); strings.HasPrefix(got, "reached") {
			t.Errorf("through Envoy to %s: %q, want reset", dst, got)
		}
		if p.hitCount(dst) != before {
			t.Errorf("%s was reached through Envoy", dst)
		}
	}
	// No conns entry: Envoy has no destination and resets.
	if got := p.role(p.sibling, "dial,-,"+gw.String()); strings.HasPrefix(got, "reached") {
		t.Errorf("no entry: %q, want reset", got)
	}
	stats, err := p.redirect.ProxyStats()
	if err != nil {
		t.Fatal(err)
	}
	if stats.OrigDstAnswered == 0 || stats.OrigDstRefused == 0 {
		t.Errorf("stats %+v: Envoy did not ask SO_ORIGINAL_DST", stats)
	}
}

// envoyPassthroughConfig is the gateway's redirect listener reduced to its
// passthrough chain, with the bootstrap's orig_dst cluster.
const envoyPassthroughConfig = `
static_resources:
  listeners:
  - name: egress_tls
    address: {socket_address: {address: %s, port_value: %d}}
    listener_filters:
    - name: envoy.filters.listener.original_dst
      typed_config: {"@type": type.googleapis.com/envoy.extensions.filters.listener.original_dst.v3.OriginalDst}
    - name: envoy.filters.listener.tls_inspector
      typed_config: {"@type": type.googleapis.com/envoy.extensions.filters.listener.tls_inspector.v3.TlsInspector}
    filter_chains:
    - name: passthrough
      filters:
      - name: envoy.filters.network.tcp_proxy
        typed_config:
          "@type": type.googleapis.com/envoy.extensions.filters.network.tcp_proxy.v3.TcpProxy
          stat_prefix: passthrough
          cluster: orig_dst
  clusters:
  - name: orig_dst
    type: ORIGINAL_DST
    lb_policy: CLUSTER_PROVIDED
    connect_timeout: 2s
`
