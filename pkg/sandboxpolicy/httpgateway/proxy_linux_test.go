// Copyright 2026 The Kubescape Authors
// SPDX-License-Identifier: Apache-2.0

package httpgateway

// Kernel tests of the gateway pod programs: the redirect tests' needs plus `ip` for a dummy interface of test addresses.

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"maps"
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

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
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
	node6Host     = netip.MustParseAddr("2001:db8::10")
	public6Host   = netip.MustParseAddr("2001:db8::20")
	loopback6Host = netip.MustParseAddr("::1")
	vpcPod        = netip.MustParseAddr("10.0.5.5")
	vpcClusterIP  = netip.MustParseAddr("10.0.200.1")
	vpcEndpoint   = netip.MustParseAddr("10.0.9.9")
)

func init() {
	if role := os.Getenv(proxyRoleEnv); role != "" {
		runProxyRole(role)
		os.Exit(0)
	}
}

// runProxyRole runs one role:
//
//	passthrough[,6][,lazy][,<addr>...]  listen (default proxyListen, proxyOther); ask SO_ORIGINAL_DST and splice to it
//	                         (lazy: only after the client's first line)
//	dial,<src>,<dst>         connect (from src unless "-"), send a line, print the reply
//	dial6,<dst>              the same from an AF_INET6 socket (dst may be IPv4-mapped)
//	udp,<dst>                send one unconnected datagram, print "sent" or the error
//	udp6,<dst>               the same from an AF_INET6 socket
//	tls,<sni>,<dst>          start a TLS handshake naming sni, print how it ended
func runProxyRole(role string) {
	parts := strings.Split(role, ",")
	switch parts[0] {
	case "passthrough":
		addrs := []string{proxyListen.String(), proxyOther.String()}
		v6 := len(parts) > 1 && parts[1] == "6"
		if v6 {
			parts = parts[1:]
		}
		lazy := len(parts) > 1 && parts[1] == "lazy"
		if lazy {
			parts = parts[1:]
		}
		if len(parts) > 1 {
			addrs = parts[1:]
		}
		for _, addr := range addrs {
			l, err := net.Listen("tcp", addr)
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
					go passthrough(c.(*net.TCPConn), v6, lazy)
				}
			}()
		}
		fmt.Println("ready")
		select {}
	case "dial":
		fmt.Println(proxyDial(parts[1], parts[2]))
	case "dial6", "udp6":
		fmt.Println(socket6(parts[0] == "udp6", netip.MustParseAddrPort(parts[1])))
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
func passthrough(c *net.TCPConn, v6, lazy bool) {
	defer func() { _ = c.Close() }()
	in := bufio.NewReader(c)
	var first string
	if lazy {
		var err error
		if first, err = in.ReadString('\n'); err != nil {
			return
		}
	}
	dst, err := originalDst(c, v6)
	if err != nil {
		_, _ = fmt.Fprintf(c, "origdst: %v\n", err)
		return
	}
	up, err := net.DialTimeout("tcp", dst.String(), 3*time.Second)
	if err != nil {
		_, _ = fmt.Fprintf(c, "dial: %v\n", err)
		return
	}
	defer func() { _ = up.Close() }()
	if _, err := io.WriteString(up, first); err != nil {
		return
	}
	go func() { _, _ = io.Copy(up, in) }()
	_, _ = io.Copy(c, up)
}

func originalDst(c *net.TCPConn, v6 bool) (netip.AddrPort, error) {
	raw, err := c.SyscallConn()
	if err != nil {
		return netip.AddrPort{}, err
	}
	var sa unix.RawSockaddrInet4
	var sa6 unix.RawSockaddrInet6
	var sysErr error
	err = raw.Control(func(fd uintptr) {
		level, ptr, size := unix.SOL_IP, unsafe.Pointer(&sa), uint32(unsafe.Sizeof(sa))
		if v6 {
			level, ptr, size = unix.SOL_IPV6, unsafe.Pointer(&sa6), uint32(unsafe.Sizeof(sa6))
		}
		_, _, errno := unix.Syscall6(unix.SYS_GETSOCKOPT, fd, uintptr(level), 80, uintptr(ptr), uintptr(unsafe.Pointer(&size)), 0)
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
	if v6 {
		port := binary.BigEndian.Uint16((*[2]byte)(unsafe.Pointer(&sa6.Port))[:])
		return netip.AddrPortFrom(netip.AddrFrom16(sa6.Addr).Unmap(), port), nil
	}
	port := binary.BigEndian.Uint16((*[2]byte)(unsafe.Pointer(&sa.Port))[:])
	return netip.AddrPortFrom(netip.AddrFrom4(sa.Addr), port), nil
}

// socket6 connects (or sends one datagram) from an AF_INET6 socket, to reach the connect6 and sendmsg6 hooks.
func socket6(udp bool, dst netip.AddrPort) string {
	typ := unix.SOCK_STREAM
	if udp {
		typ = unix.SOCK_DGRAM
	}
	fd, err := unix.Socket(unix.AF_INET6, typ|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return "error: " + err.Error()
	}
	defer func() { _ = unix.Close(fd) }()
	sa := &unix.SockaddrInet6{Port: int(dst.Port()), Addr: dst.Addr().As16()}
	if udp {
		if err := unix.Sendto(fd, []byte("x"), 0, sa); err != nil {
			return "error: " + err.Error()
		}
		return "sent"
	}
	tv := unix.Timeval{Sec: 3}
	_ = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv)
	_ = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_SNDTIMEO, &tv)
	if err := unix.Connect(fd, sa); err != nil {
		return "error: connect: " + err.Error()
	}
	if _, err := unix.Write(fd, []byte("x\n")); err != nil {
		return "error: " + err.Error()
	}
	buf := make([]byte, 128)
	n, err := unix.Read(fd, buf)
	if err != nil {
		return "error: " + err.Error()
	}
	return strings.TrimSpace(string(buf[:n]))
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
	for _, a := range []netip.Addr{publicHost, linkLocalHost, clusterIP, dnsClusterIP, podHost, allowedPod, nodeHost, vpcPod, vpcClusterIP, vpcEndpoint} {
		ip("addr", "add", a.String()+"/32", "dev", dev)
	}
	for _, a := range []netip.Addr{node6Host, public6Host} {
		ip("-6", "addr", "add", a.String()+"/128", "dev", dev, "nodad")
	}
	p := &proxyEnv{env: e, hits: map[netip.AddrPort]*int{}}
	p.proxy, p.proxyID = e.mkcgroup("proxy")
	p.proxyCtr, _ = e.mkcgroup("proxy/ctr")
	p.sibling, _ = e.mkcgroup("sibling")
	for _, a := range []netip.AddrPort{
		netip.AddrPortFrom(publicHost, 443), netip.AddrPortFrom(linkLocalHost, 443), netip.AddrPortFrom(clusterIP, 443),
		netip.AddrPortFrom(dnsClusterIP, 53), netip.AddrPortFrom(dnsClusterIP, 54), netip.AddrPortFrom(podHost, 443),
		netip.AddrPortFrom(allowedPod, 8080), netip.AddrPortFrom(nodeHost, 10250), netip.AddrPortFrom(loopbackHost, 443),
		netip.AddrPortFrom(node6Host, 443), netip.AddrPortFrom(public6Host, 443), netip.AddrPortFrom(loopback6Host, 18460),
		netip.AddrPortFrom(vpcPod, 443), netip.AddrPortFrom(vpcClusterIP, 443), netip.AddrPortFrom(vpcEndpoint, 443), netip.AddrPortFrom(vpcEndpoint, 8443),
	} {
		p.serveCounted(a)
	}
	return p
}

// serveCounted answers "reached <addr>" and counts the connections.
func (p *proxyEnv) serveCounted(addr netip.AddrPort) {
	p.t.Helper()
	l, err := net.Listen("tcp", addr.String())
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

// operatorDeny stands in for sandboxPolicyGatewayProxyDeniedCIDRs: an
// operator who denies the gateway the test's cluster ranges and node addresses.
var operatorDeny = []string{"10.250.0.0/16", "10.251.0.0/16", nodeHost.String(), node6Host.String()}

// limit writes the default deny set with operatorDeny, and the test's allow set, and attaches to the proxy cgroup.
func (p *proxyEnv) limit() { p.limitWith(operatorDeny) }

// limitWith writes the default deny set plus extra, and the test's allow set, and attaches to the proxy cgroup.
func (p *proxyEnv) limitWith(extra []string) {
	p.t.Helper()
	deny, bad := ProxyDenySet(extra)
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
	spec := ProxySpec{Deny: deny, Allow: allow}
	if err := p.redirect.ReplaceProxyLimit(spec); err != nil {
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
func (p *proxyEnv) startPassthrough(addrs ...string) {
	p.t.Helper()
	cmd := p.roleCmd(p.proxyCtr, strings.Join(append([]string{"passthrough"}, addrs...), ","))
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
	if err := p.redirect.coll.Maps[MapConns].Put(EncodeConnKey(ConnKey{Addr: src.Addr(), Port: src.Port()}), value); err != nil {
		p.t.Fatal(err)
	}
}

// TestProxyOriginalDst: SO_ORIGINAL_DST is answered from the peer's conns
// entry, else EPERM. With the default limit, redirected in-cluster traffic is
// forwarded (the gateway reaches a ClusterIP, a pod and a node), and the
// metadata address stays unreached. The fixed source ports are below the
// range that Linux takes ports from (32768 and up), or another connection
// can hold one of them.
func TestProxyOriginalDst(t *testing.T) {
	p := newProxyEnv(t)
	if err := p.redirect.SetGateway(proxyListen, netip.Addr{}); err != nil {
		t.Fatal(err)
	}
	p.limitWith(nil)
	p.startPassthrough()
	answered := func() uint64 {
		t.Helper()
		stats, err := p.redirect.ProxyStats()
		if err != nil {
			t.Fatal(err)
		}
		return stats.OrigDstAnswered
	}

	{
		bound, id := p.mkcgroup("bound/ctr")
		if err := p.redirect.SetBinding(id, Binding{ID: 5}); err != nil {
			t.Fatal(err)
		}
		pub := netip.AddrPortFrom(publicHost, 443)
		if got := p.role(bound, "dial,-,"+pub.String()); got != "reached "+pub.String() {
			t.Errorf("bound pod to %s: %q", pub, got)
		}
		// Link-local is never redirected.
		if ll := netip.AddrPortFrom(linkLocalHost, 443); p.role(bound, "dial,-,"+ll.String()) != "reached "+ll.String() {
			t.Errorf("bound pod to %s: want reached directly", ll)
		}
		for _, dst := range []netip.AddrPort{
			netip.AddrPortFrom(clusterIP, 443), netip.AddrPortFrom(podHost, 443), netip.AddrPortFrom(nodeHost, 10250),
		} {
			before, hits := answered(), p.hitCount(dst)
			if got := p.role(bound, "dial,-,"+dst.String()); got != "reached "+dst.String() {
				t.Errorf("bound pod to %s through the gateway: %q, want reached", dst, got)
			}
			if answered() != before+1 || p.hitCount(dst) != hits+1 {
				t.Errorf("%s was not reached through the gateway", dst)
			}
		}
		// A recorded connection to the metadata address: the gateway's dial is refused.
		meta, src := netip.AddrPortFrom(metadataHost, 80), netip.MustParseAddrPort("127.0.0.1:20010")
		p.putConn(src, meta)
		if got := p.role(p.sibling, "dial,"+src.String()+","+proxyListen.String()); !strings.HasPrefix(got, "dial: ") || !strings.Contains(got, eperm) {
			t.Errorf("gateway to the metadata address: %q, want the gateway's dial refused", got)
		}
		if got := p.role(bound, "dial,-,"+proxyListen.String()); !strings.HasPrefix(got, "origdst: ") || !strings.Contains(got, eperm) {
			t.Errorf("bound pod straight to the gateway: %q, want SO_ORIGINAL_DST refused", got)
		}
	}

	// The key is the accepted socket's peer address and port.
	{
		pub := netip.AddrPortFrom(publicHost, 443)
		src := netip.MustParseAddrPort("127.0.0.1:20001")
		p.putConn(src, pub)
		if got := p.role(p.sibling, "dial,"+src.String()+","+proxyListen.String()); got != "reached "+pub.String() {
			t.Errorf("entry for %s: %q", src, got)
		}
		if got := p.role(p.sibling, "dial,127.0.0.1:20002,"+proxyListen.String()); !strings.HasPrefix(got, "origdst: ") || !strings.Contains(got, eperm) {
			t.Errorf("no entry: %q, want SO_ORIGINAL_DST refused", got)
		}
		other := netip.MustParseAddrPort("127.0.0.1:20003")
		p.putConn(other, pub)
		if got := p.role(p.sibling, "dial,"+other.String()+","+proxyOther.String()); !strings.HasPrefix(got, "origdst: ") || !strings.Contains(got, eperm) {
			t.Errorf("entry, but another listener port: %q, want SO_ORIGINAL_DST refused", got)
		}
		v6 := netip.MustParseAddrPort("127.0.0.1:20004")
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

// TestProxyOutboundLimit: the proxy cgroup reaches only allowed destinations; siblings and the test process are untouched.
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

// TestProxyDefaultLimit: with no configured ranges the gateway reaches pod,
// service and node addresses (it forwards redirected in-cluster traffic), and
// is refused the metadata, link-local and loopback addresses.
func TestProxyDefaultLimit(t *testing.T) {
	p := newProxyEnv(t)
	p.limitWith(nil)
	for _, c := range []struct {
		name, role string
		dst        netip.AddrPort
		refused    bool
	}{
		{"ClusterIP", "dial", netip.AddrPortFrom(clusterIP, 443), false},
		{"pod", "dial", netip.AddrPortFrom(podHost, 443), false},
		{"node", "dial", netip.AddrPortFrom(nodeHost, 10250), false},
		{"IPv6 node address", "dial6", netip.AddrPortFrom(node6Host, 443), false},
		{"public host", "dial", netip.AddrPortFrom(publicHost, 443), false},
		{"metadata", "dial", netip.AddrPortFrom(metadataHost, 80), true},
		{"link-local", "dial", netip.AddrPortFrom(linkLocalHost, 443), true},
		{"loopback", "dial", netip.AddrPortFrom(loopbackHost, 443), true},
	} {
		role := c.role + ",-," + c.dst.String()
		if c.role == "dial6" {
			role = "dial6," + c.dst.String()
		}
		got := p.role(p.proxy, role)
		if c.refused && !strings.Contains(got, eperm) {
			t.Errorf("%s from the proxy: %q, want refused", c.name, got)
		}
		if !c.refused && got != "reached "+c.dst.String() {
			t.Errorf("%s from the proxy: %q, want reached", c.name, got)
		}
	}
}

// TestProxyCgroupsLifecycle: root refused, unwanted cgroups released, links adopted on Load, Remove detaches.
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
	// The kernel releases an unpinned link after an RCU grace period; released means the dial reaches the listener.
	released := func(dir string) bool {
		t.Helper()
		last := ""
		for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
			if last = p.role(dir, "dial,-,"+meta.String()); last == "reached "+meta.String() {
				return true
			}
		}
		t.Logf("last dial from %s: %q", rel(dir), last)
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

// TestProxyPassthroughThroughEnvoy runs the gateway's passthrough chain in a real Envoy (HTTPGW_TEST_ENVOY).
func TestProxyPassthroughThroughEnvoy(t *testing.T) {
	bin := os.Getenv("HTTPGW_TEST_ENVOY")
	if bin == "" {
		t.Skip("HTTPGW_TEST_ENVOY is not set")
	}
	p := newProxyEnv(t)
	gw := netip.MustParseAddrPort("127.0.0.3:18452")
	if err := p.redirect.SetGateway(gw, netip.Addr{}); err != nil {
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
	for _, dst := range []netip.AddrPort{netip.AddrPortFrom(clusterIP, 443), netip.AddrPortFrom(podHost, 443)} {
		before := p.hitCount(dst)
		if got := p.role(bound, "dial,-,"+dst.String()); strings.HasPrefix(got, "reached") {
			t.Errorf("through Envoy to %s: %q, want reset", dst, got)
		}
		if p.hitCount(dst) != before {
			t.Errorf("%s was reached through Envoy", dst)
		}
	}
	// No conns entry: Envoy's SO_ORIGINAL_DST query is refused, and it resets.
	before, err := p.redirect.ProxyStats()
	if err != nil {
		t.Fatal(err)
	}
	if got := p.role(p.sibling, "dial,-,"+gw.String()); !strings.HasPrefix(got, "error: ") || (!strings.Contains(got, "reset") && !strings.Contains(got, "EOF")) {
		t.Errorf("no entry: %q, want reset or EOF", got)
	}
	if after, err := p.redirect.ProxyStats(); err != nil || after.OrigDstRefused <= before.OrigDstRefused {
		t.Errorf("no entry: refused %d before, %+v %v after: the query was not refused", before.OrigDstRefused, after, err)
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

// TestProxyOutboundLimitIPv6: the connect6 and sendmsg6 programs refuse IPv4-mapped and real IPv6 denied destinations.
func TestProxyOutboundLimitIPv6(t *testing.T) {
	p := newProxyEnv(t)
	p.limit()
	mapped := func(a netip.Addr, port uint16) netip.AddrPort {
		return netip.AddrPortFrom(netip.AddrFrom16(v4Mapped(a)), port)
	}
	cases := []struct {
		name, role string
		dst        netip.AddrPort
		refused    bool
		want       string // what the sibling, and an allowed proxy, get
	}{
		{"mapped link-local", "dial6", mapped(linkLocalHost, 443), true, "reached 169.254.0.77:443"},
		{"mapped ClusterIP", "dial6", mapped(clusterIP, 443), true, "reached 10.250.0.1:443"},
		{"IPv6 loopback", "dial6", netip.AddrPortFrom(loopback6Host, 18460), true, "reached [::1]:18460"},
		{"IPv6 node address", "dial6", netip.AddrPortFrom(node6Host, 443), true, "reached [2001:db8::10]:443"},
		{"mapped public host", "dial6", mapped(publicHost, 443), false, "reached 198.51.100.10:443"},
		{"IPv6 public host", "dial6", netip.AddrPortFrom(public6Host, 443), false, "reached [2001:db8::20]:443"},
		{"UDP, mapped metadata", "udp6", mapped(metadataHost, 53), true, "sent"},
		{"UDP, IPv6 loopback", "udp6", netip.AddrPortFrom(loopback6Host, 53), true, "sent"},
		{"UDP, IPv6 public host", "udp6", netip.AddrPortFrom(public6Host, 53), false, "sent"},
	}
	for _, c := range cases {
		role := c.role + "," + c.dst.String()
		got := p.role(p.proxyCtr, role)
		if c.refused && (!strings.HasPrefix(got, "error: ") || !strings.Contains(got, eperm)) {
			t.Errorf("%s from the proxy: %q, want refused", c.name, got)
		}
		if !c.refused && got != c.want {
			t.Errorf("%s from the proxy: %q, want %q", c.name, got, c.want)
		}
		if got := p.role(p.sibling, role); got != c.want {
			t.Errorf("%s from a sibling cgroup: %q, want %q", c.name, got, c.want)
		}
	}
}

// TestProxyOrigDstDualStack: a dual-stack listener on the gateway port is
// answered at SOL_IP for an IPv4 peer, and at SOL_IPV6 for a real IPv6 peer
// with a real IPv6 destination; an IPv6 destination has no SOL_IP answer.
func TestProxyOrigDstDualStack(t *testing.T) {
	p := newProxyEnv(t)
	gw := netip.MustParseAddrPort("127.0.0.3:18453")
	if err := p.redirect.SetGateway(gw, node6Host); err != nil {
		t.Fatal(err)
	}
	p.limit()
	p.startPassthrough("[::]:18453")
	src := netip.MustParseAddrPort("127.0.0.1:20005")
	p.putConn(src, netip.AddrPortFrom(publicHost, 443))
	if got := p.role(p.sibling, "dial,"+src.String()+","+gw.String()); got != "reached "+netip.AddrPortFrom(publicHost, 443).String() {
		t.Errorf("IPv4 peer on an AF_INET6 listener: %q", got)
	}
	src6 := netip.MustParseAddrPort("[2001:db8::10]:20006")
	p.putConn(src6, netip.AddrPortFrom(public6Host, 443))
	gw6 := netip.AddrPortFrom(node6Host, gw.Port())
	if got := p.role(p.sibling, "dial,"+src6.String()+","+gw6.String()); !strings.HasPrefix(got, "origdst: ") || !strings.Contains(got, eperm) {
		t.Errorf("IPv6 destination asked at SOL_IP: %q, want refused", got)
	}
	p.startPassthrough("6,[::]:18454")
	if err := p.redirect.SetGateway(netip.AddrPortFrom(gw.Addr(), 18454), node6Host); err != nil {
		t.Fatal(err)
	}
	src6b := netip.MustParseAddrPort("[2001:db8::10]:20007")
	p.putConn(src6b, netip.AddrPortFrom(public6Host, 443))
	if got := p.role(p.sibling, "dial,"+src6b.String()+",[2001:db8::10]:18454"); got != "reached "+netip.AddrPortFrom(public6Host, 443).String() {
		t.Errorf("IPv6 peer asked at SOL_IPV6: %q", got)
	}
}

// TestProxyStalePinDropped: a pin naming a program this object lacks is removed, and Load still succeeds.
func TestProxyStalePinDropped(t *testing.T) {
	p := newProxyEnv(t)
	p.limit()
	pins, _ := filepath.Glob(filepath.Join(p.pinDir, proxyPinPrefix+"*_proxy_connect4"))
	if len(pins) != 1 {
		t.Fatalf("pins %v", pins)
	}
	stale := strings.TrimSuffix(pins[0], "proxy_connect4") + "proxy_renamed"
	if err := os.Rename(pins[0], stale); err != nil {
		t.Fatal(err)
	}
	p.redirect.Close()
	p.redirect = nil
	p.load()
	if _, err := os.Stat(stale); !os.IsNotExist(err) {
		t.Errorf("stale pin still there: %v", err)
	}
	if err := p.redirect.ReplaceProxyCgroups([]string{rel(p.proxy)}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(p.role(p.proxy, "dial,-,"+netip.AddrPortFrom(linkLocalHost, 443).String()), eperm) {
		t.Error("limit not in place after the stale pin was dropped")
	}
}

// TestProxyProbeKickRateLimited: an unlimited gateway pod asks for a refresh at most once per refresh interval.
func TestProxyProbeKickRateLimited(t *testing.T) {
	p := newProxyEnv(t)
	now := time.Unix(1000, 0)
	m := &Manager{redirect: p.redirect, kick: make(chan struct{}, 1), opts: ManagerOptions{RefreshInterval: 5 * time.Second, Now: func() time.Time { return now },
		Proxy: func(context.Context) (ProxySpec, error) { return ProxySpec{Cgroups: []string{rel(p.proxy)}}, nil }}}
	probe := limitedProber{Prober: proberFunc(func(context.Context) Health { return Health{Envoy: true, Processor: true} }), m: m}
	kicks := 0
	for range 4 {
		_ = probe.Probe(context.Background())
		select {
		case <-m.kick:
			kicks++
		default:
		}
		now = now.Add(time.Second)
	}
	if kicks != 1 {
		t.Errorf("%d kicks in 4 s, want 1", kicks)
	}
	now = now.Add(5 * time.Second)
	_ = probe.Probe(context.Background())
	if len(m.kick) != 1 {
		t.Error("no kick after the refresh interval")
	}
}

// TestProxyReadiness: the probe reports the gateway unlimited until a refresh
// has attached the limit to every gateway pod cgroup, and again as soon as a
// link goes; it never asks Proxy itself.
func TestProxyReadiness(t *testing.T) {
	p := newProxyEnv(t)
	deny, _ := ProxyDenySet(nil)
	cgroups := []string{rel(p.proxy)}
	var notReady []string
	calls := 0
	m := &Manager{redirect: p.redirect, kick: make(chan struct{}, 1), opts: ManagerOptions{Proxy: func(context.Context) (ProxySpec, error) {
		calls++
		return ProxySpec{Cgroups: cgroups, Deny: deny, NotReady: notReady}, nil
	}}}
	probe := limitedProber{Prober: proberFunc(func(context.Context) Health { return Health{Envoy: true, Processor: true} }), m: m}
	if h := probe.Probe(context.Background()); !h.ProxyUnlimited {
		t.Error("healthy before any refresh")
	}
	select {
	case <-m.kick:
	default:
		t.Error("an unlimited gateway pod did not ask for a refresh")
	}
	if err := m.refreshProxy(context.Background()); err != nil {
		t.Fatal(err)
	}
	if h := probe.Probe(context.Background()); h.ProxyUnlimited {
		t.Error("unlimited after the limit was attached")
	}
	// A link that goes is seen by the next probe, with no refresh.
	if err := p.redirect.ReplaceProxyCgroups(nil); err != nil {
		t.Fatal(err)
	}
	if h := probe.Probe(context.Background()); !h.ProxyUnlimited {
		t.Error("healthy after the limit was detached")
	}
	// A second gateway pod (a rolling update) whose cgroup cannot be attached yet.
	cgroups = append(cgroups, rel(p.cgroup)+"/proxy-next-missing")
	if err := m.refreshProxy(context.Background()); err == nil {
		t.Error("a missing gateway pod cgroup was attached")
	}
	if h := probe.Probe(context.Background()); !h.ProxyUnlimited {
		t.Error("healthy while the new gateway pod has no limit")
	}
	cgroups = nil
	_ = m.refreshProxy(context.Background())
	if h := probe.Probe(context.Background()); !h.ProxyUnlimited {
		t.Error("healthy with no gateway pod limited at all")
	}
	cgroups, notReady = []string{rel(p.proxy)}, []string{"gateway pod ns/gw could hold capabilities that bypass its limit"}
	_ = m.refreshProxy(context.Background())
	if h := probe.Probe(context.Background()); !h.ProxyUnlimited {
		t.Error("healthy while the spec is not ready")
	}
	refreshes := calls
	for range 5 {
		_ = probe.Probe(context.Background())
	}
	if calls != refreshes {
		t.Errorf("the probe asked Proxy %d times", calls-refreshes)
	}
}

// TestProxyStartingPodCgroupNotYetMade: a new gateway pod listed before the kubelet made its cgroup (a blue/green
// handoff, with the old pod serving) does not count the gateway as down; the first probe after the cgroup appears
// limits it, and the handoff waits until then. A missing cgroup of a pod with a started container still fails.
func TestProxyStartingPodCgroupNotYetMade(t *testing.T) {
	p := newProxyEnv(t)
	deny, _ := ProxyDenySet(operatorDeny)
	next := rel(p.cgroup) + "/proxy-next"
	starting := []string{next}
	m := &Manager{redirect: p.redirect, kick: make(chan struct{}, 1), opts: ManagerOptions{Proxy: func(context.Context) (ProxySpec, error) {
		return ProxySpec{Cgroups: []string{rel(p.proxy), next}, Pods: map[string]string{"old-uid": rel(p.proxy), "next-uid": next},
			Starting: starting, Deny: deny}, nil
	}}}
	probe := limitedProber{Prober: proberFunc(func(context.Context) Health { return Health{Envoy: true, Processor: true} }), m: m}
	ctx := context.Background()
	if err := m.refreshProxy(ctx); err != nil {
		t.Fatalf("a starting pod with no cgroup yet failed the refresh: %v", err)
	}
	if h := probe.Probe(ctx); h.ProxyUnlimited {
		t.Fatal("a starting pod with no cgroup yet counts the gateway as down")
	}
	if m.proxyLimitsPod(ctx, "next-uid") {
		t.Error("a pod with no cgroup counts as limited for the handoff")
	}
	dir, id := p.mkcgroup("proxy-next")
	if h := probe.Probe(ctx); h.ProxyUnlimited {
		t.Error("the probe did not limit the cgroup that appeared")
	}
	if !slices.Contains(p.redirect.ProxyCgroups(), id) || !m.proxyLimitsPod(ctx, "next-uid") {
		t.Error("the appeared cgroup is not limited")
	}
	if !strings.Contains(p.role(dir, "dial,-,"+netip.AddrPortFrom(linkLocalHost, 443).String()), eperm) {
		t.Error("a process in the appeared cgroup reaches a denied range")
	}
	// The only gateway pod starting (the active pair down): once its cgroup appears it counts as limited for the
	// handoff too, with no refresh in between.
	only := rel(p.cgroup) + "/proxy-only"
	solo := &Manager{redirect: p.redirect, kick: make(chan struct{}, 1), opts: ManagerOptions{Proxy: func(context.Context) (ProxySpec, error) {
		return ProxySpec{Cgroups: []string{only}, Pods: map[string]string{"only-uid": only}, Starting: []string{only}, Deny: deny}, nil
	}}}
	if err := solo.refreshProxy(ctx); err != nil {
		t.Fatal(err)
	}
	if solo.proxyLimitsPod(ctx, "only-uid") {
		t.Error("the only pod counts as limited before its cgroup exists")
	}
	p.mkcgroup("proxy-only")
	if !solo.proxyLimitsPod(ctx, "only-uid") {
		t.Error("the only pod is not limited for the handoff after its cgroup appeared")
	}
	// The cgroup goes again, so the negative control below finds it missing.
	if err := p.redirect.ReplaceProxyCgroups([]string{rel(p.proxy)}); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(dir); err != nil {
		t.Fatal(err)
	}
	// Negative control: the same missing cgroup for a pod that has started is an error, and the gateway is down.
	starting = nil
	if err := m.refreshProxy(ctx); err == nil {
		t.Error("a started pod's missing cgroup was accepted")
	}
	if h := probe.Probe(ctx); !h.ProxyUnlimited {
		t.Error("healthy while a started gateway pod's cgroup is missing")
	}
}

// TestProxyStaleProbeDoesNotAttachDroppedPod: a probe that loaded a snapshot with a starting pod, then resumes after
// a refresh dropped that pod (it no longer matches the selector), does not attach the gateway programs to its cgroup.
func TestProxyStaleProbeDoesNotAttachDroppedPod(t *testing.T) {
	p := newProxyEnv(t)
	deny, _ := ProxyDenySet(nil)
	dropped := rel(p.cgroup) + "/proxy-dropped"
	listed := true
	m := &Manager{redirect: p.redirect, kick: make(chan struct{}, 1), opts: ManagerOptions{Proxy: func(context.Context) (ProxySpec, error) {
		spec := ProxySpec{Cgroups: []string{rel(p.proxy)}, Pods: map[string]string{"old-uid": rel(p.proxy)}, Deny: deny}
		if listed {
			spec.Cgroups = append(spec.Cgroups, dropped)
			spec.Pods["dropped-uid"] = dropped
			spec.Starting = []string{dropped}
		}
		return spec, nil
	}}}
	ctx := context.Background()
	if err := m.refreshProxy(ctx); err != nil {
		t.Fatal(err)
	}
	stale := m.proxyState.Load() // the probe loads this snapshot, then pauses
	_, id := p.mkcgroup("proxy-dropped")
	listed = false
	if err := m.refreshProxy(ctx); err != nil {
		t.Fatal(err)
	}
	if !m.proxyAttached(stale) {
		t.Error("the stale snapshot's own gateway pod is not limited")
	}
	if slices.Contains(p.redirect.ProxyCgroups(), id) {
		t.Error("a stale probe attached the gateway programs to a pod the last refresh dropped")
	}
	if !m.proxyReady(ctx) {
		t.Error("the current snapshot is not ready")
	}
}

// TestProxyStaleProbeKeepsLimitedPod: a probe with an older snapshot whose only gateway pod was starting still
// counts that pod as limited after a later refresh kept its links: the stale snapshot is not reported unlimited.
func TestProxyStaleProbeKeepsLimitedPod(t *testing.T) {
	p := newProxyEnv(t)
	deny, _ := ProxyDenySet(nil)
	only := rel(p.cgroup) + "/proxy-only"
	m := &Manager{redirect: p.redirect, kick: make(chan struct{}, 1), opts: ManagerOptions{Proxy: func(context.Context) (ProxySpec, error) {
		return ProxySpec{Cgroups: []string{only}, Pods: map[string]string{"only-uid": only}, Starting: []string{only}, Deny: deny}, nil
	}}}
	ctx := context.Background()
	if err := m.refreshProxy(ctx); err != nil {
		t.Fatal(err)
	}
	stale := m.proxyState.Load() // empty cgroups, the pod waiting
	_, id := p.mkcgroup("proxy-only")
	if !m.proxyReady(ctx) {
		t.Fatal("the probe did not limit the cgroup that appeared")
	}
	// A later refresh keeps the pod's links and starts a new generation.
	if err := m.refreshProxy(ctx); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(p.redirect.ProxyCgroups(), id) {
		t.Fatal("the refresh released the pod's links: the case is not reached")
	}
	if !m.proxyAttached(stale) {
		t.Error("a stale probe reports a limited gateway pod as unlimited")
	}
}

// TestProxyLimitsTheStandbyPod: a gateway pod counts as limited for the handoff only once a refresh has seen it and
// its limit is attached; a snapshot from before it started does not count.
func TestProxyLimitsTheStandbyPod(t *testing.T) {
	p := newProxyEnv(t)
	deny, _ := ProxyDenySet(nil)
	standby, _ := p.mkcgroup("proxy-standby")
	pods := map[string]string{"active-uid": rel(p.proxy)}
	m := &Manager{redirect: p.redirect, kick: make(chan struct{}, 1), opts: ManagerOptions{Proxy: func(context.Context) (ProxySpec, error) {
		return ProxySpec{Cgroups: slices.Sorted(maps.Values(pods)), Pods: maps.Clone(pods), Deny: deny}, nil
	}}}
	ctx := context.Background()
	if err := m.refreshProxy(ctx); err != nil {
		t.Fatal(err)
	}
	if !m.proxyReady(ctx) || !m.proxyLimitsPod(ctx, "active-uid") {
		t.Fatal("the refreshed pod is not limited")
	}
	// The standby started after the last refresh: every pod that refresh saw is limited, but not this one.
	pods["standby-uid"] = rel(standby)
	if !m.proxyReady(ctx) {
		t.Fatal("the stale snapshot is not ready: the case is not reached")
	}
	if m.proxyLimitsPod(ctx, "standby-uid") {
		t.Error("a pod the last refresh did not see counts as limited")
	}
	select {
	case <-m.kick:
	default:
		t.Error("an unseen standby did not ask for a refresh")
	}
	if m.proxyLimitsPod(ctx, "") {
		t.Error("a standby without a pod UID counts as limited")
	}
	if err := m.refreshProxy(ctx); err != nil {
		t.Fatal(err)
	}
	if !m.proxyLimitsPod(ctx, "standby-uid") {
		t.Error("the standby is not limited after a refresh attached it")
	}
	// A later refresh that still lists only the pods before (the informer has not seen the standby) does not count it.
	delete(pods, "standby-uid")
	if err := m.refreshProxy(ctx); err != nil {
		t.Fatal(err)
	}
	if m.proxyLimitsPod(ctx, "standby-uid") {
		t.Error("the standby counts after a refresh that does not list it")
	}
	pods["standby-uid"] = rel(standby)
	if err := m.refreshProxy(ctx); err != nil {
		t.Fatal(err)
	}
	// Its link goes: seen without a refresh.
	if err := p.redirect.ReplaceProxyCgroups([]string{rel(p.proxy)}); err != nil {
		t.Fatal(err)
	}
	if m.proxyLimitsPod(ctx, "standby-uid") {
		t.Error("the standby counts as limited after its limit was detached")
	}
}

// TestProxyConfiguredDeny: a configured range (an EKS VPC) is denied, and an allowed private endpoint in it is reached.
func TestProxyConfiguredDeny(t *testing.T) {
	p := newProxyEnv(t)
	deny, bad := ProxyDenySet([]string{"10.0.0.0/16"})
	if len(bad) > 0 {
		t.Fatal(bad)
	}
	endpoint, err := ParseProxyAllow(netip.AddrPortFrom(vpcEndpoint, 443).String())
	if err != nil {
		t.Fatal(err)
	}
	if err := p.redirect.ReplaceProxyLimit(ProxySpec{Deny: deny, Allow: []ProxyAllow{endpoint}}); err != nil {
		t.Fatal(err)
	}
	if err := p.redirect.ReplaceProxyCgroups([]string{rel(p.proxy)}); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name    string
		dst     netip.AddrPort
		refused bool
	}{
		{"pod in the VPC", netip.AddrPortFrom(vpcPod, 443), true},
		{"ClusterIP in the VPC", netip.AddrPortFrom(vpcClusterIP, 443), true},
		{"allowed private endpoint", netip.AddrPortFrom(vpcEndpoint, 443), false},
		{"private endpoint, another port", netip.AddrPortFrom(vpcEndpoint, 8443), true},
		{"public host", netip.AddrPortFrom(publicHost, 443), false},
	} {
		got := p.role(p.proxy, "dial,-,"+c.dst.String())
		if c.refused && !strings.Contains(got, eperm) {
			t.Errorf("%s from the proxy: %q, want refused", c.name, got)
		}
		if !c.refused && got != "reached "+c.dst.String() {
			t.Errorf("%s from the proxy: %q, want reached", c.name, got)
		}
		if got := p.role(p.sibling, "dial,-,"+c.dst.String()); got != "reached "+c.dst.String() {
			t.Errorf("%s from a sibling: %q, want reached", c.name, got)
		}
	}
}

// TestProxyFailedLimitWrite: a failed deny write keeps the old deny entries and makes the gateway not ready; allow still shrinks.
func TestProxyFailedLimitWrite(t *testing.T) {
	p := newProxyEnv(t)
	p.limit()
	node, dns := netip.AddrPortFrom(nodeHost, 10250), netip.AddrPortFrom(dnsClusterIP, 53)
	refused := func(dst netip.AddrPort) bool { return strings.Contains(p.role(p.proxy, "dial,-,"+dst.String()), eperm) }
	if !refused(node) || refused(dns) {
		t.Fatal("limit not in place")
	}
	// More entries than either map holds: some writes fail even after the
	// stale entries made room.
	var many []netip.Prefix
	var manyAllow []ProxyAllow
	for i := range 65536 + 100 {
		a := netip.AddrFrom4([4]byte{203, byte(i >> 16), byte(i >> 8), byte(i)})
		many = append(many, netip.PrefixFrom(a, 32))
		if i < 300 {
			manyAllow = append(manyAllow, ProxyAllow{Prefix: netip.PrefixFrom(a, 32), Port: 443})
		}
	}
	fixed, _ := ProxyDenySet(nil)
	spec := ProxySpec{Cgroups: []string{rel(p.proxy)}, Deny: append(slices.Clone(fixed), many...), Allow: manyAllow}
	m := &Manager{redirect: p.redirect, opts: ManagerOptions{Proxy: func(context.Context) (ProxySpec, error) { return spec, nil }}}
	if err := m.refreshProxy(context.Background()); err == nil {
		t.Fatal("overfilled maps gave no error")
	}
	if !refused(netip.AddrPortFrom(linkLocalHost, 443)) {
		t.Error("a fixed range was lost after a failed write")
	}
	// A spec that cannot fit reclaims nothing: the old configured entries stay.
	if !refused(node) {
		t.Error("a stale configured entry was dropped by a write that could never fit")
	}
	if !refused(dns) {
		t.Error("a failed allow write kept the stale allow entry")
	}
	if m.proxyReady(context.Background()) {
		t.Error("ready after a failed limit write")
	}
	// The deny map is full of entries the next spec no longer wants. A spec
	// that fits, with a key not installed yet, still gets written: the stale
	// entries make room first.
	fresh := netip.MustParsePrefix("192.0.2.77/32") // never installed before
	spec = ProxySpec{Cgroups: []string{rel(p.proxy)}, Deny: append(slices.Clone(fixed), fresh)}
	if err := m.refreshProxy(context.Background()); err != nil {
		t.Fatal(err)
	}
	var one uint8
	if err := p.redirect.coll.Maps["proxy_deny"].Lookup(encodePrefixKey(fresh), &one); err != nil {
		t.Errorf("the new entry was not written into the full map: %v", err)
	}
	if refused(node) {
		t.Error("a stale configured entry is still denied")
	}
	if !m.proxyReady(context.Background()) {
		t.Error("still not ready after a good limit write")
	}
	n := 0
	var k [ProxyDenyKeySize]byte
	var v uint8
	for it := p.redirect.coll.Maps["proxy_deny"].Iterate(); it.Next(&k, &v); {
		n++
	}
	if n != len(spec.Deny) {
		t.Errorf("%d deny entries, want the %d of the spec", n, len(spec.Deny))
	}
}

// TestProxyLimitFailedUntilWritten: a fresh Load counts the limit as failed
// until this process has written it, also when the maps are adopted.
func TestProxyLimitFailedUntilWritten(t *testing.T) {
	p := newProxyEnv(t)
	if !p.redirect.LimitFailed() {
		t.Error("limit counted as written before any write")
	}
	p.limit()
	if p.redirect.LimitFailed() {
		t.Fatal("limit counted as failed after a good write")
	}
	p.redirect.Close()
	p.redirect = nil
	p.load()
	if !p.redirect.LimitFailed() {
		t.Error("an adopted, possibly partial, limit counted as written")
	}
}

// TestProxyPartialSetNeverUnlimited: a partial set of links is replaced by a
// full one attached first; when that attach fails, the partial set stays.
func TestProxyPartialSetNeverUnlimited(t *testing.T) {
	p := newProxyEnv(t)
	p.limit()
	meta := netip.AddrPortFrom(linkLocalHost, 443)
	refused := func() bool { return strings.Contains(p.role(p.proxy, "dial,-,"+meta.String()), eperm) }
	// Make the set partial: keep getsockopt, connect4 and connect6.
	p.redirect.proxyMu.Lock()
	links := p.redirect.proxyLinks[p.proxyID]
	for _, l := range links[3:] {
		_ = l.Unpin()
		_ = l.Close()
	}
	p.redirect.proxyLinks[p.proxyID] = links[:3]
	p.redirect.proxyMu.Unlock()
	if !refused() {
		t.Fatal("connect4 not limited with the partial set")
	}
	// The next attach fails on the last program: the partial set must stay.
	last := proxyAttachments[len(proxyAttachments)-1].program
	prog := p.redirect.coll.Programs[last]
	delete(p.redirect.coll.Programs, last)
	if err := p.redirect.ReplaceProxyCgroups([]string{rel(p.proxy)}); err == nil {
		t.Error("an attach with a missing program succeeded")
	}
	if !refused() {
		t.Error("the pod went unlimited after a failed re-attach")
	}
	if got := len(p.redirect.proxyLinks[p.proxyID]); got != 3 {
		t.Errorf("%d links after the failed re-attach, want the 3 of the partial set", got)
	}
	p.redirect.coll.Programs[last] = prog
	if err := p.redirect.ReplaceProxyCgroups([]string{rel(p.proxy)}); err != nil {
		t.Fatal(err)
	}
	if !refused() || !p.redirect.ProxyAttached([]string{rel(p.proxy)}) {
		t.Error("the full set is not in place")
	}
	if pins, _ := filepath.Glob(filepath.Join(p.pinDir, proxyPinPrefix+"*")); len(pins) != len(proxyAttachments) {
		t.Errorf("pins %v, want one per program", pins)
	}
}

// TestProxyTerminatingGoneSkipped: a terminating gateway pod whose cgroup is
// gone does not hold back the release of another pod's stale links.
func TestProxyTerminatingGoneSkipped(t *testing.T) {
	p := newProxyEnv(t)
	p.limit()
	old, _ := p.mkcgroup("proxy-old")
	if err := p.redirect.ReplaceProxyCgroups([]string{rel(p.proxy), rel(old)}); err != nil {
		t.Fatal(err)
	}
	gone := rel(p.cgroup) + "/proxy-gone"
	if err := p.redirect.ReplaceProxyCgroupsTerminating([]string{rel(p.proxy)}, []string{gone}); err != nil {
		t.Fatalf("a gone terminating cgroup blocked the refresh: %v", err)
	}
	if got := p.redirect.ProxyCgroups(); len(got) != 1 || got[0] != p.proxyID {
		t.Errorf("cgroups %v, want only the running pod's", got)
	}
	// A terminating pod whose cgroup still exists keeps its limit.
	if err := p.redirect.ReplaceProxyCgroupsTerminating([]string{rel(p.proxy)}, []string{rel(old)}); err != nil {
		t.Fatal(err)
	}
	if got := p.redirect.ProxyCgroups(); len(got) != 2 {
		t.Errorf("cgroups %v, want the terminating pod still limited", got)
	}
	// A running pod whose cgroup is gone is an error, and releases nothing.
	if err := p.redirect.ReplaceProxyCgroups([]string{rel(p.proxy), gone}); err == nil {
		t.Error("a gone running cgroup was accepted")
	}
	if got := p.redirect.ProxyCgroups(); len(got) != 2 {
		t.Errorf("cgroups %v released after a failed refresh", got)
	}
}

// TestProxyOrigDstOnlyOnTheGatewayAddress: a connection accepted on the
// gateway port but on another local address gets no answer, even with an entry.
func TestProxyOrigDstOnlyOnTheGatewayAddress(t *testing.T) {
	p := newProxyEnv(t)
	gw := netip.MustParseAddrPort("127.0.0.3:18455")
	if err := p.redirect.SetGateway(gw, netip.Addr{}); err != nil {
		t.Fatal(err)
	}
	p.limit()
	p.startPassthrough("0.0.0.0:18455")
	pub := netip.AddrPortFrom(publicHost, 443)
	src := netip.MustParseAddrPort("127.0.0.1:20011")
	p.putConn(src, pub)
	if got := p.role(p.sibling, "dial,"+src.String()+","+gw.String()); got != "reached "+pub.String() {
		t.Errorf("on the gateway address: %q", got)
	}
	other := netip.MustParseAddrPort("127.0.0.1:20012")
	p.putConn(other, pub)
	if got := p.role(p.sibling, "dial,"+other.String()+",127.0.0.1:18455"); !strings.HasPrefix(got, "origdst: ") || !strings.Contains(got, eperm) {
		t.Errorf("on another local address: %q, want SO_ORIGINAL_DST refused", got)
	}
}

// TestProxyOrigDstDrainingListener: a connection the old listener accepted before the redirect moved, whose
// SO_ORIGINAL_DST query comes after the move, is still answered while that listener drains.
func TestProxyOrigDstDrainingListener(t *testing.T) {
	p := newProxyEnv(t)
	if err := p.redirect.SetGateway(proxyListen, netip.Addr{}); err != nil {
		t.Fatal(err)
	}
	p.limit()
	p.startPassthrough("lazy", proxyListen.String(), proxyOther.String())
	pub := netip.AddrPortFrom(publicHost, 443)
	// accept dials listener, then runs move, then sends the line that makes the gateway ask.
	accept := func(listener netip.AddrPort, move func() error) string {
		t.Helper()
		d := net.Dialer{Timeout: 3 * time.Second, LocalAddr: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)}}
		c, err := d.Dial("tcp", listener.String())
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = c.Close() }()
		p.putConn(c.LocalAddr().(*net.TCPAddr).AddrPort(), pub)
		if err := move(); err != nil {
			t.Fatal(err)
		}
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := fmt.Fprintln(c, "x"); err != nil {
			t.Fatal(err)
		}
		line, _ := bufio.NewReader(c).ReadString('\n')
		return strings.TrimSpace(line)
	}
	moveDraining := func() error { return p.redirect.SetGatewayDraining(proxyOther, netip.Addr{}, 0, proxyListen.Port()) }
	if got := accept(proxyListen, moveDraining); got != "reached "+pub.String() {
		t.Errorf("accepted on the old listener, asked after the move: %q, want reached", got)
	}
	if got := accept(proxyOther, func() error { return nil }); got != "reached "+pub.String() {
		t.Errorf("on the new listener: %q, want reached", got)
	}
	// SetGateway keeps the draining port.
	keep := func() error { return p.redirect.SetGateway(proxyOther, netip.Addr{}) }
	if got := accept(proxyListen, keep); got != "reached "+pub.String() {
		t.Errorf("after SetGateway: %q, want the draining port kept", got)
	}
	// Without a draining port, the old listener is refused, as before the move existed.
	moveOnly := func() error { return p.redirect.SetGatewayDraining(proxyOther, netip.Addr{}, 0, 0) }
	if got := accept(proxyListen, moveOnly); !strings.HasPrefix(got, "origdst: ") || !strings.Contains(got, eperm) {
		t.Errorf("no draining port: %q, want SO_ORIGINAL_DST refused", got)
	}
	// A destination that is the draining listener itself would loop: refused.
	p.putConn(netip.MustParseAddrPort("127.0.0.1:20025"), proxyListen)
	if err := p.redirect.SetGatewayDraining(proxyOther, netip.Addr{}, 0, proxyListen.Port()); err != nil {
		t.Fatal(err)
	}
	if got := p.role(p.sibling, "dial,127.0.0.1:20025,"+proxyOther.String()); !strings.HasPrefix(got, "origdst: ") || !strings.Contains(got, eperm) {
		t.Errorf("destination is the draining listener: %q, want SO_ORIGINAL_DST refused", got)
	}
}

// TestProxyPinRetried: a link whose pin failed is attached through this
// process's handle, and the next refresh pins it, so the limit outlives the process.
func TestProxyPinRetried(t *testing.T) {
	p := newProxyEnv(t)
	pin := proxyLinkPin(p.pinDir, p.proxyID, "proxy_connect4")
	blocker, err := ebpf.NewMap(&ebpf.MapSpec{Type: ebpf.Array, KeySize: 4, ValueSize: 1, MaxEntries: 1})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = blocker.Close() }()
	if err := blocker.Pin(pin); err != nil {
		t.Fatal(err)
	}
	if err := p.redirect.ReplaceProxyCgroups([]string{rel(p.proxy)}); err == nil {
		t.Fatal("a pin over an existing file did not fail")
	}
	if err := blocker.Unpin(); err != nil {
		t.Fatal(err)
	}
	if err := p.redirect.ReplaceProxyCgroups([]string{rel(p.proxy)}); err != nil {
		t.Fatalf("refresh after the blocker went: %v", err)
	}
	l, err := link.LoadPinnedLink(pin, nil)
	if err != nil {
		t.Fatalf("the failed pin was not retried: %v", err)
	}
	_ = l.Close()
}

// TestProxyUnpinRetried: an unwanted cgroup whose pin cannot be removed stays
// listed, and the next refresh removes it.
func TestProxyUnpinRetried(t *testing.T) {
	p := newProxyEnv(t)
	if err := p.redirect.ReplaceProxyCgroups([]string{rel(p.proxy)}); err != nil {
		t.Fatal(err)
	}
	// A non-empty directory where the pin was: removing it fails.
	pin := proxyLinkPin(p.pinDir, p.proxyID, "proxy_connect4")
	if err := os.Remove(pin); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(pin, "child"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := p.redirect.ReplaceProxyCgroups(nil); err == nil {
		t.Fatal("an unpin that cannot succeed gave no error")
	}
	if got := p.redirect.ProxyCgroups(); !slices.Equal(got, []uint64{p.proxyID}) {
		t.Errorf("cgroups %v after a failed unpin, want [%d] kept for the retry", got, p.proxyID)
	}
	if err := os.RemoveAll(pin); err != nil {
		t.Fatal(err)
	}
	if err := p.redirect.ReplaceProxyCgroups(nil); err != nil {
		t.Fatalf("retry: %v", err)
	}
	if got := p.redirect.ProxyCgroups(); len(got) != 0 {
		t.Errorf("cgroups %v after the retry", got)
	}
}
