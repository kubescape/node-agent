//go:build linux && network_kernel

// Copyright 2026 The Kubescape Authors
// SPDX-License-Identifier: Apache-2.0

package runtime

import (
	"bufio"
	"fmt"
	"io"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/kubescape/node-agent/pkg/ebpf/gadgets/common/enforcement"
	netpolicy "github.com/kubescape/node-agent/pkg/ebpf/gadgets/enforce_network/policy"
)

// listenDeny allows every destination and serves only on loopback, and on
// port 9090 over TCP on any address.
func listenDeny(mode string) netpolicy.Document {
	return netpolicy.Document{Version: 1, Policy: netpolicy.Policy{Mode: mode,
		Egress: netpolicy.Section{Default: "allow"},
		Listen: netpolicy.Section{Default: "deny", Rules: []netpolicy.Rule{
			{Name: "loopback", Action: "allow", CIDRs: []string{"127.0.0.0/8", "::1/128"}},
			{Name: "metrics", Action: "allow", CIDRs: []string{"0.0.0.0/0", "::/0"}, Ports: []netpolicy.PortRange{{From: 9090}}, Proto: "tcp"},
			// IPv4 only: a dual-stack :: listener is judged as ::.
			{Name: "any-v4", Action: "allow", CIDRs: []string{"0.0.0.0/0"}, Ports: []netpolicy.PortRange{{From: 18200}}, Proto: "tcp"},
		}}}}
}

// listenPolicy compiles slot 0: listenDeny in enforce mode; slot 1: in audit
// mode.
func listenPolicy(t *testing.T) netpolicy.Compiled {
	t.Helper()
	c, err := netpolicy.CompileSlots([][]netpolicy.Document{{listenDeny("enforce")}, {listenDeny("audit")}}, 1)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// acceptLater starts a listener with one queued connection in container. Its
// accept runs on the returned function, which returns the probe's result.
func (f *kernelFixture) acceptLater(t *testing.T, container, host string, port int) func() string {
	t.Helper()
	cmd := f.command(container, "tcp4-accept-later", host, fmt.Sprint(port))
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	out := bufio.NewReader(stdout)
	if line, err := out.ReadString('\n'); err != nil || strings.TrimSpace(line) != "READY" {
		t.Fatalf("accept helper: %q %v", line, err)
	}
	return func() string {
		t.Helper()
		if _, err := io.WriteString(stdin, "go\n"); err != nil {
			t.Fatal(err)
		}
		rest, _ := io.ReadAll(out)
		cmd.Wait()
		return strings.TrimSpace(string(rest))
	}
}

// TestListenKernel checks bind, listen and accept under a listen default deny:
// denied in enforce mode, recorded and allowed in audit mode, and egress
// untouched.
func TestListenKernel(t *testing.T) {
	f := newKernelFixture(t)
	if err := f.start(t, listenPolicy(t)); err != nil {
		t.Fatal(err)
	}
	checkLoaded(t)
	defer f.checkHooks(t)
	// Unbound: the gadget does not judge.
	f.expect(t, f.id, "tcp4-listen", "0.0.0.0", 18080, "OK")
	// A listener made before the binding, accepted after it.
	accept := f.acceptLater(t, f.id, "0.0.0.0", 18081)
	acceptLoopback := f.acceptLater(t, f.id, "127.0.0.1", 18082)
	if err := f.bindings.Bind(enforcement.Binding{Container: f.container, Slot: 0}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.bindings.Unbind(f.container) })

	for _, c := range []struct {
		probeCase
		want string
	}{
		{probeCase{"tcp4-listen", "0.0.0.0", 18080}, "EPERM"},
		{probeCase{"tcp6-listen", "::", 18080}, "EPERM"},
		{probeCase{"tcp4-listen", "127.0.0.1", 18080}, "OK"},
		{probeCase{"tcp6-listen", "::1", 18080}, "OK"},
		{probeCase{"tcp4-listen", "0.0.0.0", 9090}, "OK"},
		{probeCase{"tcp6-listen", "::", 9090}, "OK"},
		// IPv4-mapped binds are judged as IPv4.
		{probeCase{"tcp6-listen", "::ffff:127.0.0.1", 18080}, "OK"},
		{probeCase{"tcp6-listen", "::ffff:0.0.0.0", 18080}, "EPERM"},
		{probeCase{"tcp6-listen", "::ffff:0.0.0.0", 18200}, "OK"},
		// A dual-stack :: listener (v6only 0) serves IPv4 too, but is
		// judged as ::, which 0.0.0.0/0 does not cover.
		{probeCase{"tcp4-listen", "0.0.0.0", 18200}, "OK"},
		{probeCase{"tcp6-listen", "::", 18200}, "EPERM"},
		// Another datagram protocol is judged at bind like UDP.
		{probeCase{"raw4-bind", "0.0.0.0", 7}, "EPERM"},
		{probeCase{"raw4-bind", "127.0.0.1", 7}, "OK"},
		// A stream bind is judged too, so a bind from another thread
		// that shares the socket cannot change the port after listen.
		{probeCase{"tcp4-bind", "0.0.0.0", 18080}, "EPERM"},
		{probeCase{"tcp4-bind", "127.0.0.1", 18080}, "OK"},
		{probeCase{"tcp4-bind", "0.0.0.0", 0}, "OK"},
		// Other families are not judged (as on egress).
		{probeCase{"unix-listen", "test", 1}, "OK"},
		// An unbound socket is judged as the any address, port 0.
		{probeCase{"tcp4-listen-unbound", "0.0.0.0", 0}, "EPERM"},
		// UDP serves at bind; the metrics rule is TCP only.
		{probeCase{"udp4-bind", "0.0.0.0", 9090}, "EPERM"},
		{probeCase{"udp6-bind", "::", 5353}, "EPERM"},
		{probeCase{"udp4-bind", "127.0.0.1", 5353}, "OK"},
		// A bind to port 0 (a client port) is not judged.
		{probeCase{"udp4-bind", "0.0.0.0", 0}, "OK"},
		// Egress is not changed by the listen section.
		{probeCase{"udp4-sendto", "127.0.0.1", 9}, "OK"},
	} {
		f.expect(t, f.id, c.kind, c.host, c.port, c.want)
	}
	if got := accept(); got != "EPERM" {
		t.Errorf("accept on 0.0.0.0 after the binding = %s, want EPERM", got)
	}
	if got := acceptLoopback(); got != "OK" {
		t.Errorf("accept on 127.0.0.1 after the binding = %s, want OK", got)
	}
	// The unbound container is not judged.
	f.expect(t, f.other, "tcp4-listen", "0.0.0.0", 18083, "OK")
	f.waitVerdict(t, verdict{rule: "default", deny: 1, mode: 2, isDef: 1})
	f.waitHook(t, 3)
	f.waitHook(t, 4)
	f.waitHook(t, 5)
	// A listen verdict carries the local address, never a destination.
	f.mu.Lock()
	for _, h := range []uint32{3, 4, 5} {
		for _, p := range f.ports[h] {
			if p[0] != 0 {
				t.Errorf("hook %d verdict has destination port %d", h, p[0])
			}
		}
	}
	if !slices.Contains(f.ports[4], [2]uint16{0, 0}) || !slices.Contains(f.ports[3], [2]uint16{0, 18080}) || !slices.Contains(f.ports[3], [2]uint16{0, 9090}) {
		t.Errorf("listen verdict ports %v, want local 0 (unbound listen), 18080 (TCP bind) and 9090 (UDP bind)", f.ports)
	}
	f.mu.Unlock()

	// Audit: recorded, never denied.
	if err := f.bindings.Bind(enforcement.Binding{Container: f.container, Slot: 1}); err != nil {
		t.Fatal(err)
	}
	accept = f.acceptLater(t, f.id, "0.0.0.0", 18084)
	// Only denies are reported: a bind verdict on 18080 from here on is the
	// Audit would-deny of the TCP bind.
	f.mu.Lock()
	delete(f.ports, 3)
	f.mu.Unlock()
	f.expect(t, f.id, "tcp4-bind", "0.0.0.0", 18080, "OK")
	f.waitPort(t, 3, [2]uint16{0, 18080})
	f.expect(t, f.id, "tcp4-listen", "0.0.0.0", 18080, "OK")
	f.expect(t, f.id, "udp4-bind", "0.0.0.0", 5353, "OK")
	if got := accept(); got != "OK" {
		t.Errorf("accept under audit = %s, want OK", got)
	}
	f.waitVerdict(t, verdict{rule: "default", deny: 1, mode: 1, isDef: 1})
}

// waitHook waits for a verdict event of one hook (enum net_hook).
func (f *kernelFixture) waitHook(t *testing.T, hook uint32) {
	t.Helper()
	for i := 0; i < 20; i++ {
		f.mu.Lock()
		n := f.hooks[hook]
		f.mu.Unlock()
		if n > 0 {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Errorf("no verdict event of hook %d", hook)
}

// waitPort waits for a verdict event of one hook with the [dst, local] ports.
func (f *kernelFixture) waitPort(t *testing.T, hook uint32, ports [2]uint16) {
	t.Helper()
	for i := 0; i < 20; i++ {
		f.mu.Lock()
		ok := slices.Contains(f.ports[hook], ports)
		f.mu.Unlock()
		if ok {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Errorf("no hook %d verdict with ports %v", hook, ports)
}
