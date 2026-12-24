//go:build linux && network_kernel

// Copyright 2026 The Kubescape Authors
// SPDX-License-Identifier: Apache-2.0

package runtime

import (
	"bufio"
	"fmt"
	"io"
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

	// Audit: recorded, never denied.
	if err := f.bindings.Bind(enforcement.Binding{Container: f.container, Slot: 1}); err != nil {
		t.Fatal(err)
	}
	accept = f.acceptLater(t, f.id, "0.0.0.0", 18084)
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
