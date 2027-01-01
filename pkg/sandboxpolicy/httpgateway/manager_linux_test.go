// Copyright 2026 The Kubescape Authors
// SPDX-License-Identifier: Apache-2.0

package httpgateway

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	api "github.com/kubescape/storage/pkg/apis/sandbox/v1alpha1"
)

// managerEnv runs a Manager over the test's cgroups and listeners. The inputs
// are fields the test changes; the manager reads them on each refresh.
type managerEnv struct {
	*env
	mu      sync.Mutex
	pods    []Pod
	podsErr error
	up      bool
	// anyPolicy is the gateway's policyWithoutHTTP.
	anyPolicy bool
	skips     map[uint64]bool
	probes    atomic.Int64
	statuses  atomic.Int64
	socket    string
	m         *Manager
}

func (e *managerEnv) Probe(context.Context) Health {
	e.probes.Add(1)
	e.mu.Lock()
	defer e.mu.Unlock()
	if !e.up {
		return Health{}
	}
	return Health{Envoy: true, Processor: true, CertsAnswered: true, CanDecrypt: true, DecryptValidUntil: time.Now().Add(time.Hour), RootFingerprint: "aa11",
		PolicyWithoutHTTP: e.anyPolicy}
}

func (e *managerEnv) set(f func()) {
	e.mu.Lock()
	f()
	e.mu.Unlock()
	if e.m != nil {
		e.m.Kick()
	}
}

func newManagerEnv(t *testing.T) *managerEnv {
	e := &managerEnv{env: newEnv(t), up: true, skips: map[uint64]bool{}}
	// The manager owns the redirect; the env keeps none of its own.
	e.mu.Lock()
	e.env.mu.Lock()
	e.redirect.Close()
	e.redirect = nil
	e.env.mu.Unlock()
	e.mu.Unlock()
	e.socket = filepath.Join(shortTempDir(t), "lookup.sock")
	// The first TempDir call registers the removal of the directory. Call it here, so that
	// the manager, which writes the handoff file there, stops before the removal.
	t.TempDir()
	// Before the environment's cleanup (cleanups run last first): a test
	// that fails while the manager runs must not leave its loops running.
	t.Cleanup(func() {
		if e.m != nil {
			e.stop()
		}
	})
	return e
}

func (e *managerEnv) start() {
	e.t.Helper()
	gate := DefaultGateConfig()
	gate.Interval, gate.HealthyFor = 20*time.Millisecond, 200*time.Millisecond
	m, err := StartManager(context.Background(), ManagerOptions{
		PinDir: e.pinDir, CgroupRoot: testCgroupRoot, AttachCgroup: filepath.Base(e.cgroup), Gateway: gatewayAddr, Prober: e, Gate: gate,
		LookupSocket: e.socket, RefreshInterval: 50 * time.Millisecond,
		Pods: func(context.Context) ([]Pod, error) {
			e.mu.Lock()
			defer e.mu.Unlock()
			return e.pods, e.podsErr
		},
		Skips: func() map[uint64]bool {
			e.mu.Lock()
			defer e.mu.Unlock()
			return maps.Clone(e.skips)
		},
		Rotation: func(context.Context) (Rotation, error) { return Rotation{CurrentRoot: "aa11"}, nil },
		Report:   func(err error) { e.t.Logf("manager: %v", err) },
		OnStatus: func() { e.statuses.Add(1) },
	})
	if err != nil {
		e.t.Fatalf("start manager: %v", err)
	}
	e.m = m
	// The env's gateway listener reads conns through the manager's redirect.
	e.env.mu.Lock()
	e.redirect = m.redirect
	e.env.mu.Unlock()
}

func (e *managerEnv) stop() {
	e.env.mu.Lock()
	e.redirect = nil
	e.env.mu.Unlock()
	e.m.Close()
	e.m = nil
}

func (e *managerEnv) eventually(what string, cond func() bool) {
	e.t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			e.t.Fatalf("timed out waiting for: %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func (e *managerEnv) status(policy string) api.HTTPNodeStatus {
	st, _ := e.m.PolicyStatus(policy)
	return st
}

func (e *managerEnv) lookup(cgroup uint64) (int, Workload) {
	e.t.Helper()
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", e.socket)
	}}}
	resp, err := client.Get("http://lookup" + LookupPath + "?cgroup=" + uitoa(cgroup))
	if err != nil {
		return 0, Workload{}
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	var w Workload
	_ = json.Unmarshal(body, &w)
	return resp.StatusCode, w
}

func uitoa(v uint64) string {
	b, _ := json.Marshal(v)
	return string(b)
}

// TestManagerLifecycle runs the whole node-agent side against the kernel: a
// selected pod is bound once the gateway said which root it has, its
// connection reaches the gateway, the lookup socket and the status answer for
// it; the gateway going down and coming back moves the gate and the status;
// and a restart adopts everything without killing again.
func TestManagerLifecycle(t *testing.T) {
	e := newManagerEnv(t)
	_, podID := e.mkcgroup("pod")
	dir, id := e.mkcgroup("pod/ctr")
	bound := Pod{UID: "u1", Namespace: "ns", Name: "bound", Prepared: "aa11", PodCgroup: podID, Containers: map[string]uint64{"ctr": id}, NetNS: "/proc/self/ns/net",
		ControllerKind: "Deployment", ControllerName: "app", Policies: []Policy{{Ref: PolicyRef{UID: "p", Generation: 4}}}}
	unprepared := Pod{UID: "u2", Namespace: "ns", Name: "unprepared", PodCgroup: 1 << 40, Policies: []Policy{{Ref: PolicyRef{UID: "p", Generation: 4}}}}
	_, oldPodID := e.mkcgroup("old")
	oldDir, oldID := e.mkcgroup("old/ctr")
	oldRoot := Pod{UID: "u3", Namespace: "ns", Name: "old-root", Prepared: "bb22", PodCgroup: oldPodID, Containers: map[string]uint64{"ctr": oldID},
		Policies: []Policy{{Ref: PolicyRef{UID: "p", Generation: 4}}}}
	e.pods = []Pod{bound, unprepared, oldRoot}
	ai, other := netip.AddrPortFrom(extHost, 443), netip.AddrPortFrom(otherHost, 443)

	e.start()
	e.eventually("the pod to be bound", func() bool { return e.status("p").BoundPods == 1 })
	if e.probes.Load() == 0 {
		t.Error("bound before any probe")
	}
	if st := e.status("p"); st.Gate != api.HTTPGateRedirecting || !slices.Equal(st.NeedRestart, []string{"ns/old-root", "ns/unprepared"}) || st.PreAttachBypass != 0 {
		t.Errorf("status %+v", st)
	}
	if res := e.client(dir, id, "tcp4", ai, 3)(); res.Replies["gateway"] != 3 {
		t.Fatalf("bound pod: replies %v errors %v", res.Replies, res.Errors)
	}
	if matched, _, wrong := e.counts(); matched != 3 || wrong != 0 {
		t.Errorf("attribution: %d matched, %d wrong", matched, wrong)
	}
	e.expectReply("a pod without the node's root", e.reply(oldDir, oldID, "tcp4", ai), "direct")
	// No destination is exempt: another address goes to the gateway too.
	e.expectReply("another address", e.reply(dir, id, "tcp4", other), "gateway")
	// Mesh proxy containers from the Skips hook go direct; once gone, they are redirected again.
	e.set(func() { e.skips = map[uint64]bool{id: true} })
	e.eventually("the reconcile to write the skip", func() bool {
		skips, err := e.m.redirect.Skips()
		return err == nil && skips[id]
	})
	e.expectReply("a skipped container", e.reply(dir, podID, "tcp4", ai), "direct")
	e.set(func() { e.skips = map[uint64]bool{} })
	e.eventually("the skip to go", func() bool {
		skips, err := e.m.redirect.Skips()
		return err == nil && len(skips) == 0
	})
	if res := e.client(dir, id, "tcp4", ai, 3)(); res.Replies["gateway"] != 3 {
		t.Fatalf("bound pod after the skip went: replies %v errors %v", res.Replies, res.Errors)
	}
	if matched, _, wrong := e.counts(); matched != 7 || wrong != 0 {
		t.Errorf("attribution: %d matched, %d wrong", matched, wrong)
	}
	code, w := e.lookup(id)
	if code != http.StatusOK || w.Pod != "bound" || w.Container != "ctr" || w.Controller.Name != "app" || len(w.Policies) != 1 || w.Policies[0] != (PolicyRef{UID: "p", Generation: 4}) {
		t.Errorf("lookup: %d %+v", code, w)
	}
	binding := w.BindingID
	if e.statuses.Load() == 0 {
		t.Error("OnStatus was never called")
	}

	// The gateway goes down: the allow pod goes direct, and the status says so.
	e.set(func() { e.up = false })
	e.eventually("the gate to open", func() bool { return e.status("p").Gate == api.HTTPGateFailingOpen })
	if res := e.client(dir, id, "tcp4", ai, 1)(); res.Replies["direct"] != 1 {
		t.Errorf("gateway down: replies %v errors %v", res.Replies, res.Errors)
	}
	// A failed pod listing keeps the bindings.
	e.set(func() { e.podsErr = errors.New("api server away") })
	time.Sleep(150 * time.Millisecond)
	if e.status("p").BoundPods != 1 {
		t.Error("a failed pod listing unbound the pod")
	}
	e.set(func() { e.podsErr = nil })
	inWindow := e.hold(dir, id, ai, "direct")
	e.set(func() { e.up = true })
	e.eventually("the gate to close", func() bool { return e.status("p").Gate == api.HTTPGateRedirecting })
	e.eventually("the window's connection to end", func() bool { return inWindow() != "still open" })
	if got := inWindow(); got != resetReply {
		t.Errorf("the window's connection: %q, want a reset", got)
	}

	// Restart. While nothing runs, connections still go to the gateway. A
	// connection made now from a container that only the next process stops
	// skipping is direct: if the next process ran the kill again for an
	// adopted pod, it would be reset.
	sideDir, sideID := e.mkcgroup("pod/side")
	e.set(func() { e.skips = map[uint64]bool{sideID: true} })
	e.eventually("the reconcile to write the side skip", func() bool {
		skips, err := e.m.redirect.Skips()
		return err == nil && skips[sideID]
	})
	e.stop()
	if res := e.client(dir, id, "tcp4", ai, 2)(); res.Replies["gateway"] != 2 {
		t.Errorf("while node-agent is down: replies %v errors %v", res.Replies, res.Errors)
	}
	acrossRestart := e.hold(sideDir, podID, ai, "direct")
	e.set(func() { e.skips = map[uint64]bool{} })
	probesBefore := e.probes.Load()
	e.start()
	e.eventually("a probe right after start", func() bool { return e.probes.Load() > probesBefore })
	e.eventually("the container no longer skipped to be redirected", func() bool {
		res := e.client(sideDir, podID, "tcp4", ai, 1)()
		return res.Replies["gateway"] == 1
	})
	states := e.m.States()
	if len(states) == 0 || !states[0].Decision.Bound || states[0].BindingID != binding || states[0].New {
		t.Fatalf("after the restart: %+v, want the pod bound with binding %d, not new", states, binding)
	}
	if got := acrossRestart(); got != "still open" {
		t.Errorf("the direct connection made across the restart: %q, want it left alone", got)
	}
	if code, w := e.lookup(id); code != http.StatusOK || w.BindingID != binding {
		t.Errorf("lookup after the restart: %d %+v", code, w)
	}

	// A second restart, with the gateway down when node-agent comes up. Its
	// root is not known then, and the pod stays bound.
	e.stop()
	e.set(func() { e.up = false })
	e.start()
	e.eventually("the gate to open after the restart", func() bool { return e.m.GateStatus().State == GateFailingOpen })
	time.Sleep(150 * time.Millisecond) // several reconciles with no root
	states = e.m.States()
	if len(states) == 0 || !states[0].Decision.Bound || states[0].BindingID != binding {
		t.Fatalf("gateway down at start: %+v, want the pod still bound with binding %d", states, binding)
	}
	if got := e.m.GateStatus().RootFingerprint; got != "" {
		t.Fatalf("root %q known with the gateway down", got)
	}
	e.set(func() { e.up = true })
	e.eventually("the gate to close", func() bool {
		st := e.m.GateStatus()
		return st.State == GateRedirecting && st.RootFingerprint == "aa11"
	})
	if res := e.client(dir, id, "tcp4", ai, 1)(); res.Replies["gateway"] != 1 {
		t.Errorf("after the gateway came back: replies %v errors %v", res.Replies, res.Errors)
	}

	// The pod goes away.
	e.set(func() { e.pods = nil })
	e.eventually("the pod to be unbound", func() bool { return e.status("p").Gate == api.HTTPGateNotBound })
	if code, _ := e.lookup(id); code != http.StatusNotFound {
		t.Errorf("lookup of an unbound cgroup: %d", code)
	}
	e.stop()
}

// TestManagerSkipAfterClose: a container event that arrives after Close does
// not reach the closed redirect.
func TestManagerSkipAfterClose(t *testing.T) {
	e := newManagerEnv(t)
	e.start()
	m := e.m
	if err := m.SkipContainer(42, true); err != nil {
		t.Fatal(err)
	}
	e.stop()
	if err := m.SkipContainer(43, true); err != nil {
		t.Errorf("skip after Close: %v", err)
	}
	if err := m.SkipContainer(42, false); err != nil {
		t.Errorf("unskip after Close: %v", err)
	}
}

// serveGatewayHealth answers the three health paths on addr:port as a serving gateway pod with no start time (the
// shared-port gateway), until the returned stop.
func serveGatewayHealth(t *testing.T, addr netip.Addr, port uint16) (stop func()) {
	return serveGatewayPod(t, addr, port, "", time.Time{})
}

// serveGatewayPod is serveGatewayHealth for a pod that reports its UID and start time (zero: none).
func serveGatewayPod(t *testing.T, addr netip.Addr, port uint16, uid string, started time.Time) (stop func()) {
	t.Helper()
	l, err := net.Listen("tcp", netip.AddrPortFrom(addr, port).String())
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	ok := func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok")) }
	mux.HandleFunc(HealthPathEnvoy, ok)
	mux.HandleFunc(HealthPathProcessor, ok)
	mux.HandleFunc(HealthPathCerts, func(w http.ResponseWriter, _ *http.Request) {
		body := map[string]any{"canDecrypt": true, "decryptValidUntil": time.Now().Add(time.Hour), "rootFingerprint": "aa11"}
		if uid != "" {
			body["podUID"] = uid
		}
		if !started.IsZero() {
			body["startedAt"] = started
		}
		_ = json.NewEncoder(w).Encode(body)
	})
	srv := &http.Server{Handler: mux}
	go func() { _ = srv.Serve(l) }()
	var once sync.Once
	stop = func() { once.Do(func() { _ = srv.Close() }) }
	t.Cleanup(stop)
	return stop
}

// cfgPortsNow reads the gateway listener and the draining one from the manager's cfg.
func cfgPortsNow(t *testing.T, m *Manager) (listener, drain uint16) {
	t.Helper()
	var value [configSize]byte
	if err := m.redirect.coll.Maps["cfg"].Lookup(uint32(0), &value); err != nil {
		t.Fatal(err)
	}
	return binary.BigEndian.Uint16(value[4:]), binary.BigEndian.Uint16(value[drainOffset:])
}

// The handoff turned off while the redirect used pair B: a start keeps B and publishes it until pair A's pod answers
// healthy, then moves back with B draining, and stays. Both orders: A's pod starting after node-agent, or before.
func TestManagerReturnsToPairA(t *testing.T) {
	for _, aFirst := range []bool{false, true} {
		t.Run(fmt.Sprintf("pair A serving at the start: %v", aFirst), func(t *testing.T) {
			e := newManagerEnv(t)
			addr := gatewayAddr.Addr()
			a := PortPair{Listener: gatewayAddr.Port(), Health: 18464}
			b := PortPair{Listener: 18465, Health: 18466}
			// An earlier run with the handoff on left the redirect on B.
			r, err := Load(Options{PinDir: e.pinDir, CgroupRoot: testCgroupRoot, AttachCgroup: filepath.Base(e.cgroup),
				Gateway: netip.AddrPortFrom(addr, b.Listener), DrainPort: a.Listener, HealthPort: b.Health})
			if err != nil {
				t.Fatal(err)
			}
			r.Close()
			serveGatewayHealth(t, addr, b.Health)
			if aFirst {
				serveGatewayHealth(t, addr, a.Health)
			}
			active := filepath.Join(t.TempDir(), "handoff", ActivePortFile)
			// The shared-port gateway's own socket directory, which node-agent must leave alone.
			lookupDir := filepath.Dir(e.socket)
			if err := os.Chown(lookupDir, 65532, 101); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(lookupDir, 0o750); err != nil {
				t.Fatal(err)
			}
			gate := DefaultGateConfig()
			gate.Interval, gate.HealthyFor = 20*time.Millisecond, 200*time.Millisecond
			opts := ManagerOptions{
				PinDir: e.pinDir, CgroupRoot: testCgroupRoot, AttachCgroup: filepath.Base(e.cgroup),
				Gateway: netip.AddrPortFrom(addr, a.Listener), HealthURL: "http://" + netip.AddrPortFrom(addr, a.Health).String(),
				Handoff: Handoff{A: a, ActiveFile: active, OwnDir: true}, Gate: gate, LookupSocket: e.socket, RefreshInterval: 50 * time.Millisecond,
				Pods:     func(context.Context) ([]Pod, error) { return nil, nil },
				Rotation: func(context.Context) (Rotation, error) { return Rotation{CurrentRoot: "aa11"}, nil },
				Report:   func(err error) { t.Logf("manager: %v", err) },
			}
			m, err := StartManager(context.Background(), opts)
			if err != nil {
				t.Fatal(err)
			}
			e.m = m
			if !m.Returning() {
				t.Fatal("not returning")
			}
			if fi, err := os.Stat(lookupDir); err != nil || fi.Mode().Perm() != 0o750 || fi.Sys().(*syscall.Stat_t).Uid != 65532 || fi.Sys().(*syscall.Stat_t).Gid != 101 {
				t.Fatalf("the lookup socket's directory was changed: %v %v", fi.Mode(), err)
			}
			if l, _ := cfgPortsNow(t, m); l != b.Listener {
				t.Fatalf("the start moved the redirect to %d, want it kept on B %d", l, b.Listener)
			}
			read := func() string { b, _ := os.ReadFile(active); return strings.TrimSpace(string(b)) }
			if !aFirst {
				e.eventually("active-port names B", func() bool { return read() == "18465" })
				time.Sleep(600 * time.Millisecond) // three healthy periods with no pod on A
				if l, _ := cfgPortsNow(t, m); l != b.Listener || read() != "18465" {
					t.Fatalf("moved to an empty pair A: cfg %d, file %s", l, read())
				}
				serveGatewayHealth(t, addr, a.Health)
			}
			e.eventually("the redirect back on A", func() bool { l, _ := cfgPortsNow(t, m); return l == a.Listener })
			if _, drain := cfgPortsNow(t, m); drain != b.Listener {
				t.Fatalf("drain port %d, want B %d", drain, b.Listener)
			}
			e.eventually("active-port names A", func() bool { return read() == "18443" })
			// A restart while B drains, still with the handoff off: the redirect stays on A and B keeps draining.
			e.stop()
			m, err = StartManager(context.Background(), opts)
			if err != nil {
				t.Fatal(err)
			}
			e.m = m
			if l, drain := cfgPortsNow(t, m); l != a.Listener || drain != b.Listener {
				t.Fatalf("after a restart: cfg %d, drain %d; want %d draining %d", l, drain, a.Listener, b.Listener)
			}
		})
	}
}

// The active port's directory: node-agent's own (the default, which no gateway pod keeps sockets in) is created and
// made root's 0755; any other is checked, never changed.
func TestSecureMarkerDir(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	mk := func(mode os.FileMode, uid int) string {
		t.Helper()
		dir := filepath.Join(t.TempDir(), "run")
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(dir, mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chown(dir, uid, uid); err != nil {
			t.Fatal(err)
		}
		return dir
	}
	state := func(dir string) (uint32, os.FileMode) {
		t.Helper()
		fi, err := os.Stat(dir)
		if err != nil {
			t.Fatal(err)
		}
		return fi.Sys().(*syscall.Stat_t).Uid, fi.Mode() & (os.ModePerm | os.ModeSticky)
	}
	missing := filepath.Join(t.TempDir(), "handoff")
	if err := secureMarkerDir(missing, true); err != nil {
		t.Fatal(err)
	}
	if uid, mode := state(missing); uid != 0 || mode != 0o755 {
		t.Fatalf("created %d %v, want root 0755", uid, mode)
	}
	for _, c := range []struct {
		name     string
		mode     os.FileMode
		uid      int
		own, err bool
		wantUID  uint32
		wantMode os.FileMode
	}{
		{"own, someone else's", 0o777, 65532, true, false, 0, 0o755},
		{"shared temporary directory", 0o777 | os.ModeSticky, 0, false, true, 0, 0o777 | os.ModeSticky},
		{"another directory, a gateway's", 0o750, 65532, false, true, 65532, 0o750},
		{"another directory, root's and closed", 0o755, 0, false, false, 0, 0o755},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := mk(c.mode, c.uid)
			if err := secureMarkerDir(dir, c.own); (err != nil) != c.err {
				t.Fatalf("err %v, want error %v", err, c.err)
			}
			if uid, mode := state(dir); uid != c.wantUID || mode != c.wantMode {
				t.Fatalf("owner %d mode %v, want %d %v", uid, mode, c.wantUID, c.wantMode)
			}
		})
	}
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(mk(0o755, 0), link); err != nil {
		t.Fatal(err)
	}
	if err := secureMarkerDir(link, false); err == nil {
		t.Fatal("a symlink was accepted as the directory")
	}
}

// The handoff with the outbound limit on: a start on pair B (the pinned port) runs the limited handoff prober, serves
// B, and moves to a newer pod on A only once a refresh lists that pod's UID with its limit attached, and the sockets on
// A are that pod's: a process in another cgroup answering on A with the pod's UID is refused.
func TestManagerHandoffWithTheLimit(t *testing.T) {
	e := newManagerEnv(t)
	addr := gatewayAddr.Addr()
	// Not the env's gateway port, which the test process itself listens on.
	a := PortPair{Listener: 18473, Health: 18474}
	b := PortPair{Listener: 18475, Health: 18476}
	r, err := Load(Options{PinDir: e.pinDir, CgroupRoot: testCgroupRoot, AttachCgroup: filepath.Base(e.cgroup),
		Gateway: netip.AddrPortFrom(addr, b.Listener), DrainPort: a.Listener, HealthPort: b.Health})
	if err != nil {
		t.Fatal(err)
	}
	r.Close()
	cgB, _ := e.mkcgroup("gw-b")
	cgA, _ := e.mkcgroup("gw-a")
	rogue, _ := e.mkcgroup("rogue")
	serveGatewayPod(t, addr, b.Health, "uid-b", time.Now().Add(-time.Hour))
	var mu sync.Mutex
	var refused atomic.Bool
	pods := map[string]string{"uid-b": rel(cgB)}
	deny, _ := ProxyDenySet(nil)
	active := filepath.Join(t.TempDir(), "handoff", ActivePortFile)
	gate := DefaultGateConfig()
	gate.Interval, gate.HealthyFor = 20*time.Millisecond, 200*time.Millisecond
	m, err := StartManager(context.Background(), ManagerOptions{
		PinDir: e.pinDir, CgroupRoot: testCgroupRoot, AttachCgroup: filepath.Base(e.cgroup),
		Gateway: netip.AddrPortFrom(addr, a.Listener), Handoff: Handoff{A: a, B: b, ActiveFile: active, OwnDir: true},
		Gate: gate, LookupSocket: e.socket, RefreshInterval: 50 * time.Millisecond,
		Pods:     func(context.Context) ([]Pod, error) { return nil, nil },
		Rotation: func(context.Context) (Rotation, error) { return Rotation{CurrentRoot: "aa11"}, nil },
		Proxy: func(context.Context) (ProxySpec, error) {
			mu.Lock()
			defer mu.Unlock()
			return ProxySpec{Cgroups: slices.Sorted(maps.Values(pods)), Pods: maps.Clone(pods), Deny: deny}, nil
		},
		Report: func(err error) {
			t.Logf("manager: %v", err)
			if strings.Contains(err.Error(), "outside the gateway pods") {
				refused.Store(true)
			}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	e.m = m
	read := func() string { b, _ := os.ReadFile(active); return strings.TrimSpace(string(b)) }
	e.eventually("the gate redirecting on B", func() bool {
		return m.GateStatus().State == GateRedirecting && read() == "18475"
	})
	listenerA, healthA := netip.AddrPortFrom(addr, a.Listener), netip.AddrPortFrom(addr, a.Health).String()
	// A process outside the pod took pair A and claims the new pod's UID, which the refresh does not list yet: it waits.
	stopRogue := startGatewayPod(t, rogue, listenerA, healthA, "uid-a")
	time.Sleep(600 * time.Millisecond)
	if l, _ := cfgPortsNow(t, m); l != b.Listener {
		t.Fatalf("moved to %d before a refresh listed the new pod", l)
	}
	// Listed now, with its limit attached: the sockets on A are still not the pod's.
	mu.Lock()
	pods["uid-a"] = rel(cgA)
	mu.Unlock()
	e.eventually("the rogue listener refused", refused.Load)
	time.Sleep(600 * time.Millisecond)
	if l, _ := cfgPortsNow(t, m); l != b.Listener {
		t.Fatalf("moved to %d, whose sockets are not the pod's", l)
	}
	stopRogue()
	startGatewayPod(t, cgA, listenerA, healthA, "uid-a")
	e.eventually("the redirect on A", func() bool { l, _ := cfgPortsNow(t, m); return l == a.Listener && read() == "18473" })
}

// A pod that only a policy without an http section selects is bound only while the gateway answers
// policyWithoutHTTP: an older gateway would reset it, and a rollback unbinds it.
func TestManagerBindsAPolicyWithoutHTTPOnlyWhenTheGatewayAccepts(t *testing.T) {
	e := newManagerEnv(t)
	_, podID := e.mkcgroup("pod")
	_, id := e.mkcgroup("pod/ctr")
	e.pods = []Pod{{UID: "u1", Namespace: "ns", Name: "observed", Prepared: "aa11", PodCgroup: podID, Containers: map[string]uint64{"ctr": id},
		NetNS: "/proc/self/ns/net", IPs: []netip.Addr{netip.MustParseAddr("10.0.0.5")},
		Policies: []Policy{{Ref: PolicyRef{UID: "kernel-only", Generation: 1}, NoHTTP: true}}}}
	bound := func() bool {
		for _, s := range e.m.rec.States() {
			if s.Pod.UID == "u1" && s.Decision.Bound {
				return true
			}
		}
		return false
	}

	e.start()
	e.eventually("the gateway's root", func() bool { return e.m.GateStatus().RootFingerprint == "aa11" })
	time.Sleep(200 * time.Millisecond) // several refreshes
	if bound() {
		t.Fatal("bound against a gateway without policyWithoutHTTP")
	}
	e.set(func() { e.anyPolicy = true })
	e.eventually("the pod to be bound", bound)
	e.set(func() { e.anyPolicy = false })
	e.eventually("the pod to be unbound after a rollback", func() bool { return !bound() })
}
