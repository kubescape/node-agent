package startgate

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/containerd/nri/pkg/api"
)

// clocked sets the plugin's connection clock to *now and starts the grace
// there, as Run does.
func clocked(p *Plugin, now *time.Time) {
	p.conn.now = func() time.Time { return *now }
	p.conn.Start()
}

// synced runs Configure and a complete Synchronize on the plugin's current
// epoch, as a registration does.
func synced(t *testing.T, p *Plugin, runtime, version string) {
	t.Helper()
	read := func() time.Duration { return 2 * time.Second }
	p.readTimeout.Store(&read)
	if _, err := p.Configure(t.Context(), "", runtime, version); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Synchronize(t.Context(), nil, nil); err != nil {
		t.Fatal(err)
	}
}

func wantConn(t *testing.T, p *Plugin, state ConnState, disconnects uint64) ConnStatus {
	t.Helper()
	st := p.Connection()
	if st.State != state || st.Disconnects != disconnects {
		t.Fatalf("connection %+v, want %s with %d disconnects", st, state, disconnects)
	}
	return st
}

// Design §12.2: Connecting inside the grace from Run's start, Unavailable
// past it; Connected once a Synchronize completed; the loss of a stable
// registration is Connecting for the grace again, then Unavailable; a
// reconnect is Connected. The runtime and version come from Configure,
// only while connected.
func TestS7RConnStateMachine(t *testing.T) {
	now := time.Unix(1000, 0)
	p := newPlugin(&fakeGate{}, Options{})
	clocked(p, &now)
	st := wantConn(t, p, ConnConnecting, 0)
	if st.Runtime != "" || st.Version != "" {
		t.Fatalf("runtime before Configure: %+v", st)
	}
	now = now.Add(ConnectGrace - time.Nanosecond)
	wantConn(t, p, ConnConnecting, 0)
	now = now.Add(time.Nanosecond)
	wantConn(t, p, ConnUnavailable, 0)

	// Connect: the stub's epoch, Configure, Synchronize. Past the grace a
	// registration is Connected only once it has been stable.
	epoch := p.epoch.Add(1)
	synced(t, p, "containerd", "v2.1.0")
	wantConn(t, p, ConnUnavailable, 0)
	now = now.Add(StableConnection)
	st = wantConn(t, p, ConnConnected, 0)
	if st.Runtime != "containerd" || st.Version != "v2.1.0" {
		t.Fatalf("runtime from Configure: %+v", st)
	}

	// Disconnect of a stable registration: Connecting inside the grace (no
	// runtime), counted once however often the close is seen (OnClose,
	// then Run's return).
	now = now.Add(time.Hour)
	p.conn.Lost(epoch)
	p.conn.Lost(epoch)
	st = wantConn(t, p, ConnConnecting, 1)
	if st.Runtime != "" || st.Version != "" {
		t.Fatalf("runtime while not connected: %+v", st)
	}
	now = now.Add(ConnectGrace - time.Second)
	wantConn(t, p, ConnConnecting, 1)
	now = now.Add(time.Second)
	wantConn(t, p, ConnUnavailable, 1)

	// Reconnect.
	epoch = p.epoch.Add(1)
	synced(t, p, "containerd", "v2.2.0")
	now = now.Add(StableConnection)
	if st := wantConn(t, p, ConnConnected, 1); st.Version != "v2.2.0" {
		t.Fatalf("version of the new connection: %+v", st)
	}
	// An older epoch's close changes nothing.
	p.conn.Lost(epoch - 1)
	wantConn(t, p, ConnConnected, 1)
	p.conn.Lost(epoch)
	wantConn(t, p, ConnConnecting, 2)
}

// A registration made inside the grace stays Connected across the grace's
// end: a fresh connection never blips Unavailable.
func TestS7RConnRegisteredInsideGrace(t *testing.T) {
	now := time.Unix(1000, 0)
	p := newPlugin(&fakeGate{}, Options{})
	clocked(p, &now)
	now = now.Add(5 * time.Second)
	p.epoch.Add(1)
	synced(t, p, "containerd", "v2.1.0")
	for range 60 {
		wantConn(t, p, ConnConnected, 0)
		now = now.Add(time.Second)
	}
}

// rev-e HIGH-1: a connection that keeps registering and dropping (100 ms
// connected, 5 s apart) is Unavailable once its grace expired, also during
// its brief registrations; it is Connected again only after staying
// connected StableConnection.
func TestS7RConnFlappingReachesUnavailable(t *testing.T) {
	now := time.Unix(1000, 0)
	p := newPlugin(&fakeGate{}, Options{})
	clocked(p, &now)
	start := now
	var disconnects uint64
	for now.Sub(start) < 3*ConnectGrace {
		epoch := p.epoch.Add(1)
		synced(t, p, "containerd", "v2.1.0")
		connected := p.Connection().State
		now = now.Add(100 * time.Millisecond)
		p.conn.Lost(epoch)
		disconnects++
		if now.Sub(start) >= ConnectGrace {
			if connected != ConnUnavailable {
				t.Fatalf("at %v: a brief registration after the grace is %s", now.Sub(start), connected)
			}
			wantConn(t, p, ConnUnavailable, disconnects)
		}
		now = now.Add(5 * time.Second)
	}
	// The same after a stable connection was lost: the flapping that
	// follows does not restart the grace.
	epoch := p.epoch.Add(1)
	synced(t, p, "containerd", "v2.1.0")
	now = now.Add(StableConnection)
	wantConn(t, p, ConnConnected, disconnects)
	p.conn.Lost(epoch)
	disconnects++
	lost := now
	for now.Sub(lost) < 2*ConnectGrace {
		epoch := p.epoch.Add(1)
		synced(t, p, "containerd", "v2.1.0")
		now = now.Add(2 * time.Second)
		p.conn.Lost(epoch)
		disconnects++
		now = now.Add(time.Second)
	}
	wantConn(t, p, ConnUnavailable, disconnects)
}

// rev-e MEDIUM: the grace runs from Run's start. Before Run, the gate is
// Connecting until RunStartBound plus the grace, so a slow Start does not
// make it Unavailable; a Run that never starts still ends Unavailable.
func TestS7RConnGraceFromRun(t *testing.T) {
	now := time.Unix(1000, 0)
	c := NewConnTracker(func() time.Time { return now })
	now = now.Add(RunStartBound + ConnectGrace - time.Second)
	if st := c.Status(); st.State != ConnConnecting {
		t.Fatalf("before Run: %+v", st)
	}
	c.Start()
	now = now.Add(ConnectGrace - time.Second)
	if st := c.Status(); st.State != ConnConnecting {
		t.Fatalf("inside the grace from Run: %+v", st)
	}
	now = now.Add(time.Second)
	if st := c.Status(); st.State != ConnUnavailable {
		t.Fatalf("past the grace from Run: %+v", st)
	}
	never := NewConnTracker(func() time.Time { return now })
	now = now.Add(RunStartBound + ConnectGrace)
	if st := never.Status(); st.State != ConnUnavailable {
		t.Fatalf("Run never started: %+v", st)
	}
}

// A Synchronize that completes after its connection closed (its reply
// raced the close) never makes the gate Connected.
func TestS7RConnSynchronizeAfterClose(t *testing.T) {
	now := time.Unix(1000, 0)
	p := newPlugin(&fakeGate{}, Options{})
	clocked(p, &now)
	epoch := p.epoch.Add(1)
	p.conn.Lost(epoch)
	synced(t, p, "containerd", "v2.1.0")
	wantConn(t, p, ConnConnecting, 0)
	now = now.Add(ConnectGrace)
	wantConn(t, p, ConnUnavailable, 0)
}

// Each state keeps the last error: a refused registration (Configure), a
// failed Synchronize, a failed connection (Run).
func TestS7RConnLastError(t *testing.T) {
	now := time.Unix(1000, 0)
	g := &fakeGate{registerErr: errors.New("informers not synced")}
	p := newPlugin(g, Options{})
	clocked(p, &now)
	if _, err := p.Configure(t.Context(), "", "containerd", "v1.7.27"); err == nil {
		t.Fatal("Configure registered")
	}
	if st := p.Connection(); !strings.Contains(st.LastError, "informers not synced") {
		t.Fatalf("last error %q", st.LastError)
	}
	// A Synchronize with an expired context fails.
	g.registerErr = nil
	ctx, cancel := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer cancel()
	p.epoch.Add(1)
	if _, err := p.Synchronize(ctx, []*api.PodSandbox{testPod("sb1")}, nil); err == nil {
		t.Fatal("Synchronize succeeded")
	}
	st := wantConn(t, p, ConnConnecting, 0)
	if !strings.Contains(st.LastError, "Synchronize") {
		t.Fatalf("last error %q", st.LastError)
	}
	// It stays after a later success, and while connected.
	synced(t, p, "containerd", "v2.1.0")
	if st := wantConn(t, p, ConnConnected, 0); !strings.Contains(st.LastError, "Synchronize") {
		t.Fatalf("last error dropped: %q", st.LastError)
	}
}
