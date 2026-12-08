package startgate

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
)

// FU-S9-2: the close of a connection on which a handler refused keeps the
// refusal as the last error; any other close (no refusal, a registration,
// no connection, or a refusal from an earlier connection) replaces it, as
// before.
func TestS9FollowupLastErrorKeepsRefusal(t *testing.T) {
	c := NewConnTracker(nil)
	closed := errors.New("start gate: NRI connection: ttrpc: server closed")
	last := func() string { return c.Status().LastError }

	c.Refused(1, errors.New("start gate: Synchronize failed for 1 of 1 pod sandboxes (D10a, not registering)"))
	c.Closed(1, closed)
	if !strings.Contains(last(), "D10a") {
		t.Fatalf("after a refusal and its close: last error %q, want the D10a reason", last())
	}

	// The next connection, with no refusal: its close is the reason.
	c.Closed(2, closed)
	if last() != closed.Error() {
		t.Fatalf("a close with no refusal: last error %q, want %q", last(), closed)
	}

	// A refused Configure keeps its reason too.
	c.Refused(3, errors.New("start gate: not registering: lifted"))
	c.Closed(3, closed)
	if !strings.Contains(last(), "not registering") {
		t.Fatalf("after a refused Configure: last error %q", last())
	}

	// A registration on the connection: its later close replaces the last error.
	c.Refused(4, errors.New("start gate: not registering: lifted"))
	c.Registered(4)
	c.Lost(4)
	c.Closed(4, errors.New("start gate: the NRI connection closed"))
	if last() != "start gate: the NRI connection closed" {
		t.Fatalf("a close after a registration: last error %q", last())
	}

	// An attempt with no connection (a refused dial) is recorded; nil
	// changes nothing.
	c.Refused(5, errors.New("start gate: Synchronize failed (D10a)"))
	c.Closed(0, errors.New("start gate: dial failed"))
	c.Closed(0, nil)
	c.Refused(6, nil)
	if last() != "start gate: dial failed" {
		t.Fatalf("a dial failure: last error %q", last())
	}
}

// rev-d LOW-1: a late refusal from connection N (landing after N+1 began)
// masks neither N+1's close error, and N+1's registration does not clear it
// for N.
func TestS9FollowupLateRefusalIsEpochScoped(t *testing.T) {
	c := NewConnTracker(nil)
	last := func() string { return c.Status().LastError }
	c.Refused(1, errors.New("start gate: Synchronize failed (D10a) on 1"))
	c.Closed(2, errors.New("start gate: NRI connection: ttrpc: server closed on 2"))
	if !strings.HasSuffix(last(), "on 2") {
		t.Fatalf("a late refusal of connection 1 masked connection 2's close: %q", last())
	}
	c.Refused(3, errors.New("start gate: Synchronize failed (D10a) on 3"))
	c.Registered(4)
	c.Closed(3, errors.New("closed 3"))
	if !strings.HasSuffix(last(), "on 3") {
		t.Fatalf("connection 4's registration cleared connection 3's refusal: %q", last())
	}
}

// FU-S9-2 over the wire: the runtime closes the plugin after a D10a
// Synchronize, and Run keeps the D10a reason as the last error, not the
// ttrpc close.
func TestS9FollowupWireD10aLastError(t *testing.T) {
	requireBuildable(t)
	_, sock := wireRuntime(t, false)
	g := &slowHoldGate{fakeGate: fakeGate{classes: []sandboxpolicy.PodClassification{unknownCls}}}
	var reports []string
	reported := make(chan string, 16)
	p, err := NewPlugin(g, Options{SocketPath: sock, OnError: func(err error) {
		select {
		case reported <- err.Error():
		default:
		}
	}})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { defer close(done); _ = p.Run(ctx) }()
	// The second attempt starts only after Run handled the first close.
	waitFor(t, "a second connection attempt", 10*time.Second, func() bool { return p.epoch.Load() >= 2 })
	cancel()
	<-done
	for len(reported) > 0 {
		reports = append(reports, <-reported)
	}
	st := p.Connection()
	if !strings.Contains(st.LastError, "D10a") {
		t.Fatalf("last error %q, want the D10a Synchronize reason (reports: %q)", st.LastError, reports)
	}
	t.Logf("last error: %s; reports: %q", st.LastError, reports)
}

// CodeRabbit #1242: a late refusal from an older epoch does not replace a
// newer epoch's refusal.
func TestS9FollowupOlderRefusalKeepsNewest(t *testing.T) {
	c := NewConnTracker(nil)
	c.Refused(3, errors.New("refused on 3"))
	c.Refused(2, errors.New("late refusal on 2"))
	c.Closed(3, errors.New("closed 3"))
	if got := c.Status().LastError; got != "refused on 3" {
		t.Fatalf("last error %q, want the newest refusal", got)
	}
}

// scriptedRegGate answers Registration from script in order (the last
// answer repeats).
type scriptedRegGate struct {
	fakeGate
	calls  atomic.Int32
	script []error
}

func (g *scriptedRegGate) Registration() error {
	i := int(g.calls.Add(1)) - 1
	return g.script[min(i, len(g.script)-1)]
}

// rev-d LOW-B over the wire: a Configure refusal on connection 1, then a
// registration gate refusal in connect on the next attempt (no connection,
// no new epoch): the gate refusal is the last error, not masked by
// connection 1's kept refusal.
func TestS9FollowupGateRefusalAfterConfigureRefusal(t *testing.T) {
	requireBuildable(t)
	_, sock := wireRuntime(t, false)
	g := &scriptedRegGate{script: []error{nil, errors.New("configure-time refusal"), errors.New("connect-time refusal")}}
	p, err := NewPlugin(g, Options{SocketPath: sock})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { defer close(done); _ = p.Run(ctx) }()
	waitFor(t, "the gate refusal as the last error", 10*time.Second, func() bool {
		return strings.Contains(p.Connection().LastError, "connect-time refusal")
	})
	cancel()
	<-done
	if p.epoch.Load() != 1 {
		t.Fatalf("epoch %d: the gate refusal must make no connection", p.epoch.Load())
	}
}

// epochBumpGate refuses registration after moving the plugin to the next
// connection, as if a new connection began while Configure ran.
type epochBumpGate struct {
	fakeGate
	p *Plugin
}

func (g *epochBumpGate) Registration() error {
	g.p.epoch.Add(1)
	return errors.New("configure-time refusal")
}

// rev-d LOW-C: Configure stamps its refusal with the epoch read at entry,
// not a later connection's: the entry connection's close keeps the
// refusal, the later connection's close replaces it.
func TestS9FollowupConfigureRefusalEntryEpoch(t *testing.T) {
	requireBuildable(t)
	g := &epochBumpGate{}
	p, err := NewPlugin(g, Options{})
	if err != nil {
		t.Fatal(err)
	}
	g.p = p
	entry := p.epoch.Add(1)
	if _, err := p.Configure(t.Context(), "", "containerd", "2.2.0"); err == nil {
		t.Fatal("Configure accepted a refused registration")
	}
	if p.epoch.Load() != entry+1 {
		t.Fatalf("epoch %d, want %d (the gate did not move it)", p.epoch.Load(), entry+1)
	}
	p.conn.Closed(entry, errors.New("closed entry"))
	if got := p.Connection().LastError; !strings.Contains(got, "configure-time refusal") {
		t.Fatalf("entry connection's close: last error %q, want the Configure refusal", got)
	}
	p.conn.Closed(entry+1, errors.New("closed later"))
	if got := p.Connection().LastError; got != "closed later" {
		t.Fatalf("later connection's close: last error %q, want its own error", got)
	}
}

// rev-d LOW-D: once a registration cleared refusedEpoch (0), a late
// refusal from a connection older than the registered one is stale and
// does not replace the last error; a refusal on the registered connection
// or a newer one still does.
func TestS9FollowupStaleRefusalAfterRegistration(t *testing.T) {
	c := NewConnTracker(nil)
	c.Refused(3, errors.New("refused on 3"))
	c.Registered(3)
	c.Closed(2, errors.New("closed 2"))
	c.Refused(2, errors.New("late refusal on 2"))
	if got := c.Status().LastError; got != "closed 2" {
		t.Fatalf("last error %q, want the late refusal on 2 ignored", got)
	}
	c.Refused(4, errors.New("refused on 4"))
	if got := c.Status().LastError; got != "refused on 4" {
		t.Fatalf("last error %q, want the newer connection's refusal", got)
	}
}
