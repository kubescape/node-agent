package startgate

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
)

// FU-S9-2: the close that follows a handler's refusal keeps the refusal as
// the last error; a close on an attempt with no refusal (or after a
// registration) replaces it, as before.
func TestS9FollowupLastErrorKeepsRefusal(t *testing.T) {
	c := NewConnTracker(nil)
	closed := errors.New("start gate: NRI connection: ttrpc: server closed")
	last := func() string { return c.Status().LastError }

	c.Attempt()
	c.Refused(errors.New("start gate: Synchronize failed for 1 of 1 pod sandboxes (D10a, not registering)"))
	c.Closed(closed)
	if !strings.Contains(last(), "D10a") {
		t.Fatalf("after a refusal and its close: last error %q, want the D10a reason", last())
	}

	// A new attempt with no refusal: its close is the reason.
	c.Attempt()
	c.Closed(closed)
	if last() != closed.Error() {
		t.Fatalf("a close with no refusal: last error %q, want %q", last(), closed)
	}

	// A refused Configure keeps its reason too.
	c.Attempt()
	c.Refused(errors.New("start gate: not registering: lifted"))
	c.Closed(closed)
	if !strings.Contains(last(), "not registering") {
		t.Fatalf("after a refused Configure: last error %q", last())
	}

	// A registration on the attempt: the later close replaces the last error.
	c.Attempt()
	c.Registered(1)
	c.Lost(1)
	c.Closed(errors.New("start gate: the NRI connection closed"))
	if last() != "start gate: the NRI connection closed" {
		t.Fatalf("a close after a registration: last error %q", last())
	}

	// A dial failure (no handler ran) is recorded; nil changes nothing.
	c.Attempt()
	c.Closed(errors.New("start gate: dial failed"))
	c.Closed(nil)
	c.Refused(nil)
	if last() != "start gate: dial failed" {
		t.Fatalf("a dial failure: last error %q", last())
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
