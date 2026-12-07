package startgate

import (
	"context"
	"errors"
	"net"
	"slices"
	"strconv"
	"sync/atomic"
	"testing"
	"time"
)

// requireBuildable skips a test that needs the start gate built when the
// build constant is false (the kill switch). In the normal build it is true
// and nothing skips; TestS9ConstantFalseNeverDials and the marker test
// never call it.
func requireBuildable(t *testing.T) {
	t.Helper()
	if !Buildable() {
		t.Skip("the start gate is not buildable: startGateBuildable is false")
	}
}

// TestS5ReviewV2N3BuildMarker (S5 review v2 N3): the binary-level marker
// follows the constant (the release gate greps release binaries for it),
// and its init keeps it reachable.
func TestS5ReviewV2N3BuildMarker(t *testing.T) {
	want := "kubescape-startgate-buildable=" + strconv.FormatBool(startGateBuildable)
	if buildMarker != want || buildMarkerSink.Load() == nil || *buildMarkerSink.Load() != buildMarker {
		t.Fatalf("marker %q, want %q", buildMarker, want)
	}
	if Buildable() != startGateBuildable {
		t.Fatalf("Buildable %v, constant %v", Buildable(), startGateBuildable)
	}
}

// TestS5VMTestBuildRegistrationGate: with the gate buildable, Run dials only while the registration gate holds; each
// connection attempt is a new epoch, and its end is recorded
// (SetNRIDisconnected) whether or not the stub saw it close. The dialer is a
// fake: no socket is opened.
func TestS5VMTestBuildRegistrationGate(t *testing.T) {
	requireBuildable(t)
	g := &fakeGate{registerErr: errors.New("informers not synced")}
	var dials atomic.Int32
	p, err := NewPlugin(g, Options{SocketPath: t.TempDir() + "/nri.sock"})
	if err != nil {
		t.Fatal(err)
	}
	p.opts.dial = func(string) (net.Conn, error) {
		dials.Add(1)
		return nil, errors.New("no socket in a unit test")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 1500*time.Millisecond)
	defer cancel()
	if err := p.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if dials.Load() != 0 || g.count("Registration") == 0 || len(g.disconnects) != 0 || p.epoch.Load() != 0 {
		t.Fatalf("closed gate: dials %d, calls %v, disconnects %v, epoch %d", dials.Load(), g.calls, g.disconnects, p.epoch.Load())
	}
	g.registerErr = nil
	ctx, cancel = context.WithTimeout(t.Context(), 2500*time.Millisecond)
	defer cancel()
	if err := p.Run(ctx); err != nil {
		t.Fatal(err)
	}
	n := dials.Load()
	if n < 2 {
		t.Fatalf("open gate: %d dials, want at least 2 (a retry)", n)
	}
	want := make([]uint64, 0, n)
	for e := uint64(1); e <= uint64(n); e++ {
		want = append(want, e)
	}
	if !slices.Equal(g.disconnects, want) {
		t.Fatalf("disconnects %v, want one per epoch %v", g.disconnects, want)
	}
}

// TestS9ConstantFalseNeverDials (S9 review LOW-4): the kill switch. With
// the constant false (buildable, the test hook), Buildable reports it,
// NewPlugin returns ErrNotBuildable before it touches the gate, and Run
// refuses without a registration check or a dial.
func TestS9ConstantFalseNeverDials(t *testing.T) {
	buildable = false
	t.Cleanup(func() { buildable = startGateBuildable })
	if Buildable() {
		t.Fatal("Buildable ignores the constant")
	}
	g := &fakeGate{}
	var dials atomic.Int32
	p, err := NewPlugin(g, Options{SocketPath: t.TempDir() + "/nri.sock"})
	if !errors.Is(err, ErrNotBuildable) || p != nil {
		t.Fatalf("NewPlugin = %v, %v; want ErrNotBuildable", p, err)
	}
	// Even a plugin built behind NewPlugin's back never runs.
	q := newPlugin(g, Options{dial: func(string) (net.Conn, error) {
		dials.Add(1)
		return nil, errors.New("no socket in a unit test")
	}})
	if err := q.Run(t.Context()); !errors.Is(err, ErrNotBuildable) {
		t.Fatalf("Run = %v, want ErrNotBuildable", err)
	}
	if dials.Load() != 0 || len(g.calls) != 0 || len(g.disconnects) != 0 {
		t.Fatalf("dials %d, gate calls %v, disconnects %v", dials.Load(), g.calls, g.disconnects)
	}
}
