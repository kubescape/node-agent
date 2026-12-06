//go:build startgate_vmtest

package startgate

import (
	"context"
	"testing"
	"time"

	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
)

// Run records a dial failure (no socket) as the last error, and with no
// connection the gate is Unavailable past the grace. The grace runs from
// Run's start: a Run that starts late is Connecting at first (rev-e MEDIUM).
func TestS7RConnRunNoSocket(t *testing.T) {
	now := time.Unix(1000, 0)
	p := newPlugin(&fakeGate{classes: []sandboxpolicy.PodClassification{{}}}, Options{SocketPath: "/nonexistent/nri.sock"})
	p.conn.init(func() time.Time { return now })
	now = now.Add(RunStartBound + ConnectGrace)
	wantConn(t, p, ConnUnavailable, 0)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { defer close(done); _ = p.Run(ctx) }()
	deadline := time.Now().Add(10 * time.Second)
	for p.Connection().LastError == "" && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	<-done
	st := p.Connection()
	if st.LastError == "" || st.State != ConnConnecting {
		t.Fatalf("connection %+v", st)
	}
	now = now.Add(ConnectGrace)
	wantConn(t, p, ConnUnavailable, 0)
}
