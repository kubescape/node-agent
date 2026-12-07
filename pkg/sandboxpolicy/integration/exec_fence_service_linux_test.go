//go:build linux

package integration

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"

	rf "github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/restartfence"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
)

// fencedStopService is stopTestService with a registered fake fence. Every
// fence call, the pin removal, the backend close and the runtime close are
// recorded in one sequence.
func fencedStopService(t *testing.T, snapshot rf.Snapshot, armErr error) (*Service, *serviceTestBackend, *stopRecordingWriter, *[]string) {
	t.Helper()
	writer := &stopRecordingWriter{}
	s, b, _ := stopTestService(t, writer)
	calls := []string{}
	f := &startupFenceFake{calls: &calls, snapshot: snapshot, armErr: armErr}
	s.execFence = newExecFenceManager(t.Context(), "unused", "unused", "unused", func(context.Context, string) (execFenceStartup, error) { return f, nil })
	old := removeRestartPins
	removeRestartPins = func() error { calls = append(calls, "pins"); return nil }
	t.Cleanup(func() { removeRestartPins = old })
	b.onClose = func() { calls = append(calls, "backend-close") }
	s.closeRuntime = func() error { calls = append(calls, "runtime-close"); return nil }
	s.uninstallDecided, s.uninstall = true, true
	// An authorized uninstall: with the start gate enabled, only a lift lets
	// the uninstall remove the pins (S6); without it, no effect.
	s.sectionsLifted.Store(true)
	s.refresh(t.Context())
	return s, b, writer, &calls
}

// stopReasons lists the Ready reasons of the AgentStopping writes.
func stopReasons(w *stopRecordingWriter) []string {
	var reasons []string
	for _, write := range w.snapshot() {
		if r := write.conditions[0].Reason; r == sandboxpolicy.AgentStoppingReason || r == sandboxpolicy.AgentStoppingUnconfirmedReason {
			reasons = append(reasons, r)
		}
	}
	return reasons
}

// Close arms and verifies the fence before it removes the pins after an
// uninstall, reports the armed fence, and only then closes the backends.
func TestServiceCloseArmsFenceBeforePinsAndBackends(t *testing.T) {
	s, b, writer, calls := fencedStopService(t, rf.Snapshot{Owner: 17}, nil)
	if err := s.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	want := []string{"register", "snapshot", "arm", "snapshot", "pins", "backend-close", "runtime-close", "close"}
	if !reflect.DeepEqual(*calls, want) || b.closes != 1 {
		t.Fatalf("calls %v, want %v (closes %d)", *calls, want, b.closes)
	}
	if got := stopReasons(writer); !reflect.DeepEqual(got, []string{sandboxpolicy.AgentStoppingReason}) {
		t.Fatalf("stop reports %v, want the attested fence", got)
	}
}

// An adopted fence that is not armed (retired here) is never reported as
// armed. A refused fence (the product engine ran without it) reports the
// withdrawn AgentStopping.
func TestServiceCloseUnarmedFenceReportsUnconfirmed(t *testing.T) {
	s, _, writer, calls := fencedStopService(t, rf.Snapshot{Owner: 17, Retired: true}, nil)
	if err := s.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	for _, c := range *calls {
		if c == "arm" {
			t.Fatalf("retired fence armed: %v", *calls)
		}
	}
	if got := stopReasons(writer); !reflect.DeepEqual(got, []string{sandboxpolicy.AgentStoppingUnconfirmedReason}) {
		t.Fatalf("stop reports %v, want unconfirmed", got)
	}

	refused, _, refusedWriter, _ := fencedStopService(t, rf.Snapshot{Owner: 17}, nil)
	refused.execFence = newExecFenceManager(t.Context(), "unused", "unused", "unused", func(context.Context, string) (execFenceStartup, error) {
		return nil, errors.New("not provisioned")
	})
	if err := refused.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := stopReasons(refusedWriter); !reflect.DeepEqual(got, []string{sandboxpolicy.AgentStoppingReason}) {
		t.Fatalf("refused fence stop reports %v, want withdrawn", got)
	}
	for _, write := range refusedWriter.snapshot() {
		if c := write.conditions[0]; c.Reason == sandboxpolicy.AgentStoppingReason && !strings.Contains(c.Message, "enforcement is withdrawn") {
			t.Fatalf("refused fence stop message %q, want withdrawn", c.Message)
		}
	}
}

// When arming fails, Close returns before any backend, runtime or fence
// close: the backends keep their links until the process exits. The pinned
// sets still go after an uninstall. The last Ready status is still replaced
// by AgentStoppingUnconfirmed: nothing attests protection any more.
func TestServiceCloseArmFailureRetainsBackends(t *testing.T) {
	armErr := errors.New("arm failed")
	s, b, writer, calls := fencedStopService(t, rf.Snapshot{Owner: 17}, armErr)
	err := s.Close(t.Context())
	if !errors.Is(err, armErr) || !strings.Contains(err.Error(), "not armed") {
		t.Fatalf("Close() = %v, want the arm failure", err)
	}
	want := []string{"register", "snapshot", "arm", "pins"}
	if !reflect.DeepEqual(*calls, want) || b.closes != 0 {
		t.Fatalf("calls %v, want %v (closes %d)", *calls, want, b.closes)
	}
	if got := stopReasons(writer); !reflect.DeepEqual(got, []string{sandboxpolicy.AgentStoppingUnconfirmedReason}) {
		t.Fatalf("stop reports after a failed arm %v, want unconfirmed", got)
	}
}

// A NewService that fails after its backends exist arms the fence before
// closing them, and retains them when arming fails.
func TestCleanupAfterProductArmsBeforeClosingBackends(t *testing.T) {
	for _, tc := range []struct {
		name    string
		armErr  error
		refused bool
		want    []string
	}{
		{"armed", nil, false, []string{"register", "snapshot", "arm", "snapshot", "backend-close", "close", "runtime-close"}},
		{"arm failed", errors.New("arm failed"), false, []string{"register", "snapshot", "arm", "close", "runtime-close"}},
		{"refused", nil, true, []string{"backend-close", "runtime-close"}},
	} {
		for _, active := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s active=%v", tc.name, active), func(t *testing.T) {
				stubExecFenceGate(t, sandboxpolicy.ExecFenceGate{Active: active})
				calls := []string{}
				f := &startupFenceFake{calls: &calls, snapshot: rf.Snapshot{Owner: 17}, armErr: tc.armErr}
				s := &Service{closeRuntime: func() error { calls = append(calls, "runtime-close"); return nil }}
				s.execFence = newExecFenceManager(t.Context(), "unused", "unused", "unused", func(context.Context, string) (execFenceStartup, error) {
					if tc.refused {
						return nil, errors.New("not provisioned")
					}
					return f, nil
				})
				b := &serviceTestBackend{onClose: func() { calls = append(calls, "backend-close") }}
				setup := len(calls)
				err := s.cleanupAfterProduct(t.Context(), b)
				want, wantErr := tc.want, tc.armErr
				if !active {
					// A dormant fence has nothing to arm: cleanup only closes
					// the backends and the runtime.
					want, wantErr = append(calls[:setup:setup], "backend-close", "runtime-close"), nil
				}
				if !errors.Is(err, wantErr) || (wantErr == nil) != (err == nil) {
					t.Fatalf("cleanupAfterProduct() = %v, want %v", err, wantErr)
				}
				if !reflect.DeepEqual(calls, want) {
					t.Fatalf("calls %v, want %v", calls, want)
				}
			})
		}
	}
}
