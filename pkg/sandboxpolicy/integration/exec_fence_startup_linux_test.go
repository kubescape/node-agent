//go:build linux

package integration

import (
	"context"
	"errors"
	"reflect"
	"testing"

	rf "github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/restartfence"
)

// Embedding an uninitialized kernel makes any unexpected census or handoff call
// fail rather than silently succeed. Startup may only register and close it;
// reads and arming are explicitly observed below.
type startupFenceFake struct {
	execFenceKernel
	calls       *[]string
	registerErr error
	closeErr    error
	armErr      error
	snapshot    rf.Snapshot
}

func (f *startupFenceFake) Register() (uint64, error) {
	*f.calls = append(*f.calls, "register")
	return 17, f.registerErr
}
func (f *startupFenceFake) Snapshot() (rf.Snapshot, error) {
	*f.calls = append(*f.calls, "snapshot")
	return f.snapshot, nil
}
func (f *startupFenceFake) Arm() error {
	*f.calls = append(*f.calls, "arm")
	return f.armErr
}
func (f *startupFenceFake) Close() error {
	*f.calls = append(*f.calls, "close")
	return f.closeErr
}

func TestExecFenceStartupOpensOnceWithExactContextBeforeRegister(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var calls []string
	f := &startupFenceFake{calls: &calls, snapshot: rf.Snapshot{Owner: 17, LiveIncarnation: 17}}
	m := newExecFenceManager(ctx, "unused-fence-root", "unused-proc-root", "unused-cgroup-root", func(gotCtx context.Context, root string) (execFenceStartup, error) {
		calls = append(calls, "open")
		if gotCtx != ctx || root != "unused-fence-root" {
			t.Fatalf("opener received context %v and root %q; want exact supplied values", gotCtx, root)
		}
		return f, nil
	})
	if err := m.Refusal(); err != nil {
		t.Fatalf("successful registration refused: %v", err)
	}
	if want := []string{"open", "register"}; !reflect.DeepEqual(calls, want) {
		t.Fatalf("startup calls = %v, want %v (no eager snapshot or arm)", calls, want)
	}
	got, err := m.Snapshot()
	if err != nil || !reflect.DeepEqual(got, f.snapshot) {
		t.Fatalf("Snapshot() = %+v, %v; want registered snapshot %+v", got, err, f.snapshot)
	}
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	if want := []string{"open", "register", "snapshot", "close"}; !reflect.DeepEqual(calls, want) {
		t.Fatalf("calls = %v, want %v", calls, want)
	}
}

func TestExecFenceStartupOpenRefusalIsStickyAndNeverRegisters(t *testing.T) {
	refusal := errors.New("designated admission refused")
	var calls []string
	f := &startupFenceFake{calls: &calls, snapshot: rf.Snapshot{Owner: 17}}
	m := newExecFenceManager(t.Context(), "unused", "unused", "unused", func(context.Context, string) (execFenceStartup, error) {
		calls = append(calls, "open")
		return f, refusal
	})
	for i := 0; i < 2; i++ {
		if !errors.Is(m.Refusal(), refusal) {
			t.Fatalf("Refusal() = %v, want %v", m.Refusal(), refusal)
		}
		got, err := m.Snapshot()
		if !errors.Is(err, refusal) || !reflect.DeepEqual(got, rf.Snapshot{}) {
			t.Fatalf("refused Snapshot() = %+v, %v", got, err)
		}
		armed, err := m.ArmAndVerify()
		if armed || !errors.Is(err, refusal) {
			t.Fatalf("refused ArmAndVerify() = %v, %v", armed, err)
		}
	}
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(m.Refusal(), refusal) {
		t.Fatalf("Close changed open refusal: %v", m.Refusal())
	}
	if want := []string{"open"}; !reflect.DeepEqual(calls, want) {
		t.Fatalf("calls = %v, want %v; no retry, registration, snapshot, arm or acquired handle", calls, want)
	}
}

// A registration refusal closes the opened handle at startup, without Arm
// (after reading whether another incarnation is live).
func TestExecFenceStartupRegisterRefusalClosesHandleWithoutArm(t *testing.T) {
	refusal := errors.New("registration proof changed")
	var calls []string
	f := &startupFenceFake{calls: &calls, registerErr: refusal, snapshot: rf.Snapshot{Owner: 17}}
	m := newExecFenceManager(t.Context(), "unused", "unused", "unused", func(context.Context, string) (execFenceStartup, error) {
		calls = append(calls, "open")
		return f, nil
	})
	for i := 0; i < 2; i++ {
		if !errors.Is(m.Refusal(), refusal) {
			t.Fatalf("Refusal() = %v, want %v", m.Refusal(), refusal)
		}
		got, err := m.Snapshot()
		if !errors.Is(err, refusal) || !reflect.DeepEqual(got, rf.Snapshot{}) {
			t.Fatalf("refused Snapshot() = %+v, %v", got, err)
		}
		armed, err := m.ArmAndVerify()
		if armed || !errors.Is(err, refusal) {
			t.Fatalf("refused ArmAndVerify() = %v, %v", armed, err)
		}
	}
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	if want := []string{"open", "register", "snapshot", "close"}; !reflect.DeepEqual(calls, want) {
		t.Fatalf("calls = %v, want %v; no retry, arm or protection publication", calls, want)
	}
	if _, err := m.Snapshot(); err == nil {
		t.Fatal("closed refused manager published a snapshot")
	}
}

func TestExecFenceStartupCloseFailureStillRefusesFurtherProtection(t *testing.T) {
	closeErr := errors.New("close failed")
	var calls []string
	f := &startupFenceFake{calls: &calls, closeErr: closeErr}
	m := newExecFenceManager(t.Context(), "unused", "unused", "unused", func(context.Context, string) (execFenceStartup, error) { return f, nil })
	if err := m.Close(); !errors.Is(err, closeErr) {
		t.Fatalf("Close() = %v, want %v", err, closeErr)
	}
	if m.Refusal() == nil {
		t.Fatal("close failure did not refuse manager")
	}
	got, err := m.Snapshot()
	if err == nil || !reflect.DeepEqual(got, rf.Snapshot{}) {
		t.Fatalf("closed Snapshot() = %+v, %v", got, err)
	}
	if armed, err := m.ArmAndVerify(); armed || err == nil {
		t.Fatalf("closed ArmAndVerify() = %v, %v", armed, err)
	}
	if want := []string{"register", "close"}; !reflect.DeepEqual(calls, want) {
		t.Fatalf("calls = %v, want %v", calls, want)
	}
}
