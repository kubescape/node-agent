package integration

import (
	"context"
	"errors"
	"reflect"
	"testing"

	"github.com/kubescape/go-logger/helpers"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
)

// settleHoldRecord is one logSettleHold call.
type settleHoldRecord struct {
	warning bool
	message string
	fields  map[string]any
}

// recordSettleHolds replaces logSettleHold for the test and returns the
// calls it records.
func recordSettleHolds(t *testing.T) *[]settleHoldRecord {
	t.Helper()
	var records []settleHoldRecord
	previous := logSettleHold
	logSettleHold = func(warning bool, message string, details ...helpers.IDetails) {
		fields := map[string]any{}
		for _, d := range details {
			fields[d.Key()] = d.Value()
		}
		records = append(records, settleHoldRecord{warning, message, fields})
	}
	t.Cleanup(func() { logSettleHold = previous })
	return &records
}

// adoptingTestBackend is serviceTestBackend reporting adopted slots.
type adoptingTestBackend struct {
	*serviceTestBackend
	adopted []sandboxpolicy.AdoptedSlot
}

func (b adoptingTestBackend) Adopted() []sandboxpolicy.AdoptedSlot { return b.adopted }

const (
	settleHoldNoAdopted = "sandbox binding snapshot incomplete (containers not yet bound, claimed by no pod or missing from runtime discovery); no adopted kernel binding waits for restart survival to settle"
	settleHoldAdopted   = "sandbox restart survival: not settling while the binding snapshot is incomplete (containers not yet bound, claimed by no pod or missing from runtime discovery); adopted kernel bindings of sections not yet settled are kept"
)

// A settle held back by pending containers alone (selected, not yet
// correlated) is logged, as information, with both counts, once when it
// starts and again when a count changes; a failed refresh does not log
// again, and a complete snapshot settles without a log.
func TestServiceSettleHoldByPendingContainersIsLogged(t *testing.T) {
	s, b := testService(t)
	records := recordSettleHolds(t)
	bound := serviceBinding()
	late := bound
	late.ContainerID, late.CgroupID, late.PID, late.MountNamespace = "late-id", 43, 11, 100
	pendingSnapshot := func(n int) func(context.Context) ([]sandboxpolicy.Binding, error) {
		return func(context.Context) ([]sandboxpolicy.Binding, error) {
			return []sandboxpolicy.Binding{bound}, &sandboxpolicy.BindingPendingError{Containers: n, Live: []sandboxpolicy.Binding{late}}
		}
	}
	want := []settleHoldRecord{}
	check := func(step string, settles int) {
		t.Helper()
		if !reflect.DeepEqual(*records, want) {
			t.Fatalf("%s: logged %+v, want %+v", step, *records, want)
		}
		if b.settles != settles {
			t.Fatalf("%s: %d settles, want %d", step, b.settles, settles)
		}
	}
	s.snapshot = pendingSnapshot(1)
	s.refresh(t.Context())
	s.refresh(t.Context())
	want = append(want, settleHoldRecord{false, settleHoldNoAdopted, map[string]any{"pendingContainers": 1, "unclaimedContainers": 0, "missingContainers": 0}})
	check("one pending", 0)
	s.snapshot = pendingSnapshot(2)
	s.refresh(t.Context())
	want = append(want, settleHoldRecord{false, settleHoldNoAdopted, map[string]any{"pendingContainers": 2, "unclaimedContainers": 0, "missingContainers": 0}})
	check("two pending", 0)
	s.snapshot = func(context.Context) ([]sandboxpolicy.Binding, error) { return nil, errors.New("API unavailable") }
	s.refresh(t.Context())
	s.snapshot = pendingSnapshot(2)
	s.refresh(t.Context())
	check("failed refresh in between", 0)
	s.snapshot = func(context.Context) ([]sandboxpolicy.Binding, error) { return []sandboxpolicy.Binding{bound}, nil }
	s.refresh(t.Context())
	check("complete", 1)
	s.snapshot = pendingSnapshot(1)
	s.refresh(t.Context())
	want = append(want, settleHoldRecord{false, settleHoldNoAdopted, map[string]any{"pendingContainers": 1, "unclaimedContainers": 0, "missingContainers": 0}})
	check("pending again", 1)
	// A container missing from runtime discovery alone holds it too. The
	// verdicts of its kept binding still correlate, by container ID and by
	// cgroup, with the pod's current labels and the same runtime identity.
	s.snapshot = func(context.Context) ([]sandboxpolicy.Binding, error) {
		return []sandboxpolicy.Binding{}, &sandboxpolicy.BindingPendingError{Missing: []sandboxpolicy.Binding{{Runtime: bound.Runtime, ContainerID: bound.ContainerID, PodUID: bound.PodUID, PodLabels: map[string]string{"app": "changed"}, NamespaceLabels: map[string]string{"team": "changed"}}}}
	}
	s.refresh(t.Context())
	want = append(want, settleHoldRecord{false, settleHoldNoAdopted, map[string]any{"pendingContainers": 0, "unclaimedContainers": 0, "missingContainers": 1}})
	check("missing", 1)
	s.mu.Lock()
	defer s.mu.Unlock()
	kept := bound
	kept.PreExisting = s.bindings[bound.ContainerID].PreExisting
	kept.PodLabels, kept.NamespaceLabels = map[string]string{"app": "changed"}, map[string]string{"team": "changed"}
	for index, got := range map[string]sandboxpolicy.Binding{"container ID": s.bindings[bound.ContainerID], "cgroup": s.cgroups[bound.CgroupID]} {
		if !reflect.DeepEqual(got, kept) {
			t.Fatalf("missing container by %s: %+v, want %+v", index, got, kept)
		}
	}
}

// A settle held back by an unclaimed container is a warning. Its message
// claims that restart survival keeps adopted kernel bindings only while a
// section reports adopted slots not yet settled; otherwise (restart survival
// off, or every section settled) it says that no adopted binding waits.
func TestServiceSettleHoldWarningFollowsAdoption(t *testing.T) {
	unclaimed := serviceBinding()
	unclaimed.ContainerID, unclaimed.CgroupID = "unclaimed-id", 44
	snapshot := func(context.Context) ([]sandboxpolicy.Binding, error) {
		return []sandboxpolicy.Binding{}, &sandboxpolicy.BindingPendingError{Unclaimed: []sandboxpolicy.Binding{unclaimed}}
	}
	for _, tc := range []struct {
		name    string
		adopted []sandboxpolicy.AdoptedSlot
		want    settleHoldRecord
	}{
		{"no adoption reporter", nil, settleHoldRecord{true, settleHoldNoAdopted, map[string]any{"pendingContainers": 0, "unclaimedContainers": 1, "missingContainers": 0}}},
		{"nothing adopted", []sandboxpolicy.AdoptedSlot{}, settleHoldRecord{true, settleHoldNoAdopted, map[string]any{"pendingContainers": 0, "unclaimedContainers": 1, "missingContainers": 0}}},
		{"two adopted slots", []sandboxpolicy.AdoptedSlot{{Section: sandboxpolicy.SectionNetwork, Slot: 1}, {Section: sandboxpolicy.SectionFile, Slot: 2}}, settleHoldRecord{true, settleHoldAdopted, map[string]any{"pendingContainers": 0, "unclaimedContainers": 1, "missingContainers": 0, "adoptedSlots": 2}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, b := testService(t)
			if tc.adopted != nil {
				s.backend = adoptingTestBackend{b, tc.adopted}
			}
			records := recordSettleHolds(t)
			s.snapshot = snapshot
			s.refresh(t.Context())
			s.refresh(t.Context())
			if want := []settleHoldRecord{tc.want}; !reflect.DeepEqual(*records, want) {
				t.Fatalf("logged %+v, want %+v", *records, want)
			}
			if b.settles != 0 {
				t.Fatalf("%d settles while an unclaimed container is live", b.settles)
			}
		})
	}
}
