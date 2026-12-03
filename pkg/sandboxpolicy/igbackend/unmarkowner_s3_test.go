package igbackend

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
)

// TestUnmarkPodOtherCgroupRefusal pins the refusal text the start gate's
// unmark reads (integration.recordHoldsOther): UnmarkPod of a cgroup the
// pod's record does not hold says "its record holds cgroup", and is not a
// stale refusal; the record stays.
func TestUnmarkPodOtherCgroupRefusal(t *testing.T) {
	b, _ := newGate(t)
	b.SetStartGate(true)
	mustMark(t, b, strictPlan, seq(1, 1))
	err := b.UnmarkPod(context.Background(), "u", podCgroup+1, seq(2, 2))
	if err == nil || !strings.Contains(err.Error(), "its record holds cgroup") || errors.Is(err, sandboxpolicy.ErrStaleSequence) {
		t.Fatalf("UnmarkPod of another cgroup: %v", err)
	}
	if b.pods["u"] == nil {
		t.Fatal("a refused unmark removed the record")
	}
}
