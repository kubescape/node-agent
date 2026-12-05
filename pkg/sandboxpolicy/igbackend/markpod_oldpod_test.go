package igbackend

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
)

// TestMarkPodOnARecordThatOwesAnUnbind (#1176 S2 follow-up): after a move
// whose unbind of the old cgroup failed (oldPod), MarkPod refuses both
// cgroups: the old one because the record now holds the new one, the new
// one because the owed unbind goes before any write and still fails. It
// never binds the new cgroup. Once the unbind succeeds, MarkPod retries it
// (oldPod cleared, the old entry gone) and still refuses a mark over the
// failed bind (errEntryNotCovering); EnsurePodBound then binds the target.
func TestMarkPodOnARecordThatOwesAnUnbind(t *testing.T) {
	ctx := context.Background()
	key, _ := Combination(strictPlan)
	moved := testPodBinding("u", podCgroup+1, strictPlan)
	for _, before := range []bool{true, false} {
		t.Run(fmt.Sprintf("before the delete %v", before), func(t *testing.T) {
			b, e := newGate(t)
			i := e.last()
			mustMark(t, b, strictPlan, seq(5, 5))
			if err := b.EnsurePodBound(ctx, "u"); err != nil {
				t.Fatal(err)
			}
			fail := func(err error) {
				if before {
					i.unbindBeforeErr = err
				} else {
					i.unbindErr = err
				}
			}
			fail(errors.New("unbind"))
			if err := b.BindPodsAt(ctx, []sandboxpolicy.PodBinding{moved}, seq(9, 9)); err == nil {
				t.Fatal("the unbind fails")
			}
			if p := b.pods["u"]; p == nil || p.oldPod == nil || p.oldPod.CgroupID != podCgroup || p.pod.CgroupID != podCgroup+1 {
				t.Fatalf("fixture: a record that owes the old cgroup's unbind: %+v", p)
			}

			// The old cgroup: the record holds the new one.
			if err := b.MarkPod(ctx, gatePod(strictPlan), seq(10, 10)); err == nil || !strings.Contains(err.Error(), "its record holds cgroup") {
				t.Fatalf("MarkPod of the old cgroup: %v", err)
			}
			// The new cgroup: the owed unbind runs first and fails.
			if err := b.MarkPod(ctx, moved, seq(10, 10)); err == nil || !strings.Contains(err.Error(), "unbinding its previous cgroup") {
				t.Fatalf("MarkPod of the new cgroup while the unbind fails: %v", err)
			}
			if i.binds[podCgroup+1] != 0 || b.pods["u"].oldPod == nil {
				t.Fatalf("nothing binds the new cgroup while the old one's unbind fails: %+v", b.pods["u"])
			}
			if c := b.ConfirmPod("u", podCgroup+1, strictPlan); c.State == sandboxpolicy.PodSectionConfirmed {
				t.Fatalf("ConfirmPod %+v", c)
			}

			// The unbind succeeds: MarkPod retries it, and still writes
			// no mark over the failed bind.
			fail(nil)
			if err := b.MarkPod(ctx, moved, seq(10, 10)); !errors.Is(err, errEntryNotCovering) {
				t.Fatalf("MarkPod after the unbind succeeds: %v", err)
			}
			if _, ok := i.entries[podCgroup]; ok || b.pods["u"].oldPod != nil {
				t.Fatalf("MarkPod retried the owed unbind: entries %v, record %+v", i.entries, b.pods["u"])
			}
			if i.binds[podCgroup+1] != 0 {
				t.Fatal("MarkPod bound the new cgroup")
			}
			if err := b.EnsurePodBound(ctx, "u"); err != nil {
				t.Fatal(err)
			}
			if i.entries[podCgroup+1].Slot != b.slots[key] {
				t.Fatalf("the target is bound: %+v", i.entries[podCgroup+1])
			}
			if c := b.ConfirmPod("u", podCgroup+1, strictPlan); c.State != sandboxpolicy.PodSectionConfirmed {
				t.Fatalf("ConfirmPod %+v", c)
			}
		})
	}
}
