package igbackend

import (
	"context"
	"errors"
	"github.com/kubescape/node-agent/pkg/ebpf/gadgets/common/enforcement"
	api "github.com/kubescape/storage/pkg/apis/sandbox/v1alpha1"
	"testing"
	"time"

	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
)

// TestFU2SurvivalOffIsPinnedSetsKept (batch 17 follow-up, the cgroup-ID
// watermark): restart survival that could not read the previous runs' sets
// answers AdoptedPending with an error that wraps
// sandboxpolicy.ErrPinnedSetsKept, the one SectionBackend narrows by its
// watermark. Any other error does not wrap it.
func TestFU2SurvivalOffIsPinnedSetsKept(t *testing.T) {
	b, _ := newGate(t)
	off := errors.New("privilege restart survival off for this run, pinned sets kept: EIO")
	b.pins, b.survivalOff = nil, off
	_, err := b.AdoptedPending(podCgroup, time.Now().Add(time.Minute))
	if !errors.Is(err, sandboxpolicy.ErrPinnedSetsKept) || !errors.Is(err, off) {
		t.Fatalf("survival off: %v, want ErrPinnedSetsKept and the cause", err)
	}
	b2, _ := newGate(t)
	b2.instance = nil
	b2.pins.settled = false
	if _, err := b2.AdoptedPending(podCgroup, time.Now().Add(time.Minute)); err == nil || errors.Is(err, sandboxpolicy.ErrPinnedSetsKept) {
		t.Fatalf("no instance: %v, want an error that is not ErrPinnedSetsKept", err)
	}
}

// TestFU2ProveNRICgroup (rev-a MEDIUM on #1176 4802130614): a cgroup
// Synchronize held back only for sandboxes removed since is proven for that
// Synchronize by this run's classification at or after its sequence, for
// that same completion, with the gate on (owner batch 12). Once proven, the
// previous run's Strict pending mark on it is covered.
func TestFU2ProveNRICgroup(t *testing.T) {
	const other = podCgroup + 1
	for _, tt := range []struct {
		name  string
		setup func(b *PrivilegeBackend)
		epoch uint64
		seq   sandboxpolicy.Seq
		want  bool
	}{
		{name: "at Synchronize's sequence", epoch: 1, seq: seq(3, 3), want: true,
			setup: func(b *PrivilegeBackend) { b.SetStartGate(true); b.SetNRISynced(1, nil); b.SetNRISyncSeq(1, seq(3, 3)) }},
		{name: "after it", epoch: 1, seq: seq(3, 4), want: true,
			setup: func(b *PrivilegeBackend) { b.SetStartGate(true); b.SetNRISynced(1, nil); b.SetNRISyncSeq(1, seq(3, 3)) }},
		{name: "before it", epoch: 1, seq: seq(3, 2),
			setup: func(b *PrivilegeBackend) { b.SetStartGate(true); b.SetNRISynced(1, nil); b.SetNRISyncSeq(1, seq(3, 3)) }},
		{name: "incomparable", epoch: 1, seq: seq(4, 2),
			setup: func(b *PrivilegeBackend) { b.SetStartGate(true); b.SetNRISynced(1, nil); b.SetNRISyncSeq(1, seq(3, 3)) }},
		{name: "no sequence for the completion", epoch: 1, seq: seq(3, 3),
			setup: func(b *PrivilegeBackend) { b.SetStartGate(true); b.SetNRISynced(1, nil) }},
		{name: "another completion", epoch: 1, seq: seq(3, 3),
			setup: func(b *PrivilegeBackend) {
				b.SetStartGate(true)
				b.SetNRISynced(2, nil)
				b.SetNRISyncSeq(2, seq(3, 3))
			}},
		{name: "disconnected", epoch: 1, seq: seq(3, 3),
			setup: func(b *PrivilegeBackend) {
				b.SetStartGate(true)
				b.SetNRISynced(1, nil)
				b.SetNRISyncSeq(1, seq(3, 3))
				b.SetNRIDisconnected(1)
			}},
		{name: "gate off", epoch: 1, seq: seq(3, 3),
			setup: func(b *PrivilegeBackend) { b.SetNRISynced(1, nil); b.SetNRISyncSeq(1, seq(3, 3)) }},
		{name: "not synced", epoch: 1, seq: seq(3, 3),
			setup: func(b *PrivilegeBackend) { b.SetStartGate(true) }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			b, _ := newGate(t)
			tt.setup(b)
			if got := b.ProveNRICgroup(tt.epoch, podCgroup, tt.seq, time.Now().Add(time.Minute)); got != tt.want {
				t.Fatalf("ProveNRICgroup = %v, want %v", got, tt.want)
			}
			b.mu.Lock()
			covered, otherCovered := b.pendingCovered(podCgroup, true, true), b.pendingCovered(other, true, true)
			b.mu.Unlock()
			if covered != tt.want || otherCovered {
				t.Fatalf("pending mark covered %v (other cgroup %v), want %v (false)", covered, otherCovered, tt.want)
			}
		})
	}
	b, _ := newGate(t)
	b.SetStartGate(true)
	b.SetNRISynced(1, nil)
	b.SetNRISyncSeq(1, seq(3, 3))
	if b.ProveNRICgroup(1, 0, seq(3, 3), time.Now().Add(time.Minute)) {
		t.Fatal("cgroup 0 was proven")
	}
}

// TestFU2ProveNRICgroupBusy (PR #1231 Copilot 4812087571): with the owner
// mutex held (a hold worker compiling or publishing a slot), the prove
// returns false by its deadline and records nothing; once the mutex is
// free, the same prove is recorded.
func TestFU2ProveNRICgroupBusy(t *testing.T) {
	b, _ := newGate(t)
	b.SetStartGate(true)
	b.SetNRISynced(1, nil)
	b.SetNRISyncSeq(1, seq(3, 3))
	b.mu.Lock()
	done := make(chan bool, 1)
	start := time.Now()
	go func() { done <- b.ProveNRICgroup(1, podCgroup, seq(3, 3), time.Now().Add(50*time.Millisecond)) }()
	select {
	case got := <-done:
		if got {
			t.Fatal("a prove with the owner busy was recorded")
		}
	case <-time.After(10 * time.Second):
		b.mu.Unlock()
		t.Fatal("the prove waited for the owner past its deadline")
	}
	if waited := time.Since(start); waited < 50*time.Millisecond {
		t.Fatalf("the prove gave up after %v, before its deadline", waited)
	}
	proven := b.nriProven[podCgroup] // mu is held here
	b.mu.Unlock()
	if proven {
		t.Fatal("a busy prove recorded the cgroup")
	}
	if !b.ProveNRICgroup(1, podCgroup, seq(3, 3), time.Now()) {
		t.Fatal("with the owner free, a passed deadline still gets one try")
	}
}

// TestFU2StaleListingKeepsNewerRefusal (PR #1231 CodeRabbit 4813351890):
// a listing at (10,10) asks for plan B and is refused (another set at an
// equal sequence, owner batch 16). A stale listing at (4,4) asking for B
// again must not lower that refusal, nor may its reset drop it, so a later
// MarkPod of the record's own plan A at (6,6), newer than the stale
// listing but not the refusing one, leaves the pod faulted: the record
// does not hold the newest asked plan B. A mark newer than (10,10) clears it.
func TestFU2StaleListingKeepsNewerRefusal(t *testing.T) {
	ctx := context.Background()
	b, _ := newGate(t)
	if err := b.Prepare(ctx, []sandboxpolicy.Plan{strictPlan, strictPlan2}); err != nil {
		t.Fatal(err)
	}
	mustMark(t, b, strictPlan, seq(10, 10))
	if err := b.EnsurePodBound(ctx, "u"); err != nil {
		t.Fatal(err)
	}
	if err := b.BindPodsAt(ctx, []sandboxpolicy.PodBinding{gatePod(strictPlan2)}, seq(10, 10)); !errors.Is(err, sandboxpolicy.ErrStaleSequence) {
		t.Fatalf("setup: another set at an equal sequence must be refused: %v", err)
	}
	if err := b.BindPodsAt(ctx, []sandboxpolicy.PodBinding{gatePod(strictPlan2)}, seq(4, 4)); !errors.Is(err, sandboxpolicy.ErrStaleSequence) {
		t.Fatalf("setup: a stale listing must be refused: %v", err)
	}
	if p := b.pods["u"]; !p.refusedPlan || p.refusedSeq == nil || *p.refusedSeq != seq(10, 10) {
		t.Fatalf("a stale refusal lowered the newer one: refused %v at %v", p.refusedPlan, p.refusedSeq)
	}
	// A stale listing asking for the record's own plan is no newer than
	// the refusing one either: the refusal stays.
	_ = b.BindPodsAt(ctx, []sandboxpolicy.PodBinding{gatePod(strictPlan)}, seq(4, 4))
	if !b.pods["u"].refusedPlan {
		t.Fatal("a stale listing's reset dropped a newer listing's refusal")
	}
	mustMark(t, b, strictPlan, seq(6, 6))
	if confirmed, faulted := b.BoundPodPlans(); !b.pods["u"].refusedPlan || len(confirmed) != 0 || len(faulted) != 1 {
		t.Fatalf("a mark older than the refusing listing: refused %v, confirmed %d faulted %d; want still faulted", b.pods["u"].refusedPlan, len(confirmed), len(faulted))
	}
	mustMark(t, b, strictPlan, seq(11, 11))
	if b.pods["u"].refusedPlan {
		t.Fatal("a mark newer than the refusing listing did not clear the refusal")
	}
}

// TestFU2ProveNeedsTheNewestClassification (PR #1231 CodeRabbit
// 4813351923): a re-proof records only a classification that is still
// current when it is recorded: none older than, or incomparable with, the
// newest sequence a write brought to this owner (a refresh's bind, a mark
// or an unmark, refused or not). The pod may have turned Strict in
// between; the cgroup stays queued and is classified again.
func TestFU2ProveNeedsTheNewestClassification(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name  string
		write func(b *PrivilegeBackend)
	}{
		{name: "bind", write: func(b *PrivilegeBackend) { _ = b.BindPodsAt(ctx, nil, seq(5, 5)) }},
		{name: "mark", write: func(b *PrivilegeBackend) { _ = b.MarkPod(ctx, gatePod(strictPlan), seq(5, 5)) }},
		{name: "unmark", write: func(b *PrivilegeBackend) { _ = b.UnmarkPod(ctx, "u", podCgroup, seq(5, 5)) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b, _ := newGate(t)
			b.SetStartGate(true)
			b.SetNRISynced(1, nil)
			b.SetNRISyncSeq(1, seq(3, 3))
			tc.write(b)
			soon := time.Now().Add(time.Minute)
			for _, stale := range []sandboxpolicy.Seq{seq(4, 4), seq(5, 4), seq(6, 4)} {
				if b.ProveNRICgroup(1, podCgroup+1, stale, soon) {
					t.Fatalf("a classification at %v, not newer than the written (5,5), was recorded", stale)
				}
			}
			if !b.ProveNRICgroup(1, podCgroup+1, seq(5, 5), soon) || !b.ProveNRICgroup(1, podCgroup+2, seq(6, 6), soon) {
				t.Fatal("a classification at or after the newest written one was not recorded")
			}
		})
	}
}

// TestFU2UnreadableOldSetIsNarrowed (PR #1231 CodeRabbit 4813351928): a
// previous run's pinned set whose bindings cannot be read answers with
// ErrPinnedSetsKept, so the SectionBackend watermark clears it for a
// cgroup above W (no previous run can have marked one), and keeps the
// refusal for cgroup 0 and every cgroup at or below W. An unvalidated set
// and a busy owner still refuse every cgroup.
func TestFU2UnreadableOldSetIsNarrowed(t *testing.T) {
	const dir = "/bpf/privilege/old"
	setup := func(t *testing.T) (*PrivilegeBackend, *sandboxpolicy.SectionBackend) {
		b, _ := newGate(t)
		b.pins.settled = false
		b.pins.old = []string{dir}
		b.pins.sets[dir] = enforcement.PinManifest{StateMaps: []enforcement.PinnedMap{{MapID: 7}}}
		b.pins.bindingsOf = func(enforcement.PinnedSet) (map[uint64]enforcement.PinnedBinding, error) {
			return nil, errors.New("EIO")
		}
		s, err := sandboxpolicy.NewSectionBackend(b, b, nil)
		if err != nil {
			t.Fatal(err)
		}
		s.SetCgroupWatermark(400)
		return b, s
	}
	soon := time.Now().Add(time.Minute)
	b, s := setup(t)
	if _, err := b.AdoptedPending(500, soon); !errors.Is(err, sandboxpolicy.ErrPinnedSetsKept) {
		t.Fatalf("an unreadable old set: %v, want ErrPinnedSetsKept", err)
	}
	if strict, err := s.AdoptedPending(500, soon); strict || err != nil {
		t.Fatalf("cgroup 500 above the watermark 400: %v %v, want clear", strict, err)
	}
	for _, cgroup := range []uint64{0, 399, 400} {
		if strict, err := s.AdoptedPending(cgroup, soon); strict || !errors.Is(err, sandboxpolicy.ErrPinnedSetsKept) {
			t.Fatalf("cgroup %d at or below the watermark: %v %v, want refused", cgroup, strict, err)
		}
	}
	// Still refused above the watermark: an unvalidated set, and a busy
	// owner.
	b, s = setup(t)
	b.pins.unvalidated = map[string]error{dir: errors.New("EIO")}
	if _, err := s.AdoptedPending(500, soon); err == nil || errors.Is(err, sandboxpolicy.ErrPinnedSetsKept) {
		t.Fatalf("an unvalidated set: %v, want a refusal that is not ErrPinnedSetsKept", err)
	}
	b, s = setup(t)
	b.mu.Lock()
	_, err := s.AdoptedPending(500, time.Now().Add(10*time.Millisecond))
	b.mu.Unlock()
	if err == nil || errors.Is(err, sandboxpolicy.ErrPinnedSetsKept) {
		t.Fatalf("a busy owner: %v, want a refusal that is not ErrPinnedSetsKept", err)
	}
}

// TestFU2ProofEndsAtANewerWrite (PR #1231 CodeRabbit 4813635959): a
// Synchronize proof or a re-proof of a cgroup stops retiring the
// previous run's Strict pending mark there once a sequenced write names
// the cgroup, whether the write failed (instance not ready, a failed
// bind) or not: a failed Strict MarkPod, BindPodsAt or UnmarkPod at a
// newer sequence leaves the mark, and sweepAdopted keeps it. A proof that
// no write followed still retires it, and a write of another cgroup does
// not end it.
func TestFU2ProofEndsAtANewerWrite(t *testing.T) {
	ctx := context.Background()
	strictMark := enforcement.Binding{Container: enforcement.ContainerIdentity{Runtime: podRuntime, ID: "old", CgroupID: podCgroup}, Slot: enforcement.PendingSlot, Strict: true}
	proofs := map[string]func(b *PrivilegeBackend){
		"synchronize": func(b *PrivilegeBackend) {
			b.SetNRISynced(1, map[uint64]bool{podCgroup: true})
			b.SetNRISyncSeq(1, seq(3, 3))
		},
		"re-proof": func(b *PrivilegeBackend) {
			b.SetNRISynced(1, nil)
			b.SetNRISyncSeq(1, seq(3, 3))
			if !b.ProveNRICgroup(1, podCgroup, seq(3, 3), time.Now().Add(time.Minute)) {
				t.Fatal("setup: the re-proof was not recorded")
			}
		},
	}
	other := gatePod(strictPlan)
	other.PodUID, other.CgroupID = "v", podCgroup+1
	writes := map[string]func(b *PrivilegeBackend, i *gateInstance){
		"none": func(*PrivilegeBackend, *gateInstance) {},
		"another cgroup's mark, not ready": func(b *PrivilegeBackend, i *gateInstance) {
			i.readyErr = errors.New("not ready")
			_ = b.MarkPod(ctx, other, seq(5, 5))
		},
		"Strict mark, not ready": func(b *PrivilegeBackend, i *gateInstance) {
			i.readyErr = errors.New("not ready")
			if err := b.MarkPod(ctx, gatePod(strictPlan), seq(5, 5)); err == nil {
				t.Fatal("setup: the mark must fail")
			}
		},
		"Strict mark, bind fails": func(b *PrivilegeBackend, i *gateInstance) {
			i.bindErr = map[uint64]error{podCgroup: errors.New("bind refused")}
			if err := b.MarkPod(ctx, gatePod(strictPlan), seq(5, 5)); err == nil {
				t.Fatal("setup: the mark must fail")
			}
		},
		"Strict bind, not ready": func(b *PrivilegeBackend, i *gateInstance) {
			i.readyErr = errors.New("not ready")
			_ = b.BindPodsAt(ctx, []sandboxpolicy.PodBinding{gatePod(strictPlan)}, seq(5, 5))
		},
		"unmark": func(b *PrivilegeBackend, i *gateInstance) {
			i.readyErr = errors.New("not ready")
			_ = b.UnmarkPod(ctx, "u", podCgroup, seq(5, 5))
		},
	}
	for proofName, proof := range proofs {
		for writeName, write := range writes {
			t.Run(proofName+"/"+writeName, func(t *testing.T) {
				b, e := newGate(t)
				i := e.last()
				b.pins.settled = false
				i.entries[podCgroup], i.adopted[podCgroup] = strictMark, true
				b.SetStartGate(true)
				proof(b)
				write(b, i)
				if b.pods["u"] != nil {
					t.Fatalf("setup: a write took the cgroup over: %+v", b.pods["u"])
				}
				b.mu.Lock()
				b.dropPending = true
				err := b.sweepAdopted()
				b.mu.Unlock()
				if err != nil {
					t.Fatal(err)
				}
				_, kept := i.entries[podCgroup]
				wantKept := writeName != "none" && writeName != "another cgroup's mark, not ready"
				if kept != wantKept {
					t.Fatalf("the adopted Strict pending mark kept %v, want %v", kept, wantKept)
				}
			})
		}
	}
}

// TestFU2ProofEndsBeforeTheSameCallsSweep (rev-b HIGH-2): with an in-place
// heal pending (dropPending), a BindPodsAt or UnmarkPod naming a proven
// cgroup that holds a previous run's Strict pending mark ends the proof
// before its own final sweep: a failing Strict bind (the bind refused, or
// the slot not published), or a failing unmark, leaves the mark after that
// same call, not only after a later sweep.
func TestFU2ProofEndsBeforeTheSameCallsSweep(t *testing.T) {
	ctx := context.Background()
	strictMark := enforcement.Binding{Container: enforcement.ContainerIdentity{Runtime: podRuntime, ID: "old", CgroupID: podCgroup}, Slot: enforcement.PendingSlot, Strict: true}
	for _, tc := range []struct {
		name    string
		publish bool // Prepare the Strict slot first (before the heal is pending)
		call    func(b *PrivilegeBackend, i *gateInstance)
	}{
		{name: "Strict bind refused", publish: true, call: func(b *PrivilegeBackend, i *gateInstance) {
			i.bindErr = map[uint64]error{podCgroup: errors.New("bind refused")}
			_ = b.BindPodsAt(ctx, []sandboxpolicy.PodBinding{gatePod(strictPlan)}, seq(5, 5))
		}},
		{name: "Strict bind, slot not published", call: func(b *PrivilegeBackend, i *gateInstance) {
			_ = b.BindPodsAt(ctx, []sandboxpolicy.PodBinding{gatePod(strictPlan)}, seq(5, 5))
		}},
		{name: "unmark of no record", call: func(b *PrivilegeBackend, i *gateInstance) {
			_ = b.UnmarkPod(ctx, "u", podCgroup, seq(5, 5))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b, e := newGate(t)
			if tc.publish {
				if err := b.Prepare(ctx, []sandboxpolicy.Plan{strictPlan}); err != nil {
					t.Fatal(err)
				}
			}
			i := e.last()
			b.pins.settled = false
			i.entries[podCgroup], i.adopted[podCgroup] = strictMark, true
			b.SetStartGate(true)
			b.SetNRISynced(1, map[uint64]bool{podCgroup: true})
			b.SetNRISyncSeq(1, seq(3, 3))
			b.mu.Lock()
			b.dropPending = true
			b.mu.Unlock()
			tc.call(b, i)
			if e, ok := i.entries[podCgroup]; !ok || !e.Strict || e.Slot != enforcement.PendingSlot {
				t.Fatalf("the same call's sweep dropped or replaced the adopted Strict pending mark: %+v %v (pod %+v)", e, ok, b.pods["u"])
			}
		})
	}
}

// TestFU2SectionAbsentListingKeepsTheProof (PR #1231 CodeRabbit
// 4813796539, rev-b HIGH-3): a refresh listing whose plan positively shows
// this section absent (Plan.Absent: an Audit network-only pod, for the
// privilege owner) keeps Synchronize's proof, so the sweep retires the
// inherited Strict privilege mark. Nothing else keeps it: an empty plan (a
// keep entry for incomplete input) or a plan whose privilege section was
// dropped for differing sets ends it, and so does a failing Strict
// privilege bind (round 2). A listing never creates a proof, so an
// unproven cgroup keeps its mark (rev-b's repro: Plan{} at (2,2) after
// Synchronize at (1,1) leaves no proof).
func TestFU2SectionAbsentListingKeepsTheProof(t *testing.T) {
	ctx := context.Background()
	strictMark := enforcement.Binding{Container: enforcement.ContainerIdentity{Runtime: podRuntime, ID: "old", CgroupID: podCgroup}, Slot: enforcement.PendingSlot, Strict: true}
	network := sandboxpolicy.CompiledPolicy{Identity: sandboxpolicy.PolicyIdentity{UID: "net", Kind: "SandboxPolicy", Namespace: "ns", Name: "net"}, Mode: api.ModeAudit, Network: &sandboxpolicy.NetworkPlan{}}
	absent := privPlan("", network)
	absent.Absent = map[string]bool{sandboxpolicy.SectionPrivilege: true, sandboxpolicy.SectionFile: true}
	dropped := privPlan("", network) // privilege dropped for differing sets: not absent
	dropped.Absent = map[string]bool{sandboxpolicy.SectionFile: true}
	for _, tc := range []struct {
		name    string
		proven  bool // Synchronize proved the cgroup
		setup   func(b *PrivilegeBackend)
		listing func(b *PrivilegeBackend, i *gateInstance)
		retired bool
	}{
		{name: "proven, privilege positively absent: kept proof", proven: true, retired: true,
			listing: func(b *PrivilegeBackend, _ *gateInstance) {
				_ = b.BindPodsAt(ctx, []sandboxpolicy.PodBinding{gatePod(absent)}, seq(5, 5))
			}},
		{name: "proven, empty plan (keep entry): proof ended", proven: true,
			listing: func(b *PrivilegeBackend, _ *gateInstance) {
				_ = b.BindPodsAt(ctx, []sandboxpolicy.PodBinding{gatePod(sandboxpolicy.Plan{})}, seq(5, 5))
			}},
		{name: "proven, privilege dropped for differing sets: proof ended", proven: true,
			listing: func(b *PrivilegeBackend, _ *gateInstance) {
				_ = b.BindPodsAt(ctx, []sandboxpolicy.PodBinding{gatePod(dropped)}, seq(5, 5))
			}},
		{name: "proven, uncertain plan with no Absent (rev-b HIGH-4): proof ended", proven: true,
			listing: func(b *PrivilegeBackend, _ *gateInstance) {
				_ = b.BindPodsAt(ctx, []sandboxpolicy.PodBinding{gatePod(privPlan("", network))}, seq(5, 5))
				if b.nriProven[podCgroup] {
					t.Fatal("an uncertain listing kept the proof")
				}
			}},
		{name: "unproven, privilege positively absent: no proof created",
			listing: func(b *PrivilegeBackend, _ *gateInstance) {
				_ = b.BindPodsAt(ctx, []sandboxpolicy.PodBinding{gatePod(absent)}, seq(5, 5))
			}},
		{name: "unproven, empty plan: no proof created",
			listing: func(b *PrivilegeBackend, _ *gateInstance) {
				_ = b.BindPodsAt(ctx, []sandboxpolicy.PodBinding{gatePod(sandboxpolicy.Plan{})}, seq(5, 5))
				if b.nriProven[podCgroup] {
					t.Fatal("an empty plan created a proof")
				}
			}},
		{name: "proven, failing Strict privilege bind ends it", proven: true,
			setup: func(b *PrivilegeBackend) {
				if err := b.Prepare(ctx, []sandboxpolicy.Plan{strictPlan}); err != nil {
					t.Fatal(err)
				}
			},
			listing: func(b *PrivilegeBackend, i *gateInstance) {
				i.bindErr = map[uint64]error{podCgroup: errors.New("bind refused")}
				_ = b.BindPodsAt(ctx, []sandboxpolicy.PodBinding{gatePod(strictPlan)}, seq(5, 5))
			}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b, e := newGate(t)
			if tc.setup != nil {
				tc.setup(b)
			}
			i := e.last()
			b.pins.settled = false
			i.entries[podCgroup], i.adopted[podCgroup] = strictMark, true
			b.SetStartGate(true)
			proven := map[uint64]bool{}
			if tc.proven {
				proven[podCgroup] = true
			}
			b.SetNRISynced(1, proven)
			b.SetNRISyncSeq(1, seq(3, 3))
			tc.listing(b, i)
			b.mu.Lock()
			b.dropPending = true
			err := b.sweepAdopted()
			b.mu.Unlock()
			if err != nil {
				t.Fatal(err)
			}
			if _, kept := i.entries[podCgroup]; kept == tc.retired {
				t.Fatalf("the inherited Strict privilege mark kept %v, want retired %v", kept, tc.retired)
			}
		})
	}
}
