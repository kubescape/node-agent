package igbackend

import (
	"time"

	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
)

// SetNRISyncSeq records the classification sequence at which the NRI
// plugin's Synchronize on connection epoch completed (sandboxpolicy
// NRISyncSequencer): a lower bound, captured before Synchronize classified
// the sandboxes. It applies only to the completion SetNRISynced recorded for
// that same epoch; a later completion or a disconnect clears it. Within the
// completion it never goes down: a second call keeps the join of both
// (joinSeq), so an older or incomparable sequence never widens the proof
// (rev-b on owner batch 12).
func (b *nodeOwner[C]) SetNRISyncSeq(epoch uint64, seq sandboxpolicy.Seq) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.nriProven == nil || epoch != b.nriEpoch {
		return // not this completion: no proof
	}
	s := seq
	if b.nriSyncSeq != nil {
		s = joinSeq(*b.nriSyncSeq, seq)
	}
	b.nriSyncSeq = &s
}

// auditRetires reports whether a write at seq is this run's classification
// of its pod after Synchronize, which the owner accepts as the proof that
// retires the pod cgroup's inherited Strict pending mark (owner batch 12:
// "Yes, after Synchronize"): the gate is on, Synchronize completed
// (nriProven) with its sequence known (nriSyncSeq), and seq is at or after
// that sequence. A write without a sequence (main's BindPods), with the gate
// off, before Synchronize, or older than or incomparable with its sequence
// is no proof. Runs under mu.
func (b *nodeOwner[C]) auditRetires(seq *sandboxpolicy.Seq) bool {
	if !b.gate || b.nriProven == nil || b.nriSyncSeq == nil || seq == nil {
		return false
	}
	o := seq.Compare(*b.nriSyncSeq)
	return o == sandboxpolicy.SeqNewer || o == sandboxpolicy.SeqEqual
}

// ProveNRICgroup adds cgroup to the proof of the Synchronize on epoch
// (nriProven), as if that Synchronize had proved it (sandboxpolicy
// NRICgroupProver; rev-a MEDIUM on #1176 4802130614): Synchronize held the
// cgroup back only for sandboxes that are gone since, and seq is this
// run's classification of its pod that needs no Strict pending mark. It
// counts only at or after Synchronize's sequence (auditRetires, owner
// batch 12), for that same completion. false: not recorded. It waits for
// mu until deadline at most (lockBy; a passed deadline: one try): a hold
// worker may hold mu while it compiles or publishes a slot, and the
// refresh's re-proof pass must not stall behind it (PR #1231 Copilot
// 4812087571). Busy is false too: the caller keeps the cgroup queued.
func (b *nodeOwner[C]) ProveNRICgroup(epoch, cgroup uint64, seq sandboxpolicy.Seq, deadline time.Time) bool {
	if !b.lockBy(deadline) {
		return false
	}
	defer b.mu.Unlock()
	if cgroup == 0 || b.nriProven == nil || epoch != b.nriEpoch || !b.auditRetires(&seq) {
		return false
	}
	if b.newestSeq != nil {
		// A write brought newer classification data than seq (or data
		// seq cannot be ordered with): the pod may have changed since, so
		// this classification is not current. No proof; the caller keeps
		// the cgroup queued and classifies it again (PR #1231 CodeRabbit
		// 4813351923).
		if o := seq.Compare(*b.newestSeq); o != sandboxpolicy.SeqNewer && o != sandboxpolicy.SeqEqual {
			return false
		}
	}
	b.nriProven[cgroup] = true
	return true
}

var (
	_ sandboxpolicy.NRICgroupProver = (*PrivilegeBackend)(nil)
	_ sandboxpolicy.NRICgroupProver = (*NetworkBackend)(nil)
	_ sandboxpolicy.NRICgroupProver = (*FileBackend)(nil)
)

// noteSeq joins seq (nil: none) into newestSeq. Runs under mu.
func (b *nodeOwner[C]) noteSeq(seq *sandboxpolicy.Seq) {
	if seq == nil {
		return
	}
	s := *seq
	if b.newestSeq != nil {
		s = joinSeq(*b.newestSeq, s)
	}
	b.newestSeq = &s
}

// forgetProof drops cgroup's Synchronize proof or re-proof (nriProven) once a
// sequenced write named it (MarkPod, UnmarkPod, BindPodsAt), whatever the
// write did (PR #1231 CodeRabbit 4813635959): the write carries a newer
// classification than the proof, which is responsible for the cgroup from
// then on. A write that took the inherited entry over holds the cgroup (the
// proof is moot); one that failed leaves the inherited Strict pending mark,
// which must then stay (pendingCovered no longer counts the proof) until a
// write succeeds, the cgroup is gone, or a new proof comes. The write's own
// checks run first (it is deferred), so a write the proof allows still
// takes the mark over. A proof that no write followed still retires the
// mark. Runs under mu.
func (b *nodeOwner[C]) forgetProof(cgroup uint64) {
	delete(b.nriProven, cgroup)
}

// forgetProofs is forgetProof for every pod of a refresh's batch, except a
// pod whose listed plan positively shows this section absent
// (Plan.Absent: every container of the pod compiled from complete input,
// none with a policy of this section; PR #1231 CodeRabbit 4813796539). Such
// a listing wants no binding, and so no pending mark, here: it keeps the
// cgroup's proof, so Settle can retire the inherited mark. It never creates
// one (rev-b HIGH-3): only Synchronize and the re-proof do, with the Strict
// and shape rules. An empty plan (a keep entry for incomplete input) or a
// section dropped because its sets differ per container is not absence: it
// ends the proof, as any write of the section does. Runs under mu.
func (b *nodeOwner[C]) forgetProofs(pods []sandboxpolicy.PodBinding) {
	for _, p := range pods {
		if _, policies := b.section.combination(p.Plan); len(policies) == 0 && p.Plan.Absent[b.section.name] {
			continue
		}
		b.forgetProof(p.CgroupID)
	}
}
