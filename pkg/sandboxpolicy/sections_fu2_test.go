package sandboxpolicy

import (
	"testing"
	"time"
)

// proverBackend is a section backend that answers ProveNRICgroup with
// answer and counts the calls.
type proverBackend struct {
	*fakeBackend
	answer bool
	calls  int
}

func (b *proverBackend) ProveNRICgroup(uint64, uint64, Seq, time.Time) bool {
	b.calls++
	return b.answer
}

// TestFU2ProveNRICgroupNeedsEverySection (rev-b LOW-6 on #1231 round 2):
// SectionBackend.ProveNRICgroup is true only when every section with a
// prover recorded the cgroup. One that refuses (busy, another completion,
// an older classification) makes it false whatever its order, so the
// caller keeps the cgroup queued; every prover is still asked.
func TestFU2ProveNRICgroupNeedsEverySection(t *testing.T) {
	for _, tc := range []struct {
		name             string
		privilege, other bool
		want             bool
	}{
		{name: "privilege refuses, network proves", privilege: false, other: true},
		{name: "privilege proves, network refuses", privilege: true, other: false},
		{name: "both refuse"},
		{name: "both prove", privilege: true, other: true, want: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			privilege := &proverBackend{fakeBackend: &fakeBackend{plans: map[string]Plan{}}, answer: tc.privilege}
			network := &proverBackend{fakeBackend: &fakeBackend{plans: map[string]Plan{}}, answer: tc.other}
			s, err := NewSectionBackend(&fakeBackend{plans: map[string]Plan{}}, privilege, nil)
			if err != nil {
				t.Fatal(err)
			}
			s.WithNetwork(network, nil)
			if got := s.ProveNRICgroup(1, 77, Seq{Config: 1, Input: 1}, time.Now().Add(time.Second)); got != tc.want {
				t.Fatalf("ProveNRICgroup = %v, want %v", got, tc.want)
			}
			if privilege.calls != 1 || network.calls != 1 {
				t.Fatalf("calls: privilege %d, network %d; want each asked once", privilege.calls, network.calls)
			}
		})
	}
}
