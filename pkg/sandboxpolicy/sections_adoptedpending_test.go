package sandboxpolicy

import (
	"errors"
	"strings"
	"testing"
	"time"
)

// adoptedPendingFake is a section backend that reads back a previous run's
// pending marks (AdoptedPendingReader): strict lists the cgroups with a
// Strict one; err fails every read.
type adoptedPendingFake struct {
	*fakeBackend
	strict map[uint64]bool
	err    error
	asked  []uint64
	when   []time.Time
}

func (f *adoptedPendingFake) AdoptedPending(cgroupID uint64, deadline time.Time) (bool, error) {
	f.asked, f.when = append(f.asked, cgroupID), append(f.when, deadline)
	return f.strict[cgroupID], f.err
}

// TestAdoptedPendingFansOutToEverySection (#1162 S2 follow-up): the
// SectionBackend asks every section whose backend reads its marks back,
// with the caller's cgroup and deadline, and skips one that cannot
// (a plain backend). A Strict mark in any section is true, whichever
// section answers after it; any section's error is the fan-out's error,
// naming the section, also when another section found a mark.
func TestAdoptedPendingFansOutToEverySection(t *testing.T) {
	deadline := time.Now().Add(time.Minute)
	privilege := &adoptedPendingFake{fakeBackend: &fakeBackend{plans: map[string]Plan{}}, strict: map[uint64]bool{1: true}}
	network := &adoptedPendingFake{fakeBackend: &fakeBackend{plans: map[string]Plan{}}, strict: map[uint64]bool{2: true}}
	s, err := NewSectionBackend(&fakeBackend{plans: map[string]Plan{}}, privilege, nil)
	if err != nil {
		t.Fatal(err)
	}
	s.WithNetwork(network, nil).WithFile(&fakeBackend{plans: map[string]Plan{}}, nil)

	for _, tc := range []struct {
		cgroup uint64
		strict bool
	}{
		{cgroup: 1, strict: true}, // the first section's mark, the next one has none
		{cgroup: 2, strict: true}, // the last reader's mark
		{cgroup: 3},
	} {
		strict, err := s.AdoptedPending(tc.cgroup, deadline)
		if strict != tc.strict || err != nil {
			t.Errorf("cgroup %d: %v %v, want %v", tc.cgroup, strict, err, tc.strict)
		}
	}
	for name, f := range map[string]*adoptedPendingFake{"privilege": privilege, "network": network} {
		if len(f.asked) != 3 || f.asked[0] != 1 || f.asked[1] != 2 || f.asked[2] != 3 {
			t.Errorf("%s asked %v, want every cgroup", name, f.asked)
		}
		for _, d := range f.when {
			if !d.Equal(deadline) {
				t.Errorf("%s got deadline %v, want %v", name, d, deadline)
			}
		}
	}

	network.err = errors.New("pinned set unreadable")
	strict, err := s.AdoptedPending(1, deadline)
	if !strict || err == nil || !strings.Contains(err.Error(), SectionNetwork) || !strings.Contains(err.Error(), "pinned set unreadable") {
		t.Fatalf("one section failing: %v %v, want its error (named) and the other's mark", strict, err)
	}
	if strict, err := s.AdoptedPending(3, deadline); strict || err == nil {
		t.Fatalf("one section failing, no mark: %v %v, want an error", strict, err)
	}
	privilege.err = errors.New("busy")
	if _, err := s.AdoptedPending(3, deadline); err == nil || !strings.Contains(err.Error(), SectionPrivilege) || !strings.Contains(err.Error(), SectionNetwork) {
		t.Fatalf("both failing: %v, want both errors", err)
	}
}
