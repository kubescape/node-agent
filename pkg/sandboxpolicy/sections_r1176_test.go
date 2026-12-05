package sandboxpolicy

import (
	"errors"
	"fmt"
	"testing"
	"time"
)

// TestR1176AdoptedPendingUnavailableSectionWithKeptPins (CodeRabbit #1176
// 4810415632): an unavailable section whose previous runs' pinned sets were
// kept may hold a Strict pending mark nothing can read: the fan-out is an
// error. An unavailable section without kept sets, or an unconfigured one,
// does not block.
func TestR1176AdoptedPendingUnavailableSectionWithKeptPins(t *testing.T) {
	lsmOff := &EnforcementUnavailableError{Section: SectionFile, Reason: "FileKernelUnqualified", Detail: "BPF LSM off"}
	for _, tc := range []struct {
		name        string
		unavailable error
		refused     bool
	}{
		{name: "kept pinned sets", unavailable: fmt.Errorf("%w; %w", lsmOff, ErrPinnedSetsKept), refused: true},
		{name: "no kept sets", unavailable: lsmOff},
		{name: "not configured"},
	} {
		s, err := NewSectionBackend(&fakeBackend{plans: map[string]Plan{}}, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		s.WithFile(nil, tc.unavailable)
		strict, err := s.AdoptedPending(1, time.Now().Add(time.Minute))
		if strict || tc.refused != (err != nil) {
			t.Errorf("%s: %v %v, want an error %v", tc.name, strict, err, tc.refused)
		}
		if tc.refused && !errors.Is(err, ErrPinnedSetsKept) {
			t.Errorf("%s: %v does not say the sets were kept", tc.name, err)
		}
	}
}
