// Copyright 2026 The Kubescape Authors
// SPDX-License-Identifier: Apache-2.0

package enforcement

import "testing"

// CredConstants refuses a pressure level at or above the size, and a size
// above the record: the share (size - pressure) / bindings is unsigned.
func TestCredConstantsChecksPressureBelowSize(t *testing.T) {
	for _, c := range []struct {
		pressure, size uint32
		ok             bool
	}{
		{0, 0, true},
		{900, 1200, true},
		{1200, 1200, false},
		{1300, 1200, false},
		{CredRecordMax, 0, false},
		{0, CredRecordMax + 1, false},
		{0, 1200, false}, // the default pressure is above a small size
	} {
		if _, err := CredConstants(0, c.pressure, c.size); (err == nil) != c.ok {
			t.Errorf("pressure %d, size %d: %v", c.pressure, c.size, err)
		}
	}
}

// A failed walk record of a Strict PendingSlot binding counts nothing in the
// program (no slot counter), so the walk reports it; a real slot counts a
// fault, and an Audit binding never fails.
func TestPendingRecordFault(t *testing.T) {
	for _, c := range []struct {
		res, flags, slot uint32
		want             bool
	}{
		{credFull, bindingStrict, PendingSlot, true},
		{credOverQuota, bindingStrict, PendingSlot, true},
		{credFull | credIoUring, bindingStrict | bindingSubtree, PendingSlot, true},
		{credOK, bindingStrict, PendingSlot, false},
		{credGone, bindingStrict, PendingSlot, false},
		{credOK | credIoUring, bindingStrict, PendingSlot, false},
		{credFull, 0, PendingSlot, false},
		{credFull, bindingStrict, 0, false},
	} {
		if got := pendingRecordFault(c.res, c.flags, c.slot); got != c.want {
			t.Errorf("pendingRecordFault(%#x, %#x, %#x) = %v, want %v", c.res, c.flags, c.slot, got, c.want)
		}
	}
}
