// Copyright 2026 The Kubescape Authors
// SPDX-License-Identifier: Apache-2.0

package dnscache

import "sync/atomic"

// Hook carries DNS answers from the tracer to a consumer that is set later.
type Hook struct {
	fn   atomic.Pointer[func(Answer)]
	lost atomic.Uint64
}

// ReportLost counts samples the tracer lost before they reached the hook.
func (h *Hook) ReportLost(n uint64) {
	if h != nil {
		h.lost.Add(n)
	}
}

// TakeLost returns, and resets, the samples lost since the last call.
func (h *Hook) TakeLost() uint64 {
	if h == nil {
		return 0
	}
	return h.lost.Swap(0)
}

// Set installs the consumer (nil removes it).
func (h *Hook) Set(fn func(Answer)) {
	if fn == nil {
		h.fn.Store(nil)
		return
	}
	h.fn.Store(&fn)
}

// Active reports whether a consumer is installed.
func (h *Hook) Active() bool { return h != nil && h.fn.Load() != nil }

// Deliver hands an answer to the consumer, if any. It runs on the caller's goroutine.
func (h *Hook) Deliver(a Answer) {
	if h == nil {
		return
	}
	if fn := h.fn.Load(); fn != nil {
		(*fn)(a)
	}
}
