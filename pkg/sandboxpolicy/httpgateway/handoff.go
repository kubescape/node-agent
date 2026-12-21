// Copyright 2026 The Kubescape Authors
// SPDX-License-Identifier: Apache-2.0

package httpgateway

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"
)

// ActivePortFile is the name of the file, beside the lookup socket, that holds the listener port the redirect uses.
const ActivePortFile = "active-port"

// PortPair is one gateway color: its redirect listener port and its health listener port.
type PortPair struct {
	Listener, Health uint16
}

// Handoff is the blue/green gateway upgrade. A new gateway pod listens on the pair the redirect does not use; once it
// has been healthy for HealthyFor, and is newer than the pod it replaces (or that pod is down), the redirect moves to
// it and ActiveFile names its listener port. The new pod is Ready only then, so the old one drains after traffic moved.
type Handoff struct {
	// A and B are the two pairs; A is used when no earlier run picked one.
	A, B PortPair
	// ActiveFile is where the listener port the redirect uses is written, for the gateway pods.
	ActiveFile string
}

// Enabled reports two distinct, complete pairs and a file to publish the active one in.
func (h Handoff) Enabled() bool {
	ports := []uint16{h.A.Listener, h.A.Health, h.B.Listener, h.B.Health}
	seen := map[uint16]bool{}
	for _, p := range ports {
		if p == 0 || seen[p] {
			return false
		}
		seen[p] = true
	}
	return h.ActiveFile != ""
}

// pair returns the pair whose listener is port, and whether there is one.
func (h Handoff) pair(port uint16) (PortPair, bool) {
	switch port {
	case h.A.Listener:
		return h.A, true
	case h.B.Listener:
		return h.B, true
	}
	return PortPair{}, false
}

// other returns the pair the redirect does not use.
func (h Handoff) other(active uint16) PortPair {
	if active == h.A.Listener {
		return h.B
	}
	return h.A
}

// handoffProber probes both pairs, answers with the active one's health, and moves the redirect to the other pair
// when it should. The gate sees one gateway, whichever pod the redirect uses.
type handoffProber struct {
	h          Handoff
	probe      func(PortPair) Prober
	set        func(listener uint16) error // moves the redirect
	limited    func() bool                 // every gateway pod has its outbound limit (nil: always)
	healthyFor time.Duration
	certMargin time.Duration
	now        func() time.Time
	report     func(error)
	onFlip     func(from, to uint16, started time.Time) // nil: not told

	mu     sync.Mutex
	active uint16
	// standbyStart is the standby pod's startedAt and standbySince when it was first seen healthy with it.
	standbyStart, standbySince time.Time
	// written is the port ActiveFile holds (0: not written yet, or the write failed).
	written uint16
}

func (p *handoffProber) Probe(ctx context.Context) Health {
	p.mu.Lock()
	defer p.mu.Unlock()
	cur, _ := p.h.pair(p.active)
	next := p.h.other(p.active)
	var active, standby Health
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); active = p.probe(cur).Probe(ctx) }()
	go func() { defer wg.Done(); standby = p.probe(next).Probe(ctx) }()
	wg.Wait()
	if p.shouldFlip(active, standby) {
		if err := p.set(next.Listener); err != nil {
			p.reportf("gateway handoff to port %d: %w", next.Listener, err)
		} else {
			if p.onFlip != nil {
				p.onFlip(cur.Listener, next.Listener, standby.StartedAt)
			}
			p.active, p.standbyStart, p.standbySince = next.Listener, time.Time{}, time.Time{}
			active = standby
		}
	}
	p.publish()
	return active
}

// shouldFlip: the standby pod has been healthy for healthyFor with one start time, it is newer than the active pod or
// that pod is down, and every gateway pod is limited.
func (p *handoffProber) shouldFlip(active, standby Health) bool {
	now := p.now()
	if !p.healthy(standby, now) || standby.StartedAt.IsZero() {
		p.standbyStart, p.standbySince = time.Time{}, time.Time{}
		return false
	}
	if p.standbySince.IsZero() || !standby.StartedAt.Equal(p.standbyStart) {
		p.standbyStart, p.standbySince = standby.StartedAt, now
	}
	if now.Sub(p.standbySince) < p.healthyFor {
		return false
	}
	down := !active.Envoy || !active.Processor || !active.CertsAnswered
	if !down && !standby.StartedAt.After(active.StartedAt) {
		return false // the older pod, or the same one: never back to it while the active pod serves
	}
	return p.limited == nil || p.limited()
}

func (p *handoffProber) healthy(h Health, now time.Time) bool {
	return h.Envoy && h.Processor && h.CertsAnswered && h.CanDecrypt && !h.TimedOut && h.DecryptValidUntil.Sub(now) >= p.certMargin
}

// publish writes the active listener port to ActiveFile, again after a failed write.
func (p *handoffProber) publish() {
	if p.written == p.active {
		return
	}
	if err := writeActivePort(p.h.ActiveFile, p.active); err != nil {
		p.reportf("gateway handoff: publish the active port: %w", err)
		return
	}
	p.written = p.active
}

func (p *handoffProber) reportf(format string, args ...any) {
	if p.report != nil {
		p.report(fmt.Errorf(format, args...))
	}
}

// writeActivePort replaces path with the port, atomically.
func writeActivePort(path string, port uint16) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".active-port-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	if _, err := tmp.WriteString(strconv.Itoa(int(port)) + "\n"); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmp.Name(), 0o644); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// RemoveActivePort removes the file a run with the handoff left: without it, gateway pods take pair A and serve.
func RemoveActivePort(path string) error {
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}
