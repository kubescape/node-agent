// Copyright 2026 The Kubescape Authors
// SPDX-License-Identifier: Apache-2.0

package httpgateway

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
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
	// OwnDir: ActiveFile's directory is node-agent's own (the chart's), which node-agent takes back from a gateway
	// that owned it. Any other directory must already be root's and writable by root alone.
	OwnDir bool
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
	h     Handoff
	probe func(PortPair) Prober
	// set moves the redirect to listener (health: its health port); drain is the listener it leaves, whose accepted
	// connections still get their original destination.
	set func(listener, health, drain uint16) error
	// limited reports that every gateway pod has its outbound limit in a refresh, the standby pod (by its pod UID)
	// among them (nil: always).
	limited func(standby Health) bool
	// owns checks that the sockets on the standby pair are the claimed pod's (nil: not checked).
	owns func(ctx context.Context, standby PortPair, podUID string) error
	// returning: the handoff is off and the redirect still uses the pair it left (B). It moves back to A once A is
	// healthy and limited, whatever its start time, and never away from A.
	returning  bool
	healthyFor time.Duration
	certMargin time.Duration
	now        func() time.Time
	report     func(error)
	onFlip     func(from, to uint16, started time.Time) // nil: not told

	mu     sync.Mutex
	active uint16
	// standbyStart and standbyUID are the standby pod's startedAt and UID, and standbySince when it was first seen
	// healthy with them: the shared-port pod of a return has no start time, so its UID tells a replacement apart.
	standbyStart, standbySince time.Time
	standbyUID                 string
	// noPublish: the active port's directory failed its check (secureMarkerDir), so nothing is written there and the
	// redirect does not move; recheck runs the check again every round (nil: never).
	noPublish bool
	recheck   func() error
	// reported is the standby the unconfirmed-limit report was made for, once per pod; refused is the UID the
	// ownership refusal was reported for, and refusedWhy the reasons reported for it (at most maxRefusalReasons),
	// each once while refusing lasts.
	reported, refused string
	refusedWhy        map[string]bool
	refusing          bool
	// certs is the active pod's last certificate answer, which the gate keeps too (haveCerts: one came since the
	// last move).
	certs     Health
	haveCerts bool
	// haveStart: certs' start time and UID still name the pod on the active pair. A round with Envoy or the processor
	// down drops them (the pod may be replaced); the certificate validity stays, as the gate keeps it.
	haveStart bool
}

func (p *handoffProber) Probe(ctx context.Context) Health {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.noPublish && p.recheck != nil && p.recheck() == nil {
		p.noPublish = false
	}
	cur, _ := p.h.pair(p.active)
	next := p.h.other(p.active)
	probeCtx, cancel := ctx, context.CancelFunc(func() {})
	if p.owns != nil && !p.noPublish && !p.standbySince.IsZero() && !(p.returning && p.active == p.h.A.Listener) {
		probeCtx, cancel = probeContext(ctx) // the ownership check may run this round
	}
	defer cancel()
	var active, standby Health
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); active = p.probe(cur).Probe(probeCtx) }()
	go func() { defer wg.Done(); standby = p.probe(next).Probe(probeCtx) }()
	wg.Wait()
	if active.CertsAnswered {
		p.certs, p.haveCerts, p.haveStart = active, true, true
	}
	if !active.Envoy || !active.Processor {
		// A pod on the pair is gone or failing, whatever its node controller answered: the start time kept from it
		// may not be the next one's. The certificate validity stays.
		p.haveStart = false
	}
	if p.shouldFlip(ctx, active, standby) {
		if err := p.set(next.Listener, next.Health, cur.Listener); err != nil {
			p.reportf("gateway handoff to port %d: %w", next.Listener, err)
		} else {
			if p.onFlip != nil {
				p.onFlip(cur.Listener, next.Listener, standby.StartedAt)
			}
			p.active, p.standbyStart, p.standbySince = next.Listener, time.Time{}, time.Time{}
			p.certs, p.haveCerts, p.haveStart = standby, standby.CertsAnswered, standby.CertsAnswered
			active = standby
		}
	}
	p.publish()
	return active
}

// probeShare is the part of the round the health probes may use; the rest stays for the ownership check.
const probeShare = 0.6

// probeContext ends the probes early, so a hanging endpoint cannot leave the ownership check an expired context.
func probeContext(ctx context.Context) (context.Context, context.CancelFunc) {
	d, ok := ctx.Deadline()
	if !ok {
		return context.WithCancel(ctx)
	}
	return context.WithDeadline(ctx, time.Now().Add(time.Duration(float64(time.Until(d))*probeShare)))
}

// shouldFlip: the standby pod has been healthy for healthyFor with one start time, it is newer than the active pod or
// that pod is down, every gateway pod, the standby among them, is limited, and the standby pair's sockets are its own.
// Returning, only the move back to A, and with no start time needed: the gateway of the shared-port upgrade reports
// none (its UID it does report).
func (p *handoffProber) shouldFlip(ctx context.Context, active, standby Health) bool {
	now := p.now()
	if p.returning && p.active == p.h.A.Listener {
		return false
	}
	if !p.healthy(standby, now) || (!p.returning && standby.StartedAt.IsZero()) {
		p.standbyStart, p.standbySince = time.Time{}, time.Time{}
		return false
	}
	if p.standbySince.IsZero() || !standby.StartedAt.Equal(p.standbyStart) || standby.PodUID != p.standbyUID {
		p.standbyStart, p.standbyUID, p.standbySince = standby.StartedAt, standby.PodUID, now
	}
	if p.noPublish {
		return false // no move the active port cannot tell the gateway pods about (the healthy period still counts)
	}
	certsBad := p.certsBad(now)
	down := !active.Envoy || !active.Processor || certsBad
	// The active pod down: the first healthy round moves, since the gate waits its own healthy period after the move. A
	// round that only timed out (a slow answer, or node-agent starved) keeps the normal wait; a bad certificate does not.
	if (!down || active.TimedOut && !certsBad) && now.Sub(p.standbySince) < p.healthyFor {
		return false
	}
	if !p.returning && !down {
		// Without a certificate answer since the pod on the pair last answered, its start time is not known: it stays.
		if !p.haveStart || !standby.StartedAt.After(p.certs.StartedAt) {
			return false // the older pod, or the same one: never back to it while the active pod serves
		}
	}
	if standby.PodUID != "" && p.haveStart && standby.PodUID == p.certs.PodUID {
		return false // the standby pair answers with the active pod's own UID: not another gateway pod
	}
	if p.limited != nil && !p.limited(standby) {
		if id := standby.PodUID + "@" + standby.StartedAt.String(); now.Sub(p.standbySince) >= p.healthyFor && p.reported != id {
			p.reported = id
			p.reportf("gateway handoff: the pod on port %d has been healthy for %s, but its outbound limit is not confirmed (pod UID %q: none means a node controller without the handoff; else no refresh lists it attached), so the redirect stays on port %d", p.h.other(p.active).Listener, p.healthyFor, standby.PodUID, p.active)
		}
		return false
	}
	if p.owns != nil {
		next := p.h.other(p.active)
		if err := p.owns(ctx, next, standby.PodUID); err != nil {
			// Each reason once per claimed UID while the refusal lasts: a new start time on each round is the same claim,
			// a transient reason (a socket dump past the round's deadline) does not hide the one that follows it, and
			// reasons that alternate are not reported again.
			if !p.refusing || p.refused != standby.PodUID {
				p.refusing, p.refused, p.refusedWhy = true, standby.PodUID, map[string]bool{}
			}
			if why := err.Error(); !p.refusedWhy[why] && len(p.refusedWhy) < maxRefusalReasons {
				p.refusedWhy[why] = true
				p.reportf("gateway handoff: the pod on port %d claims pod UID %q, but %w, so the redirect stays on port %d", next.Listener, standby.PodUID, err, p.active)
			}
			return false
		}
		p.refusing, p.refusedWhy = false, nil
	}
	return true
}

// maxRefusalReasons bounds the reasons reported for one claim: a reason naming a varying port or cgroup cannot grow
// the set, and once it is full nothing more is reported for that claim.
const maxRefusalReasons = 8

// listener is a TCP listening socket: its port and the cgroup of the task that made it.
type listener struct {
	port   uint16
	cgroup uint64
}

// gatewayPeers lists the other gateway pods' cgroups, terminating ones included, that may share the pair's ports.
func gatewayPeers(pods map[string]string, terminating []string, own string) []string {
	var out []string
	for _, p := range pods {
		if p != own {
			out = append(out, p)
		}
	}
	for _, p := range terminating {
		if p != own {
			out = append(out, p)
		}
	}
	return out
}

// checkListeners requires a listener of pod on each of ports, and every listener on them in pod or in another gateway
// pod (sets of cgroup ids: each pod's cgroup and those below it).
func checkListeners(all []listener, ports []uint16, pod, gateways map[uint64]bool) error {
	for _, port := range ports {
		found := false
		for _, l := range all {
			if l.port != port {
				continue
			}
			if !pod[l.cgroup] && !gateways[l.cgroup] {
				return fmt.Errorf("a socket listening on port %d belongs to cgroup %d, outside the gateway pods", port, l.cgroup)
			}
			found = found || pod[l.cgroup]
		}
		if !found {
			return fmt.Errorf("no socket of the pod listens on port %d", port)
		}
	}
	return nil
}

// certsBad: the active pod's last certificate answer (kept, as the gate keeps it, while the endpoint is silent)
// cannot serve now.
func (p *handoffProber) certsBad(now time.Time) bool {
	return p.haveCerts && (!p.certs.CanDecrypt || p.certs.DecryptValidUntil.Sub(now) < p.certMargin)
}

func (p *handoffProber) healthy(h Health, now time.Time) bool {
	return h.Envoy && h.Processor && h.CertsAnswered && h.CanDecrypt && !h.TimedOut && h.DecryptValidUntil.Sub(now) >= p.certMargin
}

// publish writes the active listener port to ActiveFile when the file does not hold it: after a failed write, and
// over a file someone else changed or removed.
func (p *handoffProber) publish() {
	if p.noPublish {
		return
	}
	if port, err := readActivePort(p.h.ActiveFile); err == nil && port == p.active {
		return
	}
	if err := writeActivePort(p.h.ActiveFile, p.active); err != nil {
		p.reportf("gateway handoff: publish the active port: %w", err)
	}
}

// maxActivePortSize bounds the active-port file: a port and a newline.
const maxActivePortSize = 16

// readActivePort reads the port in path, only from a small regular file, without following a link or blocking on
// a FIFO or device: the health round waits for it, and the lease is renewed after the round.
func readActivePort(path string) (uint16, error) {
	if fi, err := os.Lstat(path); err != nil {
		return 0, err
	} else if !fi.Mode().IsRegular() || fi.Size() > maxActivePortSize {
		return 0, fmt.Errorf("%s is not a small regular file", path)
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return 0, err
	}
	defer func() { _ = f.Close() }()
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		return 0, fmt.Errorf("%s is not a regular file", path)
	}
	b, err := io.ReadAll(io.LimitReader(f, maxActivePortSize+1))
	if err != nil {
		return 0, err
	}
	if len(b) > maxActivePortSize {
		return 0, fmt.Errorf("%s is too large", path)
	}
	n, err := strconv.ParseUint(strings.TrimSpace(string(b)), 10, 16)
	return uint16(n), err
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
	// Through the descriptor: a name in the directory could be swapped for a link before a chmod by name.
	if err := tmp.Chmod(0o644); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// RemoveActivePort removes the file a run with the handoff left: without it, gateway pods take pair A and serve. Only
// a regular file is removed: anything else at that name (a socket) is left alone and reported.
func RemoveActivePort(path string) error {
	fi, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file: left alone", path)
	}
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}
