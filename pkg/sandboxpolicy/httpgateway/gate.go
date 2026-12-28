// Copyright 2026 The Kubescape Authors
// SPDX-License-Identifier: Apache-2.0

package httpgateway

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	api "github.com/kubescape/storage/pkg/apis/sandbox/v1alpha1"
)

// Paths of the gateway's health listener. Each is answered by a different
// process, so one of them dying does not hide the others.
const (
	HealthPathEnvoy     = "/healthz/envoy"
	HealthPathProcessor = "/healthz/processor"
	HealthPathCerts     = "/healthz/certs"
)

// Health is the result of one round of probes.
type Health struct {
	// Envoy and Processor: the process answered 200.
	Envoy, Processor bool
	// CertsAnswered: the node controller answered; the fields below are set
	// only then.
	CertsAnswered bool
	// CanDecrypt is false when the node's intermediate CA is about to run out
	// with no renewal.
	CanDecrypt bool
	// DecryptValidUntil is the earliest expiry among the certificates the
	// gateway serves with.
	DecryptValidUntil time.Time
	// RootFingerprint is the root CA the node's intermediate chains to.
	RootFingerprint string
	// StartedAt is when the gateway pod took its port pair (zero: an image without the blue/green handoff).
	StartedAt time.Time
	// PodUID is the gateway pod's UID ("": an image without the blue/green handoff).
	PodUID string
	// ProxyUnlimited: a gateway pod on the node has no outbound limit attached yet.
	ProxyUnlimited bool
	// TimedOut: Envoy or the processor failed, and each that failed got no
	// answer before the round's deadline (no refusal, reset or error status).
	// A node-agent starved of CPU sees the same (Run tells them apart).
	TimedOut bool
}

// Prober asks the gateway for its health. The context carries the timeout.
type Prober interface {
	Probe(ctx context.Context) Health
}

// HTTPProber probes the health listener at Base, for example
// "http://192.168.1.10:18444".
type HTTPProber struct {
	Base   string
	Client *http.Client
}

// Probe runs the three probes at once.
func (p HTTPProber) Probe(ctx context.Context) Health {
	client := p.Client
	if client == nil {
		client = http.DefaultClient
	}
	// get returns the body of a 200 answer, and late when the request failed
	// with no answer because the deadline passed.
	get := func(path string) (body []byte, ok, late bool) {
		watch := &connWatch{}
		reqCtx := httptrace.WithClientTrace(context.WithValue(ctx, connWatchKey{}, watch), &httptrace.ClientTrace{
			GotConn: func(info httptrace.GotConnInfo) {
				// A pooled connection reports to the request now using it.
				if c, ok := info.Conn.(*watchedConn); ok {
					c.watch.Store(watch)
				}
			},
		})
		req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, p.Base+path, nil)
		if err != nil {
			return nil, false, false
		}
		resp, err := client.Do(req)
		if err != nil {
			// The transport can report the deadline instead of a refusal or
			// reset it read.
			return nil, false, timeout(err) && !watch.failed(dialGrace)
		}
		defer resp.Body.Close()
		body, err = io.ReadAll(io.LimitReader(resp.Body, 1<<16))
		if err != nil {
			// An error status is an answer, whatever its body does; a reset
			// mid-body can also surface as the deadline.
			return nil, false, resp.StatusCode == http.StatusOK && timeout(err) && !watch.failed(dialGrace)
		}
		return body, resp.StatusCode == http.StatusOK, false
	}
	var h Health
	var envoyLate, processorLate bool
	var wg sync.WaitGroup
	wg.Add(3)
	go func() { defer wg.Done(); _, h.Envoy, envoyLate = get(HealthPathEnvoy) }()
	go func() { defer wg.Done(); _, h.Processor, processorLate = get(HealthPathProcessor) }()
	go func() {
		defer wg.Done()
		body, ok, _ := get(HealthPathCerts)
		if !ok {
			return
		}
		var certs struct {
			CanDecrypt        bool      `json:"canDecrypt"`
			DecryptValidUntil time.Time `json:"decryptValidUntil"`
			RootFingerprint   string    `json:"rootFingerprint"`
			StartedAt         time.Time `json:"startedAt"`
			PodUID            string    `json:"podUID"`
		}
		if json.Unmarshal(body, &certs) != nil {
			return
		}
		h.CertsAnswered, h.CanDecrypt = true, certs.CanDecrypt
		h.DecryptValidUntil, h.RootFingerprint = certs.DecryptValidUntil, normalizeFingerprint(certs.RootFingerprint)
		h.StartedAt, h.PodUID = certs.StartedAt, certs.PodUID
	}()
	wg.Wait()
	h.TimedOut = (!h.Envoy || !h.Processor) && (h.Envoy || envoyLate) && (h.Processor || processorLate)
	return h
}

// timeout reports an error of a request that ran out of time; a refusal or a
// reset is not one, even when it is read after the deadline.
func timeout(err error) bool {
	var ne net.Error
	return errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &ne) && ne.Timeout())
}

// ProbeTransport is the HTTP transport of the default prober: it keeps up to
// three idle connections to the health listener, one per concurrent probe,
// and records refused dials and reset connections for Probe.
func ProbeTransport() *http.Transport {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.MaxIdleConnsPerHost = 3
	t.DialContext = watchConns(t.DialContext)
	return t
}

// dialGrace is how long Probe waits, after a timeout, for a dial still running.
const dialGrace = 100 * time.Millisecond

type connWatchKey struct{}

// connWatch records the failures of one request: a refused dial, or a reset
// of its connection (any error but a timeout, a cancel, EOF or a close), and
// when no dial is running any more.
type connWatch struct {
	mu      sync.Mutex
	running int
	failure bool
	idle    chan struct{}
}

func (w *connWatch) record(err error) {
	if !gatewayFailure(err) {
		return
	}
	w.mu.Lock()
	w.failure = true
	w.mu.Unlock()
}

// gatewayFailure reports an error the gateway caused, not the deadline or the
// transport closing the connection.
func gatewayFailure(err error) bool {
	return err != nil && !timeout(err) && !errors.Is(err, context.Canceled) && !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed)
}

// watchConns records each dial, and each read or write of the connection, in
// the watch of the request using it, before the transport can replace the
// error with the request's deadline.
func watchConns(dial func(ctx context.Context, network, addr string) (net.Conn, error)) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		w, _ := ctx.Value(connWatchKey{}).(*connWatch)
		if w == nil {
			return dial(ctx, network, addr)
		}
		w.mu.Lock()
		if w.running == 0 {
			w.idle = make(chan struct{})
		}
		w.running++
		w.mu.Unlock()
		conn, err := dial(ctx, network, addr)
		w.record(err)
		w.mu.Lock()
		if w.running--; w.running == 0 {
			close(w.idle)
		}
		w.mu.Unlock()
		if err != nil {
			return conn, err
		}
		c := &watchedConn{Conn: conn}
		c.watch.Store(w)
		return c, nil
	}
}

// watchedConn records its read and write errors in the watch of the request
// using it.
type watchedConn struct {
	net.Conn
	watch atomic.Pointer[connWatch]
}

// Read and Write pass through to the connection and record the error in the
// current watch.
func (c *watchedConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	c.watch.Load().record(err)
	return n, err
}

func (c *watchedConn) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	c.watch.Load().record(err)
	return n, err
}

// failed reports a refusal or reset, waiting up to grace for a dial still
// running.
func (w *connWatch) failed(grace time.Duration) bool {
	w.mu.Lock()
	idle, running := w.idle, w.running
	w.mu.Unlock()
	if running > 0 {
		timer := time.NewTimer(grace)
		select {
		case <-idle:
		case <-timer.C:
		}
		timer.Stop()
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.failure
}

// GateConfig holds the gate's timers.
type GateConfig struct {
	// Interval between probe rounds, and Timeout of one round.
	Interval, Timeout time.Duration
	// HealthyFor is how long every signal must stay healthy before a
	// fail-open window ends.
	HealthyFor time.Duration
	// CertMargin: the gate applies the posture when the last known
	// certificate expiry is closer than this.
	CertMargin time.Duration
	// StarvedFor caps how long timed-out rounds that node-agent itself was
	// too starved to judge keep the gate redirecting (0: 5 s).
	StarvedFor time.Duration
}

// DefaultGateConfig returns the default timers.
func DefaultGateConfig() GateConfig {
	return GateConfig{Interval: 500 * time.Millisecond, Timeout: 400 * time.Millisecond, HealthyFor: 10 * time.Second, CertMargin: 5 * time.Minute, StarvedFor: defaultStarvedFor}
}

// GateMaps is what the gate needs from the pinned maps.
type GateMaps interface {
	Bindings() (map[uint64]Binding, error)
	SetBinding(cgroup uint64, b Binding) error
	// RenewLease extends node-agent's lease; lapsed: the old one had run out, so allow pods went direct.
	// A lapse also sets a persistent recovery flag in the same write; pending reports it.
	RenewLease() (lapsed, pending bool, err error)
	// ClearRecoveryPending clears that flag once the window's direct connections are closed.
	ClearRecoveryPending() error
}

// Killer closes a pod's direct connections the redirect would now take. It returns
// ErrKillUnsupported when the kernel cannot, and ErrKillSkipped when it must
// not (a pod that shares the node's network namespace).
type Killer interface {
	Kill(ctx context.Context, pod PodState) (KillResult, error)
}

// ErrKillUnsupported means the kernel has no bpf_sock_destroy (before Linux
// 6.5): connections opened before the bind cannot be closed from here.
var ErrKillUnsupported = errors.New("httpgateway: this kernel cannot destroy sockets from eBPF (needs Linux 6.5)")

// KillResult counts one run of the socket kill: Seen is the binding's
// connected sockets it looked at, Destroyed those it closed.
type KillResult struct {
	Seen, Destroyed uint64
}

// ErrKillSkipped means the kill did not run for a pod because it could not be
// limited to that pod's sockets.
var ErrKillSkipped = errors.New("httpgateway: socket kill skipped for this pod")

// ErrKillNotReady means the pod has no running container yet, so there is no
// network namespace to run the kill in. A pod with no running container holds
// no connections; the caller decides how long to wait for one to appear.
var ErrKillNotReady = errors.New("httpgateway: the pod has no network namespace yet")

// GateStatus is the gate as the node status reports it.
type GateStatus struct {
	// State is the node-wide state. In GateFailingOpen and GateRecovering,
	// pods with posture allow are not covered; pods with posture deny keep
	// redirecting and their connections fail.
	State Gate
	// Unhealthy: the last round found the gateway unable to serve.
	Unhealthy bool
	// NodeControllerDegraded: the certificate probe is not answering.
	NodeControllerDegraded bool
	// RootFingerprint is the last one the gateway reported ("" until then).
	RootFingerprint string
	// DecryptValidUntil is the last known value (zero until then).
	DecryptValidUntil time.Time
	// PreAttachBypass counts, per pod UID, the kills that did not run: the
	// pod may still hold direct connections the redirect would now take.
	PreAttachBypass map[string]int64
	// Windows are the latest fail-open windows, oldest first: at most
	// MaxGateWindows affected ones, and an open one that is not affected yet.
	// The last one has no ClosedAt while State is not GateRedirecting.
	Windows []GateWindow
}

// GateWindow is one time the gate left GateRedirecting: from when it opened
// to when it published GateRedirecting again (zero while open), after the
// recovery's kills. A kill that could not run is counted in PreAttachBypass.
type GateWindow struct {
	// OpenedAt is when the window first counted (Affected), not when the gate
	// left GateRedirecting: before that no traffic could go direct.
	OpenedAt, ClosedAt time.Time
	// Affected: an allow binding failed open in the window, or the lease ran
	// out with any binding (its posture during the lapse is not known), so a
	// pod's traffic could go direct. A window without a lapse and with no
	// allow binding failing open (a gateway slow to start on a new node, a
	// node with only deny pods) let nothing through and is not reported.
	Affected bool
}

// MaxGateWindows bounds the windows the gate keeps: as many as the status holds.
const MaxGateWindows = api.MaxStatusFailOpenWindows

// HealthGate turns the gateway's health into the gate value of each binding.
//
// It opens on the first round in which Envoy or the processor does not answer,
// the gateway says it cannot decrypt, or the last known certificate expiry is
// closer than the margin. A round that only timed out while node-agent was
// itself starved of CPU is not counted, for up to StarvedFor (Run). Open
// means: bindings with posture allow get GateFailingOpen, so their new
// connections keep their own route; bindings with posture deny are left
// redirecting. A certificate probe that does not
// answer changes nothing by itself: the last answer stands, and the node
// controller is reported as degraded.
//
// It closes in two steps once every signal has been healthy for HealthyFor.
// First the bindings go to GateRecovering, which redirects new connections.
// Then the direct connections the pods opened during the window are closed.
// Only after that do the bindings go back to GateRedirecting and the state
// read by Status changes.
//
// Every step is retried until it is done: the map writes of the current state
// are swept again on each round, a binding that failed open stays on the list
// to kill until its kill succeeds (or cannot run, and is counted), and a pod
// whose bind-time kill failed is killed again on the next reconcile.
//
// Lock order: the reconciler's lock, then the gate's, then the row lock that
// both share. Every read-modify-write of the bindings map, the reconciler's
// and the gate's, runs under the row lock, so neither overwrites a row the
// other just changed. The gate changes the state InitialGate reports only
// under the row lock too: once it publishes GateRedirecting, every row
// written later carries it. InitialGate itself takes no lock; Observe reads
// the pods before it takes the gate's.
//
// The window ends only when every allow row that is still open was present
// when its pod's kill ran. A row written after that kill (a container that
// started during recovery) sends the gate back for another kill.
//
// Every round also renews node-agent's lease. While it has run out (node-agent
// down or starved for LeaseLifetime), the kernel lets allow pods go direct
// whatever their gate value. A renewal that finds it ran out opens a window as
// above for every binding (a pod may have turned deny since), so the recovery
// closes the connections made meanwhile. The lapse is kept in a pinned flag
// until that recovery is done, and a new process adopts it at its first renewal.
type HealthGate struct {
	cfg  GateConfig
	maps GateMaps
	kill Killer
	now  func() time.Time
	// Pods returns the bound pods (the reconciler's States).
	pods func() []PodState
	// OnChange is called, outside the lock, after Observe changed what Status
	// returns.
	OnChange func()

	mu           sync.Mutex
	started      bool
	state        Gate
	unhealthy    bool
	degraded     bool
	haveCerts    bool
	canDecrypt   bool
	validUntil   time.Time
	root         string
	healthySince time.Time
	// opened holds the binding ids that failed open in the current window:
	// their direct connections are closed before the window ends.
	opened map[uint32]bool
	// pendingKill holds the binding ids whose bind-time kill failed, or
	// whose rows were set back to redirecting outside a window.
	pendingKill map[uint32]bool
	// killedRows maps each row (cgroup) present when its pod's kill ran in
	// this window to the binding id it carried.
	killedRows map[uint64]uint32
	// notReadySince is when a binding of the window first had no network
	// namespace to kill in, in the current healthy stretch, and notReadyRows
	// the rows it had then: only those count as covered when the wait ends.
	notReadySince map[uint32]time.Time
	notReadyRows  map[uint32][]uint64
	// rows is the row lock, shared with the reconciler (SetRowLock).
	rows   *sync.Mutex
	bypass map[string]int64
	// published is state, readable without the lock (InitialGate).
	published atomic.Uint32
	// starvedSince is when the current run of starved rounds began; lag
	// measures node-agent's own wake-up delay.
	starvedSince time.Time
	lag          func() func() time.Duration
	// lapsed: a renewal found the lease had run out, and no window was opened for it yet.
	lapsed bool
	// renewed: this process has renewed the lease once (and so adopted a pending recovery).
	renewed bool
	// windows are the latest fail-open windows, oldest first (setState).
	windows []GateWindow
}

// NewHealthGate returns a gate. pods returns the bound pods of the last
// reconcile; kill may be nil (no kill runs, and every skipped kill is counted).
func NewHealthGate(cfg GateConfig, maps GateMaps, kill Killer, pods func() []PodState, now func() time.Time) *HealthGate {
	if now == nil {
		now = time.Now
	}
	if cfg.StarvedFor <= 0 {
		cfg.StarvedFor = defaultStarvedFor
	}
	return &HealthGate{lag: func() func() time.Duration { return measureLag(lagTick) }, cfg: cfg, maps: maps, kill: kill, pods: pods, now: now, opened: map[uint32]bool{}, pendingKill: map[uint32]bool{},
		killedRows: map[uint64]uint32{}, notReadySince: map[uint32]time.Time{}, notReadyRows: map[uint32][]uint64{}, bypass: map[string]int64{}, rows: &sync.Mutex{}}
}

// SetRowLock makes the gate use the reconciler's row lock (Reconciler.Rows).
// Call it before the gate runs.
func (g *HealthGate) SetRowLock(rows *sync.Mutex) { g.rows = rows }

// affected marks the open window as one in which an allow pod's traffic
// could go direct.
// The cap applies here, so a window that never counts does not push out one
// that does.
func (g *HealthGate) affected() {
	n := len(g.windows)
	if n == 0 || !g.windows[n-1].ClosedAt.IsZero() || g.windows[n-1].Affected {
		return
	}
	g.windows[n-1].Affected = true
	g.windows[n-1].OpenedAt = g.now()
	if n > MaxGateWindows {
		g.windows = slices.Delete(g.windows, 0, n-MaxGateWindows)
	}
}

// Prime renews the lease once before the gate and the reconciler start. A
// lapse is then adopted while the rows are still the ones from the lapse: the
// first reconcile can delete the rows of pods that ended meanwhile, and they
// went direct. The first Observe retries a failed renewal.
func (g *HealthGate) Prime() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.renewLease()
}

// Primed reports whether the lease was renewed once (Prime or a round).
func (g *HealthGate) Primed() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.renewed
}

// awaitPrimed retries prime every interval until it succeeds or primed
// reports a renewal by another path, for at most limit. It reports success.
// The reconciler waits for it: a reconcile can delete the rows of pods that
// ended while node-agent was down, and a lapse then has no rows to count.
func awaitPrimed(ctx context.Context, prime func() error, primed func() bool, interval, limit time.Duration, report func(error)) bool {
	if interval <= 0 {
		interval = 500 * time.Millisecond
	}
	deadline := time.Now().Add(limit)
	for {
		err := prime()
		if err == nil || primed() {
			return true
		}
		if report != nil {
			report(err)
		}
		if !time.Now().Add(interval).Before(deadline) {
			return false
		}
		select {
		case <-ctx.Done():
			return false
		case <-time.After(interval):
		}
	}
}

// setState publishes state and records the window it opens or closes, so a
// window shorter than a status sync is still reported.
func (g *HealthGate) setState(state Gate) {
	switch open := len(g.windows) > 0 && g.windows[len(g.windows)-1].ClosedAt.IsZero(); {
	case state != GateRedirecting && !open:
		// Not capped yet: it counts only once it is affected.
		g.windows = append(g.windows, GateWindow{OpenedAt: g.now()})
	case state == GateRedirecting && open:
		if g.windows[len(g.windows)-1].Affected {
			g.windows[len(g.windows)-1].ClosedAt = g.now()
		} else {
			// Nothing went direct: drop it, so it never pushes out a window that counts.
			g.windows = g.windows[:len(g.windows)-1]
		}
	}
	g.state = state
	g.published.Store(uint32(state))
}

// start reads the state the last process left in the map. A window that was
// open, or half closed, is still open: its direct connections were not all
// closed.
func (g *HealthGate) start() error {
	if g.started {
		return nil
	}
	bindings, err := g.maps.Bindings()
	if err != nil {
		return fmt.Errorf("httpgateway: read bindings: %w", err)
	}
	for _, b := range bindings {
		if b.Gate != GateRedirecting {
			// Only an allow binding is ever set off redirecting.
			g.setState(GateFailingOpen)
			g.affected()
			g.opened[b.ID] = true
		}
	}
	g.started = true
	return nil
}

// InitialGate is the gate value of a binding created now: the reconciler's
// InitialGate hook. It takes no lock. A value that is stale by the time the
// binding is written is corrected by the next sweep (Observe, Bound).
func (g *HealthGate) InitialGate(p Posture) Gate {
	state := Gate(g.published.Load())
	if p == PostureDeny {
		return GateRedirecting
	}
	return state
}

// Status returns the gate as it is now.
func (g *HealthGate) Status() GateStatus {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.status()
}

func (g *HealthGate) status() GateStatus {
	bypass := make(map[string]int64, len(g.bypass))
	for uid, n := range g.bypass {
		bypass[uid] = n
	}
	return GateStatus{State: g.state, Unhealthy: g.unhealthy, NodeControllerDegraded: g.degraded, RootFingerprint: g.root, DecryptValidUntil: g.validUntil, PreAttachBypass: bypass,
		Windows: slices.Clone(g.windows)}
}

// Observe takes one round of probes through the state machine.
func (g *HealthGate) Observe(ctx context.Context, h Health) error {
	return g.observeRound(ctx, h, false)
}

// observeRound is Observe for a round that may be starved (round).
func (g *HealthGate) observeRound(ctx context.Context, h Health, starved bool) error {
	// Before the gate's lock: the reconciler's lock comes first.
	pods := g.pods()
	g.mu.Lock()
	before := g.status()
	err := g.observe(ctx, h, starved, pods)
	after := g.status()
	g.mu.Unlock()
	if g.OnChange != nil && (before.State != after.State || before.Unhealthy != after.Unhealthy ||
		before.NodeControllerDegraded != after.NodeControllerDegraded || before.RootFingerprint != after.RootFingerprint ||
		len(before.PreAttachBypass) != len(after.PreAttachBypass) || !slices.Equal(before.Windows, after.Windows)) {
		g.OnChange()
	}
	return err
}

// observe renews the lease, then takes the round through the state machine: a
// failed renewal does not stop the round.
func (g *HealthGate) observe(ctx context.Context, h Health, starved bool, pods []PodState) error {
	leaseErr := g.renewLease()
	if err := g.start(); err != nil {
		return errors.Join(leaseErr, err)
	}
	return errors.Join(leaseErr, g.observeHealth(ctx, h, starved, pods))
}

func (g *HealthGate) observeHealth(ctx context.Context, h Health, starved bool, pods []PodState) error {
	// After start: a window the last process left open is never held.
	if g.holdStarved(starved) {
		// Only the timeouts are set aside: the rest of the round (the
		// certificate signal, an adopted window) still counts.
		h.Envoy, h.Processor, h.TimedOut = true, true, false
	}
	now := g.now()
	if h.CertsAnswered {
		g.haveCerts, g.canDecrypt, g.validUntil, g.root = true, h.CanDecrypt, h.DecryptValidUntil, h.RootFingerprint
	}
	g.degraded = !h.CertsAnswered
	// The certificate signal is the last answer, whether or not the node
	// controller still answers. Before the first answer there is none.
	certs := g.haveCerts && (!g.canDecrypt || g.validUntil.Sub(now) < g.cfg.CertMargin)
	g.unhealthy = !h.Envoy || !h.Processor || certs || h.ProxyUnlimited

	if g.unhealthy {
		g.healthySince = time.Time{}
		// The wait for a namespace counts healthy time only.
		g.notReadySince = map[uint32]time.Time{}
		g.notReadyRows = map[uint32][]uint64{}
		if g.state == GateRedirecting {
			// A new window: what an earlier one killed counts for nothing.
			g.killedRows = map[uint64]uint32{}
		}
		// From redirecting, or from a recovery that did not finish. On
		// every unhealthy round: a write that failed is tried again.
		_, err := g.setGate(GateFailingOpen, func(b Binding) bool { return b.Gate != GateFailingOpen }, true)
		return err
	}
	if g.state == GateRedirecting {
		return nil
	}
	if g.healthySince.IsZero() {
		g.healthySince = now
	}
	if g.state == GateFailingOpen && now.Sub(g.healthySince) < g.cfg.HealthyFor {
		return nil
	}
	// Step one, on every recovering round until it is done: new connections
	// go to the gateway again. GateRecovering is published with the sweep,
	// so a row written after it is never failing open. No kill runs while a
	// row still fails open, or a connection opened after its kill would
	// stay direct.
	if _, err := g.setGate(GateRecovering, func(b Binding) bool { return b.Gate == GateFailingOpen }, true); err != nil {
		return err
	}
	// Step two: close the direct connections of the window, for every
	// binding that failed open, whatever its posture is now (a pod can turn
	// deny during the window). A failed kill keeps the node recovering, and
	// the next healthy round tries it again.
	// The rows of each binding, read once: a row the kill covers must be
	// there before the kill runs. A row added later is caught by step three.
	rowsByID, err := g.rowsByBinding()
	if err != nil {
		return err
	}
	var errs []error
	for _, pod := range pods {
		// By binding id, not by the reported decision: a pod reported not
		// bound because a write failed can still have live rows.
		if pod.BindingID == 0 || !g.opened[pod.BindingID] {
			continue
		}
		rows := rowsByID[pod.BindingID]
		err := g.killPod(ctx, pod)
		if errors.Is(err, ErrKillNotReady) {
			// No running container in the pod list. The list can be a
			// reconcile old: wait one healthy period before taking that
			// as "no connections", and then count only the rows that
			// were there when the wait began.
			since, seen := g.notReadySince[pod.BindingID]
			if !seen {
				g.notReadySince[pod.BindingID] = now
				g.notReadyRows[pod.BindingID] = rows
				continue
			}
			if now.Sub(since) < g.cfg.HealthyFor {
				continue
			}
			rows, err = g.notReadyRows[pod.BindingID], nil
		}
		if err != nil {
			errs = append(errs, err)
			continue
		}
		for _, cgroup := range rows {
			g.killedRows[cgroup] = pod.BindingID
		}
		delete(g.opened, pod.BindingID)
		delete(g.notReadySince, pod.BindingID)
		delete(g.notReadyRows, pod.BindingID)
	}
	if len(errs) > 0 {
		return errors.Join(errs...)
	}
	// A binding that failed open and is not done yet (not in the pod list,
	// or waiting for a namespace) waits for the next round; one that is
	// gone is done.
	if len(g.opened) > 0 {
		bindings, err := g.maps.Bindings()
		if err != nil {
			return fmt.Errorf("httpgateway: read bindings: %w", err)
		}
		live := map[uint32]bool{}
		for _, b := range bindings {
			live[b.ID] = true
		}
		for id := range g.opened {
			if !live[id] {
				delete(g.opened, id)
				delete(g.notReadySince, id)
				delete(g.notReadyRows, id)
			}
		}
		if len(g.opened) > 0 {
			return nil
		}
	}
	// Step three, under the row lock: every allow row that is still open
	// must have been there when its pod's kill ran. One that was not goes
	// back on the list. Otherwise the rows go back to redirecting and the
	// state is published in the same critical section.
	g.rows.Lock()
	defer g.rows.Unlock()
	bindings, err := g.maps.Bindings()
	if err != nil {
		return fmt.Errorf("httpgateway: read bindings: %w", err)
	}
	for cgroup, b := range bindings {
		if b.Posture == PostureAllow && b.Gate != GateRedirecting {
			if id, ok := g.killedRows[cgroup]; !ok || id != b.ID {
				g.opened[b.ID] = true
			}
		}
	}
	if len(g.opened) > 0 {
		return nil
	}
	// A lapse not adopted yet (its bindings could not be read), or a recovery flag not read yet (no renewal
	// succeeded), is not covered by this window's kills.
	if g.lapsed || !g.renewed {
		return nil
	}
	var werrs []error
	for cgroup, b := range bindings {
		if b.Gate == GateRedirecting {
			continue
		}
		b.Gate = GateRedirecting
		if err := g.maps.SetBinding(cgroup, b); err != nil {
			werrs = append(werrs, fmt.Errorf("httpgateway: set gate of cgroup %d: %w", cgroup, err))
		}
	}
	if len(werrs) > 0 {
		return errors.Join(werrs...)
	}
	// The kills of the window ran: a lapse in it needs no recovery any more.
	if err := g.maps.ClearRecoveryPending(); err != nil {
		return fmt.Errorf("httpgateway: %w", err)
	}
	g.opened = map[uint32]bool{}
	g.killedRows = map[uint64]uint32{}
	g.notReadySince = map[uint32]time.Time{}
	g.notReadyRows = map[uint32][]uint64{}
	g.setState(GateRedirecting)
	return nil
}

// renewLease renews the lease, and opens a window when it had run out. A
// window that could not be opened is tried again on the next round.
func (g *HealthGate) renewLease() error {
	lapsed, pending, err := g.maps.RenewLease()
	if err != nil {
		return fmt.Errorf("httpgateway: renew the lease: %w", err)
	}
	// The first renewal also adopts a recovery the last process left pending.
	g.lapsed = g.lapsed || lapsed || (pending && !g.renewed)
	g.renewed = true
	if !g.lapsed {
		return nil
	}
	g.rows.Lock()
	defer g.rows.Unlock()
	bindings, err := g.maps.Bindings()
	if err != nil {
		return fmt.Errorf("httpgateway: read bindings: %w", err)
	}
	// Every pod may hold direct connections, also those an earlier kill of this window covered. Every
	// binding, whatever its posture now: one that was allow during the lapse may be deny already.
	g.killedRows = map[uint64]uint32{}
	g.healthySince = time.Time{}
	g.setState(GateFailingOpen)
	for _, b := range bindings {
		// While the lease ran out, the kernel let every allow binding go direct.
		// The posture now may not be the one during the lapse, so any binding
		// counts.
		g.opened[b.ID] = true
		g.affected()
	}
	g.lapsed = false
	return nil
}

// Starvation: a probe round that only timed out says nothing about the
// gateway when node-agent itself woke up this late during it.
const (
	defaultStarvedFor = 5 * time.Second
	starvedLag        = 50 * time.Millisecond
	lagTick           = 20 * time.Millisecond
)

// round probes once. starved is true when the round only timed out and a
// timer of this process fired starvedLag late or more meanwhile: node-agent,
// not the gateway, was not running (a CPU limit throttling it).
func (g *HealthGate) round(ctx context.Context, prober Prober) (h Health, starved bool) {
	lag := g.lag()
	probeCtx, cancel := context.WithTimeout(ctx, g.cfg.Timeout)
	h = prober.Probe(probeCtx)
	cancel()
	late := lag()
	return h, onlyTimedOut(h) && late >= min(starvedLag, g.cfg.Timeout/4)
}

// holdStarved reports whether a round is held: a starved round does not open
// a redirecting gate, until starved rounds have lasted StarvedFor. Any other
// round resets the count. Called under the gate's lock, after start.
func (g *HealthGate) holdStarved(starved bool) bool {
	if !starved {
		g.starvedSince = time.Time{}
		return false
	}
	if g.state != GateRedirecting {
		return false
	}
	now := g.now()
	if g.starvedSince.IsZero() {
		g.starvedSince = now
	}
	return now.Sub(g.starvedSince) < g.cfg.StarvedFor
}

// onlyTimedOut reports a round whose only failure is a probe that timed out:
// no answer that came says the gateway cannot serve.
func onlyTimedOut(h Health) bool {
	return h.TimedOut && !h.ProxyUnlimited && (!h.CertsAnswered || h.CanDecrypt)
}

// rowsByBinding returns the rows (cgroups) of each binding id now.
func (g *HealthGate) rowsByBinding() (map[uint32][]uint64, error) {
	g.rows.Lock()
	defer g.rows.Unlock()
	bindings, err := g.maps.Bindings()
	if err != nil {
		return nil, fmt.Errorf("httpgateway: read bindings: %w", err)
	}
	out := map[uint32][]uint64{}
	for cgroup, b := range bindings {
		out[b.ID] = append(out[b.ID], cgroup)
	}
	return out, nil
}

// setGate writes gate to every allow binding that match selects, under the
// row lock, reading each row as it is under that lock: a row the reconciler
// just turned deny is never written. With publish, the gate's state becomes
// gate in the same critical section. Every allow binding that is failing open
// afterwards, written now or before, is recorded as opened. It returns the ids
// of the bindings it wrote.
func (g *HealthGate) setGate(gate Gate, match func(Binding) bool, publish bool) (map[uint32]bool, error) {
	g.rows.Lock()
	defer g.rows.Unlock()
	if publish {
		g.setState(gate)
	}
	bindings, err := g.maps.Bindings()
	if err != nil {
		return nil, fmt.Errorf("httpgateway: read bindings: %w", err)
	}
	written := map[uint32]bool{}
	var errs []error
	for cgroup, b := range bindings {
		if b.Posture == PostureDeny {
			continue
		}
		if b.Gate == GateFailingOpen {
			g.opened[b.ID] = true
			g.affected()
		}
		if !match(b) {
			continue
		}
		b.Gate = gate
		if err := g.maps.SetBinding(cgroup, b); err != nil {
			errs = append(errs, fmt.Errorf("httpgateway: set gate of cgroup %d: %w", cgroup, err))
			continue
		}
		written[b.ID] = true
		if gate == GateFailingOpen {
			g.opened[b.ID] = true
			g.affected()
		}
	}
	return written, errors.Join(errs...)
}

// killPod runs the kill for one pod. A kill that cannot run is counted and is
// not an error: the pod may keep direct connections, and the status says so.
func (g *HealthGate) killPod(ctx context.Context, pod PodState) error {
	if g.kill == nil {
		g.bypass[pod.Pod.UID]++
		return nil
	}
	_, err := g.kill.Kill(ctx, pod)
	if errors.Is(err, ErrKillNotReady) {
		return err
	}
	if errors.Is(err, ErrKillUnsupported) || errors.Is(err, ErrKillSkipped) {
		g.bypass[pod.Pod.UID]++
		return nil
	}
	if err != nil {
		return fmt.Errorf("httpgateway: close direct connections of pod %s/%s: %w", pod.Pod.Namespace, pod.Pod.Name, err)
	}
	return nil
}

// Bound is called after a reconcile with the states it returned. A pod bound
// just now may hold connections it opened before: they are closed here, unless
// the gate is open, in which case the recovery closes them. A kill that fails
// is tried again on each call until it succeeds.
func (g *HealthGate) Bound(ctx context.Context, states []PodState) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if err := g.start(); err != nil {
		return err
	}
	var errs []error
	if g.state == GateRedirecting {
		// A row that is open outside a window (it cannot happen with the
		// row lock; this is the safety net). Its pod's connections are
		// closed too: they may have gone direct.
		written, err := g.setGate(GateRedirecting, func(b Binding) bool { return b.Gate != GateRedirecting }, false)
		errs = append(errs, err)
		for id := range written {
			g.pendingKill[id] = true
		}
	}
	live := map[string]bool{}
	bound := map[uint32]bool{}
	var rows map[uint64]Binding // read once, on a failed write
	var readFailed bool
	for _, pod := range states {
		live[pod.Pod.UID] = true
		if !pod.Decision.Bound {
			// A failed write can leave rows of this binding failing open
			// (InitialGate): they let the pod go direct. Only rows that are
			// there count. Recovering rows redirect, so only GateFailingOpen.
			if g.state == GateFailingOpen && pod.BindingID != 0 && pod.Decision.Posture == PostureAllow {
				if rows == nil {
					g.rows.Lock()
					var err error
					rows, err = g.maps.Bindings()
					g.rows.Unlock()
					if err != nil {
						errs = append(errs, fmt.Errorf("httpgateway: read bindings: %w", err))
						rows = map[uint64]Binding{}
						readFailed = true
					}
				}
				if readFailed {
					// The rows are not known: a written one may fail open.
					g.affected()
					continue
				}
				for _, b := range rows {
					if b.ID == pod.BindingID && b.Posture == PostureAllow && b.Gate == GateFailingOpen {
						g.affected()
						break
					}
				}
			}
			continue
		}
		bound[pod.BindingID] = true
		if !pod.New && !g.pendingKill[pod.BindingID] {
			continue
		}
		if g.state != GateRedirecting && pod.Decision.Posture == PostureAllow {
			// Bound failing open (InitialGate), so the window counts before
			// the status that follows the bind. A row bound while recovering
			// redirects. The recovery kills it.
			if g.state == GateFailingOpen {
				g.affected()
			}
			g.opened[pod.BindingID] = true
			delete(g.pendingKill, pod.BindingID)
			continue
		}
		err := g.killPod(ctx, pod)
		if errors.Is(err, ErrKillNotReady) {
			// No container yet: nothing to close. Its containers start in
			// the bound pod cgroup, or are reported New when their own
			// cgroup is bound.
			err = nil
		}
		if err != nil {
			g.pendingKill[pod.BindingID] = true
			errs = append(errs, err)
			continue
		}
		delete(g.pendingKill, pod.BindingID)
	}
	for id := range g.pendingKill {
		if !bound[id] {
			delete(g.pendingKill, id)
		}
	}
	for uid := range g.bypass {
		if !live[uid] {
			delete(g.bypass, uid)
		}
	}
	return errors.Join(errs...)
}

// Run probes at once and then every Interval, until ctx ends. report receives
// the errors of the state machine (map writes, kills); nil drops them.
//
// A round in which Envoy or the processor timed out while node-agent itself
// was starved (round) does not open a redirecting gate: the gateway may have
// answered in a millisecond and node-agent not read it. Such rounds open the
// gate only once they have lasted StarvedFor. Every other round counts at
// once, as before.
func (g *HealthGate) Run(ctx context.Context, prober Prober, report func(error)) {
	ticker := time.NewTicker(g.cfg.Interval)
	defer ticker.Stop()
	for {
		h, starved := g.round(ctx, prober)
		if ctx.Err() != nil {
			return
		}
		if err := g.observeRound(ctx, h, starved); err != nil && report != nil {
			report(err)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// startSampler runs measureLag's sampler (tests delay it).
var startSampler = func(f func()) { go f() }

// measureLag starts measuring how late this process wakes up: the returned
// function stops and returns the longest delay of a timer meant to fire every
// tick.
func measureLag(tick time.Duration) func() time.Duration {
	stop, done := make(chan struct{}), make(chan time.Duration, 1)
	// Taken now: a sampler that first runs late, or after stop, still counts
	// the delay from here.
	want := time.Now().Add(tick)
	startSampler(func() {
		var worst time.Duration
		timer := time.NewTimer(time.Until(want))
		defer timer.Stop()
		for {
			select {
			case <-stop:
				// A wake-up that is late now counts too.
				done <- max(worst, time.Since(want))
				return
			case <-timer.C:
				worst = max(worst, time.Since(want))
				want = time.Now().Add(tick)
				timer.Reset(tick)
			}
		}
	})
	return func() time.Duration {
		close(stop)
		return <-done
	}
}
