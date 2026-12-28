// Copyright 2026 The Kubescape Authors
// SPDX-License-Identifier: Apache-2.0

package httpgateway

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/kubescape/node-agent/pkg/sandboxpolicy/dnscache"
	api "github.com/kubescape/storage/pkg/apis/sandbox/v1alpha1"
	"golang.org/x/sys/unix"
)

// primeWait bounds how long the first reconcile waits for a lease renewal:
// a reconcile that never runs binds no new pod.
const primeWait = 10 * time.Second

// ManagerOptions configure the node-agent side of the gateway.
type ManagerOptions struct {
	// PinDir, CgroupRoot and AttachCgroup are the loader's (Options).
	PinDir, CgroupRoot, AttachCgroup string
	// Gateway is the gateway's redirect listener on this node, and Gateway6
	// its IPv6 address (zero: real IPv6 is refused).
	Gateway  netip.AddrPort
	Gateway6 netip.Addr
	// HealthURL is the base of the gateway's health listener, for example
	// "http://192.168.1.10:18444". Prober replaces it when set.
	HealthURL string
	Prober    Prober
	// Handoff runs the blue/green upgrade between two gateway pods (zero: off, one pod on Gateway's port).
	// With it the health ports come from its pairs, on Gateway's address, and HealthURL and Prober are unused.
	Handoff Handoff
	// OnHandoff is told when the redirect moved to a new gateway pod (nil: not told).
	OnHandoff func(from, to uint16, started time.Time)
	Gate      GateConfig
	// LookupSocket is the path of the workload lookup socket ("" serves none).
	LookupSocket string
	// ProcessorGID may read the conns and bindings pins and use the lookup socket (0: root only).
	ProcessorGID int

	// Pods returns the pods of the node that a policy with an http section
	// selects. An error keeps the bindings as they are.
	Pods func(context.Context) ([]Pod, error)
	// Skips returns the container cgroups whose own connections are never
	// touched, read on every reconcile (nil: none).
	Skips func() map[uint64]bool
	// Rotation returns the root rotation state (nil: no rotation). An error
	// keeps the last state read.
	Rotation func(context.Context) (Rotation, error)
	// KubernetesAPI returns the API server's ClusterIP and endpoint addresses
	// with their ports, for the kubernetes-api bypass keyword (nil: none). An
	// error keeps the last addresses read.
	KubernetesAPI func(context.Context) ([]netip.AddrPort, error)
	// DNSAnswers is where the gateway's DNS tracer delivers answers for the
	// bypass names (nil: names never resolve).
	DNSAnswers *dnscache.Hook
	// Proxy returns the gateway pods' cgroups and limit (nil: none); the gate is unhealthy until they are attached.
	Proxy func(context.Context) (ProxySpec, error)
	// HostNetNS is the network namespace the gateway pods listen in ("": node-agent's own). With Proxy, the handoff
	// checks there that the standby pair's sockets are the claimed pod's.
	HostNetNS string
	// NetNSLinks keeps the gateway's per-pod-IP netns links (nil: off): written before a pod is bound, removed after it is unbound.
	NetNSLinks *NetNSLinks
	// RefreshInterval is the longest time between two reconciles (0: 5 s).
	// Kick asks for one sooner.
	RefreshInterval time.Duration

	// Report receives errors that do not stop the manager (nil drops them).
	Report func(error)
	// OnStatus is called when a policy's status may have changed.
	OnStatus func()
	// Now replaces the clock (tests).
	Now func() time.Time
}

// Manager runs the redirect for one node: it loads the programs, keeps the
// bindings equal to the binding decisions, runs the health gate and serves
// the lookup socket.
type Manager struct {
	opts ManagerOptions
	// returning: started with the handoff off while the redirect used the other pair (Returning).
	returning bool
	// markerUnsafe: the active port's directory failed its check, so the handoff writes no active port.
	markerUnsafe bool
	redirect     *Redirect
	rec          *Reconciler
	gate         *HealthGate

	cancel context.CancelFunc
	wg     sync.WaitGroup
	kick   chan struct{}

	// bypass is nil when the bypass map could not be opened.
	bypass    *BypassWriter
	bypassMap *BypassMap
	names     *BypassDNS

	mu       sync.Mutex
	rotation Rotation
	kubeAPI  []netip.AddrPort
	// annotations is each bound pod's last parsed annotation, by pod UID.
	annotations map[string]parsedBypass
	// proxyKick is when the probe last asked for a refresh for an unlimited gateway pod (unix ns).
	proxyKick atomic.Int64
	// proxyState is the outcome of the last refreshProxy (nil: none yet).
	proxyState atomic.Pointer[proxyState]

	// skipMu orders the container events' skip writes with the reconcile's;
	// closed (under it) stops them once Close has begun.
	skipMu sync.Mutex
	closed bool
}

// parsedBypass is a pod's annotation value and its parse, kept so errors are reported once per change.
type parsedBypass struct {
	value string
	spec  BypassSpec
}

// StartManager loads the redirect and starts the loops. The pinned state of an
// earlier process is adopted: its bindings keep their ids and gate values, the
// socket kill does not run again for pods that were already bound, and the
// first health probe goes out at once.
func StartManager(ctx context.Context, opts ManagerOptions) (*Manager, error) {
	if opts.Pods == nil {
		return nil, errors.New("httpgateway: Pods is required")
	}
	handoff := opts.Handoff.Enabled()
	if opts.Prober == nil && !handoff {
		if opts.HealthURL == "" {
			return nil, errors.New("httpgateway: HealthURL or Prober is required")
		}
		opts.Prober = HTTPProber{Base: opts.HealthURL, Client: &http.Client{Transport: ProbeTransport()}}
	}
	if opts.Gate == (GateConfig{}) {
		opts.Gate = DefaultGateConfig()
	}
	if opts.RefreshInterval <= 0 {
		opts.RefreshInterval = 5 * time.Second
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	// The lookup socket first: a gateway that cannot ask who a connection
	// belongs to rejects every one, so nothing is bound without it.
	var lookup net.Listener
	if opts.LookupSocket != "" {
		var err error
		if lookup, err = ListenLookup(opts.LookupSocket, opts.ProcessorGID); err != nil {
			return nil, err
		}
	}
	var drain, health uint16
	returning, markerUnsafe := false, false
	if opts.Handoff.A.Listener != 0 && opts.Handoff.ActiveFile != "" {
		// A restart keeps the pod the last run redirected to.
		port, pinnedHealth, pinnedDrain, err := PinnedGatewayPorts(opts.PinDir)
		if err != nil && opts.Report != nil {
			opts.Report(err)
		}
		health = opts.Handoff.A.Health
		switch {
		case handoff:
			p, ok := opts.Handoff.pair(port)
			if !ok {
				p = opts.Handoff.A
			}
			opts.Gateway = netip.AddrPortFrom(opts.Gateway.Addr(), p.Listener)
			// The other pod may still drain connections it accepted before a restart.
			drain, health = opts.Handoff.other(p.Listener).Listener, p.Health
		case port != 0 && pinnedHealth != 0 && port != opts.Handoff.A.Listener && port != opts.Handoff.A.Health &&
			pinnedHealth != opts.Handoff.A.Listener && pinnedHealth != opts.Handoff.A.Health:
			// The handoff was turned off while the redirect used the other pair: it stays there until pair A's pod is
			// healthy and limited, then moves back.
			opts.Handoff.B, returning = PortPair{Listener: port, Health: pinnedHealth}, true
			opts.Gateway, health = netip.AddrPortFrom(opts.Gateway.Addr(), port), pinnedHealth
		}
		if !handoff && pinnedDrain != 0 && pinnedDrain != opts.Gateway.Port() {
			// A restart during or after a return: the pod the redirect left may still drain.
			drain = pinnedDrain
		}
		if handoff || returning {
			if err := secureMarkerDir(filepath.Dir(opts.Handoff.ActiveFile), opts.Handoff.OwnDir); err != nil {
				// No active port is written there: the new gateway pod stays unready and the old one serves.
				markerUnsafe = true
				if opts.Report != nil {
					opts.Report(fmt.Errorf("%w; the active port is not written", err))
				}
			}
		}
	}
	redirect, err := Load(Options{PinDir: opts.PinDir, CgroupRoot: opts.CgroupRoot, AttachCgroup: opts.AttachCgroup, Gateway: opts.Gateway, Gateway6: opts.Gateway6, DrainPort: drain, HealthPort: health, ProcessorGID: opts.ProcessorGID})
	if err != nil {
		if lookup != nil {
			lookup.Close()
		}
		return nil, err
	}
	m := &Manager{opts: opts, redirect: redirect, kick: make(chan struct{}, 1), annotations: map[string]parsedBypass{}, returning: returning, markerUnsafe: markerUnsafe}
	m.rec = NewReconciler(redirect)
	m.gate = NewHealthGate(opts.Gate, redirect, NetNSKiller{Redirect: redirect}, m.rec.States, opts.Now)
	m.gate.SetRowLock(m.rec.Rows)
	m.rec.InitialGate = m.gate.InitialGate
	if links := opts.NetNSLinks; links != nil {
		m.rec.BeforeBind = func(bound, departing []Pod) { m.report(links.Add(bound, departing)) }
	}
	// A change of the gate can change who is bindable (the root the gateway
	// reports) and every policy's status.
	m.gate.OnChange = func() {
		m.Kick()
		m.statusChanged()
	}

	if bm, err := OpenBypassMap(opts.PinDir); err != nil {
		// The redirect runs without bypass entries; the next start retries.
		m.report(err)
	} else {
		m.bypassMap = bm
		m.names = NewBypassDNS(BypassDNSOptions{Report: m.report, OnChange: func(id uint32) { m.report(m.bypass.Refresh(id)) }})
		m.bypass = NewBypassWriter(bm, m.names.Cache())
		m.rec.UsedIDs = func() (uint32, error) { return highestBypassID(bm) }
	}

	runCtx, cancel := context.WithCancel(ctx)
	m.cancel = cancel
	if m.names != nil {
		m.wg.Add(1)
		go func() {
			defer m.wg.Done()
			m.names.Run(runCtx)
		}()
		if opts.DNSAnswers != nil {
			opts.DNSAnswers.Set(m.names.Answer)
		}
	}
	if lookup != nil {
		m.wg.Add(1)
		go func() {
			defer m.wg.Done()
			if err := ServeLookupOn(runCtx, lookup, m.rec.Owner, m.rec.Ready); err != nil {
				m.report(fmt.Errorf("httpgateway: lookup socket: %w", err))
			}
		}()
	}
	// Before the reconciler: a lapse is adopted with the rows it left. A
	// failed renewal is tried again before the first reconcile (below).
	primeErr := m.gate.Prime()
	m.wg.Add(2)
	go func() {
		defer m.wg.Done()
		prober := opts.Prober
		if handoff || returning {
			prober = m.handoffProber(runCtx)
		}
		if opts.Proxy != nil {
			prober = limitedProber{Prober: prober, m: m}
		}
		m.gate.Run(runCtx, prober, m.report)
	}()
	go func() {
		defer m.wg.Done()
		if primeErr != nil {
			m.report(primeErr)
			if !awaitPrimed(runCtx, m.gate.Prime, m.gate.Primed, opts.Gate.Interval, primeWait, nil) && runCtx.Err() == nil {
				m.report(fmt.Errorf("httpgateway: lease not renewed in %s: reconciling anyway", primeWait))
			}
		}
		ticker := time.NewTicker(opts.RefreshInterval)
		defer ticker.Stop()
		for {
			if err := m.Refresh(runCtx); err != nil && runCtx.Err() == nil {
				m.report(err)
			}
			select {
			case <-runCtx.Done():
				return
			case <-ticker.C:
			case <-m.kick:
			}
		}
	}()
	return m, nil
}

// handoffProber probes both gateway pairs and moves the redirect between them.
func (m *Manager) handoffProber(ctx context.Context) *handoffProber {
	o := m.opts
	client := &http.Client{Transport: ProbeTransport()}
	probers := map[PortPair]Prober{}
	for _, p := range []PortPair{o.Handoff.A, o.Handoff.B} {
		probers[p] = HTTPProber{Base: "http://" + netip.AddrPortFrom(o.Gateway.Addr(), p.Health).String(), Client: client}
	}
	var owns func(context.Context, PortPair, string) error
	if o.Proxy != nil {
		owns = m.podOwnsPair
	}
	return &handoffProber{
		h: o.Handoff, probe: func(p PortPair) Prober { return probers[p] },
		set: func(port, health, drain uint16) error {
			return m.redirect.SetGatewayDraining(netip.AddrPortFrom(o.Gateway.Addr(), port), o.Gateway6, health, drain)
		},
		limited:    func(standby Health) bool { return o.Proxy == nil || m.proxyLimitsPod(ctx, standby.PodUID) },
		owns:       owns,
		returning:  m.returning,
		noPublish:  m.markerUnsafe,
		recheck:    func() error { return secureMarkerDir(filepath.Dir(o.Handoff.ActiveFile), o.Handoff.OwnDir) },
		healthyFor: o.Gate.HealthyFor, certMargin: o.Gate.CertMargin, now: o.Now,
		report: m.report, onFlip: o.OnHandoff, active: o.Gateway.Port(),
	}
}

// Returning reports a start with the handoff off while the redirect still used the other pair: the redirect moves back
// to pair A, and the active port is published until then.
func (m *Manager) Returning() bool { return m.returning }

// secureMarkerDir checks that no gateway process can replace the active port file the gateway pods' readiness reads:
// its directory is root's and writable by root alone. node-agent's own directory (own: the default, which no gateway
// pod keeps sockets in) is created and made root's 0755. Any other directory is left as it is, and an unsafe one is
// an error.
func secureMarkerDir(dir string, own bool) error {
	if own {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return fmt.Errorf("httpgateway: active port directory %s: %w", dir, err)
		}
	}
	var st unix.Stat_t
	if err := unix.Lstat(dir, &st); err != nil {
		return fmt.Errorf("httpgateway: active port directory %s: %w", dir, err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR {
		return fmt.Errorf("httpgateway: active port directory %s is not a directory", dir)
	}
	mode := uint32(st.Mode & 0o7777)
	if !own {
		if st.Uid != 0 || mode&0o022 != 0 {
			return fmt.Errorf("httpgateway: active port directory %s is not root's or is writable by others (mode %#o): a gateway process could replace the active port; set sandboxPolicyGatewayActivePortFile in a directory of its own, such as /run/kubescape-sandbox-handoff", dir, mode)
		}
		return nil
	}
	if st.Uid != 0 || st.Gid != 0 {
		if err := unix.Lchown(dir, 0, 0); err != nil {
			return fmt.Errorf("httpgateway: active port directory %s: %w", dir, err)
		}
	}
	if mode != 0o755 {
		if err := unix.Chmod(dir, 0o755); err != nil {
			return fmt.Errorf("httpgateway: active port directory %s: %w", dir, err)
		}
	}
	return nil
}

func (m *Manager) report(err error) {
	if err != nil && m.opts.Report != nil {
		m.opts.Report(err)
	}
}

func (m *Manager) statusChanged() {
	if m.opts.OnStatus != nil {
		m.opts.OnStatus()
	}
}

// Kick asks for a reconcile soon: a pod or a policy changed.
func (m *Manager) Kick() {
	select {
	case m.kick <- struct{}{}:
	default:
	}
}

// Refresh reads the inputs and reconciles once.
func (m *Manager) Refresh(ctx context.Context) error {
	var errs []error
	if m.opts.Proxy != nil {
		errs = append(errs, m.refreshProxy(ctx))
	}
	if m.opts.Skips != nil {
		errs = append(errs, m.syncSkips())
	}
	m.mu.Lock()
	if m.opts.Rotation != nil {
		if rotation, err := m.opts.Rotation(ctx); err != nil {
			errs = append(errs, fmt.Errorf("httpgateway: rotation state (the last one stays): %w", err))
		} else {
			m.rotation = rotation
		}
	}
	rotation := m.rotation
	m.mu.Unlock()
	pods, err := m.opts.Pods(ctx)
	if err != nil {
		return errors.Join(append(errs, fmt.Errorf("httpgateway: pods (the bindings stay): %w", err))...)
	}
	before := m.rec.States()
	states, err := m.rec.Apply(pods, m.gate.Status().RootFingerprint, rotation, m.opts.Now())
	errs = append(errs, err)
	if states != nil && m.opts.NetNSLinks != nil {
		errs = append(errs, m.opts.NetNSLinks.Sync(linkedPods(states), m.rec.Lingering()))
	}
	if states != nil && m.bypass != nil {
		errs = append(errs, m.applyBypass(ctx, states))
	}
	if states != nil {
		bypass := m.gate.Status().PreAttachBypass
		errs = append(errs, m.gate.Bound(ctx, states))
		// A kill at bind that cannot run changes the bypass count without
		// changing any decision.
		if !sameStates(before, states) || !maps.Equal(bypass, m.gate.Status().PreAttachBypass) {
			m.statusChanged()
		}
	}
	return errors.Join(errs...)
}

// highestBypassID returns the highest binding id in the bypass map.
func highestBypassID(bm BypassMaps) (uint32, error) {
	entries, err := bm.BypassEntries()
	if err != nil {
		return 0, err
	}
	highest := uint32(0)
	for k := range entries {
		highest = max(highest, k.Binding)
	}
	return highest, nil
}

// SkipContainer adds (on) or removes a container cgroup's skip entry, from a container event.
func (m *Manager) SkipContainer(cgroup uint64, on bool) error {
	if cgroup == 0 {
		return nil
	}
	m.skipMu.Lock()
	defer m.skipMu.Unlock()
	if m.closed {
		return nil
	}
	if on {
		return m.redirect.SetSkip(cgroup)
	}
	return m.redirect.DeleteSkip(cgroup)
}

// syncSkips makes the skip map equal to the Skips hook.
func (m *Manager) syncSkips() error {
	m.skipMu.Lock()
	defer m.skipMu.Unlock()
	want := m.opts.Skips()
	have, err := m.redirect.Skips()
	if err != nil {
		return fmt.Errorf("httpgateway: read skip: %w", err)
	}
	var errs []error
	for cgroup := range want {
		if !have[cgroup] && cgroup != 0 {
			errs = append(errs, m.redirect.SetSkip(cgroup))
		}
	}
	for cgroup := range have {
		if !want[cgroup] {
			errs = append(errs, m.redirect.DeleteSkip(cgroup))
		}
	}
	return errors.Join(errs...)
}

// sameStates reports whether two reconciles would give the same statuses.
func sameStates(a, b []PodState) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		x, y := a[i], b[i]
		if x.Pod.UID != y.Pod.UID || x.BindingID != y.BindingID || x.Decision.Bound != y.Decision.Bound ||
			x.Decision.Posture != y.Decision.Posture || x.Decision.NeedRestart != y.Decision.NeedRestart || len(x.Decision.Policies) != len(y.Decision.Policies) {
			return false
		}
		for j := range x.Decision.Policies {
			if x.Decision.Policies[j] != y.Decision.Policies[j] {
				return false
			}
		}
	}
	return true
}

// PolicyStatus returns the http block of one policy's node status, with its pods' bypass counts; dropped bypass pods do not set truncated.
func (m *Manager) PolicyStatus(policyUID string) (api.HTTPNodeStatus, bool) {
	states := m.rec.States()
	status, truncated := PolicyStatus(policyUID, states, m.gate.Status())
	status.Bypass, status.BypassDropped = PolicyBypass(policyUID, states, m.BypassCounts())
	return status, truncated
}

// States returns the pod states of the last reconcile.
func (m *Manager) States() []PodState { return m.rec.States() }

// GateStatus returns the health gate as it is now.
func (m *Manager) GateStatus() GateStatus { return m.gate.Status() }

// applyBypass writes the bypass entries of the bound pods.
func (m *Manager) applyBypass(ctx context.Context, states []PodState) error {
	var errs []error
	pods := make([]BypassPod, 0, len(states))
	dnsPods := make([]BypassDNSPod, 0, len(states))
	needAPI := false
	m.mu.Lock()
	seen := map[string]bool{}
	for _, st := range states {
		if !st.Decision.Bound || st.BindingID == 0 {
			continue
		}
		seen[st.Pod.UID] = true
		parsed, ok := m.annotations[st.Pod.UID]
		if !ok || parsed.value != st.Pod.Bypass {
			parsed = parsedBypass{value: st.Pod.Bypass, spec: ParseBypass(st.Pod.Bypass)}
			m.annotations[st.Pod.UID] = parsed
			for _, e := range parsed.spec.Errors {
				errs = append(errs, fmt.Errorf("httpgateway: pod %s/%s: %w", st.Pod.Namespace, st.Pod.Name, e))
			}
		}
		off := bypassNamesOff(st.Pod)
		pods = append(pods, BypassPod{BindingID: st.BindingID, UID: st.Pod.UID, Spec: parsed.spec, NamesOff: off})
		dns := BypassDNSPod{BindingID: st.BindingID, NetNS: st.Pod.NetNSID, Servers: st.Pod.DNSServers}
		if off == "" {
			dns.Patterns = parsed.spec.Patterns()
		}
		dnsPods = append(dnsPods, dns)
		needAPI = needAPI || parsed.spec.HasKubernetesAPI()
	}
	for uid := range m.annotations {
		if !seen[uid] {
			delete(m.annotations, uid)
		}
	}
	m.mu.Unlock()
	if needAPI && m.opts.KubernetesAPI != nil {
		api, err := m.opts.KubernetesAPI(ctx)
		if err != nil {
			errs = append(errs, fmt.Errorf("httpgateway: the API server's addresses: %w", err))
		}
		if err == nil || len(api) > 0 {
			m.mu.Lock()
			m.kubeAPI = api
			m.mu.Unlock()
		}
	}
	m.mu.Lock()
	api := m.kubeAPI
	m.mu.Unlock()
	m.names.SetPods(dnsPods)
	errs = append(errs, m.bypass.Apply(pods, api))
	return errors.Join(errs...)
}

// bypassNamesOff says why a pod's bypass names cannot be resolved from its own answers ("" when they can).
func bypassNamesOff(pod Pod) string {
	switch {
	case pod.HostNetwork:
		return "the pod shares the node's network namespace, so its DNS answers cannot be told from other workloads'"
	case pod.ForgeDNS != "":
		return pod.ForgeDNS
	case pod.NetNSID == 0:
		return "the pod's network namespace is not known yet"
	case len(pod.DNSServers) == 0:
		return "the pod has no nameserver whose answers node-agent trusts"
	}
	return ""
}

// BypassCounts returns each bound pod's bypass counts, by pod UID.
func (m *Manager) BypassCounts() map[string]BypassCounts {
	if m.bypass == nil {
		return nil
	}
	return m.bypass.Counts(m.names.Forged())
}

// Close stops the loops and releases the handles. The redirect keeps running
// from its pins, with the bindings, gate values and bypass entries as they are.
func (m *Manager) Close() {
	// Container events keep arriving: none may reach the redirect once it closes.
	m.skipMu.Lock()
	m.closed = true
	m.skipMu.Unlock()
	if m.names != nil && m.opts.DNSAnswers != nil {
		m.opts.DNSAnswers.Set(nil)
	}
	m.cancel()
	m.wg.Wait()
	if m.bypassMap != nil {
		_ = m.bypassMap.Close()
	}
	m.redirect.Close()
}
