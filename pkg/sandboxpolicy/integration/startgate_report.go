// Copyright 2026 The Kubescape authors
// SPDX-License-Identifier: Apache-2.0

package integration

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	"github.com/kubescape/node-agent/pkg/metricsmanager"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy/startgate"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"
)

// StartGateNodeLabel is the label node-agent sets on its own Node while the
// start gate is enabled (design §12.3): StartGateLabelReady after the gate
// connected in this agent run, StartGateLabelUnavailable once it has been
// unconnected past startgate.ConnectGrace. It tracks whether the runtime
// supports the gate (owner NRI-Q2): Connecting (a restart, a brief
// disconnect) never changes it.
const (
	StartGateNodeLabel        = "sandbox.kubescape.io/start-gate"
	StartGateLabelReady       = "ready"
	StartGateLabelUnavailable = "unavailable"
)

const (
	// startGateWatchInterval is how often the connection state is read for
	// the metrics and the label.
	startGateWatchInterval = time.Second
	// startGateLabelRetry is the pause after a failed label patch. Retrying
	// the same ready value it doubles after each further failure up to
	// startGateLabelRetryMax (an RBAC denial repeats until the chart grants
	// nodes patch); unavailable is always retried after startGateLabelRetry
	// (Strict placement reads the label), and a success or a new wanted
	// value starts it over.
	startGateLabelRetry    = time.Minute
	startGateLabelRetryMax = 10 * time.Minute
	// startGateLabelTimeout bounds one label patch.
	startGateLabelTimeout = 10 * time.Second
	// startGateLabelReassert is how long a value this run set is trusted:
	// after it the same value is patched again, so a label another writer
	// changed or removed is put back (s7r F4). The merge patch of an
	// unchanged value changes nothing on the Node.
	startGateLabelReassert = 10 * time.Minute
)

// startGateReporter turns the gate's connection state into the state
// metrics and the node label. Reporting only: enforcement never reads it.
// Used by its watch goroutine only.
type startGateReporter struct {
	conn    func() startgate.ConnStatus
	patch   func(ctx context.Context, value string) error
	metrics metricsmanager.MetricsManager
	report  func(error)
	// nodeRuntime names the runtime while not connected (logs).
	nodeRuntime string
	// last is the last state seen ("" before the first tick).
	last startgate.ConnState
	// labeled is the value this run set ("" until a patch succeeded), at
	// labeledAt.
	labeled   string
	labeledAt time.Time
	// failed is the value whose patch failed last, retried at retryAt. It
	// stays pending until a patch succeeds or another wanted value replaces
	// it; Connecting (which wants no change) keeps retrying it.
	failed  string
	retryAt time.Time
	// retry is the pause after the last failed patch of failed (0: none
	// failed since the last success or change of the wanted value).
	retry time.Duration
	// disconnects is the disconnect total already exported.
	disconnects uint64
	// taint removes the startup taint on the first Connected (nil: none
	// configured). Unavailable keeps it (fail closed) and reports why.
	taint *startupTaint
	// taintBusy is closed when the taint removal in flight ends (nil: none
	// in flight). A removal runs in its own goroutine, at most one at a
	// time, so a slow one (up to startupTaintTimeout) never delays the
	// tick's metrics and label (rev-d NA-1 LOW-4). While it runs only that
	// goroutine touches taint.
	taintBusy chan struct{}
	// keptPending is set on each entry into Unavailable (with a taint
	// configured): the kept-taint report waits for any removal in flight to
	// end (it may remove the taint) and is dropped if the state leaves
	// Unavailable first. Nothing in the tick waits for a removal
	// (CodeRabbit #1263).
	keptPending bool
}

// taintIdle reports whether no taint removal is in flight, and forgets one
// that ended. It never waits.
func (r *startGateReporter) taintIdle() bool {
	if r.taintBusy == nil {
		return true
	}
	select {
	case <-r.taintBusy:
	default:
		return false
	}
	r.taintBusy = nil
	return true
}

// tick reads the state once: it sets the state gauge, exports new
// disconnects, logs a transition, and patches the label when the wanted
// value (Connected: ready; Unavailable: unavailable; Connecting: the pending
// failed value, if any) differs from the one this run set, or equals it but
// was set startGateLabelReassert ago or longer. A failed patch is
// reported, not fatal, and retried after startGateLabelRetry; retries of
// ready double the pause up to startGateLabelRetryMax while they keep
// failing, unavailable stays at startGateLabelRetry, and a new wanted value
// is patched at once with the pause started over. A failure leaves the label's
// value unknown (the write may have committed before the error), so any
// later wanted value is patched again. With ctx ended (shutdown), before
// or during the patch, it reports nothing.
func (r *startGateReporter) tick(ctx context.Context, now time.Time) {
	if ctx.Err() != nil {
		return
	}
	st := r.conn()
	for _, state := range startgate.ConnStates {
		r.metrics.SetSandboxPolicyStartGateState(string(state), state == st.State)
	}
	if st.Disconnects > r.disconnects {
		r.metrics.ReportSandboxPolicyStartGateDisconnects(st.Disconnects - r.disconnects)
		r.disconnects = st.Disconnects
	}
	if st.State != r.last {
		r.last = st.State
		// Each entry into Unavailable reports the kept taint, once no
		// removal is in flight (a Connected registered inside the grace and
		// lost before StableConnection goes straight to Unavailable, so one
		// may still run).
		r.keptPending = st.State == startgate.ConnUnavailable && r.taint != nil
		logger.L().Info("sandbox start gate connection", helpers.String("state", string(st.State)), helpers.String("runtime", startGateRuntime(st, r.nodeRuntime)), helpers.String("lastError", st.LastError+startGateLastErrorAt(st)))
	}
	if r.keptPending && r.taintIdle() {
		r.keptPending = false
		if !r.taint.done {
			r.report(fmt.Errorf("start gate unavailable: startup taint %s:NoSchedule kept on the node until the gate connects (runtime %s, last error%s: %s)", r.taint.key, startGateRuntime(st, r.nodeRuntime), startGateLastErrorAt(st), st.LastError))
		}
	}
	if st.State == startgate.ConnConnected && r.taint != nil && r.taintIdle() && !r.taint.done && !now.Before(r.taint.retryAt) {
		t, busy := r.taint, make(chan struct{})
		r.taintBusy = busy
		go func() {
			defer close(busy)
			t.try(ctx, now)
		}()
	}
	var want string
	switch st.State {
	case startgate.ConnConnected:
		want = StartGateLabelReady
	case startgate.ConnUnavailable:
		want = StartGateLabelUnavailable
	default:
		// Connecting changes nothing, but a failed patch stays pending
		// (CodeRabbit #1240 4819299171).
		want = r.failed
	}
	if want == "" || (want == r.labeled && now.Sub(r.labeledAt) < startGateLabelReassert) || (want == r.failed && now.Before(r.retryAt)) {
		return
	}
	if err := r.patch(ctx, want); err != nil {
		// The write may have committed despite the error: the label's value
		// is unknown (CodeRabbit #1240 4819299177).
		if want != r.failed {
			r.retry = 0
		}
		r.retry = min(max(2*r.retry, startGateLabelRetry), startGateLabelRetryMax)
		if want == StartGateLabelUnavailable {
			r.retry = startGateLabelRetry
		}
		r.labeled, r.failed, r.retryAt = "", want, now.Add(r.retry)
		if ctx.Err() != nil {
			// The run ended during the patch (shutdown): not reported.
			return
		}
		r.report(fmt.Errorf("start gate: node label %s=%s not set (retried in %v; Strict placement by this label sees its previous value): %w", StartGateNodeLabel, want, r.retry, err))
		return
	}
	r.labeled, r.labeledAt, r.failed, r.retry = want, now, "", 0
}

// startStartGateReporting starts the gate's reporter (metrics, label) when
// the gate is on or meant to be (startGateConn), and otherwise removes a
// stale StartGateNodeLabel an earlier run left, best effort.
func (s *Service) startStartGateReporting(ctx context.Context) {
	if _, ok := s.startGateConn(); ok {
		s.reportWG.Go(func() {
			s.watchStartGate(ctx, func() startgate.ConnStatus {
				st, _ := s.startGateConn()
				return st
			})
		})
		return
	}
	if s.nodeStartGateLabel != "" {
		s.reportWG.Go(func() { s.removeStaleStartGateLabel(ctx) })
	}
	if t := s.newStartupTaint(); t != nil {
		logStartupTaintGateOff(t.key)
		s.reportWG.Go(func() { s.removeStaleStartupTaint(ctx, t) })
	}
}

// removeStaleStartGateLabel removes StartGateNodeLabel with the gate off. A
// denied patch is logged at debug level only: a gate-off install may lack
// the nodes patch rule.
func (s *Service) removeStaleStartGateLabel(ctx context.Context) {
	err := patchNodeLabel(ctx, s.options.Kubernetes, s.options.NodeName, StartGateNodeLabel, nil)
	switch {
	case err == nil:
		logger.L().Info("sandbox start gate off: removed the stale node label", helpers.String("label", StartGateNodeLabel), helpers.String("value", s.nodeStartGateLabel))
	case apierrors.IsForbidden(err):
		logger.L().Debug("sandbox start gate off: stale node label not removed (no nodes patch permission)", helpers.String("label", StartGateNodeLabel), helpers.Error(err))
	default:
		logger.L().Warning("sandbox start gate off: stale node label not removed", helpers.String("label", StartGateNodeLabel), helpers.Error(err))
	}
}

// watchStartGate runs the start gate's reporter until ctx ends.
func (s *Service) watchStartGate(ctx context.Context, conn func() startgate.ConnStatus) {
	m := s.options.Metrics
	if m == nil {
		m = metricsmanager.NewMetricsNoop()
	}
	r := &startGateReporter{conn: conn, patch: s.patchStartGateLabel, metrics: m, report: s.report, nodeRuntime: s.nodeRuntime, taint: s.newStartupTaint()}
	ticker := time.NewTicker(startGateWatchInterval)
	defer ticker.Stop()
	for {
		r.tick(ctx, time.Now())
		select {
		case <-ctx.Done():
			// A removal in flight ends with ctx (its calls take ctx): wait
			// for it, so none outlives the reporter.
			if r.taintBusy != nil {
				<-r.taintBusy
			}
			return
		case <-ticker.C:
		}
	}
}

// patchStartGateLabel sets StartGateNodeLabel on this node with a merge
// patch of that key only (never an update of the Node).
func (s *Service) patchStartGateLabel(ctx context.Context, value string) error {
	return patchNodeLabel(ctx, s.options.Kubernetes, s.options.NodeName, StartGateNodeLabel, &value)
}

// patchNodeLabel merge-patches one label of node (nil value: removes it),
// bounded by startGateLabelTimeout.
func patchNodeLabel(ctx context.Context, client kubernetes.Interface, node, key string, value *string) error {
	body, err := json.Marshal(map[string]any{"metadata": map[string]any{"labels": map[string]*string{key: value}}})
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, startGateLabelTimeout)
	defer cancel()
	_, err = client.CoreV1().Nodes().Patch(ctx, node, types.MergePatchType, body, metav1.PatchOptions{})
	return err
}
