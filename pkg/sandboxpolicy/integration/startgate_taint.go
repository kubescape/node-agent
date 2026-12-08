package integration

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"time"

	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"
)

const (
	// startupTaintRetry is the pause after a failed startup taint removal;
	// it doubles after each further failure up to startupTaintRetryMax.
	startupTaintRetry    = time.Second
	startupTaintRetryMax = time.Minute
	// startupTaintTimeout bounds one removal (read and patch).
	startupTaintTimeout = 10 * time.Second
)

// startupTaint removes the node's startup taint (sandboxPolicyStartGateStartupTaint,
// effect NoSchedule) once: after the gate's first Connected, or with the
// gate off. A failure is reported, never fatal, and retried with backoff;
// nothing is tried or reported once ctx ended. Used by one goroutine only.
type startupTaint struct {
	key    string
	remove func(ctx context.Context) error
	report func(error)
	// done: the taint was removed, or found absent, in this process.
	done    bool
	retry   time.Duration
	retryAt time.Time
	// clock measures how long a removal took (nil: time.Now; tests
	// replace it).
	clock func() time.Time
}

// try removes the taint unless done, ctx ended, or a retry is pending
// (now is the caller's tick). The retry pause runs from the removal's end:
// now plus the time the removal took, so a slow removal (up to
// startupTaintTimeout) still waits the reported pause. A clock that went
// backwards counts as no time taken, so the pause never shortens below the
// reported one.
func (t *startupTaint) try(ctx context.Context, now time.Time) {
	if t.done || ctx.Err() != nil || now.Before(t.retryAt) {
		return
	}
	clock := t.clock
	if clock == nil {
		clock = time.Now
	}
	start := clock()
	err := t.remove(ctx)
	end := now.Add(max(0, clock().Sub(start)))
	if err == nil {
		t.done = true
		return
	}
	if ctx.Err() != nil {
		return
	}
	t.retry = min(max(2*t.retry, startupTaintRetry), startupTaintRetryMax)
	t.retryAt = end.Add(t.retry)
	t.report(fmt.Errorf("start gate: startup taint %s:NoSchedule not removed (retried in %v): %w", t.key, t.retry, err))
}

// newStartupTaint returns the remover of the configured startup taint (nil
// when no key is configured).
func (s *Service) newStartupTaint() *startupTaint {
	key := s.options.StartupTaint
	if key == "" {
		return nil
	}
	return &startupTaint{
		key:    key,
		report: s.report,
		remove: func(ctx context.Context) error {
			return removeNodeTaint(ctx, s.options.Kubernetes, s.options.NodeName, key)
		},
	}
}

// logStartupTaintGateOff warns, once per start, that a startup taint is
// configured with the start gate off (replaced in tests).
var logStartupTaintGateOff = func(key string) {
	logger.L().Warning("startup taint configured with the start gate off: removing it", helpers.String("taint", key))
}

// removeStaleStartupTaint removes the startup taint with the gate off, so
// a disabled gate never strands a node. It retries until it succeeds or ctx
// ends.
func (s *Service) removeStaleStartupTaint(ctx context.Context, t *startupTaint) {
	ticker := time.NewTicker(startupTaintRetry)
	defer ticker.Stop()
	for {
		t.try(ctx, time.Now())
		if t.done {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// removeNodeTaint removes the taints with key and effect NoSchedule from
// node, and nothing else. The JSON patch tests the taints it read, so a
// concurrent change of the taints makes it fail (and the caller retries)
// instead of overwriting that change. A taint already absent is success.
func removeNodeTaint(ctx context.Context, client kubernetes.Interface, node, key string) error {
	ctx, cancel := context.WithTimeout(ctx, startupTaintTimeout)
	defer cancel()
	n, err := client.CoreV1().Nodes().Get(ctx, node, metav1.GetOptions{})
	if err != nil {
		return err
	}
	taints := n.Spec.Taints
	kept := slices.DeleteFunc(slices.Clone(taints), func(t corev1.Taint) bool {
		return t.Key == key && t.Effect == corev1.TaintEffectNoSchedule
	})
	if len(kept) == len(taints) {
		logger.L().Info("sandbox start gate: startup taint not on the node", helpers.String("taint", key))
		return nil
	}
	body, err := json.Marshal([]map[string]any{
		{"op": "test", "path": "/spec/taints", "value": taints},
		{"op": "replace", "path": "/spec/taints", "value": kept},
	})
	if err != nil {
		return err
	}
	if _, err := client.CoreV1().Nodes().Patch(ctx, node, types.JSONPatchType, body, metav1.PatchOptions{}); err != nil {
		return err
	}
	logger.L().Info("sandbox start gate: removed the startup taint", helpers.String("taint", key))
	return nil
}
