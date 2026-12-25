package dynamicwatcher

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/kubescape/k8s-interface/k8sinterface"
	"github.com/kubescape/node-agent/pkg/cooldownqueue"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"
)

// watchStep is the fate of one Watch call.
type watchStep struct {
	lives   time.Duration // how long the watch stays open
	refused bool          // the call itself fails
	failed  bool          // the watch ends with an Error event instead of a close
}

// reconnectDelays runs watchRetry on a virtual clock against the scripted Watch
// calls. Element i is the time between the end of step i and the next Watch call.
func reconnectDelays(t *testing.T, steps []watchStep) []time.Duration {
	t.Helper()
	// Outside the bubble: the queue's eviction ticker never stops.
	q := cooldownqueue.NewCooldownQueue[watch.Event](time.Hour, time.Hour)
	var delays []time.Duration
	synctest.Test(t, func(t *testing.T) {
		var ended time.Time
		calls := 0
		client := fake.NewClientset()
		client.PrependWatchReactor("pods", func(ktesting.Action) (bool, watch.Interface, error) {
			if calls > 0 {
				delays = append(delays, time.Since(ended))
			}
			w := watch.NewFake()
			if calls == len(steps) {
				q.Stop()
				w.Stop()
				return true, w, nil
			}
			step := steps[calls]
			calls++
			if step.refused {
				ended = time.Now()
				return true, nil, errors.New("connection refused")
			}
			go func() {
				w.Add(&corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "a", ResourceVersion: "1"}})
				time.Sleep(step.lives)
				ended = time.Now()
				if step.failed {
					w.Error(watchStatus(http.StatusInternalServerError))
					return
				}
				w.Stop()
			}()
			return true, w, nil
		})
		wh := NewWatchHandler(&k8sinterface.KubernetesApi{KubernetesClient: client}, nil, func(string) bool { return false })
		wh.watchRetry(t.Context(), resourcePod, metav1.ListOptions{}, q)
	})
	require.Len(t, delays, len(steps))
	return delays
}

const (
	// The first delay of the backoff is 500ms ±50%.
	maxInitialDelay = 750 * time.Millisecond
	// The longest is 60s ±50%, reached at the 13th consecutive one.
	minCappedDelay    = 30 * time.Second
	retriesToReachCap = 13
)

func TestWatchRetryReconnectsQuicklyAfterHealthyWatches(t *testing.T) {
	for name, step := range map[string]watchStep{
		// kube-apiserver closes every watch after 30 to 60 minutes by default.
		"closed by the server":       {lives: 30 * time.Minute},
		"ended by an error event":    {lives: 30 * time.Minute, failed: true},
		"exactly at the healthy age": {lives: 2 * time.Minute},
	} {
		t.Run(name, func(t *testing.T) {
			for i, delay := range reconnectDelays(t, slices.Repeat([]watchStep{step}, 40)) {
				assert.LessOrEqual(t, delay, maxInitialDelay, "reconnect %d", i+1)
			}
		})
	}
}

func TestWatchRetryBacksOffWithoutHealthyWatch(t *testing.T) {
	for name, step := range map[string]watchStep{
		"call refused":                 {refused: true},
		"closed at once":               {},
		"error event at once":          {failed: true},
		"closed before it was healthy": {lives: 2*time.Minute - time.Nanosecond},
	} {
		t.Run(name, func(t *testing.T) {
			// A healthy watch first: its reset is for one reconnect only, the
			// failures after it must grow the delay again.
			steps := append([]watchStep{{lives: 2 * time.Minute}}, slices.Repeat([]watchStep{step}, 20)...)
			delays := reconnectDelays(t, steps)
			assert.LessOrEqual(t, delays[0], maxInitialDelay)
			for i, delay := range delays[retriesToReachCap-1:] {
				assert.GreaterOrEqual(t, delay, minCappedDelay, "reconnect %d", i+retriesToReachCap)
			}
		})
	}
}

func TestWatchRetryRecoversFromCappedBackoff(t *testing.T) {
	steps := append(slices.Repeat([]watchStep{{refused: true}}, 20), watchStep{lives: 2 * time.Minute})
	delays := reconnectDelays(t, steps)
	assert.GreaterOrEqual(t, delays[19], minCappedDelay, "the outage reached the cap")
	assert.LessOrEqual(t, delays[20], maxInitialDelay, "the healthy watch after it starts over")
}

// Stopping the queue during a healthy watch ends watchRetry at the next event or
// close, without another Watch call. A wrong exit would terminate the test binary.
func TestWatchRetryStopsDuringHealthyWatch(t *testing.T) {
	for name, wake := range map[string]func(*watch.FakeWatcher){
		"late event":    func(w *watch.FakeWatcher) { w.Add(&corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "late"}}) },
		"closed stream": func(w *watch.FakeWatcher) { w.Stop() },
	} {
		t.Run(name, func(t *testing.T) {
			q := cooldownqueue.NewCooldownQueue[watch.Event](time.Hour, time.Hour)
			synctest.Test(t, func(t *testing.T) {
				w := watch.NewFake()
				client := fake.NewClientset()
				client.PrependWatchReactor("pods", ktesting.DefaultWatchReactor(w, nil))
				wh := NewWatchHandler(&k8sinterface.KubernetesApi{KubernetesClient: client}, nil, func(string) bool { return false })
				done := make(chan struct{})
				go func() {
					defer close(done)
					wh.watchRetry(context.Background(), resourcePod, metav1.ListOptions{}, q)
				}()
				time.Sleep(2 * healthyWatchAge)
				q.Stop()
				wake(w)
				<-done
				assert.True(t, w.IsStopped())
				assert.Len(t, client.Actions(), 1, "no reconnect after the queue stopped")
			})
		})
	}
}
