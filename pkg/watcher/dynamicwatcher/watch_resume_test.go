package dynamicwatcher

import (
	"context"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/kubescape/k8s-interface/k8sinterface"
	"github.com/kubescape/node-agent/pkg/cooldownqueue"
	"github.com/stretchr/testify/assert"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"
)

func watchStatus(code int32) *metav1.Status {
	return &metav1.Status{Status: metav1.StatusFailure, Code: code, Message: "watch failed"}
}

func TestResumeFromTakesTheVersionFromObjectsOnly(t *testing.T) {
	pod := func(rv string) *corev1.Pod {
		return &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "a", ResourceVersion: rv}}
	}
	tests := []struct {
		name  string
		event watch.Event
		want  string
	}{
		{name: "added", event: watch.Event{Type: watch.Added, Object: pod("5")}, want: "5"},
		{name: "modified", event: watch.Event{Type: watch.Modified, Object: pod("6")}, want: "6"},
		{name: "deleted", event: watch.Event{Type: watch.Deleted, Object: pod("7")}, want: "7"},
		{name: "bookmark", event: watch.Event{Type: watch.Bookmark, Object: pod("8")}, want: "8"},
		{name: "error keeps the version", event: watch.Event{Type: watch.Error, Object: watchStatus(http.StatusInternalServerError)}, want: "3"},
		{name: "gone drops it", event: watch.Event{Type: watch.Error, Object: watchStatus(http.StatusGone)}, want: ""},
		{name: "expired drops it", event: watch.Event{Type: watch.Error, Object: &apierrors.NewResourceExpired("too old resource version").ErrStatus}, want: ""},
		{name: "closed channel keeps the version", event: watch.Event{}, want: "3"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			opts := metav1.ListOptions{ResourceVersion: "3"}
			resumeFrom(&opts, tt.event)
			assert.Equal(t, tt.want, opts.ResourceVersion)
		})
	}
}

// scriptedWatches answers each Watch call with a fresh fake watcher, or with the error
// the test armed for the next call, and records the resourceVersion the call asked to
// resume from.
type scriptedWatches struct {
	versions chan string
	watchers chan *watch.FakeWatcher
	mu       sync.Mutex
	failNext error
}

func newScriptedWatches() *scriptedWatches {
	return &scriptedWatches{versions: make(chan string, 8), watchers: make(chan *watch.FakeWatcher, 8)}
}

func (sw *scriptedWatches) failNextCall(err error) {
	sw.mu.Lock()
	defer sw.mu.Unlock()
	sw.failNext = err
}

func (sw *scriptedWatches) react(action ktesting.Action) (bool, watch.Interface, error) {
	sw.versions <- action.(ktesting.WatchAction).GetWatchRestrictions().ResourceVersion
	sw.mu.Lock()
	err := sw.failNext
	sw.failNext = nil
	sw.mu.Unlock()
	if err != nil {
		return true, nil, err
	}
	fw := watch.NewFake()
	sw.watchers <- fw
	return true, fw, nil
}

// failedCall waits for the version of a Watch call that was answered with an error.
func (sw *scriptedWatches) failedCall(t *testing.T) string {
	t.Helper()
	select {
	case version := <-sw.versions:
		return version
	case <-time.After(10 * time.Second):
		t.Fatal("no new watch was attempted")
	}
	return ""
}

func (sw *scriptedWatches) next(t *testing.T) (*watch.FakeWatcher, string) {
	t.Helper()
	select {
	case fw := <-sw.watchers:
		return fw, <-sw.versions
	case <-time.After(10 * time.Second):
		t.Fatal("no new watch was opened")
	}
	return nil, ""
}

func TestWatchRetryResumesWhereItLeftOff(t *testing.T) {
	client := fake.NewClientset()
	watches := newScriptedWatches()
	client.PrependWatchReactor("pods", watches.react)
	wh := NewWatchHandler(&k8sinterface.KubernetesApi{KubernetesClient: client}, nil, func(string) bool { return false })
	q := cooldownqueue.NewCooldownQueue[watch.Event](time.Hour, time.Hour)
	done := make(chan struct{})
	go func() {
		defer close(done)
		wh.watchRetry(context.Background(), resourcePod, metav1.ListOptions{}, q)
	}()
	pod := func(rv string) *corev1.Pod {
		return &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "a", Namespace: "default", ResourceVersion: rv}}
	}

	first, version := watches.next(t)
	assert.Equal(t, "", version)
	first.Add(pod("5"))
	first.Error(watchStatus(http.StatusInternalServerError))

	second, version := watches.next(t)
	assert.Equal(t, "5", version, "a server error is not a reason to replay every object")
	second.Error(watchStatus(http.StatusGone))

	third, version := watches.next(t)
	assert.Equal(t, "", version, "a gone version can only be followed by the current state")
	third.Add(pod("9"))
	third.Stop()

	fourth, version := watches.next(t)
	assert.Equal(t, "9", version, "a closed channel resumes from the last object")
	watches.failNextCall(apierrors.NewResourceExpired("too old resource version"))
	fourth.Stop()

	assert.Equal(t, "9", watches.failedCall(t))
	last, version := watches.next(t)
	assert.Equal(t, "", version, "a watch request refused as expired starts over from the current state")

	q.Stop()
	last.Stop()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("watchRetry did not return after the queue was stopped")
	}
}
