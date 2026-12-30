package cache

import (
	"fmt"
	"testing"
	"time"

	mapset "github.com/deckarep/golang-set/v2"
	"github.com/kubescape/node-agent/pkg/rulebindingmanager"
	"github.com/stretchr/testify/require"
)

// Keep the dispatcher stopped until the queue is full. For a slow subscriber,
// the second notifier is a barrier: it gets the batch only after the timeout.
func TestNotificationLoss(t *testing.T) {
	for _, full := range []bool{true, false} {
		name := "slow subscriber"
		if full {
			name = "queue full"
		}
		t.Run(name, func(t *testing.T) {
			fixture := testCache()
			close(fixture.notificationQueue)
			c := &RBCache{
				k8sClient:         fixture.k8sClient,
				ruleCreator:       fixture.ruleCreator,
				rulesForPod:       fixture.rulesForPod,
				allPods:           mapset.NewSet[string](),
				notificationQueue: make(chan pendingNotification, 1),
			}
			c.AddHandler(t.Context(), testBinding("selected", "selected", "app"))
			events := make(chan rulebindingmanager.RuleBindingNotify, 1)
			barrier := make(chan rulebindingmanager.RuleBindingNotify, 10)
			c.AddNotifier(&events)
			c.AddNotifier(&barrier)
			if full {
				// The stale Added must precede the repair of both lost changes.
				c.AddHandler(t.Context(), testPod("deleted", "old", "app"))
				require.Len(t, c.notificationQueue, 1)
				pod := testPod("deleted", "old", "other")
				pod.ResourceVersion = "2"
				c.ModifyHandler(t.Context(), pod)
				require.False(t, c.podToRBNames.Has("default/deleted"))
			} else {
				events <- rulebindingmanager.RuleBindingNotify{}
			}
			defer close(c.notificationQueue)
			c.AddHandler(t.Context(), testPod("web", "current", "app"))
			require.True(t, c.podToRBNames.Has("default/web"))
			go c.processNotifications()
			select {
			case healthy := <-barrier:
				require.Equal(t, rulebindingmanager.Added, healthy.Action)
			case <-time.After(3 * time.Second):
				t.Fatal("dispatcher did not reach healthy subscriber")
			}
			select {
			case first := <-events:
				if full {
					require.Equal(t, "deleted", first.Pod.Name)
					require.Equal(t, rulebindingmanager.Added, first.Action)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("missing initial event")
			}
			select {
			case n := <-events:
				require.NotNil(t, n.Reconcile)
				c.mutex.Lock()
				_, ready := n.Reconcile(nil)
				c.mutex.Unlock()
				require.False(t, ready)
				snapshot, ready := n.Reconcile([]string{"default/deleted"})
				require.True(t, ready)
				require.Len(t, snapshot, 2)
				require.Equal(t, rulebindingmanager.Added, snapshot[0].Action)
				require.Equal(t, "current", string(snapshot[0].Pod.UID))
				require.Equal(t, rulebindingmanager.Removed, snapshot[1].Action)
				require.False(t, snapshot[1].StillBound())
				require.Equal(t, "deleted", snapshot[1].Pod.Name)
				require.True(t, snapshot[0].HasBinding("default/web"))
			case <-time.After(3 * time.Second):
				t.Fatal("no recovery after committed binding was dropped")
			}
		})
	}
}

func BenchmarkReconcileBindings(b *testing.B) {
	c := testCache()
	defer close(c.notificationQueue)
	c.AddHandler(b.Context(), testBinding("all", "all", ""))
	for i := 0; i < 100; i++ {
		c.AddHandler(b.Context(), testPod(fmt.Sprint(i), "uid", "app"))
	}
	b.ReportAllocs()
	for b.Loop() {
		c.reconcile(nil)
	}
}

func TestConcurrentBindingSnapshots(t *testing.T) {
	c := testCache()
	defer close(c.notificationQueue)
	c.AddHandler(t.Context(), testBinding("all", "all", ""))
	c.AddHandler(t.Context(), testPod("web", "initial", "initial"))
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := range 200 {
			uid := fmt.Sprint(i)
			c.AddHandler(t.Context(), testPod("web", uid, uid))
		}
	}()
	for {
		if events, ok := c.reconcile(nil); ok {
			require.Len(t, events, 1)
			require.Equal(t, string(events[0].Pod.UID), events[0].Pod.Labels["app"])
		}
		select {
		case <-done:
			return
		default:
		}
	}
}
