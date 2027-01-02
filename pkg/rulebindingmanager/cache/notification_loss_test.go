package cache

import (
	"fmt"
	"testing"
	"testing/synctest"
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
				guard := snapshot[1].TryRemoveIfUnbound
				require.NotNil(t, guard)
				unbound, ready := guard(nil)
				require.True(t, ready && unbound)
				// Commit a rebind between the snapshot check and final removal.
				pod := testPod("deleted", "new", "app")
				pod.ResourceVersion = "3"
				c.AddHandler(t.Context(), pod)
				unbound, ready = guard(func() { t.Fatal("removed a rebound pod") })
				require.True(t, ready)
				require.False(t, unbound)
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

func TestTimeoutRepairWaitsForBacklog(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		type notice = rulebindingmanager.RuleBindingNotify
		slow := make(chan notice, 4)
		for range cap(slow) {
			slow <- notice{}
		}
		pace := make(chan notice)
		c := &RBCache{notificationQueue: make(chan pendingNotification, 50)}
		defer close(c.notificationQueue)
		send := func(ch *chan notice, action rulebindingmanager.Actions) {
			event := rulebindingmanager.NewRuleBindingNotifierImpl(action, *testPod("web", "current", "app"))
			c.notificationQueue <- pendingNotification{notifiers: []*chan notice{ch}, events: []notice{event}}
		}
		send(&slow, rulebindingmanager.Added)
		// Hold a backlog across two retry ticks without timing out the other reader.
		for range 40 {
			send(&pace, rulebindingmanager.Added)
		}
		send(&slow, rulebindingmanager.Added)
		send(&slow, rulebindingmanager.Removed)
		go c.processNotifications()
		time.Sleep(110 * time.Millisecond)
		for range cap(slow) {
			<-slow
		}
		for range 40 {
			time.Sleep(50 * time.Millisecond)
			<-pace
		}
		time.Sleep(2 * time.Second)
		synctest.Wait()
		require.Len(t, slow, 1, "only a repair should reach the subscriber, without stale events after it")
		repair := <-slow
		require.NotNil(t, repair.Reconcile)
		require.NotNil(t, repair.HasBinding)
		require.NotNil(t, repair.RemoveIfUnbound)
	})
}
