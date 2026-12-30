package sandboxpolicy

import (
	"context"
	"slices"
	"sort"
	"testing"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/dynamic/fake"
	k8sfake "k8s.io/client-go/kubernetes/fake"
	coordinationfake "k8s.io/client-go/kubernetes/typed/coordination/v1/fake"
	clienttesting "k8s.io/client-go/testing"
)

func gcNode(name, uid string) *unstructured.Unstructured {
	u := &unstructured.Unstructured{}
	u.SetAPIVersion("v1")
	u.SetKind("Node")
	u.SetName(name)
	u.SetUID(types.UID(uid))
	return u
}

func gcReport(namespace, name, nodeName, nodeUID string) *unstructured.Unstructured {
	u := &unstructured.Unstructured{Object: map[string]any{
		"spec": map[string]any{"nodeRef": map[string]any{"name": nodeName, "uid": nodeUID}},
	}}
	u.SetAPIVersion("kubescape.io/v1alpha1")
	u.SetKind("SandboxPolicyNodeStatus")
	u.SetNamespace(namespace)
	u.SetName(name)
	u.SetUID(types.UID("uid-" + name))
	u.SetResourceVersion("1")
	return u
}

func gcClient(objects ...runtime.Object) *fake.FakeDynamicClient {
	return fake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(),
		map[schema.GroupVersionResource]string{NodeStatusGVR: "SandboxPolicyNodeStatusList", nodeGVR: "NodeList"}, objects...)
}

func remainingReports(t *testing.T, client *fake.FakeDynamicClient) []string {
	t.Helper()
	list, err := client.Resource(NodeStatusGVR).List(context.Background(), metav1.ListOptions{})
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, item := range list.Items {
		names = append(names, item.GetName())
	}
	sort.Strings(names)
	return names
}

func TestCollectNodeStatusesDeletesReportsOfRemovedNodes(t *testing.T) {
	client := gcClient(
		gcNode("live", "live-uid"),
		gcNode("reused", "reused-new-uid"),
		gcReport("ns", "live-report", "live", "live-uid"),
		gcReport("kubescape", "gone-report-1", "gone", "gone-uid"),
		gcReport("ns", "gone-report-2", "gone", "gone-uid"),
		gcReport("ns", "reused-old-report", "reused", "reused-old-uid"),
		gcReport("ns", "malformed-report", "", ""),
	)
	deleted, err := CollectNodeStatuses(context.Background(), client)
	if err != nil {
		t.Fatal(err)
	}
	if deleted != 3 {
		t.Fatalf("deleted %d reports, want 3", deleted)
	}
	got := remainingReports(t, client)
	want := []string{"live-report", "malformed-report"}
	if !slices.Equal(got, want) {
		t.Fatalf("remaining reports %v, want %v", got, want)
	}
}

func TestCollectNodeStatusesKeepsNodeMissingFromInventory(t *testing.T) {
	client := gcClient(
		gcNode("old", "old-uid"),
		gcNode("new", "new-uid"),
		gcReport("ns", "new-report", "new", "new-uid"),
	)
	// The inventory predates the new node; the fresh lookup finds it.
	client.PrependReactor("list", "nodes", func(clienttesting.Action) (bool, runtime.Object, error) {
		list := &unstructured.UnstructuredList{}
		list.SetAPIVersion("v1")
		list.SetKind("NodeList")
		list.Items = []unstructured.Unstructured{*gcNode("old", "old-uid")}
		return true, list, nil
	})
	if deleted, err := CollectNodeStatuses(context.Background(), client); err != nil || deleted != 0 {
		t.Fatalf("deleted %d, err %v; want 0, nil", deleted, err)
	}
}

func TestCollectNodeStatusesSkipsEmptyNodeInventory(t *testing.T) {
	client := gcClient(gcReport("ns", "report", "gone", "gone-uid"))
	if deleted, err := CollectNodeStatuses(context.Background(), client); err != nil || deleted != 0 {
		t.Fatalf("deleted %d, err %v; want 0, nil", deleted, err)
	}
}

func TestCollectNodeStatusesKeepsReportOnNodeLookupError(t *testing.T) {
	client := gcClient(gcNode("live", "live-uid"), gcReport("ns", "report", "gone", "gone-uid"))
	client.PrependReactor("get", "nodes", func(clienttesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewServiceUnavailable("down")
	})
	if deleted, err := CollectNodeStatuses(context.Background(), client); err != nil || deleted != 0 {
		t.Fatalf("deleted %d, err %v; want 0, nil", deleted, err)
	}
}

func TestCollectNodeStatusesRestartsOnExpiredContinue(t *testing.T) {
	client := gcClient(gcNode("live", "live-uid"), gcReport("ns", "report", "gone", "gone-uid"))
	calls := 0
	// An empty first page with a token, an expired token, then the full list from the start.
	client.PrependReactor("list", "sandboxpolicynodestatuses", func(clienttesting.Action) (bool, runtime.Object, error) {
		calls++
		switch calls {
		case 1:
			page := &unstructured.UnstructuredList{}
			page.SetContinue("token")
			return true, page, nil
		case 2:
			return true, nil, apierrors.NewResourceExpired("continue token expired")
		}
		return false, nil, nil
	})
	if deleted, err := CollectNodeStatuses(context.Background(), client); err != nil || deleted != 1 || calls != 3 {
		t.Fatalf("deleted %d, err %v, lists %d; want 1, nil, 3", deleted, err, calls)
	}
}

func TestNodeStatusGCRunCollectsWhenLeading(t *testing.T) {
	client := gcClient(gcNode("live", "live-uid"), gcReport("ns", "report", "gone", "gone-uid"))
	leases := k8sfake.NewSimpleClientset().CoordinationV1()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		NodeStatusGC{Client: client, Leases: leases, Namespace: "kubescape", Identity: "node-a", Interval: time.Hour}.Run(ctx)
	}()
	deadline := time.Now().Add(20 * time.Second)
	for len(remainingReports(t, client)) != 0 {
		if time.Now().After(deadline) {
			t.Fatal("the leader did not delete the report of the removed node")
		}
		time.Sleep(20 * time.Millisecond)
	}
	cancel()
	<-done
}

func TestNodeStatusGCRunStopsWithoutLeaseAccess(t *testing.T) {
	leases := &coordinationfake.FakeCoordinationV1{Fake: &clienttesting.Fake{}}
	leases.AddReactor("get", "leases", func(clienttesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewForbidden(schema.GroupResource{Group: "coordination.k8s.io", Resource: "leases"}, NodeStatusGCLease, nil)
	})
	done := make(chan struct{})
	go func() {
		defer close(done)
		NodeStatusGC{Client: gcClient(), Leases: leases, Namespace: "kubescape", Identity: "node-a"}.Run(context.Background())
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Run kept going without Lease access")
	}
}
