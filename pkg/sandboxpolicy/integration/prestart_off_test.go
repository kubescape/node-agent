//go:build !startgate_vmtest

package integration

import (
	"errors"
	"reflect"
	"testing"

	containercollection "github.com/inspektor-gadget/inspektor-gadget/pkg/container-collection"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy/igbackend"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy/startgate"
	"k8s.io/client-go/kubernetes/fake"
)

// TestS8aGateOffGolden: in the default build nothing of S8a is wired:
// enabling the start gate leaves no exec starter, no prestart predicate on
// the exec source and an empty registry, and the refresh's snapshot
// functions (with no registry view) return exactly what main's public ones
// return, for a complete and for a pending snapshot.
func TestS8aGateOffGolden(t *testing.T) {
	if startgate.Buildable() {
		t.Fatal("default build reports the start gate buildable")
	}
	s, _ := nriTestService(t)
	s.fullSource = &igbackend.ContainerdFullSource{}
	if err := s.EnableNRIStartGate(t.Context()); !errors.Is(err, startgate.ErrNotBuildable) {
		t.Fatalf("EnableNRIStartGate = %v", err)
	}
	if s.execStart != nil || s.prestart.len() != 0 || s.prestart.view(nil) != nil {
		t.Fatal("the default build wired the exec bind before start")
	}
	pod, namespace, containers := bindingFixtures()
	collection := &containercollection.ContainerCollection{}
	for _, c := range containers {
		collection.AddContainer(c)
	}
	for _, pending := range []bool{false, true} {
		p := pod.DeepCopy()
		if pending {
			p.Status.ContainerStatuses = nil
		}
		client := fake.NewSimpleClientset(p, namespace)
		selector := func(sandboxpolicy.Binding) bool { return true }
		wantB, wantErr := SnapshotSelectedBindings(t.Context(), client, collection, "node", selector)
		gotB, gotErr := snapshotSelectedBindings(t.Context(), client, collection, "node", selector, nil)
		if !reflect.DeepEqual(wantB, gotB) || errString(wantErr) != errString(gotErr) {
			t.Fatalf("pending %v: bindings %+v / %+v, errors %v / %v", pending, wantB, gotB, wantErr, gotErr)
		}
		wantC, wantErr := SnapshotSelectedFenceBindings(t.Context(), client, collection, "node", selector)
		gotC, gotErr := snapshotSelectedFenceBindings(t.Context(), client, collection, "node", selector, nil)
		if !reflect.DeepEqual(wantC, gotC) || errString(wantErr) != errString(gotErr) {
			t.Fatalf("pending %v: census %+v / %+v, errors %v / %v", pending, wantC, gotC, wantErr, gotErr)
		}
	}
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}
