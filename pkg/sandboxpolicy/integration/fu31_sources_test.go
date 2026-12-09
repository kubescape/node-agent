package integration

import (
	"context"
	"errors"
	"testing"

	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
	"github.com/kubescape/storage/pkg/generated/clientset/versioned/fake"
)

// FU-N3-1: until storage was first ready the resolver refuses with
// ErrSourcesNotReady without reading storage; afterwards it resolves.
func TestFU31ResolverAwaitsStorage(t *testing.T) {
	client := fake.NewClientset(completedProfile())
	ready := make(chan struct{})
	resolver := NewProfileResolver(client.SpdxV1beta1()).AwaitingStorage(ready)
	if _, err := resolver.ResolveExecs(context.Background(), "ns", "profile", "app"); !errors.Is(err, sandboxpolicy.ErrSourcesNotReady) {
		t.Fatalf("before storage ready: err %v, want ErrSourcesNotReady", err)
	}
	if n := len(client.Actions()); n != 0 {
		t.Fatalf("read storage %d times before it was ready", n)
	}
	close(ready)
	rules, err := resolver.ResolveExecs(context.Background(), "ns", "profile", "app")
	if err != nil || len(rules) != 2 {
		t.Fatalf("after storage ready: %d rules, err %v, want 2", len(rules), err)
	}
}
