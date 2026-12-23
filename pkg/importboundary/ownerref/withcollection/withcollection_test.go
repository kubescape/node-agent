//go:build linux

package withcollection

import (
	"strings"
	"testing"

	// The migration: linking the collection registers the owner reference
	// lookup in its init (linux only, as in IG).
	_ "github.com/inspektor-gadget/inspektor-gadget/pkg/container-collection"
	containercollection "github.com/inspektor-gadget/inspektor-gadget/pkg/container-collection/containertypes"

	"github.com/kubescape/node-agent/pkg/utils"
)

const unavailable = "owner reference lookup unavailable: pkg/container-collection is not linked in"

var _ = utils.IsHostContainer

// TestOwnerReferenceLookupLinked gives a kubeconfig path that does not exist,
// so the registered lookup runs and fails reading it, before any API call.
func TestOwnerReferenceLookupLinked(t *testing.T) {
	c := &containercollection.Container{}
	ref, err := c.GetOwnerReference("/nonexistent/kubeconfig")
	if err == nil {
		t.Fatalf("GetOwnerReference: got %v and no error from a missing kubeconfig", ref)
	}
	if err.Error() == unavailable {
		t.Fatalf("GetOwnerReference: %v; blank-importing pkg/container-collection did not register the lookup", err)
	}
	if !strings.Contains(err.Error(), "getting Kubernetes config") {
		t.Fatalf("GetOwnerReference: %v; want the lookup's kubeconfig error", err)
	}
}
