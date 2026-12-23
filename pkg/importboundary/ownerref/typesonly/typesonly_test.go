package typesonly

import (
	"testing"

	containercollection "github.com/inspektor-gadget/inspektor-gadget/pkg/container-collection/containertypes"

	// A light node-agent package that uses the container types. Before it
	// imported containertypes, it linked pkg/container-collection, whose
	// init registered the owner reference lookup.
	"github.com/kubescape/node-agent/pkg/utils"
)

// unavailable is the error IG's Container.GetOwnerReference returns when no
// lookup is registered.
const unavailable = "owner reference lookup unavailable: pkg/container-collection is not linked in"

var _ = utils.IsHostContainer

func TestOwnerReferenceLookupNotLinked(t *testing.T) {
	c := &containercollection.Container{}
	ref, err := c.GetOwnerReference("/nonexistent/kubeconfig")
	if err == nil || err.Error() != unavailable {
		t.Fatalf("GetOwnerReference: got (%v, %v), want error %q: the lookup is registered, so this test binary links pkg/container-collection", ref, err, unavailable)
	}
	if ref != nil {
		t.Fatalf("GetOwnerReference returned %v with an error", ref)
	}
}
