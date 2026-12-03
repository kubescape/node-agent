package sandboxpolicy

import (
	"context"
	"testing"

	api "github.com/kubescape/storage/pkg/apis/sandbox/v1alpha1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The annotation selects the policy's containers, without changing
// enforcement; each reconcile reads it again. (In node-agent the integration
// Service is the watcher adaptor: an annotation edit refreshes it, see
// TestServiceFileWriteActivityWiring.)
func TestControllerFileWriteActivitySelection(t *testing.T) {
	ctx := context.Background()
	plain := policy("policy", "ns")
	c0, b0, _, _ := setup(t, plain)
	require.NoError(t, c0.SetBindings(ctx, []Binding{binding()}))
	require.NoError(t, c0.InitialSync(ctx))
	_, ok := c0.FileWriteActivityBinding("container")
	assert.False(t, ok, "off by default")

	p := policy("policy", "ns")
	p.Annotations = map[string]string{FileWriteActivityAnnotation: "true"}
	c, b, _, _ := setup(t, p)
	require.NoError(t, c.SetBindings(ctx, []Binding{binding()}))
	require.NoError(t, c.InitialSync(ctx))
	got, ok := c.FileWriteActivityBinding("container")
	require.True(t, ok)
	assert.Equal(t, "pod", got.PodName)
	assert.Equal(t, map[string]string{"app": "test"}, got.PodLabels, "kept for the exporter's enrollment gate")
	assert.Nil(t, got.NamespaceLabels)
	assert.Equal(t, b0.replacements, b.replacements, "the annotation changes no enforcement")
	_, ok = c.FileWriteActivityBinding("other")
	assert.False(t, ok)

	// A new generation with another value is reconciled and reads it again.
	p.ResourceVersion = "2"
	p.Generation = 2
	p.Annotations[FileWriteActivityAnnotation] = "false"
	c.ModifyHandler(ctx, p)
	_, ok = c.FileWriteActivityBinding("container")
	assert.False(t, ok, "only \"true\" switches it on")
}

func TestControllerFileWriteActivitySkipsOffAndUnselected(t *testing.T) {
	ctx := context.Background()
	off := policy("off", "ns")
	off.Annotations = map[string]string{FileWriteActivityAnnotation: "true"}
	off.Spec.Mode = api.ModeOff
	elsewhere := policy("elsewhere", "other")
	elsewhere.Annotations = map[string]string{FileWriteActivityAnnotation: "true"}
	plain := policy("plain", "ns")
	c, _, _, _ := setup(t, off, elsewhere, plain)
	require.NoError(t, c.SetBindings(ctx, []Binding{binding()}))
	require.NoError(t, c.InitialSync(ctx))
	_, ok := c.FileWriteActivityBinding("container")
	assert.False(t, ok, "an off policy, a policy of another namespace and a policy without the annotation count nothing")

	cluster := clusterPolicy("cluster")
	cluster.Annotations = map[string]string{FileWriteActivityAnnotation: "true"}
	c2, _, _, _ := setup(t, cluster)
	require.NoError(t, c2.SetBindings(ctx, []Binding{binding()}))
	require.NoError(t, c2.InitialSync(ctx))
	_, ok = c2.FileWriteActivityBinding("container")
	assert.True(t, ok, "a cluster policy with the annotation selects too")

	// A container that leaves the snapshot is no longer counted.
	require.NoError(t, c2.SetBindings(ctx, nil))
	_, ok = c2.FileWriteActivityBinding("container")
	assert.False(t, ok)
}
