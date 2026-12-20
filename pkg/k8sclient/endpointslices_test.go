package k8sclient

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	discoveryv1 "k8s.io/api/discovery/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
)

func TestEndpointSliceLister(t *testing.T) {
	slice := &discoveryv1.EndpointSlice{ObjectMeta: metav1.ObjectMeta{
		Namespace: "shop", Name: "api-1",
		Labels: map[string]string{discoveryv1.LabelServiceName: "api"},
	}}
	l := NewEndpointSliceLister(&K8sClientMock{objects: []runtime.Object{slice}})
	got, err := l.ListEndpointSlices(context.Background(), "shop", metav1.ListOptions{LabelSelector: discoveryv1.LabelServiceName + "=api"})
	require.NoError(t, err)
	require.Len(t, got.Items, 1)
	assert.Equal(t, "api-1", got.Items[0].Name)

	assert.Nil(t, NewEndpointSliceLister(nil))
	var nilLister *EndpointSliceLister
	got, err = nilLister.ListEndpointSlices(context.Background(), "shop", metav1.ListOptions{})
	require.NoError(t, err)
	assert.Empty(t, got.Items)
}
