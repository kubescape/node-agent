package rulebindingmanager

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestNewRuleBindingNotifierImpl(t *testing.T) {
	pod := corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "default",
			Name:      "nginx-pod",
		},
	}

	notif := NewRuleBindingNotifierImpl(Added, pod)
	assert.Equal(t, Added, notif.GetAction())
	require.NotNil(t, notif.GetPod())
	assert.Equal(t, "nginx-pod", notif.GetPod().Name)
	assert.Equal(t, "default", notif.GetPod().Namespace)
}
