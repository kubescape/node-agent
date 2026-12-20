package cache

import (
	"context"

	"github.com/kubescape/node-agent/pkg/k8sclient"
	"github.com/kubescape/node-agent/pkg/rulebindingmanager"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// RuleBindingNotifierImplWithK8s fetches the pod namespace/name through
// k8sClient and returns a notification for it. It lives here, next to its
// caller, and not in package rulebindingmanager, so that package does not
// import the K8s client.
func RuleBindingNotifierImplWithK8s(k8sClient k8sclient.K8sClientInterface, action rulebindingmanager.Actions, namespace, name string) (rulebindingmanager.RuleBindingNotify, error) {
	pod, err := k8sClient.GetKubernetesClient().CoreV1().Pods(namespace).Get(context.Background(), name, metav1.GetOptions{})
	if err != nil {
		return rulebindingmanager.RuleBindingNotify{}, err
	}
	return rulebindingmanager.RuleBindingNotify{
		Pod:    *pod,
		Action: action,
	}, nil
}
