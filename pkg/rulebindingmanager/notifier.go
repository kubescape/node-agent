package rulebindingmanager

import (
	"context"
	"time"

	"github.com/kubescape/node-agent/pkg/k8sclient"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	corev1 "k8s.io/api/core/v1"
)

type Actions int

const (
	Added   Actions = 0
	Removed Actions = 1
)

type RuleBindingNotify struct {
	Pod    corev1.Pod
	Action Actions
}

func NewRuleBindingNotifierImpl(action Actions, pod corev1.Pod) RuleBindingNotify {
	return RuleBindingNotify{
		Pod:    pod,
		Action: action,
	}
}
const defaultK8sRequestTimeout = 10 * time.Second

func RuleBindingNotifierImplWithK8s(k8sClient k8sclient.K8sClientInterface, action Actions, namespace, name string) (RuleBindingNotify, error) {
	return RuleBindingNotifierImplWithK8sContext(context.Background(), k8sClient, action, namespace, name)
}

func RuleBindingNotifierImplWithK8sContext(ctx context.Context, k8sClient k8sclient.K8sClientInterface, action Actions, namespace, name string) (RuleBindingNotify, error) {
	return ruleBindingNotifierImplWithK8sTimeout(ctx, k8sClient, action, namespace, name, defaultK8sRequestTimeout)
}

func ruleBindingNotifierImplWithK8sTimeout(ctx context.Context, k8sClient k8sclient.K8sClientInterface, action Actions, namespace, name string, timeout time.Duration) (RuleBindingNotify, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	pod, err := k8sClient.GetKubernetesClient().CoreV1().Pods(namespace).Get(reqCtx, name, metav1.GetOptions{})
	if err != nil {
		return RuleBindingNotify{}, err
	}
	return RuleBindingNotify{
		Pod:    *pod,
		Action: action,
	}, nil
}

func (r *RuleBindingNotify) GetPod() *corev1.Pod {
	return &r.Pod
}
func (r *RuleBindingNotify) GetAction() Actions {
	return r.Action
}
