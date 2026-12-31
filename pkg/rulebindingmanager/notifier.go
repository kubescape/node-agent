package rulebindingmanager

import (
	corev1 "k8s.io/api/core/v1"
)

type Actions int

const (
	Added   Actions = 0
	Removed Actions = 1
)

type RuleBindingNotify struct {
	// Reconcile returns current bindings and removals for previously managed
	// pods after notification loss. Retry later if evaluation holds the cache.
	Reconcile func(known []string) ([]RuleBindingNotify, bool) `json:"-"`
	Pod       corev1.Pod
	Action    Actions
	// StillBound checks a queued removal against the producer's latest
	// decision. Synchronous producers can leave it nil.
	StillBound func() bool `json:"-"`
	// TryRemoveIfUnbound is scoped to one reconciled removal. A nil
	// callback checks membership only. If ready is false, retry the
	// snapshot without waiting for the cache.
	TryRemoveIfUnbound func(remove func()) (unbound, ready bool) `json:"-"`
	// RemoveIfUnbound serializes the final removal with binding changes.
	// It returns false if the removal was deferred. The callback must
	// not call back into the binding cache.
	RemoveIfUnbound func(podID string, remove func()) bool `json:"-"`
	// HasBinding reports whether a rule binding is known to select the pod.
	// It never waits for an evaluation in progress. False also means that
	// the producer does not know yet.
	HasBinding func(podID string) bool `json:"-"`
}

func NewRuleBindingNotifierImpl(action Actions, pod corev1.Pod) RuleBindingNotify {
	return RuleBindingNotify{
		Pod:    pod,
		Action: action,
	}
}

// RuleBindingNotifierImplWithK8s, which fetches the pod through the K8s
// client, is in package rulebindingmanager/cache, so this interface package
// does not import the K8s client.

func (r *RuleBindingNotify) GetPod() *corev1.Pod {
	return &r.Pod
}
func (r *RuleBindingNotify) GetAction() Actions {
	return r.Action
}
