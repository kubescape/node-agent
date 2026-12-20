package integration

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"path"
	"slices"
	"sort"
	"strings"

	containercollection "github.com/inspektor-gadget/inspektor-gadget/pkg/container-collection"
	gadgettypes "github.com/inspektor-gadget/inspektor-gadget/pkg/types"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"
)

// SnapshotBindings joins runtime identities to authoritative Kubernetes metadata.
// The caller must subscribe before snapshotting and reconcile subsequent churn;
// ContainerRange is not an atomic barrier across independent runtime/API watches.
// The backend must still verify live PID/cgroup ownership immediately before bind.
func SnapshotBindings(ctx context.Context, client kubernetes.Interface, collection *containercollection.ContainerCollection, nodeName string) ([]sandboxpolicy.Binding, error) {
	if collection == nil {
		return nil, fmt.Errorf("container collection is unavailable")
	}
	var containers []*containercollection.Container
	collection.ContainerRange(func(container *containercollection.Container) { containers = append(containers, container) })
	return SnapshotBindingsFromContainers(ctx, client, containers, nodeName)
}

// SnapshotBindingsFromContainers accepts the current (not cached/deleted) runtime
// collection. Any incomplete or contradictory live Kubernetes identity rejects
// the entire snapshot, so the caller can retain last-good rather than interpret
// discovery lag as authorization to withdraw enforcement.
func SnapshotBindingsFromContainers(ctx context.Context, client kubernetes.Interface, containers []*containercollection.Container, nodeName string) ([]sandboxpolicy.Binding, error) {
	return snapshotBindings(ctx, client, containers, nodeName, nil, nil, nil)
}

// SnapshotSelectedBindings requires runtime identities only for authoritatively
// selected Kubernetes workloads. It does not inherit observer namespace/agent
// exemptions: an explicitly selected but observer-ignored container is reported
// missing if discovery does not list it.
func SnapshotSelectedBindings(ctx context.Context, client kubernetes.Interface, collection *containercollection.ContainerCollection, nodeName string, selector func(sandboxpolicy.Binding) bool) ([]sandboxpolicy.Binding, error) {
	if collection == nil {
		return nil, fmt.Errorf("container collection is unavailable")
	}
	var containers []*containercollection.Container
	collection.ContainerRange(func(container *containercollection.Container) { containers = append(containers, container) })
	return SnapshotSelectedBindingsFromContainers(ctx, client, containers, nodeName, selector)
}

// SnapshotSelectedBindingsFromContainers is the selected-only snapshot variant
// for explicit runtime collections. Unmatched entries authorize no binding and
// may be ignored. Contradictory selected identities reject the whole snapshot,
// never silently reducing protection. A selected container that is live but not
// yet correlated, or Running in the API but not discovered, returns the
// correlated bindings together with a *sandboxpolicy.BindingPendingError: the
// caller binds those and reports pending.
func SnapshotSelectedBindingsFromContainers(ctx context.Context, client kubernetes.Interface, containers []*containercollection.Container, nodeName string, selector func(sandboxpolicy.Binding) bool) ([]sandboxpolicy.Binding, error) {
	if selector == nil {
		return nil, fmt.Errorf("selected snapshot requires a policy selector")
	}
	return snapshotBindings(ctx, client, containers, nodeName, selector, nil, nil)
}

// ScheduledContainers returns API metadata (no runtime identity) for every
// declared regular, init and ephemeral container of the pods scheduled to this
// node that are not finished, and the QoS class of each such pod (see
// scheduledContainers). It feeds slot
// preparation and pod cgroup binding, not container binding.
func ScheduledContainers(ctx context.Context, client kubernetes.Interface, nodeName string) ([]sandboxpolicy.Binding, map[types.UID]corev1.PodQOSClass, map[types.UID]bool, error) {
	if client == nil || nodeName == "" {
		return nil, nil, nil, fmt.Errorf("Kubernetes client and node name are required")
	}
	pods, err := client.CoreV1().Pods("").List(ctx, metav1.ListOptions{FieldSelector: fields.OneTermEqualSelector("spec.nodeName", nodeName).String()})
	if err != nil {
		return nil, nil, nil, fmt.Errorf("list node pods: %w", err)
	}
	namespaces, err := client.CoreV1().Namespaces().List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, nil, nil, fmt.Errorf("list namespaces: %w", err)
	}
	namespaceLabels := make(map[string]map[string]string, len(namespaces.Items))
	for _, ns := range namespaces.Items {
		namespaceLabels[ns.Name] = ns.Labels
	}
	list := make([]*corev1.Pod, len(pods.Items))
	for i := range pods.Items {
		list[i] = &pods.Items[i]
	}
	result, qos, started := scheduledContainers(list, namespaceLabels, nodeName)
	return result, qos, started, nil
}

// scheduledContainers is ScheduledContainers for a given pod list. A pod of a
// namespace without labels is skipped. A mirror (static) pod has no QoS class
// in the result: its pod cgroup is named after the kubelet's own UID, not the
// API UID, so it gets no pod binding.
func scheduledContainers(pods []*corev1.Pod, namespaceLabels map[string]map[string]string, nodeName string) ([]sandboxpolicy.Binding, map[types.UID]corev1.PodQOSClass, map[types.UID]bool) {
	var result []sandboxpolicy.Binding
	qos := map[types.UID]corev1.PodQOSClass{}
	started := map[types.UID]bool{}
	for _, pod := range pods {
		if pod == nil || pod.Spec.NodeName != nodeName || pod.Status.Phase == corev1.PodSucceeded || pod.Status.Phase == corev1.PodFailed {
			continue
		}
		labels, ok := namespaceLabels[pod.Namespace]
		if !ok {
			continue
		}
		if _, mirror := pod.Annotations[corev1.MirrorPodAnnotationKey]; !mirror {
			qos[pod.UID] = pod.Status.QOSClass
		}
		if podStarted(pod) {
			started[pod.UID] = true
		}
		for _, group := range []struct {
			kind       string
			containers []corev1.Container
		}{{"regular", pod.Spec.Containers}, {"init", pod.Spec.InitContainers}} {
			for _, c := range group.containers {
				result = append(result, sandboxpolicy.Binding{PodUID: pod.UID, Namespace: pod.Namespace, PodName: pod.Name, ContainerName: c.Name, Kind: group.kind, PodLabels: copyLabels(pod.Labels), NamespaceLabels: copyLabels(labels)})
			}
		}
		for _, c := range pod.Spec.EphemeralContainers {
			result = append(result, sandboxpolicy.Binding{PodUID: pod.UID, Namespace: pod.Namespace, PodName: pod.Name, ContainerName: c.Name, Kind: "ephemeral", PodLabels: copyLabels(pod.Labels), NamespaceLabels: copyLabels(labels)})
		}
	}
	return result, qos, started
}

// podStarted reports whether the API shows a container of the pod as created:
// a status with a container ID, a running or terminated state, or a restart.
func podStarted(pod *corev1.Pod) bool {
	for _, statuses := range [][]corev1.ContainerStatus{pod.Status.InitContainerStatuses, pod.Status.ContainerStatuses, pod.Status.EphemeralContainerStatuses} {
		for _, st := range statuses {
			if st.ContainerID != "" || st.State.Running != nil || st.State.Terminated != nil || st.RestartCount > 0 || (st.Started != nil && *st.Started) {
				return true
			}
		}
	}
	return false
}

// FenceBindingCensus includes every correlated running node container, not only
// selected bindings. Uncorrelated live containers are only in the returned
// *sandboxpolicy.BindingPendingError (untrusted runtime identities, never
// authority for an Off row). Even an error-free snapshot is not a runtime
// creation barrier: callers must retain default protection for children absent
// from Members.
type FenceBindingCensus struct {
	Members []sandboxpolicy.Binding
}

func SnapshotFenceBindings(ctx context.Context, client kubernetes.Interface, collection *containercollection.ContainerCollection, nodeName string) (FenceBindingCensus, error) {
	if collection == nil {
		return FenceBindingCensus{}, fmt.Errorf("container collection is unavailable")
	}
	var containers []*containercollection.Container
	collection.ContainerRange(func(c *containercollection.Container) { containers = append(containers, c) })
	return SnapshotFenceBindingsFromContainers(ctx, client, containers, nodeName)
}

// SnapshotFenceBindingsFromContainers returns no authoritative Members on fatal
// discovery errors. Pending errors retain the correlated set and carry each
// uncorrelated container's runtime identity.
func SnapshotFenceBindingsFromContainers(ctx context.Context, client kubernetes.Interface, containers []*containercollection.Container, nodeName string) (FenceBindingCensus, error) {
	return snapshotFenceBindings(ctx, client, containers, nodeName, nil)
}

// SnapshotSelectedFenceBindings retains every exactly correlated container for
// sibling classification and authorized withdrawal, but requires discovery only
// for policy-selected containers. The selector comes from the same controller
// configuration snapshot; observer exclusions never override explicit selection.
func SnapshotSelectedFenceBindings(ctx context.Context, client kubernetes.Interface, collection *containercollection.ContainerCollection, nodeName string, selector func(sandboxpolicy.Binding) bool) (FenceBindingCensus, error) {
	if collection == nil {
		return FenceBindingCensus{}, fmt.Errorf("container collection is unavailable")
	}
	var containers []*containercollection.Container
	collection.ContainerRange(func(c *containercollection.Container) { containers = append(containers, c) })
	return SnapshotSelectedFenceBindingsFromContainers(ctx, client, containers, nodeName, selector)
}

// SnapshotSelectedFenceBindingsFromContainers never invents identities for
// unselected, undiscovered siblings. Their absence is not Off authorization;
// existing fence marks and unknown-child fallback remain the manager's concern.
func SnapshotSelectedFenceBindingsFromContainers(ctx context.Context, client kubernetes.Interface, containers []*containercollection.Container, nodeName string, selector func(sandboxpolicy.Binding) bool) (FenceBindingCensus, error) {
	if selector == nil {
		return FenceBindingCensus{}, fmt.Errorf("selected fence snapshot requires a policy selector")
	}
	return snapshotFenceBindings(ctx, client, containers, nodeName, selector)
}

func snapshotFenceBindings(ctx context.Context, client kubernetes.Interface, containers []*containercollection.Container, nodeName string, selector func(sandboxpolicy.Binding) bool) (FenceBindingCensus, error) {
	return snapshotFenceBindingsWith(ctx, client, containers, nodeName, selector, nil)
}

func snapshotFenceBindingsWith(ctx context.Context, client kubernetes.Interface, containers []*containercollection.Container, nodeName string, selector func(sandboxpolicy.Binding) bool, prestart *prestartView) (FenceBindingCensus, error) {
	var census FenceBindingCensus
	members, err := snapshotBindings(ctx, client, containers, nodeName, selector, &census, prestart)
	var pending *sandboxpolicy.BindingPendingError
	if err != nil && !errors.As(err, &pending) {
		return FenceBindingCensus{}, err
	}
	census.Members = members
	return census, err
}

// snapshotBindings is the snapshot. prestart (nil: none) holds the bindings
// the NRI start gate made before their task started (S8a): each is
// correlated as a Running container is (see prestartView).
func snapshotBindings(ctx context.Context, client kubernetes.Interface, containers []*containercollection.Container, nodeName string, selector func(sandboxpolicy.Binding) bool, census *FenceBindingCensus, prestart *prestartView) ([]sandboxpolicy.Binding, error) {

	if client == nil || nodeName == "" {
		return nil, fmt.Errorf("kubernetes client and node name are required")
	}
	pods, err := client.CoreV1().Pods("").List(ctx, metav1.ListOptions{FieldSelector: fields.OneTermEqualSelector("spec.nodeName", nodeName).String()})
	if err != nil {
		return nil, fmt.Errorf("list node pods: %w", err)
	}
	namespaces, err := client.CoreV1().Namespaces().List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, fmt.Errorf("list namespaces: %w", err)
	}
	namespaceLabels := make(map[string]map[string]string, len(namespaces.Items))
	for _, ns := range namespaces.Items {
		namespaceLabels[ns.Name] = copyLabels(ns.Labels)
	}
	expected := make(map[string]sandboxpolicy.Binding)
	// For selected snapshots, kubelet's view of every runtime ID (selected or not)
	// decides whether an uncorrelated live container is pending or settled.
	nodePods := make(map[string]*corev1.Pod)
	// mirrorPods: mirror pods by their kubelet UID (the runtime's pod UID for
	// their containers); nil when two pods claim the same one.
	mirrorPods := make(map[string]*corev1.Pod)
	running := make(map[string]bool)
	exited := make(map[string]bool)
	// exitedBy: the pods and containers whose status reports each exited
	// runtime ID (a prestart entry settles on an exit only of its own).
	exitedBy := make(map[string][]exitOwner)
	runningBy := make(map[string][]sandboxpolicy.Binding)
	for i := range pods.Items {
		pod := pods.Items[i]
		// Also filter locally: fake clients and unusual proxies may not honor fields.
		if pod.Spec.NodeName != nodeName {
			continue
		}
		nodePods[string(pod.UID)] = &pods.Items[i]
		kubeletUID := mirrorPodKubeletUID(&pod)
		if kubeletUID != "" {
			if _, duplicate := mirrorPods[kubeletUID]; duplicate {
				mirrorPods[kubeletUID] = nil
			} else {
				mirrorPods[kubeletUID] = &pods.Items[i]
			}
		}
		for _, group := range []struct {
			kind     string
			statuses []corev1.ContainerStatus
		}{{"regular", pod.Status.ContainerStatuses}, {"init", pod.Status.InitContainerStatuses}, {"ephemeral", pod.Status.EphemeralContainerStatuses}} {
			for _, status := range group.statuses {
				if t := status.State.Terminated; t != nil && t.ContainerID != "" {
					exited[t.ContainerID] = true
					exitedBy[t.ContainerID] = append(exitedBy[t.ContainerID], exitOwner{pod.UID, status.Name})
				}
				if t := status.LastTerminationState.Terminated; t != nil && t.ContainerID != "" {
					exited[t.ContainerID] = true
					exitedBy[t.ContainerID] = append(exitedBy[t.ContainerID], exitOwner{pod.UID, status.Name})
				}
				if status.State.Running == nil {
					continue
				}

				// Select from API metadata before requiring runtime IDs. Namespace labels
				// must be known even for selection; absence is never treated as empty.
				labels, ok := namespaceLabels[pod.Namespace]
				if !ok {
					return nil, fmt.Errorf("namespace %s missing from authoritative snapshot", pod.Namespace)
				}
				metadata := sandboxpolicy.Binding{PodUID: pod.UID, KubeletPodUID: types.UID(kubeletUID), Namespace: pod.Namespace, PodName: pod.Name, ContainerName: status.Name, Kind: group.kind, PodLabels: copyLabels(pod.Labels), NamespaceLabels: copyLabels(labels)}
				running[status.ContainerID] = true
				// Every Running report, selected or not: a registered
				// container settles only on a report of its own pod and
				// container.
				runningBy[status.ContainerID] = append(runningBy[status.ContainerID], metadata)
				if census == nil && selector != nil && !selector(metadata) {
					continue
				}
				if pod.UID == "" || pod.Name == "" || pod.Namespace == "" || status.Name == "" || !containerDeclared(pod, group.kind, status.Name) {
					return nil, fmt.Errorf("running container in %s/%s has incomplete pod/spec identity", pod.Namespace, pod.Name)
				}
				runtime, id, ok := strings.Cut(status.ContainerID, "://")
				if !ok || gadgettypes.String2RuntimeName(runtime) == gadgettypes.RuntimeNameUnknown || id == "" || strings.ContainsAny(id, "/ \t\r\n") {
					return nil, fmt.Errorf("running container %s/%s/%s has invalid full runtime ID", pod.Namespace, pod.Name, status.Name)
				}

				key := runtime + "://" + id
				if _, duplicate := expected[key]; duplicate {
					return nil, fmt.Errorf("duplicate running runtime identity %s", key)
				}
				metadata.Runtime = runtime
				metadata.ContainerID = id
				expected[key] = metadata
			}
		}
	}
	result := make([]sandboxpolicy.Binding, 0, len(expected))
	seen := make(map[string]bool)
	cgroups := make(map[uint64]string)
	// prestartKeys are the registry's entries the snapshot correlates: not
	// yet reported Running or exited by the API (those are settled, and the
	// caller drops them), and selected (every one in the fence census).
	prestartKeys := make(map[string]bool)
	// settling: entries the API reports Running or exited. They settle only
	// when the snapshot succeeds (or is only pending), so a mismatch below
	// keeps the entry, and the snapshot keeps failing closed.
	var settling []string
	// mismatched: prestart entries the collection or the API path
	// contradicts, by key; each stays in the snapshot at its registered
	// identity, unconfirmed.
	mismatched := make(map[string]sandboxpolicy.Binding)
	// unsettled: entries the API reports Running that discovery has not
	// listed yet; they stay bound at their prestart identity and registered.
	unsettled := make(map[string]bool)
	// exitedPrestart: entries the API reports exited, by their own pod and
	// container; they settle unless discovery still lists them with another
	// identity.
	exitedPrestart := make(map[string]sandboxpolicy.Binding)
	if prestart != nil {
		for key, b := range prestart.entries {
			if running[key] {
				if reports := runningBy[key]; len(reports) != 1 || !apiAgrees(reports[0], b) {
					// Reported Running for another pod or container (or by
					// several): a contradiction, kept with its registered
					// labels (see Mismatched), whatever selection says.
					if previous, duplicate := cgroups[b.CgroupID]; duplicate {
						return nil, fmt.Errorf("cgroup ID shared by %s and %s", previous, key)
					}
					cgroups[b.CgroupID] = key
					mismatched[key] = b
					result = append(result, b)
					// Its own Running path must not bind it again.
					delete(expected, key)
					continue
				}
				// Its own pod and container: settles below on a discovery
				// match, or as an authorized nonmatch when not selected.
				settling = append(settling, key)
				continue
			}
			if exited[key] {
				owners := exitedBy[key]
				if len(owners) == 1 && owners[0].pod == b.PodUID && owners[0].container == b.ContainerName {
					exitedPrestart[key] = b
				} else {
					// The exit is reported for another pod or container:
					// a contradiction, kept (see Mismatched).
					if previous, duplicate := cgroups[b.CgroupID]; duplicate {
						return nil, fmt.Errorf("cgroup ID shared by %s and %s", previous, key)
					}
					cgroups[b.CgroupID] = key
					mismatched[key] = b
					result = append(result, b)
				}
				continue
			}
			// Selection reads the pod's current labels when the API lists
			// it under the same name; otherwise the ones bound with.
			if pod := nodePods[string(b.PodUID)]; pod != nil && pod.Namespace == b.Namespace && pod.Name == b.PodName {
				if labels, ok := namespaceLabels[pod.Namespace]; ok {
					b.PodLabels, b.NamespaceLabels = copyLabels(pod.Labels), copyLabels(labels)
				}
			}
			if census == nil && selector != nil && !selector(b) {
				continue
			}
			if _, duplicate := expected[key]; duplicate {
				return nil, fmt.Errorf("duplicate runtime identity %s", key)
			}
			expected[key] = b
			prestartKeys[key] = true
		}
	}
	pending := 0
	var live, unclaimed []sandboxpolicy.Binding
	for _, container := range containers {
		if container == nil {
			if census != nil {
				return nil, fmt.Errorf("nil live container in fence census")
			}
			if selector != nil {
				continue
			}
			return nil, fmt.Errorf("nil live container in runtime snapshot")
		}
		key := string(container.Runtime.RuntimeName) + "://" + container.Runtime.ContainerID
		binding, matched := expected[key]
		k := container.K8s
		hint := sandboxpolicy.Binding{PodUID: types.UID(k.PodUID), Namespace: k.Namespace, PodName: k.PodName, ContainerName: k.ContainerName, Runtime: string(container.Runtime.RuntimeName), ContainerID: container.Runtime.ContainerID, CgroupID: container.CgroupID, CgroupPath: container.CgroupV2, PID: container.Runtime.ContainerPID, MountNamespace: container.Mntns}
		if b, ok := exitedPrestart[key]; ok && !matched {
			// Reported exited, still discovered: it settles only when
			// discovery agrees with the identity it was bound with.
			if !collectionAgrees(container, b) {
				seen[key] = true
				if previous, duplicate := cgroups[b.CgroupID]; duplicate {
					return nil, fmt.Errorf("cgroup ID shared by %s and %s", previous, key)
				}
				cgroups[b.CgroupID] = key
				mismatched[key] = b
				result = append(result, b)
			}
			continue
		}
		if !matched && (census != nil || selector != nil) {
			// The strict-all census (no selector) counts every uncorrelated
			// Kubernetes container as pending.
			isPending, isUnclaimed := k.Namespace != "" || k.PodName != "" || k.PodUID != "" || k.ContainerName != "", false
			if selector != nil {
				isPending, isUnclaimed = bindingPending(container, key, nodePods, mirrorPods, namespaceLabels, running, exited, selector)
			}
			if isPending {
				live = append(live, hint)
				pending++
			} else if isUnclaimed {
				unclaimed = append(unclaimed, hint)
			}
			continue
		}
		hasK8s := container.K8s.Namespace != "" || container.K8s.PodName != "" || container.K8s.PodUID != "" || container.K8s.ContainerName != ""
		if prestartKeys[key] {
			// Bound before start with its /proc identity: the collection
			// must agree with it exactly (fail-closed), and with its
			// Kubernetes metadata when it has some.
			if seen[key] {
				return nil, fmt.Errorf("duplicate runtime collection identity %s", key)
			}
			seen[key] = true
			if !collectionAgrees(container, binding) {
				// Isolated to this binding (fail-closed for it only): it
				// stays bound as it was, unconfirmed (see Mismatched).
				mismatched[key] = binding
			}
			if previous, duplicate := cgroups[binding.CgroupID]; duplicate {
				return nil, fmt.Errorf("cgroup ID shared by %s and %s", previous, key)
			}
			cgroups[binding.CgroupID] = key
			result = append(result, binding)
			continue
		}
		if !matched && !hasK8s {
			continue
		} // host/ECS/non-Kubernetes discovery is out of scope
		if !matched {
			return nil, fmt.Errorf("live Kubernetes container %s is not correlated with a running node pod", key)
		}
		if seen[key] {
			return nil, fmt.Errorf("duplicate runtime collection identity %s", key)
		}
		seen[key] = true
		if pb, registered := registeredPrestart(prestart, key); registered && (!apiAgrees(binding, pb) || !collectionAgrees(container, pb)) {
			// Bound before start, now reported Running, contradicted by
			// the API or by discovery: keep the prestart binding (its key),
			// unconfirmed and registered (see Mismatched), before any
			// check that would reject the whole snapshot.
			// Another pod's labels never select for it (only its own pod's).
			if apiAgrees(binding, pb) {
				pb.PodLabels, pb.NamespaceLabels = binding.PodLabels, binding.NamespaceLabels
			}
			if previous, duplicate := cgroups[pb.CgroupID]; duplicate {
				return nil, fmt.Errorf("cgroup ID shared by %s and %s", previous, key)
			}
			cgroups[pb.CgroupID] = key
			mismatched[key] = pb
			result = append(result, pb)
			continue
		}
		// The runtime reports the kubelet's UID for a mirror pod's container
		// (an IG enriched from the API may report the API UID): either is the
		// same pod. Anything else contradicts, as for any pod.
		runtimeUID := types.UID(container.K8s.PodUID)
		if container.K8s.Namespace != binding.Namespace || container.K8s.PodName != binding.PodName || (runtimeUID != binding.PodUID && (binding.KubeletPodUID == "" || runtimeUID != binding.KubeletPodUID)) || container.K8s.ContainerName != binding.ContainerName {
			return nil, fmt.Errorf("runtime/Kubernetes metadata mismatch for %s", key)
		}
		if container.CgroupID == 0 || container.Runtime.ContainerPID == 0 || container.Mntns == 0 || container.CgroupV2 == "" || !path.IsAbs(container.CgroupV2) || path.Clean(container.CgroupV2) != container.CgroupV2 || container.CgroupV2 == "/" {
			return nil, fmt.Errorf("live Kubernetes container %s lacks a strict cgroup/PID/mount identity", key)
		}
		if previous, duplicate := cgroups[container.CgroupID]; duplicate {
			return nil, fmt.Errorf("cgroup ID shared by %s and %s", previous, key)
		}
		cgroups[container.CgroupID] = key
		binding.CgroupID = container.CgroupID
		// IG CgroupPath includes the mountpoint; strict owners need the cgroup-v2
		// membership path from /proc/<pid>/cgroup, relative to their cgroup root.
		binding.CgroupPath = container.CgroupV2
		binding.PID = container.Runtime.ContainerPID
		binding.MountNamespace = container.Mntns
		if prestart != nil {
			// Bound before start, now reported Running: the API path must
			// arrive at exactly the prestart identity (its binding key),
			// else the bound route would be withdrawn and rebound after
			// the start.
			if pb, ok := prestart.entries[key]; ok && !sameStartIdentity(pb, binding) {
				// Keep the prestart binding (its key) instead, unconfirmed;
				// the entry does not settle (see Mismatched).
				pb.PodLabels, pb.NamespaceLabels = binding.PodLabels, binding.NamespaceLabels
				if pb.CgroupID != binding.CgroupID {
					if previous, duplicate := cgroups[pb.CgroupID]; duplicate {
						return nil, fmt.Errorf("cgroup ID shared by %s and %s", previous, key)
					}
					cgroups[pb.CgroupID] = key
				}
				mismatched[key] = pb
				binding = pb
			}
		}
		result = append(result, binding)
	}
	// missing: selected containers the API reports Running that discovery does
	// not list. Only they wait; the rest of the snapshot applies.
	var missing []sandboxpolicy.Binding
	for key, binding := range expected {
		if seen[key] {
			continue
		}
		if prestartKeys[key] {
			// Not discovered yet: bound with the identity the start gate
			// verified from /proc.
			if previous, duplicate := cgroups[binding.CgroupID]; duplicate {
				return nil, fmt.Errorf("cgroup ID shared by %s and %s", previous, key)
			}
			cgroups[binding.CgroupID] = key
			result = append(result, binding)
			continue
		}
		if pb, registered := registeredPrestart(prestart, key); registered {
			// Reported Running, not discovered yet: still bound with its
			// prestart identity, and registered until discovery agrees; a
			// contradiction by the API is kept (see Mismatched).
			// Another pod's labels never select for it (only its own pod's).
			if apiAgrees(binding, pb) {
				pb.PodLabels, pb.NamespaceLabels = binding.PodLabels, binding.NamespaceLabels
			}
			if previous, duplicate := cgroups[pb.CgroupID]; duplicate {
				return nil, fmt.Errorf("cgroup ID shared by %s and %s", previous, key)
			}
			cgroups[pb.CgroupID] = key
			if apiAgrees(binding, pb) {
				unsettled[key] = true
			} else {
				mismatched[key] = pb
			}
			result = append(result, pb)
			continue
		}
		if selector == nil {
			return nil, fmt.Errorf("running Kubernetes container %s missing from runtime discovery", key)
		}
		if selector(binding) {
			missing = append(missing, binding)
		}
	}
	for _, list := range [][]sandboxpolicy.Binding{result, missing} {
		sort.Slice(list, func(i, j int) bool {
			if list[i].Runtime != list[j].Runtime {
				return list[i].Runtime < list[j].Runtime
			}
			return list[i].ContainerID < list[j].ContainerID
		})
	}
	if prestart != nil {
		for _, key := range settling {
			if _, kept := mismatched[key]; !kept && !unsettled[key] {
				prestart.settled = append(prestart.settled, key)
			}
		}
		for key := range exitedPrestart {
			if _, kept := mismatched[key]; !kept {
				prestart.settled = append(prestart.settled, key)
			}
		}
	}
	var contradicted []sandboxpolicy.Binding
	for _, key := range slices.Sorted(maps.Keys(mismatched)) {
		contradicted = append(contradicted, mismatched[key])
	}
	if pending > 0 || len(unclaimed) > 0 || len(contradicted) > 0 || len(missing) > 0 {
		// Non-fatal: the correlated set is complete and still bound; only the
		// pending containers wait (and keep every policy Ready False). An
		// unclaimed container only keeps an existing binding of its own. A
		// contradicted prestart binding stays bound and counts as pending. A
		// missing container keeps its existing binding and concerns only the
		// policies that select it.
		return result, &sandboxpolicy.BindingPendingError{Containers: pending + len(contradicted), Live: live, Unclaimed: unclaimed, Mismatched: contradicted, Missing: missing}
	}
	return result, nil
}

// exitOwner is the pod and container whose status reports an exit.
type exitOwner struct {
	pod       types.UID
	container string
}

// registeredPrestart is the prestart view's binding of key (none without a view).
func registeredPrestart(prestart *prestartView, key string) (sandboxpolicy.Binding, bool) {
	if prestart == nil {
		return sandboxpolicy.Binding{}, false
	}
	b, ok := prestart.entries[key]
	return b, ok
}

// collectionAgrees reports whether a discovered container has exactly the
// runtime identity a prestart binding was verified with, and the same pod
// and container when discovery has Kubernetes metadata (the runtime reports
// the kubelet's UID for a mirror pod).
func collectionAgrees(c *containercollection.Container, b sandboxpolicy.Binding) bool {
	k := c.K8s
	if k.Namespace != "" || k.PodName != "" || k.PodUID != "" || k.ContainerName != "" {
		uid := types.UID(k.PodUID)
		if k.Namespace != b.Namespace || k.PodName != b.PodName || k.ContainerName != b.ContainerName || uid != b.PodUID && (b.KubeletPodUID == "" || uid != b.KubeletPodUID) {
			return false
		}
	}
	return c.CgroupID == b.CgroupID && c.Runtime.ContainerPID == b.PID && c.Mntns == b.MountNamespace && c.CgroupV2 == b.CgroupPath
}

// apiAgrees reports whether the API's Running container (metadata) is the
// prestart binding's pod and container.
func apiAgrees(metadata, b sandboxpolicy.Binding) bool {
	return metadata.PodUID == b.PodUID && metadata.KubeletPodUID == b.KubeletPodUID && metadata.Namespace == b.Namespace && metadata.PodName == b.PodName && metadata.ContainerName == b.ContainerName && metadata.Kind == b.Kind
}

// mirrorPodKubeletUID is the kubelet's UID of a mirror (static) pod, from its
// kubernetes.io/config.mirror annotation (the config hash, which the kubelet
// sets to its own pod UID). Empty for any other pod. It is only a claim: the
// exec restart fence proves it against the container's pod cgroup.
func mirrorPodKubeletUID(pod *corev1.Pod) string {
	return pod.Annotations[corev1.MirrorPodAnnotationKey]
}

// bindingPending reports whether a live runtime container that is not in the
// selected expected set is, or may be, selected but is not yet correlated
// (typically kubelet has not yet reported it Running). It fails closed when
// selection cannot be evaluated. Settled cases are not pending:
//   - non-Kubernetes discovery (out of scope);
//   - kubelet reports the runtime ID Running: API selection already decided;
//   - terminating: kubelet reports the runtime ID exited, or the pod is being
//     deleted or is terminal;
//   - no API pod claims its pod UID (as an API UID or as a mirror pod's
//     kubelet UID) and it is not in the kubelet pod cgroup of that UID: not a
//     kubelet pod container of this node.
//
// A live container in the kubelet pod cgroup of its pod UID that no API pod
// claims is still running: typically a static pod whose mirror object is
// absent (deleted, or not yet re-created), or a pod object removed ahead of
// its containers. It is never settled by the API until the runtime reports it
// gone: pending when IG's own labels select it (or selection is undecidable
// without them), otherwise unclaimed (unclaimed true): IG's labels may be
// stale, so an existing binding of it is kept, but it is not pending.
func bindingPending(container *containercollection.Container, key string, nodePods, mirrorPods map[string]*corev1.Pod, namespaceLabels map[string]map[string]string, running, exited map[string]bool, selector func(sandboxpolicy.Binding) bool) (pending, unclaimed bool) {
	k8s := container.K8s
	if k8s.Namespace == "" && k8s.PodName == "" && k8s.PodUID == "" && k8s.ContainerName == "" {
		return false, false
	}
	if running[key] || exited[key] {
		return false, false
	}
	kinds := []string{"regular", "init", "ephemeral"}
	var candidates []sandboxpolicy.Binding
	if k8s.PodUID != "" {
		pod, ok := nodePods[k8s.PodUID]
		if !ok {
			// A mirror pod's container carries the kubelet's UID.
			if pod, ok = mirrorPods[k8s.PodUID]; ok && pod == nil {
				return true, false // two mirror pods claim it: undecidable
			}
			// The annotation is only a claim: a pod that claims the kubelet
			// UID under another name is not this container's pod (the real
			// mirror pod may be absent), so the container stays undecided.
			if ok && (pod.Namespace != k8s.Namespace || pod.Name != k8s.PodName) {
				return true, false
			}
		}
		if !ok {
			if _, kubeletPod := learnPodCgroupLayout(container.CgroupV2, types.UID(k8s.PodUID)); !kubeletPod {
				return false, false
			}
			unclaimed = true
		} else {
			if pod.DeletionTimestamp != nil || pod.Status.Phase == corev1.PodSucceeded || pod.Status.Phase == corev1.PodFailed {
				return false, false
			}
			var declared []string
			for _, kind := range kinds {
				if containerDeclared(*pod, kind, k8s.ContainerName) {
					declared = append(declared, kind)
				}
			}
			if len(declared) > 0 {
				kinds = declared
			}
			candidates = append(candidates, sandboxpolicy.Binding{PodUID: pod.UID, Namespace: pod.Namespace, PodName: pod.Name, ContainerName: k8s.ContainerName, PodLabels: pod.Labels})
		}
	}
	// IG's own metadata may predate a label change: either view selecting it
	// keeps it pending until kubelet reports the runtime ID.
	if k8s.PodLabels != nil {
		candidates = append(candidates, sandboxpolicy.Binding{Namespace: k8s.Namespace, PodName: k8s.PodName, ContainerName: k8s.ContainerName, PodLabels: k8s.PodLabels})
	}
	if len(candidates) == 0 || k8s.ContainerName == "" {
		return true, false
	}
	for _, candidate := range candidates {
		labels, ok := namespaceLabels[candidate.Namespace]
		if !ok {
			return true, false
		}
		candidate.NamespaceLabels = labels
		for _, kind := range kinds {
			candidate.Kind = kind
			if selector(candidate) {
				return true, false
			}
		}
	}
	return false, unclaimed
}

func containerDeclared(pod corev1.Pod, kind, name string) bool {
	switch kind {
	case "regular":
		for _, c := range pod.Spec.Containers {
			if c.Name == name {
				return true
			}
		}
	case "init":
		for _, c := range pod.Spec.InitContainers {
			if c.Name == name {
				return true
			}
		}
	case "ephemeral":
		for _, c := range pod.Spec.EphemeralContainers {
			if c.Name == name {
				return true
			}
		}
	}
	return false
}
func copyLabels(in map[string]string) map[string]string {
	out := make(map[string]string, len(in))
	for key, value := range in {
		out[key] = value
	}
	return out
}
