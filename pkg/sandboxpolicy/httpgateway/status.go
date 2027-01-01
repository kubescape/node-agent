// Copyright 2026 The Kubescape Authors
// SPDX-License-Identifier: Apache-2.0

package httpgateway

import (
	"cmp"
	"math"
	"slices"
	"unicode/utf8"

	api "github.com/kubescape/storage/pkg/apis/sandbox/v1alpha1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// PolicyStatus builds the http block of one policy's node status from the
// last reconcile and the gate. truncated is set when needRestart had more
// names than the status holds.
//
//   - boundPods: the pods this policy covers that are bound.
//   - needRestart: "<namespace>/<pod>" of the covered pods that cannot be bound
//     until they restart.
//   - preAttachBypass: the bound pods that may still hold direct connections
//     the redirect would now take, because the socket kill could not run for them.
//   - gate: not_bound with no bound pod. Otherwise failing_open while the
//     window is open (until its direct connections are closed) and a bound pod
//     has posture allow; failing_closed while the gateway cannot serve and the
//     bound pods have posture deny; redirecting in every other case.
//   - failOpenWindows: the gate's latest windows in which an allow binding
//     failed open, when a bound pod has posture allow (the pods a window sends
//     direct).
func PolicyStatus(policyUID string, states []PodState, gate GateStatus) (status api.HTTPNodeStatus, truncated bool) {
	status.Gate = api.HTTPGateNotBound
	status.NodeControllerDegraded = gate.NodeControllerDegraded
	var allow, deny bool
	for _, pod := range states {
		if !slices.ContainsFunc(pod.Decision.Policies, func(ref PolicyRef) bool { return ref.UID == policyUID }) {
			continue
		}
		if pod.Decision.NeedRestart {
			status.NeedRestart = append(status.NeedRestart, pod.Pod.Namespace+"/"+pod.Pod.Name)
		}
		if !pod.Decision.Bound {
			continue
		}
		status.BoundPods++
		if gate.PreAttachBypass[pod.Pod.UID] > 0 {
			status.PreAttachBypass++
		}
		if pod.Decision.Posture == PostureDeny {
			deny = true
		} else {
			allow = true
		}
	}
	slices.Sort(status.NeedRestart)
	if len(status.NeedRestart) > api.MaxStatusPodNames {
		status.NeedRestart, truncated = status.NeedRestart[:api.MaxStatusPodNames], true
	}
	if allow {
		status.FailOpenWindows = failOpenWindows(gate.Windows)
	}
	switch {
	case status.BoundPods == 0:
	case allow && gate.State != GateRedirecting:
		status.Gate = api.HTTPGateFailingOpen
	case deny && gate.Unhealthy:
		status.Gate = api.HTTPGateFailingClosed
	default:
		status.Gate = api.HTTPGateRedirecting
	}
	return status, truncated
}

// PolicyBypass lists the bypass counts of the bound pods this policy covers that carry the annotation,
// sorted by namespace and pod and capped at MaxStatusBypassPods; dropped counts the pods left out.
func PolicyBypass(policyUID string, states []PodState, counts map[string]BypassCounts) (list []api.HTTPPodBypass, dropped int64) {
	for _, pod := range states {
		c, ok := counts[pod.Pod.UID]
		if !ok || !pod.Decision.Bound || c.Entries+c.Invalid == 0 ||
			!slices.ContainsFunc(pod.Decision.Policies, func(ref PolicyRef) bool { return ref.UID == policyUID }) {
			continue
		}
		list = append(list, api.HTTPPodBypass{
			Namespace: pod.Pod.Namespace, Pod: pod.Pod.Name,
			Entries: int64(c.Entries), Invalid: int64(c.Invalid), Names: int64(c.Names), NamesResolved: int64(c.NamesResolved),
			Destinations: int64(c.Destinations), DestinationsDropped: int64(c.Dropped),
			NamesOff: truncateRunes(c.NamesOff, api.MaxBypassNamesOffLength), ForgedAnswers: int64(min(c.Forged, math.MaxInt64)),
		})
	}
	slices.SortFunc(list, func(a, b api.HTTPPodBypass) int {
		return cmp.Or(cmp.Compare(a.Namespace, b.Namespace), cmp.Compare(a.Pod, b.Pod))
	})
	if len(list) > api.MaxStatusBypassPods {
		dropped = int64(len(list) - api.MaxStatusBypassPods)
		list = list[:api.MaxStatusBypassPods]
	}
	return list, dropped
}

// truncateRunes cuts s to at most n characters.
func truncateRunes(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	return string([]rune(s)[:n])
}

// failOpenWindows converts the gate's affected windows for the status: a
// window in which no allow binding failed open let nothing through.
func failOpenWindows(windows []GateWindow) []api.HTTPFailOpenWindow {
	if len(windows) == 0 {
		return nil
	}
	var out []api.HTTPFailOpenWindow
	for _, w := range windows {
		if !w.Affected {
			continue
		}
		item := api.HTTPFailOpenWindow{OpenedAt: metav1.NewTime(w.OpenedAt)}
		if !w.ClosedAt.IsZero() {
			closed := metav1.NewTime(w.ClosedAt)
			item.ClosedAt = &closed
		}
		out = append(out, item)
	}
	return out
}
