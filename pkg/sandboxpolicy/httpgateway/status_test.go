// Copyright 2026 The Kubescape Authors
// SPDX-License-Identifier: Apache-2.0

package httpgateway

import (
	"fmt"
	"math"
	"reflect"
	"strings"
	"testing"
	"time"

	api "github.com/kubescape/storage/pkg/apis/sandbox/v1alpha1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func statePod(name string, bound bool, posture Posture, needRestart bool, policies ...string) PodState {
	s := PodState{Pod: Pod{UID: "uid-" + name, Namespace: "ns", Name: name}, Decision: Decision{Bound: bound, Posture: posture, NeedRestart: needRestart}}
	for _, uid := range policies {
		s.Decision.Policies = append(s.Decision.Policies, PolicyRef{UID: uid})
	}
	return s
}

func TestPolicyStatus(t *testing.T) {
	states := []PodState{
		statePod("allow-1", true, PostureAllow, false, "p", "q"),
		statePod("allow-2", true, PostureAllow, false, "p"),
		statePod("deny-1", true, PostureDeny, false, "d", "q"),
		statePod("zz-no-annotation", false, PostureAllow, true, "p"),
		statePod("aa-old-root", false, PostureAllow, true, "p"),
		statePod("root-unknown", false, PostureAllow, false, "p"),
		statePod("other", true, PostureAllow, false, "other"),
	}
	healthy := GateStatus{PreAttachBypass: map[string]int64{"uid-allow-2": 3, "uid-other": 1}}
	open := GateStatus{State: GateFailingOpen, Unhealthy: true}
	recovering := GateStatus{State: GateRecovering}
	degraded := GateStatus{NodeControllerDegraded: true}
	for _, tc := range []struct {
		name   string
		policy string
		gate   GateStatus
		want   api.HTTPNodeStatus
	}{
		{"bound pods, restart list sorted, bypass counted per pod", "p", healthy,
			api.HTTPNodeStatus{BoundPods: 2, PreAttachBypass: 1, NeedRestart: []string{"ns/aa-old-root", "ns/zz-no-annotation"}, Gate: api.HTTPGateRedirecting}},
		{"allow pods while the gateway is down", "p", open,
			api.HTTPNodeStatus{BoundPods: 2, NeedRestart: []string{"ns/aa-old-root", "ns/zz-no-annotation"}, Gate: api.HTTPGateFailingOpen}},
		{"still failing open until the window's connections are closed", "p", recovering,
			api.HTTPNodeStatus{BoundPods: 2, NeedRestart: []string{"ns/aa-old-root", "ns/zz-no-annotation"}, Gate: api.HTTPGateFailingOpen}},
		{"deny pods while the gateway is down", "d", open,
			api.HTTPNodeStatus{BoundPods: 1, Gate: api.HTTPGateFailingClosed}},
		{"deny pods are redirecting again as soon as the gateway serves", "d", recovering,
			api.HTTPNodeStatus{BoundPods: 1, Gate: api.HTTPGateRedirecting}},
		{"a policy with an allow pod and a deny pod reports the open one", "q", open,
			api.HTTPNodeStatus{BoundPods: 2, Gate: api.HTTPGateFailingOpen}},
		{"a policy with no pod on the node", "nobody", open,
			api.HTTPNodeStatus{Gate: api.HTTPGateNotBound}},
		{"the node controller does not answer", "d", degraded,
			api.HTTPNodeStatus{BoundPods: 1, Gate: api.HTTPGateRedirecting, NodeControllerDegraded: true}},
	} {
		got, truncated := PolicyStatus(tc.policy, states, tc.gate)
		if !reflect.DeepEqual(got, tc.want) || truncated {
			t.Errorf("%s:\n got %+v (truncated %v)\nwant %+v", tc.name, got, truncated, tc.want)
		}
	}
}

// Windows go on the reports of policies with an allow pod bound: the pods a
// window sends direct. A deny-only or unbound policy carries none.
func TestPolicyStatusFailOpenWindows(t *testing.T) {
	opened := time.Date(2026, 12, 24, 14, 40, 0, 0, time.UTC)
	gate := GateStatus{State: GateFailingOpen, Unhealthy: true, Windows: []GateWindow{
		{OpenedAt: opened, ClosedAt: opened.Add(54 * time.Second), Affected: true}, {OpenedAt: opened.Add(time.Hour), Affected: true}}}
	states := []PodState{statePod("allow", true, PostureAllow, false, "p"), statePod("deny", true, PostureDeny, false, "d")}
	closed := metav1.NewTime(opened.Add(54 * time.Second))
	want := []api.HTTPFailOpenWindow{{OpenedAt: metav1.NewTime(opened), ClosedAt: &closed}, {OpenedAt: metav1.NewTime(opened.Add(time.Hour))}}
	if got, _ := PolicyStatus("p", states, gate); !reflect.DeepEqual(got.FailOpenWindows, want) {
		t.Errorf("allow policy windows %+v, want %+v", got.FailOpenWindows, want)
	}
	for _, policy := range []string{"d", "nobody"} {
		if got, _ := PolicyStatus(policy, states, gate); got.FailOpenWindows != nil {
			t.Errorf("policy %s windows %+v, want none", policy, got.FailOpenWindows)
		}
	}
	// The open window is not listed while no allow binding has failed open in it.
	gate.Windows[1].Affected = false
	if got, _ := PolicyStatus("p", states, gate); !reflect.DeepEqual(got.FailOpenWindows, want[:1]) {
		t.Errorf("windows %+v, want only the affected one", got.FailOpenWindows)
	}
}

func TestPolicyStatusTruncatesNeedRestart(t *testing.T) {
	var states []PodState
	for i := 0; i < api.MaxStatusPodNames+5; i++ {
		states = append(states, statePod(fmt.Sprintf("pod-%03d", i), false, PostureAllow, true, "p"))
	}
	got, truncated := PolicyStatus("p", states, GateStatus{})
	if len(got.NeedRestart) != api.MaxStatusPodNames || !truncated || got.NeedRestart[0] != "ns/pod-000" || got.Gate != api.HTTPGateNotBound {
		t.Errorf("%d names, truncated %v, first %q, gate %q", len(got.NeedRestart), truncated, got.NeedRestart[0], got.Gate)
	}
}

func TestPolicyBypass(t *testing.T) {
	other := statePod("b-other-ns", true, PostureAllow, false, "p")
	other.Pod.Namespace = "aa"
	states := []PodState{
		statePod("zz-agent", true, PostureAllow, false, "p"),
		statePod("agent", true, PostureDeny, false, "p", "q"),
		other,
		statePod("no-annotation", true, PostureAllow, false, "p"),
		statePod("invalid-only", true, PostureAllow, false, "p"),
		statePod("unbound", false, PostureAllow, true, "p"),
		statePod("other-policy", true, PostureAllow, false, "q"),
		statePod("no-counts", true, PostureAllow, false, "p"),
	}
	long := strings.Repeat("é", api.MaxBypassNamesOffLength+10)
	counts := map[string]BypassCounts{
		"uid-zz-agent":      {Entries: 1, Destinations: 1},
		"uid-agent":         {Entries: 3, Invalid: 1, Names: 2, NamesResolved: 1, Destinations: 5, Dropped: 2, Forged: math.MaxUint64, NamesOff: long},
		"uid-b-other-ns":    {Entries: 1},
		"uid-no-annotation": {},
		"uid-invalid-only":  {Invalid: 2},
		"uid-unbound":       {Entries: 1},
		"uid-other-policy":  {Entries: 1},
		"uid-gone":          {Entries: 1},
	}
	got, dropped := PolicyBypass("p", states, counts)
	want := []api.HTTPPodBypass{
		{Namespace: "aa", Pod: "b-other-ns", Entries: 1},
		{Namespace: "ns", Pod: "agent", Entries: 3, Invalid: 1, Names: 2, NamesResolved: 1, Destinations: 5, DestinationsDropped: 2,
			ForgedAnswers: math.MaxInt64, NamesOff: strings.Repeat("é", api.MaxBypassNamesOffLength)},
		{Namespace: "ns", Pod: "invalid-only", Invalid: 2},
		{Namespace: "ns", Pod: "zz-agent", Entries: 1, Destinations: 1},
	}
	if !reflect.DeepEqual(got, want) || dropped != 0 {
		t.Errorf("got %+v (dropped %d)\nwant %+v", got, dropped, want)
	}
	if got, dropped := PolicyBypass("nobody", states, counts); got != nil || dropped != 0 {
		t.Errorf("a policy with no pod: %+v, %d", got, dropped)
	}
	if got, _ := PolicyBypass("p", states, nil); got != nil {
		t.Errorf("no counts: %+v", got)
	}
}

func TestPolicyBypassCap(t *testing.T) {
	var states []PodState
	counts := map[string]BypassCounts{}
	for i := api.MaxStatusBypassPods + 4; i >= 0; i-- {
		st := statePod(fmt.Sprintf("pod-%03d", i), true, PostureAllow, false, "p")
		states = append(states, st)
		counts[st.Pod.UID] = BypassCounts{Entries: 1}
	}
	got, dropped := PolicyBypass("p", states, counts)
	if len(got) != api.MaxStatusBypassPods || dropped != 5 || got[0].Pod != "pod-000" || got[len(got)-1].Pod != fmt.Sprintf("pod-%03d", api.MaxStatusBypassPods-1) {
		t.Errorf("%d pods, dropped %d, first %q, last %q", len(got), dropped, got[0].Pod, got[len(got)-1].Pod)
	}
}
