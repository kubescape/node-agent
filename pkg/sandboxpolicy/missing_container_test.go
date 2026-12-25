// Copyright 2026 The Kubescape authors
// SPDX-License-Identifier: Apache-2.0

package sandboxpolicy

import (
	"context"
	"fmt"
	"strings"
	"testing"

	api "github.com/kubescape/storage/pkg/apis/sandbox/v1alpha1"
)

// A container that the API reports Running and runtime discovery does not list
// (its pod is being deleted) concerns only the policies that select it: they
// report BindingPending for as long as it lasts, its existing binding is kept,
// and the other containers of the node bind in the same pass under policies
// that stay Ready.
func TestMissingContainerConcernsOnlyItsOwnPolicies(t *testing.T) {
	own, ownNetwork := execPolicy("own", api.ModeEnforce), networkOnlyPolicy("own-network")
	own.Spec.Selector.PodSelector.MatchLabels = map[string]string{"app": "test"}
	ownNetwork.Spec.Selector.PodSelector.MatchLabels = map[string]string{"app": "test"}
	other := execPolicy("other", api.ModeEnforce)
	other.Spec.Selector.PodSelector.MatchLabels = map[string]string{"app": "other"}
	off := execPolicy("off", api.ModeOff)
	c, _, execBackend, _, network, writer, _ := sectionFenceSetup(t, own, ownNetwork, other, off)
	gone := binding()
	gone.Runtime, gone.CgroupPath, gone.PID, gone.MountNamespace = "containerd", "/kubepods/podx/container", 7, 70
	second := binding()
	second.ContainerID, second.CgroupID, second.PodUID, second.PodName = "second", 13, "pod-2", "pod-2"
	second.PodLabels = map[string]string{"app": "other"}
	if err := c.Refresh(t.Context(), readBindings(gone)); err != nil {
		t.Fatal(err)
	}
	// The API identity only: no cgroup, PID or mount namespace.
	missing := gone
	missing.CgroupID, missing.CgroupPath, missing.PID, missing.MountNamespace = 0, "", 0, 0
	restarted := missing
	restarted.ContainerID = "never-bound"
	ready := func(step, name, reason string) {
		t.Helper()
		got := writer.reports[name].Status.Conditions[0]
		if got.Reason != reason || (got.Status == "True") != (reason == "Reconciled") {
			t.Fatalf("%s: %s status %+v, want %s", step, name, got, reason)
		}
	}
	for pass := range 3 {
		step := fmt.Sprintf("pass %d", pass)
		err := c.Refresh(t.Context(), func(context.Context, func(Binding) bool) ([]Binding, error) {
			return []Binding{second}, fmt.Errorf("partial: %w", &BindingPendingError{Missing: []Binding{missing, restarted}})
		})
		if err == nil || !strings.HasPrefix(err.Error(), "partial: ") || !strings.Contains(err.Error(), "missing from runtime discovery") {
			t.Fatalf("%s: missing container not reported: %v", step, err)
		}
		ready(step, "own", "BindingPending")
		ready(step, "own-network", "BindingPending")
		if got := writer.reports["own"].Status.Conditions[0].Message; !strings.HasPrefix(got, "2 container(s) selected by this policy are reported running by Kubernetes but missing from runtime discovery") {
			t.Fatalf("%s: message %q", step, got)
		}
		ready(step, "other", "Reconciled")
		if got := writer.reports["off"].Status.Error; got != "" {
			t.Fatalf("%s: off policy reports %q", step, got)
		}
		_, kept := c.active[bindingKey(gone)]
		_, bound := c.active[bindingKey(second)]
		if !kept || !bound || len(c.active) != 2 || execBackend.withdrawals != 0 || network.withdrawals != 0 {
			t.Fatalf("%s: active %v, %d exec and %d network withdrawals", step, c.active, execBackend.withdrawals, network.withdrawals)
		}
	}
	// A node-wide pending container still concerns every policy, and only the
	// selecting ones name the missing one.
	_ = c.Refresh(t.Context(), func(context.Context, func(Binding) bool) ([]Binding, error) {
		return []Binding{second}, &BindingPendingError{Containers: 1, Missing: []Binding{missing}}
	})
	ready("with pending", "own", "BindingPending")
	ready("with pending", "other", "BindingPending")
	if strings.Contains(writer.reports["other"].Status.Error, "missing from") || !strings.Contains(writer.reports["own"].Status.Error, "missing from") {
		t.Fatalf("missing container on the wrong policy: own %q other %q", writer.reports["own"].Status.Error, writer.reports["other"].Status.Error)
	}
	// Its pod is relabelled meanwhile: the kept binding follows the current
	// labels, to the policy that now selects it.
	relabelled := missing
	relabelled.PodLabels = map[string]string{"app": "other"}
	_ = c.Refresh(t.Context(), func(context.Context, func(Binding) bool) ([]Binding, error) {
		return []Binding{second}, &BindingPendingError{Missing: []Binding{relabelled}}
	})
	if plan := execBackend.plans[bindingKey(gone)]; len(plan.Policies) != 1 || plan.Policies[0].Identity.Name != "other" {
		t.Fatalf("relabelled missing container runs %+v, want the policy other", plan.Policies)
	}
	ready("relabelled", "own", "Reconciled")
	ready("relabelled", "other", "BindingPending")
	// Another pod's entry with the same container ID keeps nothing.
	foreign := missing
	foreign.PodUID = "another"
	_ = c.Refresh(t.Context(), func(context.Context, func(Binding) bool) ([]Binding, error) {
		return []Binding{second}, &BindingPendingError{Missing: []Binding{foreign}}
	})
	if _, kept := c.active[bindingKey(gone)]; kept || execBackend.withdrawals != 1 {
		t.Fatalf("binding kept for another pod's container: %v", c.active)
	}
	if err := c.Refresh(t.Context(), readBindings(second)); err != nil {
		t.Fatal(err)
	}
	ready("gone", "own", "Reconciled")
	ready("gone", "other", "Reconciled")
}

// A re-created mirror object gives the same static pod container a new API pod
// UID and keeps the kubelet's: its binding is still kept.
func TestMissingContainerMatchesRuntimePodUID(t *testing.T) {
	keeps := func(e *BindingPendingError, b Binding) bool { _, keep := e.Keep(b); return keep }
	old := binding()
	old.KubeletPodUID = "kubelet"
	missing := old
	missing.PodUID = "recreated"
	if e := (&BindingPendingError{Missing: []Binding{missing}}); !keeps(e, old) {
		t.Fatal("re-created mirror pod lost its binding")
	}
	missing.KubeletPodUID = "other"
	if e := (&BindingPendingError{Missing: []Binding{missing}}); keeps(e, old) {
		t.Fatal("another static pod kept the binding")
	}
}
