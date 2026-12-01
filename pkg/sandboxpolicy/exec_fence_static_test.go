// Copyright 2026 The Kubescape authors
// SPDX-License-Identifier: Apache-2.0

package sandboxpolicy

import (
	"context"
	"slices"
	"testing"

	api "github.com/kubescape/storage/pkg/apis/sandbox/v1alpha1"
)

// pendingLive is a snapshot whose correlated set is empty and whose pending
// containers have the runtime identities of live.
func pendingLive(live ...Binding) func(context.Context, func(Binding) bool) ([]Binding, error) {
	return func(context.Context, func(Binding) bool) ([]Binding, error) {
		return []Binding{}, &BindingPendingError{Containers: len(live), Live: live}
	}
}

// A static pod's container outlives its mirror object: old mirror, then no
// mirror (the container is live but pending), then a re-created mirror under
// a new API UID. While the mirror is absent the binding is kept: no section
// is withdrawn, exec is neither handed over again nor turned Off, and the
// policy is not Ready. The re-created mirror then retires the old binding
// first and publishes the new one; the child is never turned Off.
func TestExecFenceStaticPodWithoutMirrorKeepsBinding(t *testing.T) {
	c, probe, execBackend, _, network, writer, _ := sectionFenceSetup(t, execPolicy("exec", api.ModeEnforce), networkOnlyPolicy("network"))
	old := binding()
	old.PodUID, old.KubeletPodUID = "11111111-1111-4111-8111-111111111111", "0123456789abcdef0123456789abcdef"
	recreated := old
	recreated.PodUID = "22222222-2222-4222-8222-222222222222"
	key := bindingKey(old)
	if err := c.Refresh(t.Context(), readBindings(old)); err != nil {
		t.Fatal(err)
	}
	execPlan, networkPlan := execBackend.plans[key], network.plans[key]
	if execPlan.Revision == "" || networkPlan.Revision == "" || !slices.Equal(probe.moved, []string{old.ContainerID}) {
		t.Fatalf("setup: exec %+v network %+v moved %v", execPlan, networkPlan, probe.moved)
	}
	// The pending identity carries no API pod metadata of its own.
	live := Binding{Runtime: old.Runtime, ContainerID: old.ContainerID, CgroupID: old.CgroupID, CgroupPath: old.CgroupPath, PID: old.PID, MountNamespace: old.MountNamespace, PodUID: old.KubeletPodUID}
	for pass := 0; pass < 3; pass++ {
		if err := c.Refresh(t.Context(), pendingLive(live)); err == nil {
			t.Fatal("pending container not reported")
		}
		if execBackend.withdrawals != 0 || network.withdrawals != 0 {
			t.Fatalf("pass %d: section withdrawn while the container runs: exec %d network %d", pass, execBackend.withdrawals, network.withdrawals)
		}
		if execBackend.plans[key].Revision != execPlan.Revision || network.plans[key].Revision != networkPlan.Revision {
			t.Fatalf("pass %d: plans changed: exec %+v network %+v", pass, execBackend.plans, network.plans)
		}
		if _, owned := c.active[key]; !owned {
			t.Fatalf("pass %d: binding of a live container dropped", pass)
		}
		// The kept binding's same-plan publication re-verifies its own
		// handover (as on any pass); nothing else is handed over.
		if len(probe.removed) != 0 || len(probe.withdrawalAsked) != 0 || slices.ContainsFunc(probe.moved, func(id string) bool { return id != old.ContainerID }) {
			t.Fatalf("pass %d: child turned Off or handed over: removed %v sealed %v moved %v", pass, probe.removed, probe.withdrawalAsked, probe.moved)
		}
		if got := writer.reports["exec"].Status.Conditions[0]; got.Status == "True" {
			t.Fatalf("pass %d: policy Ready with a pending container: %+v", pass, got)
		}
	}
	if err := c.Refresh(t.Context(), readBindings(recreated)); err != nil {
		t.Fatal(err)
	}
	if _, owned := c.active[key]; owned {
		t.Fatal("old binding still owned after the mirror was re-created")
	}
	if _, published := execBackend.plans[bindingKey(recreated)]; !published || len(probe.removed) != 0 {
		t.Fatalf("re-created mirror not published: plans %v removed %v", execBackend.plans, probe.removed)
	}
}

// Only the exact runtime identity keeps a binding: a pending container that
// differs in any of runtime, container ID, cgroup ID or path, PID or mount
// namespace (another container, whatever pod it claims) never holds it, and
// the binding of the container that is gone is withdrawn.
func TestExecFencePendingOtherIdentityDoesNotKeepBinding(t *testing.T) {
	for _, mutate := range []func(*Binding){
		func(b *Binding) { b.Runtime = "cri-o" },
		func(b *Binding) { b.ContainerID = "forged" },
		func(b *Binding) { b.CgroupID++ },
		func(b *Binding) { b.CgroupPath = "/other" },
		func(b *Binding) { b.PID++ },
		func(b *Binding) { b.MountNamespace++ },
	} {
		c, probe, execBackend, _, network, _, _ := sectionFenceSetup(t, execPolicy("exec", api.ModeEnforce), networkOnlyPolicy("network"))
		gone := binding()
		key := bindingKey(gone)
		if err := c.Refresh(t.Context(), readBindings(gone)); err != nil {
			t.Fatal(err)
		}
		other := gone
		mutate(&other)
		if err := c.Refresh(t.Context(), pendingLive(other)); err == nil {
			t.Fatal("pending container not reported")
		}
		if _, owned := c.active[key]; owned || execBackend.withdrawals != 1 || network.withdrawals != 1 {
			t.Fatalf("binding kept by another container's identity %+v: owned %v exec %d network %d (sealed %v)", other, owned, execBackend.withdrawals, network.withdrawals, probe.withdrawalAsked)
		}
	}
}
