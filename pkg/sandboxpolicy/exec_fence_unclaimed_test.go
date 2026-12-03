// Copyright 2026 The Kubescape authors
// SPDX-License-Identifier: Apache-2.0

package sandboxpolicy

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	api "github.com/kubescape/storage/pkg/apis/sandbox/v1alpha1"
)

// unclaimedLive is a snapshot whose correlated set is empty, with pending
// containers pending and unclaimed containers (no API pod, in their kubelet
// pod cgroup, selected by no policy on the labels at hand) unclaimed.
func unclaimedLive(pending []Binding, unclaimed ...Binding) func(context.Context, func(Binding) bool) ([]Binding, error) {
	return func(context.Context, func(Binding) bool) ([]Binding, error) {
		return []Binding{}, &BindingPendingError{Containers: len(pending), Live: pending, Unclaimed: unclaimed}
	}
}

// A container whose pod object is gone from the API (a static pod without
// its mirror, or a force-deleted pod) while it still runs in its kubelet pod
// cgroup, and whose stale IG labels no policy selects, keeps its existing
// binding: no section is withdrawn, the exec child is neither turned Off nor
// handed over again, and every policy reports BindingPending with the kept
// binding counted apart (Kept), next to the not yet bound pending containers;
// a kept container that is also pending counts once, as pending. The
// snapshot's error is not modified. The binding goes when the runtime reports
// the container gone; an unclaimed container that holds no binding then
// leaves every policy Ready.
func TestExecFenceUnclaimedContainerKeepsExistingBinding(t *testing.T) {
	c, probe, execBackend, _, network, writer, _ := sectionFenceSetup(t, execPolicy("exec", api.ModeEnforce), networkOnlyPolicy("network"))
	old := binding()
	old.Runtime, old.CgroupPath, old.PID, old.MountNamespace = "containerd", "/kubepods/podx/container", 7, 70
	key := bindingKey(old)
	if err := c.Refresh(t.Context(), readBindings(old)); err != nil {
		t.Fatal(err)
	}
	execPlan, networkPlan := execBackend.plans[key], network.plans[key]
	if execPlan.Revision == "" || networkPlan.Revision == "" {
		t.Fatalf("setup: exec %+v network %+v", execPlan, networkPlan)
	}
	live := Binding{Runtime: old.Runtime, ContainerID: old.ContainerID, CgroupID: old.CgroupID, CgroupPath: old.CgroupPath, PID: old.PID, MountNamespace: old.MountNamespace, PodUID: old.PodUID}
	other := Binding{Runtime: "containerd", ContainerID: "other", CgroupID: 99, CgroupPath: "/kubepods/pody/other", PID: 9, MountNamespace: 90}
	pendingA, pendingB := other, other
	pendingA.ContainerID, pendingA.CgroupID = "pending-a", 101
	pendingB.ContainerID, pendingB.CgroupID = "pending-b", 102
	const keptOne = "1 live container(s) on this node claimed by no pod keep their existing binding (not newly bound)"
	for pass, tc := range []struct {
		pending, unclaimed []Binding
		want               string
	}{
		{nil, []Binding{other, live}, keptOne + "; other selected containers are bound"},
		{[]Binding{pendingA, pendingB}, []Binding{other, live}, "2 live container(s) selected by policies on this node are not yet bound; " + keptOne + "; other selected containers are bound"},
		// Selected and pending itself: kept, and counted once, as pending.
		{[]Binding{live}, []Binding{other}, "1 live container(s) selected by policies on this node are not yet bound; other selected containers are bound"},
		{nil, []Binding{other, live}, keptOne + "; other selected containers are bound"},
	} {
		snapshot := &BindingPendingError{Containers: len(tc.pending), Live: tc.pending, Unclaimed: tc.unclaimed}
		err := c.Refresh(t.Context(), func(context.Context, func(Binding) bool) ([]Binding, error) { return []Binding{}, snapshot })
		var reported *BindingPendingError
		if !errors.As(err, &reported) {
			t.Fatalf("pass %d: kept unclaimed container not reported pending: %v", pass, err)
		}
		// The snapshot's error is not modified; the report counts the kept
		// binding once: as pending when the container is also pending, as
		// kept otherwise, never also as one of the other unclaimed ones.
		wantKept := 1
		if slices.ContainsFunc(tc.pending, func(b Binding) bool { return b.ContainerID == live.ContainerID }) {
			wantKept = 0
		}
		if snapshot.Kept != 0 || snapshot.Containers != len(tc.pending) || reported.Containers != len(tc.pending) || reported.Kept != wantKept {
			t.Fatalf("pass %d: snapshot %+v reported %+v, want %d pending and %d kept", pass, snapshot, reported, len(tc.pending), wantKept)
		}
		if wantKept == 1 && !strings.Contains(err.Error(), "; 1 binding(s) kept for live container(s) in their kubelet pod cgroup claimed by no pod; 1 other live container(s)") {
			t.Fatalf("pass %d: kept container counted twice or not at all: %v", pass, err)
		}
		if execBackend.withdrawals != 0 || network.withdrawals != 0 {
			t.Fatalf("pass %d: section withdrawn while the container runs: exec %d network %d", pass, execBackend.withdrawals, network.withdrawals)
		}
		if execBackend.plans[key].Revision != execPlan.Revision || network.plans[key].Revision != networkPlan.Revision {
			t.Fatalf("pass %d: plans changed: exec %+v network %+v", pass, execBackend.plans, network.plans)
		}
		if _, owned := c.active[key]; !owned || len(c.active) != 1 {
			t.Fatalf("pass %d: binding of a live container dropped, or one created: %v", pass, c.active)
		}
		if len(probe.removed) != 0 || len(probe.withdrawalAsked) != 0 || slices.ContainsFunc(probe.moved, func(id string) bool { return id != old.ContainerID }) {
			t.Fatalf("pass %d: child turned Off or handed over: removed %v sealed %v moved %v", pass, probe.removed, probe.withdrawalAsked, probe.moved)
		}
		for _, name := range []string{"exec", "network"} {
			got := writer.reports[name].Status.Conditions[0]
			if got.Status == "True" || got.Reason != "BindingPending" || got.Message != tc.want {
				t.Fatalf("pass %d: %s status %+v, want BindingPending %q", pass, name, got, tc.want)
			}
		}
	}
	// The runtime reports it gone: the binding goes.
	if err := c.Refresh(t.Context(), unclaimedLive(nil, other)); err != nil {
		t.Fatalf("an unclaimed container that holds no binding reported: %v", err)
	}
	if _, owned := c.active[key]; owned || execBackend.withdrawals != 1 || network.withdrawals != 1 {
		t.Fatalf("binding of an exited container kept: owned %v exec %d network %d", owned, execBackend.withdrawals, network.withdrawals)
	}
	for _, name := range []string{"exec", "network"} {
		if got := writer.reports[name].Status.Conditions[0]; got.Status != "True" {
			t.Fatalf("%s: an unclaimed container that no policy selects made the policy NotReady: %+v", name, got)
		}
	}
}

// An unclaimed container never creates a binding: on a node with no binding,
// it neither binds nor makes a policy NotReady.
func TestExecFenceUnclaimedContainerCreatesNoBinding(t *testing.T) {
	c, probe, execBackend, _, network, writer, _ := sectionFenceSetup(t, execPolicy("exec", api.ModeEnforce), networkOnlyPolicy("network"))
	b := binding()
	unclaimed := Binding{Runtime: "containerd", ContainerID: b.ContainerID, CgroupID: b.CgroupID, CgroupPath: "/kubepods/podx/container", PID: 7, MountNamespace: 70, PodUID: b.PodUID, Namespace: b.Namespace, PodName: b.PodName, ContainerName: b.ContainerName}
	if err := c.Refresh(t.Context(), unclaimedLive(nil, unclaimed)); err != nil {
		t.Fatal(err)
	}
	if len(c.active) != 0 || len(execBackend.plans) != 0 || len(network.plans) != 0 || len(probe.moved) != 0 {
		t.Fatalf("unclaimed container bound: active %v exec %v network %v moved %v", c.active, execBackend.plans, network.plans, probe.moved)
	}
	for _, name := range []string{"exec", "network"} {
		if got := writer.reports[name].Status.Conditions[0]; got.Status != "True" {
			t.Fatalf("%s: NotReady for an unclaimed container that holds no binding: %+v", name, got)
		}
	}
}

// Only an unclaimed container of exactly the bound runtime identity keeps a
// binding: one that differs in any single field (runtime, container ID,
// cgroup ID, cgroup path, PID, mount namespace) keeps nothing, even with the
// same pod UID and Kubernetes metadata. Its binding is withdrawn once from
// every section and, with nothing kept, every policy is Ready.
func TestExecFenceUnclaimedKeepsOnlyExactRuntimeIdentity(t *testing.T) {
	for _, tc := range []struct {
		field  string
		differ func(*Binding)
	}{
		{"runtime", func(b *Binding) { b.Runtime = "cri-o" }},
		{"container ID", func(b *Binding) { b.ContainerID = "other-id" }},
		{"cgroup ID", func(b *Binding) { b.CgroupID++ }},
		{"cgroup path", func(b *Binding) { b.CgroupPath += "-other" }},
		{"PID", func(b *Binding) { b.PID++ }},
		{"mount namespace", func(b *Binding) { b.MountNamespace++ }},
	} {
		t.Run(tc.field, func(t *testing.T) {
			c, _, execBackend, _, network, writer, _ := sectionFenceSetup(t, execPolicy("exec", api.ModeEnforce), networkOnlyPolicy("network"))
			old := binding()
			old.Runtime, old.CgroupPath, old.PID, old.MountNamespace = "containerd", "/kubepods/podx/container", 7, 70
			key := bindingKey(old)
			if err := c.Refresh(t.Context(), readBindings(old)); err != nil {
				t.Fatal(err)
			}
			if _, owned := c.active[key]; !owned {
				t.Fatalf("setup: %v", c.active)
			}
			unclaimed := old // same pod UID and Kubernetes metadata
			tc.differ(&unclaimed)
			if err := c.Refresh(t.Context(), unclaimedLive(nil, unclaimed)); err != nil {
				t.Fatalf("an unclaimed container of another identity kept the binding: %v", err)
			}
			if len(c.active) != 0 || execBackend.withdrawals != 1 || network.withdrawals != 1 {
				t.Fatalf("binding kept by an unclaimed container differing in %s: active %v exec %d network %d", tc.field, c.active, execBackend.withdrawals, network.withdrawals)
			}
			for _, name := range []string{"exec", "network"} {
				if got := writer.reports[name].Status.Conditions[0]; got.Status != "True" {
					t.Fatalf("%s: NotReady with nothing kept: %+v", name, got)
				}
			}
		})
	}
}

// keptPair binds two containers, then reports both unclaimed (pod objects
// gone, still live in their kubelet pod cgroups): both bindings are kept.
func keptPair(t *testing.T) (*Controller, *fakeBackend, *fakeBackend, *fakeWriter, Binding, Binding) {
	t.Helper()
	c, _, execBackend, _, network, writer, _ := sectionFenceSetup(t, execPolicy("exec", api.ModeEnforce), networkOnlyPolicy("network"))
	first := binding()
	first.Runtime, first.CgroupPath, first.PID, first.MountNamespace = "containerd", "/kubepods/podx/container", 7, 70
	second := first
	second.ContainerID, second.CgroupID, second.CgroupPath, second.PID, second.MountNamespace = "container-2", 13, "/kubepods/podx/container-2", 8, 80
	if err := c.Refresh(t.Context(), readBindings(first, second)); err != nil {
		t.Fatal(err)
	}
	if len(c.active) != 2 {
		t.Fatalf("setup: active %v", c.active)
	}
	return c, execBackend, network, writer, first, second
}

// Two kept bindings are counted as two, in the error and in the status.
func TestExecFenceUnclaimedCountsEveryKeptBinding(t *testing.T) {
	c, execBackend, network, writer, first, second := keptPair(t)
	snapshot := &BindingPendingError{Unclaimed: []Binding{first, second}}
	err := c.Refresh(t.Context(), func(context.Context, func(Binding) bool) ([]Binding, error) { return []Binding{}, snapshot })
	var reported *BindingPendingError
	if !errors.As(err, &reported) || reported.Kept != 2 || reported.Containers != 0 || snapshot.Kept != 0 {
		t.Fatalf("reported %+v snapshot %+v: %v", reported, snapshot, err)
	}
	if want := "binding pending: 0 selected live container(s) not yet correlated with a running node pod; 2 binding(s) kept for live container(s) in their kubelet pod cgroup claimed by no pod"; err.Error() != want {
		t.Fatalf("error %q, want %q", err, want)
	}
	if len(c.active) != 2 || execBackend.withdrawals != 0 || network.withdrawals != 0 {
		t.Fatalf("kept binding dropped: active %v exec %d network %d", c.active, execBackend.withdrawals, network.withdrawals)
	}
	const want = "2 live container(s) on this node claimed by no pod keep their existing binding (not newly bound); other selected containers are bound"
	for _, name := range []string{"exec", "network"} {
		if got := writer.reports[name].Status.Conditions[0]; got.Reason != "BindingPending" || got.Message != want {
			t.Fatalf("%s status %+v, want BindingPending %q", name, got, want)
		}
	}
}

// One of two kept bindings fails its refresh in the same pass, the other
// refreshes: the failure's reason stays ("failed on 1"), the pending and kept
// counts are appended, and the status does not claim the kept bindings were
// refreshed or re-attested.
func TestExecFenceUnclaimedKeptBindingFailureJoinsCounts(t *testing.T) {
	c, execBackend, network, writer, first, second := keptPair(t)
	pendingA := Binding{Runtime: "containerd", ContainerID: "pending-a", CgroupID: 101, CgroupPath: "/kubepods/pody/a", PID: 9, MountNamespace: 90}
	key := bindingKey(first)
	execBackend.failKeys = map[string]bool{key: true}
	network.failKeys = map[string]bool{key: true}
	err := c.Refresh(t.Context(), unclaimedLive([]Binding{pendingA}, first, second))
	var reported *BindingPendingError
	if !errors.As(err, &reported) || reported.Kept != 2 || reported.Containers != 1 {
		t.Fatalf("reported %+v: %v", reported, err)
	}
	const want = "Desired revision applied in part: applied on 2 binding(s), failed on 1; see error; 1 live container(s) selected by policies on this node are not yet bound; 2 live container(s) on this node claimed by no pod keep their existing binding (not newly bound)"
	for _, name := range []string{"exec", "network"} {
		if got := writer.reports[name].Status.Conditions[0]; got.Reason != "NotReady" || got.Message != want {
			t.Fatalf("%s status %+v, want NotReady %q", name, got, want)
		}
	}
}

// The snapshot's Kept is ignored: the controller reports what it kept (none
// here), under the snapshot's message prefix.
func TestExecFenceUnclaimedIgnoresSnapshotKept(t *testing.T) {
	c, _, _, _, first, second := keptPair(t)
	pendingA := Binding{Runtime: "containerd", ContainerID: "pending-a", CgroupID: 101, CgroupPath: "/kubepods/pody/a", PID: 9, MountNamespace: 90}
	for _, tc := range []struct {
		name      string
		unclaimed []Binding
		kept      int
		want      string
	}{
		{"none kept", nil, 0, "sandbox binding snapshot partial: binding pending: 1 selected live container(s) not yet correlated with a running node pod"},
		{"two kept", []Binding{first, second}, 2, "sandbox binding snapshot partial: binding pending: 1 selected live container(s) not yet correlated with a running node pod; 2 binding(s) kept for live container(s) in their kubelet pod cgroup claimed by no pod"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			snapshot := &BindingPendingError{Containers: 1, Live: []Binding{pendingA}, Unclaimed: tc.unclaimed, Kept: 5}
			err := c.Refresh(t.Context(), func(context.Context, func(Binding) bool) ([]Binding, error) {
				return []Binding{first, second}[:2-len(tc.unclaimed)], fmt.Errorf("sandbox binding snapshot partial: %w", snapshot)
			})
			var reported *BindingPendingError
			if !errors.As(err, &reported) || reported.Kept != tc.kept || snapshot.Kept != 5 {
				t.Fatalf("reported %+v snapshot %+v: %v", reported, snapshot, err)
			}
			if err.Error() != tc.want {
				t.Fatalf("error %q, want %q", err, tc.want)
			}
		})
	}
}
