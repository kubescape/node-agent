package sandboxpolicy

import (
	"context"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"

	api "github.com/kubescape/storage/pkg/apis/sandbox/v1alpha1"
	"k8s.io/apimachinery/pkg/types"
)

// TestFU2PodPlanMarksAbsence (PR #1231 rev-b HIGH-3): podPlan marks a
// section absent only when no container plan of the pod has a policy of
// it. A section whose sets differ per container is dropped, not absent; a
// kept section is not absent.
func TestFU2PodPlanMarksAbsence(t *testing.T) {
	priv := func(uid string) CompiledPolicy {
		return CompiledPolicy{Identity: PolicyIdentity{UID: types.UID("u-" + uid), Name: uid}, Mode: api.ModeEnforce, Privilege: &api.PrivilegeSection{}}
	}
	same := podPlan([]Plan{{Policies: []CompiledPolicy{priv("a")}}, {Policies: []CompiledPolicy{priv("a")}}})
	if same.Absent[SectionPrivilege] || !same.Absent[SectionNetwork] || !same.Absent[SectionFile] {
		t.Fatalf("a kept privilege section: absent %v; want network and file only", same.Absent)
	}
	differ := podPlan([]Plan{{Policies: []CompiledPolicy{priv("a")}}, {Policies: []CompiledPolicy{priv("b")}}})
	if differ.Absent[SectionPrivilege] || len(differ.Policies) != 0 {
		t.Fatalf("differing privilege sets: absent %v, policies %d; want dropped, not absent", differ.Absent, len(differ.Policies))
	}
	oneOnly := podPlan([]Plan{{Policies: []CompiledPolicy{priv("a")}}, {}})
	if oneOnly.Absent[SectionPrivilege] {
		t.Fatalf("a privilege policy in one container only: absent %v; want not absent", oneOnly.Absent)
	}
	c := same.deepCopy()
	if !c.Absent[SectionNetwork] || c.Absent[SectionPrivilege] {
		t.Fatalf("the caller's copy lost the absent sections: %v", c.Absent)
	}
	c.Absent[SectionPrivilege] = true // the copy shares nothing with podLastGood
	if same.Absent[SectionPrivilege] {
		t.Fatal("the caller's copy shares its absent sections with the original")
	}
	if keep := (Plan{}); keep.Absent[SectionPrivilege] {
		t.Fatal("an empty plan reads as absent")
	}
}

// TestFU2PodPlansAtUncertainHasNoAbsent (PR #1231 rev-b HIGH-4): a pod
// whose container plan left out an in-scope policy, or held it at its last
// good version, because it has an error (a namespaced or a cluster policy),
// a class error or a compile error, is listed with no section absent, even
// when another policy compiled: ClassifyPod calls such a pod Unknown, so
// its listing must not keep a Synchronize proof. With only the compiled
// policy, the sections it does not cover are absent.
func TestFU2PodPlansAtUncertainHasNoAbsent(t *testing.T) {
	b := Binding{PodUID: "pod", Namespace: "ns", PodName: "pod", ContainerName: "app", Kind: "regular", PodLabels: map[string]string{"app": "test"}}
	file := policy("file", "ns")
	file.Spec.PolicySpec = fileSpec(api.ActionAllow, api.FileRule{Rule: api.Rule{Name: "no-etc", Action: api.ActionDeny}, Target: api.FileTarget{PathTarget: api.PathTarget{Path: []string{"/etc/**"}}, Access: []string{"write"}}})
	file.Spec.Mode = api.ModeAudit
	plans, _, ok := syncedController(t, file).PodPlansAt([]Binding{b})
	if got := plans["pod"]; !ok || len(got.Policies) != 1 || !got.Absent[SectionPrivilege] || !got.Absent[SectionNetwork] || got.Absent[SectionFile] {
		t.Fatalf("setup: a file-only pod: %v %+v", ok, got)
	}
	errored := privPolicy("priv", "ns")
	errored.Spec.Containers = nil // an error: no last good version
	cluster := clusterPolicy("cluster")
	cluster.Spec.Privilege = privilegeSection(api.ActionDeny)
	cluster.Spec.Containers = nil
	classes := &api.SandboxPolicyClasses{TypeMeta: metav1.TypeMeta{APIVersion: api.SchemeGroupVersion.String(), Kind: "SandboxPolicyClasses"}, ObjectMeta: metav1.ObjectMeta{Name: "classes", UID: "classes"}, Spec: api.PolicyClasses{PathClasses: map[string][]string{"broken": {"/bin/one"}}}}
	duplicate := classes.DeepCopy()
	duplicate.Name, duplicate.UID = "duplicate", "duplicate"
	classErr := privPolicy("class-error", "ns")
	classErr.Spec.Exec.Rules[0].Target.PathClass = []string{"broken"}
	compileErr := privPolicy("compile-error", "ns")
	compileErr.Spec.Exec.Rules[0].Target.PathClass = []string{"missing"}
	for name, objects := range map[string][]runtime.Object{
		"errored namespaced policy": {file, errored},
		"errored cluster policy":    {file, cluster},
		"class error":               {file, classErr, classes, duplicate},
		"compile error":             {file, compileErr},
	} {
		t.Run(name, func(t *testing.T) {
			plans, _, ok := syncedController(t, objects...).PodPlansAt([]Binding{b})
			got := plans["pod"]
			if !ok || len(got.Policies) == 0 {
				t.Fatalf("setup: the file policy is not listed: %v %+v", ok, got)
			}
			if len(got.Absent) != 0 {
				t.Fatalf("a pod with a left-out in-scope policy shows sections absent: %v", got.Absent)
			}
		})
	}
}

// TestFU2UncertainListedPodStaysListed (PR #1231 CodeRabbit 4813948238): a
// pod an earlier call listed (file only, privilege positively absent) whose
// file policy is then disabled while a cluster policy in scope errors with
// no last good version has no plan left, but it is uncertain: it is listed
// as a keep entry (Plan{}: no policy, no section absent), so a node owner
// forgets the proof that the earlier listing kept
// (TestFU2SectionAbsentListingKeepsTheProof, "proven, empty plan"). A pod
// no call listed stays unlisted.
func TestFU2UncertainListedPodStaysListed(t *testing.T) {
	ctx := context.Background()
	b := Binding{PodUID: "pod", Namespace: "ns", PodName: "pod", ContainerName: "app", Kind: "regular", PodLabels: map[string]string{"app": "test"}}
	file := policy("file", "ns")
	file.Spec.PolicySpec = fileSpec(api.ActionAllow, api.FileRule{Rule: api.Rule{Name: "no-etc", Action: api.ActionDeny}, Target: api.FileTarget{PathTarget: api.PathTarget{Path: []string{"/etc/**"}}, Access: []string{"write"}}})
	file.Spec.Mode = api.ModeAudit
	c := syncedController(t, file)
	plans, _, ok := c.PodPlansAt([]Binding{b})
	if got := plans["pod"]; !ok || !got.Absent[SectionPrivilege] {
		t.Fatalf("setup: privilege positively absent: %v %+v", ok, got)
	}
	cluster := clusterPolicy("cluster")
	cluster.Spec.Privilege = privilegeSection(api.ActionDeny)
	cluster.Spec.Containers = nil // an error, never valid: no last good version
	c.AddHandler(ctx, cluster)
	off := file.DeepCopy()
	off.Generation = 2
	off.Spec.Mode = api.ModeOff
	c.ModifyHandler(ctx, off)
	other := b
	other.PodUID, other.PodName = "never-listed", "never-listed"
	plans, _, ok = c.PodPlansAt([]Binding{b, other})
	got, listed := plans["pod"]
	if !ok || !listed || len(got.Policies) != 0 || len(got.Absent) != 0 {
		t.Fatalf("an uncertain pod an earlier call listed: listed %v %+v; want a keep entry", listed, got)
	}
	if _, listed := plans["never-listed"]; listed {
		t.Fatal("an uncertain pod no call listed was listed")
	}
	// Main's path (PodPlans) is unchanged: the pod is left out (D4/D5).
	if main, ok := c.PodPlans([]Binding{b}); !ok || len(main) != 0 {
		t.Fatalf("main's path listed an uncertain pod: %v %+v", ok, main)
	}
}

// TestFU2StrictSourcesKeepEntryOnlyWithTheGate (PR #1231, the lead's
// ruling on CodeRabbit 4813948238): a pod an earlier call listed (file
// only, privilege positively absent) that a Strict policy with
// ContainerProfile sources now selects has no pod plan. The start gate's
// refresh (PodPlansAt) lists it as a keep entry (no policy, no Absent), so
// a node owner forgets the proof; main's path (PodPlans) leaves it out as
// before. An Audit sources policy wants no mark (owner batch 18): no keep
// entry.
func TestFU2StrictSourcesKeepEntryOnlyWithTheGate(t *testing.T) {
	ctx := context.Background()
	b := Binding{PodUID: "pod", Namespace: "ns", PodName: "pod", ContainerName: "app", Kind: "regular", PodLabels: map[string]string{"app": "test"}}
	for _, tc := range []struct {
		mode api.PolicyMode
		keep bool
	}{{api.ModeEnforce, true}, {api.ModeAudit, false}} {
		for _, gated := range []bool{true, false} {
			file := policy("file", "ns")
			file.Spec.PolicySpec = fileSpec(api.ActionAllow, api.FileRule{Rule: api.Rule{Name: "no-etc", Action: api.ActionDeny}, Target: api.FileTarget{PathTarget: api.PathTarget{Path: []string{"/etc/**"}}, Access: []string{"write"}}})
			file.Spec.Mode = api.ModeAudit
			c := syncedController(t, file)
			list := func() map[types.UID]Plan {
				if gated {
					plans, _, ok := c.PodPlansAt([]Binding{b})
					if !ok {
						t.Fatal("PodPlansAt not ok")
					}
					return plans
				}
				plans, ok := c.PodPlans([]Binding{b})
				if !ok {
					t.Fatal("PodPlans not ok")
				}
				return plans
			}
			if got := list()["pod"]; !got.Absent[SectionPrivilege] {
				t.Fatalf("setup: privilege positively absent: %+v", got)
			}
			sourced := privPolicy("sourced", "ns")
			sourced.Spec.Mode = tc.mode
			sourced.Spec.Sources = []api.PolicySource{{ContainerProfile: api.ContainerProfileReference{Name: "profile"}, Include: []string{"execs"}}}
			c.AddHandler(ctx, sourced)
			got, listed := list()["pod"]
			want := tc.keep && gated
			if listed != want || listed && (len(got.Policies) != 0 || len(got.Absent) != 0) {
				t.Fatalf("mode %s, gate %v: listed %v %+v; want a keep entry %v", tc.mode, gated, listed, got, want)
			}
		}
	}
}

// TestFU2DifferingStrictKeepEntryOnlyWithTheGate (PR #1231 rev-b
// MEDIUM-2): a pod an earlier call listed (file only, privilege positively
// absent) whose two containers then get different Strict privilege
// policies has every section dropped and no pod plan. With the gate on
// (PodPlansAt) it is listed as a keep entry (no policy, no Absent), so a
// node owner forgets the proof; main's path (PodPlans) leaves it out. With
// Audit policies (no mark wanted, owner batch 18) there is no keep entry.
func TestFU2DifferingStrictKeepEntryOnlyWithTheGate(t *testing.T) {
	ctx := context.Background()
	a := Binding{PodUID: "pod", Namespace: "ns", PodName: "pod", ContainerName: "a", Kind: "regular", PodLabels: map[string]string{"app": "test"}}
	b := a
	b.ContainerName = "b"
	for _, tc := range []struct {
		mode api.PolicyMode
		keep bool
	}{{api.ModeEnforce, true}, {api.ModeAudit, false}} {
		for _, gated := range []bool{true, false} {
			file := policy("file", "ns")
			file.Spec.PolicySpec = fileSpec(api.ActionAllow, api.FileRule{Rule: api.Rule{Name: "no-etc", Action: api.ActionDeny}, Target: api.FileTarget{PathTarget: api.PathTarget{Path: []string{"/etc/**"}}, Access: []string{"write"}}})
			file.Spec.Mode = api.ModeAudit
			c := syncedController(t, file)
			list := func() map[types.UID]Plan {
				if gated {
					plans, _, ok := c.PodPlansAt([]Binding{a, b})
					if !ok {
						t.Fatal("PodPlansAt not ok")
					}
					return plans
				}
				plans, ok := c.PodPlans([]Binding{a, b})
				if !ok {
					t.Fatal("PodPlans not ok")
				}
				return plans
			}
			if got := list()["pod"]; !got.Absent[SectionPrivilege] {
				t.Fatalf("setup: privilege positively absent: %+v", got)
			}
			off := file.DeepCopy()
			off.Generation = 2
			off.Spec.Mode = api.ModeOff
			c.ModifyHandler(ctx, off)
			for name, container := range map[string]string{"p": "a", "q": "b"} {
				p := privPolicy(name, "ns")
				p.Spec.Exec = nil
				p.Spec.Mode = tc.mode
				p.Spec.Containers = []string{container}
				c.AddHandler(ctx, p)
			}
			got, listed := list()["pod"]
			want := tc.keep && gated
			if listed != want || listed && (len(got.Policies) != 0 || len(got.Absent) != 0) {
				t.Fatalf("mode %s, gate %v: listed %v %+v; want a keep entry %v", tc.mode, gated, listed, got, want)
			}
		}
	}
}
