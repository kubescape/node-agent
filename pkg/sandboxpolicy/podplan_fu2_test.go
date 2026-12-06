package sandboxpolicy

import (
	"context"
	"fmt"
	"maps"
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
// (TestFU2SectionAbsentListingKeepsTheProof, "proven, empty plan"). So
// does a pod no call listed (rev-b MEDIUM-2).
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
	// A pod no call listed may hold a Synchronize proof or a re-proof:
	// it gets the keep entry too (rev-b MEDIUM-2).
	if got, listed := plans["never-listed"]; !listed || len(got.Policies) != 0 || len(got.Absent) != 0 {
		t.Fatalf("an uncertain pod no call listed: listed %v %+v; want a keep entry", listed, got)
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

// TestFU2OmissionTable (PR #1231 CodeRabbit 4814491565, 4814491567): with
// the gate on, a pod an earlier call listed (file policy on both
// containers, privilege positively absent) that then has no pod plan is
// left out only in the cases whose mark goes (batches 8 and 18):
// Unselected, exec only, or not Strict with a shape. Every other way out of
// the listing gives a keep entry (no policy, no Absent). Main's path
// (PodPlans) leaves every one of them out.
func TestFU2OmissionTable(t *testing.T) {
	ctx := context.Background()
	a := Binding{PodUID: "pod", Namespace: "ns", PodName: "pod", ContainerName: "a", Kind: "regular", PodLabels: map[string]string{"app": "test"}}
	b := a
	b.ContainerName = "b"
	sourced := func(name string, mode api.PolicyMode) *api.SandboxPolicy {
		p := privPolicy(name, "ns")
		p.Spec.Mode = mode
		p.Spec.Sources = []api.PolicySource{{ContainerProfile: api.ContainerProfileReference{Name: "profile"}, Include: []string{"execs"}}}
		return p
	}
	exec := func(name string, mode api.PolicyMode) *api.SandboxPolicy {
		p := policy(name, "ns")
		p.Spec.Mode = mode
		return p
	}
	priv := func(name string, mode api.PolicyMode, containers ...string) *api.SandboxPolicy {
		p := privPolicy(name, "ns")
		p.Spec.Exec = nil
		p.Spec.Mode = mode
		p.Spec.Containers = containers
		return p
	}
	broken := privPolicy("z-broken", "ns")
	broken.Spec.Containers = nil // an error, no last good version
	for _, tc := range []struct {
		name string
		add  []*api.SandboxPolicy
		cl   *api.ClusterSandboxPolicy
		keep bool
	}{
		{name: "unselected"},
		{name: "exec only, audit", add: []*api.SandboxPolicy{exec("x", api.ModeAudit)}},
		{name: "exec only, strict", add: []*api.SandboxPolicy{exec("x", api.ModeEnforce)}},
		{name: "audit sources", add: []*api.SandboxPolicy{sourced("a-sourced", api.ModeAudit)}},
		{name: "strict sources", add: []*api.SandboxPolicy{sourced("a-sourced", api.ModeEnforce)}, keep: true},
		{name: "audit differing sets", add: []*api.SandboxPolicy{priv("p", api.ModeAudit, "a"), priv("q", api.ModeAudit, "b")}},
		{name: "strict differing sets", add: []*api.SandboxPolicy{priv("p", api.ModeEnforce, "a"), priv("q", api.ModeEnforce, "b")}, keep: true},
		{name: "strict on a, none on b (4814491565)", add: []*api.SandboxPolicy{priv("p", api.ModeEnforce, "a")}, keep: true},
		{name: "audit on a, none on b", add: []*api.SandboxPolicy{priv("p", api.ModeAudit, "a")}},
		{name: "audit sources, then a broken policy (4814491567)", add: []*api.SandboxPolicy{sourced("a-sourced", api.ModeAudit), broken}, keep: true},
		{name: "errored cluster policy", cl: func() *api.ClusterSandboxPolicy {
			c := clusterPolicy("cluster")
			c.Spec.Privilege = privilegeSection(api.ActionDeny)
			c.Spec.Containers = nil
			return c
		}(), keep: true},
	} {
		for _, gated := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s/gate %v", tc.name, gated), func(t *testing.T) {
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
				for _, p := range tc.add {
					c.AddHandler(ctx, p)
				}
				if tc.cl != nil {
					c.AddHandler(ctx, tc.cl)
				}
				got, listed := list()["pod"]
				want := tc.keep && gated
				if listed != want || listed && (len(got.Policies) != 0 || len(got.Absent) != 0) {
					t.Fatalf("listed %v %+v; want a keep entry %v", listed, got, want)
				}
			})
		}
	}
}

// TestFU2NeverListedStrictDifferingKeepEntry (PR #1231 rev-b MEDIUM-2): a
// pod no call listed (Unselected at Synchronize, so it may hold a
// Synchronize proof or a re-proof) that Strict policies with differing
// sets now select gets a keep entry with the gate on, on the very first
// call, so a node owner forgets the proof (the owner side is
// TestFU2SectionAbsentListingKeepsTheProof's "proven, empty plan": a pod
// with no record, whose adopted Strict mark stays, with no bind). Main's
// path leaves it out.
func TestFU2NeverListedStrictDifferingKeepEntry(t *testing.T) {
	a := Binding{PodUID: "pod", Namespace: "ns", PodName: "pod", ContainerName: "a", Kind: "regular", PodLabels: map[string]string{"app": "test"}}
	b := a
	b.ContainerName = "b"
	p := privPolicy("p", "ns")
	p.Spec.Exec, p.Spec.Containers = nil, []string{"a"}
	q := privPolicy("q", "ns")
	q.Spec.Exec, q.Spec.Containers = nil, []string{"b"}
	plans, _, ok := syncedController(t, p, q).PodPlansAt([]Binding{a, b})
	if got, listed := plans["pod"]; !ok || !listed || len(got.Policies) != 0 || len(got.Absent) != 0 {
		t.Fatalf("gate on, never listed: listed %v %+v; want a keep entry", listed, got)
	}
	if main, ok := syncedController(t, p, q).PodPlans([]Binding{a, b}); !ok || len(main) != 0 {
		t.Fatalf("main's path listed the pod: %+v", main)
	}
}

// TestFU2ServedEnforceIsStrict (PR #1231 rev-b LOW-8): a container whose
// served file document still enforces, though its policy's spec is Audit
// with no override (the snapshot keeps an older translation while binding
// discovery fails), is Strict for the gate's omission rule, as for
// gateStrictSections.
func TestFU2ServedEnforceIsStrict(t *testing.T) {
	b := Binding{PodUID: "pod", Namespace: "ns", PodName: "pod", ContainerName: "a", Kind: "regular", PodLabels: map[string]string{"app": "test"}}
	file := policy("file", "ns")
	file.Spec.PolicySpec = fileSpec(api.ActionAllow, api.FileRule{Rule: api.Rule{Name: "no-etc", Action: api.ActionDeny}, Target: api.FileTarget{PathTarget: api.PathTarget{Path: []string{"/etc/**"}}, Access: []string{"write"}}})
	file.Spec.Mode = api.ModeAudit
	c := syncedController(t, file)
	in := c.classify.Load().pod
	plans := maps.Clone(in.filePlans)
	served := *plans[file.UID]
	served.Doc.Policy.Mode = string(api.RuleEnforce)
	plans[file.UID] = &served
	_, _, scan := podContainerPlan(in.policies, in.classes, in.classErrors, in.networkPlans, in.filePlans, nil, b, map[PolicyIdentity]bool{})
	if scan.strict {
		t.Fatalf("setup: an Audit document is Strict: %+v", scan)
	}
	_, _, scan = podContainerPlan(in.policies, in.classes, in.classErrors, in.networkPlans, plans, nil, b, map[PolicyIdentity]bool{})
	if !scan.strict {
		t.Fatalf("a served enforcing document: %+v; want Strict", scan)
	}
}
