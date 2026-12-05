package sandboxpolicy

import (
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
