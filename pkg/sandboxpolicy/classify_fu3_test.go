package sandboxpolicy

import (
	"context"
	"errors"
	"reflect"
	"strconv"
	"testing"

	filepolicy "github.com/kubescape/node-agent/pkg/ebpf/gadgets/enforce_file/policy"
	netpolicy "github.com/kubescape/node-agent/pkg/ebpf/gadgets/enforce_network/policy"
	api "github.com/kubescape/storage/pkg/apis/sandbox/v1alpha1"
	"k8s.io/apimachinery/pkg/types"
)

// The retained override stays while a rejected replacement keeps the old
// version in the plan, and goes once the replacement at the same identity
// compiles: the record follows what the plans hold, it is not a union that
// only grows (follow-up of CodeRabbit 4803846302, #1163 LOW-1).
func TestPodPlansAtOverrideRecordShrinksWhenFixed(t *testing.T) {
	ctx := context.Background()
	b := Binding{PodUID: "pod", Namespace: "ns", PodName: "pod", ContainerName: "app", Kind: "regular", PodLabels: map[string]string{"app": "test"}}
	p := privPolicy("p", "ns")
	p.Spec.Mode = api.ModeAudit
	p.Spec.Exec = nil
	p.Spec.Privilege.Rules[0].Mode = api.RuleEnforce
	c := syncedController(t, p)
	if plans, _, ok := c.PodPlansAt([]Binding{b}); !ok || !plans["pod"].GateStrict[SectionPrivilege] {
		t.Fatalf("before: %v %+v", ok, plans["pod"])
	}
	// Same generation, rejected: no override, and an exec rule on a missing
	// class. The retained enforce version stays Strict.
	rejected := p.DeepCopy()
	rejected.Spec.Privilege.Rules[0].Mode = ""
	rejected.Spec.Exec = execSpec().Exec
	rejected.Spec.Exec.Rules[0].Target.PathClass = []string{"nowhere"}
	c.ModifyHandler(ctx, rejected)
	if plans, _, ok := c.PodPlansAt([]Binding{b}); !ok || !plans["pod"].GateStrict[SectionPrivilege] {
		t.Fatalf("rejected: the retained override was dropped: %v %+v", ok, plans["pod"])
	}
	// Same generation, fixed: the plan holds the fixed version, which
	// enforces nothing, so neither the pod nor the record is Strict.
	fixed := p.DeepCopy()
	fixed.Spec.Privilege.Rules[0].Mode = ""
	c.ModifyHandler(ctx, fixed)
	for i := 0; i < 2; i++ {
		plans, _, ok := c.PodPlansAt([]Binding{b})
		got := plans["pod"]
		if !ok || len(got.Policies) != 1 || got.Policies[0].Privilege.Rules[0].Mode != "" {
			t.Fatalf("refresh %d: the fixed version is not in the plan: %v %+v", i, ok, got)
		}
		if got.GateStrict[SectionPrivilege] {
			t.Fatalf("refresh %d: an override of the rejected-then-fixed policy stuck: %+v", i, got.GateStrict)
		}
		if o := c.podOverrides[got.Policies[0].Identity]; o[SectionPrivilege] {
			t.Fatalf("refresh %d: the record kept the old override: %v", i, o)
		}
	}
	// Rejected again: the version now kept is the fixed one, recorded with
	// no override, so the pod stays non-Strict (nothing enforces).
	c.ModifyHandler(ctx, rejected)
	if plans, _, ok := c.PodPlansAt([]Binding{b}); !ok || plans["pod"].GateStrict[SectionPrivilege] || plans["pod"].Policies[0].Privilege.Rules[0].Mode != "" {
		t.Fatalf("rejected after the fix: %v %+v", ok, plans["pod"])
	}
}

// A pod over the policy cap keeps its last plan wholesale: those versions are
// still what the pod holds, so the record keeps their overrides although the
// spec at the same identity was fixed meanwhile. A later rejection that keeps
// the version again is still Strict.
func TestPodPlansAtOverCapKeepsRecordedOverride(t *testing.T) {
	ctx := context.Background()
	b := Binding{PodUID: "pod", Namespace: "ns", PodName: "pod", ContainerName: "app", Kind: "regular", PodLabels: map[string]string{"app": "test"}}
	p := privPolicy("p", "ns")
	p.Spec.Mode = api.ModeAudit
	p.Spec.Exec = nil
	p.Spec.Privilege.Rules[0].Mode = api.RuleEnforce
	c := syncedController(t, p)
	if plans, _, ok := c.PodPlansAt([]Binding{b}); !ok || !plans["pod"].GateStrict[SectionPrivilege] {
		t.Fatalf("before: %v %+v", ok, plans["pod"])
	}
	// Over the cap, with the spec at p's identity fixed (no override): the
	// pod keeps its plan, which holds the enforce version.
	var extra []*api.SandboxPolicy
	for i := range MaxPoliciesPerBinding {
		e := policy("extra-"+strconv.Itoa(i), "ns")
		extra = append(extra, e)
		c.AddHandler(ctx, e)
	}
	fixed := p.DeepCopy()
	fixed.Spec.Privilege.Rules[0].Mode = ""
	c.ModifyHandler(ctx, fixed)
	if plans, _, ok := c.PodPlansAt([]Binding{b}); !ok || len(plans["pod"].Policies) != 0 {
		t.Fatalf("over the cap: want keep, got %v %+v", ok, plans["pod"])
	}
	// Back under the cap, with a rejected spec at the same identity: the
	// kept version is still the enforce one.
	for _, e := range extra {
		c.DeleteHandler(ctx, e)
	}
	rejected := fixed.DeepCopy()
	rejected.Spec.Exec = execSpec().Exec
	rejected.Spec.Exec.Rules[0].Target.PathClass = []string{"nowhere"}
	c.ModifyHandler(ctx, rejected)
	plans, _, ok := c.PodPlansAt([]Binding{b})
	got := plans["pod"]
	if !ok || len(got.Policies) != 1 || got.Policies[0].Privilege.Rules[0].Mode != api.RuleEnforce || !got.GateStrict[SectionPrivilege] {
		t.Fatalf("the kept enforce version lost its class: %v %+v", ok, got)
	}
}

// fillAll sets every field reachable from v to a non-zero value: one element
// in each slice and map, every pointer allocated.
func fillAll(v reflect.Value, depth int) {
	if depth > 10 {
		return
	}
	switch v.Kind() {
	case reflect.Pointer:
		v.Set(reflect.New(v.Type().Elem()))
		fillAll(v.Elem(), depth+1)
	case reflect.Struct:
		for i := range v.NumField() {
			if v.Type().Field(i).IsExported() {
				fillAll(v.Field(i), depth+1)
			}
		}
	case reflect.Slice:
		v.Set(reflect.MakeSlice(v.Type(), 1, 1))
		fillAll(v.Index(0), depth+1)
	case reflect.Map:
		v.Set(reflect.MakeMap(v.Type()))
		k, e := reflect.New(v.Type().Key()).Elem(), reflect.New(v.Type().Elem()).Elem()
		fillAll(k, depth+1)
		fillAll(e, depth+1)
		v.SetMapIndex(k, e)
	case reflect.String:
		v.SetString("x")
	case reflect.Bool:
		v.SetBool(true)
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		v.SetInt(1)
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		v.SetUint(1)
	}
}

// memory collects the address of every pointer target, slice backing array
// and map reachable from v (strings are immutable and not collected).
func memory(v reflect.Value, out map[uintptr]string, path string) {
	switch v.Kind() {
	case reflect.Pointer:
		if !v.IsNil() {
			out[v.Pointer()] = path
			memory(v.Elem(), out, path)
		}
	case reflect.Interface:
		if !v.IsNil() {
			memory(v.Elem(), out, path)
		}
	case reflect.Struct:
		for i := range v.NumField() {
			memory(v.Field(i), out, path+"."+v.Type().Field(i).Name)
		}
	case reflect.Slice:
		if v.Cap() > 0 {
			out[v.Pointer()] = path
		}
		for i := range v.Len() {
			memory(v.Index(i), out, path+"[]")
		}
	case reflect.Map:
		if !v.IsNil() {
			out[v.Pointer()] = path
			for it := v.MapRange(); it.Next(); {
				memory(it.Value(), out, path+"{}")
			}
		}
	}
}

// shared returns the paths of b that share memory with a.
func shared(a, b any) []string {
	ma, mb := map[uintptr]string{}, map[uintptr]string{}
	memory(reflect.ValueOf(a), ma, "a")
	memory(reflect.ValueOf(b), mb, "b")
	var out []string
	for addr, path := range mb {
		if _, ok := ma[addr]; ok {
			out = append(out, path)
		}
	}
	return out
}

// The typed copies are complete: every field, filled by reflection, is
// equal in the copy and shares no memory with the original. A field added to
// the documents or the plan without a copy fails here.
func TestPlanDeepCopy(t *testing.T) {
	var n NetworkPlan
	var f FilePlan
	var p Plan
	for _, v := range []any{&n, &f, &p} {
		fillAll(reflect.ValueOf(v).Elem(), 0)
	}
	for name, tc := range map[string]struct{ orig, copy any }{
		"network": {&n, n.deepCopy()},
		"file":    {&f, f.deepCopy()},
		"plan":    {p, p.deepCopy()},
	} {
		if !reflect.DeepEqual(tc.orig, tc.copy) {
			t.Errorf("%s: the copy differs: %+v", name, tc.copy)
		}
		if s := shared(tc.orig, tc.copy); len(s) > 0 {
			t.Errorf("%s: the copy shares %v", name, s)
		}
	}
	if digest(&n) != digest(n.deepCopy()) || digest(&f) != digest(f.deepCopy()) {
		t.Error("the copies have another JSON form")
	}
	if (*NetworkPlan)(nil).deepCopy() != nil || (*FilePlan)(nil).deepCopy() != nil {
		t.Error("nil copies")
	}
	// A nil slice stays nil and an empty one empty: the JSON form, which
	// the digests use, tells them apart.
	empty := FilePlan{Doc: filepolicy.Document{Policy: filepolicy.Policy{File: filepolicy.Section{Rules: []filepolicy.Rule{}}}}}
	if c := empty.deepCopy(); c.Doc.Policy.File.Rules == nil || c.Doc.Policy.File.Defaults != nil || digest(c) != digest(&empty) {
		t.Errorf("nil and empty: %+v", c)
	}
}

// A classification shares no memory with the snapshot, so a caller that
// edits it cannot change a later classification (see also
// TestClassifySectionPlansDoNotAliasSnapshot, which edits documents).
func TestClassifyPodSharesNothingWithSnapshot(t *testing.T) {
	net := policy("net", "ns")
	net.Spec.PolicySpec = netSpec(api.ActionDeny)
	file := policy("file", "ns")
	file.Spec.PolicySpec = fileSpec(api.ActionAllow, api.FileRule{Rule: api.Rule{Name: "no-etc", Action: api.ActionDeny}, Target: api.FileTarget{PathTarget: api.PathTarget{Path: []string{"/etc/**"}}, Access: []string{"write"}}})
	priv := privPolicy("priv", "ns")
	priv.Spec.Exec = nil
	c := syncedController(t, net, file, priv)
	pod, facts := testPod("ns", "pod")
	got := classifyOne(t, c, pod, facts)
	if len(got.Sections) != 3 {
		t.Fatalf("sections: %+v", got.Sections)
	}
	snap := c.classify.Load()
	if s := shared(snapshotMemory(snap), got); len(s) > 0 {
		t.Fatalf("the classification shares %v with the snapshot", s)
	}
}

// snapshotMemory is what a snapshot holds that a result could alias.
func snapshotMemory(snap *classifySnap) any {
	specs := map[types.UID]api.PolicySpec{}
	for _, p := range snap.policies {
		specs[p.identity.UID] = p.spec
	}
	for _, p := range snap.pod.policies {
		specs["pod/"+p.identity.UID] = p.spec
	}
	return []any{snap.networkPlans, snap.filePlans, snap.pod.networkPlans, snap.pod.filePlans, specs}
}

// PodPlansAt returns plans that share nothing with the snapshot or its own
// last-good record: a caller that edits one changes neither the next result
// nor the kept versions (CodeRabbit 4805356433).
func TestPodPlansAtSharesNothing(t *testing.T) {
	net := policy("net", "ns")
	net.Spec.PolicySpec = netSpec(api.ActionDeny)
	priv := privPolicy("priv", "ns")
	priv.Spec.Exec = nil
	priv.Spec.Mode = api.ModeAudit
	priv.Spec.Privilege.Rules[0].Mode = api.RuleEnforce
	c := syncedController(t, net, priv)
	b := Binding{PodUID: "pod", Namespace: "ns", PodName: "pod", ContainerName: "app", Kind: "regular", PodLabels: map[string]string{"app": "test"}}
	plans, _, ok := c.PodPlansAt([]Binding{b})
	first := plans["pod"]
	if !ok || len(first.Policies) != 2 || !first.GateStrict[SectionPrivilege] {
		t.Fatalf("plans: %v %+v", ok, first)
	}
	if s := shared([]any{snapshotMemory(c.classify.Load()), c.podLastGood}, first); len(s) > 0 {
		t.Fatalf("the plan shares %v", s)
	}
	want := digest(first.Policies)
	for i := range first.Policies {
		p := &first.Policies[i]
		p.Mode = api.ModeOff
		if p.Network != nil {
			p.Network.Egress.Policy.Egress.Default = "allow"
		}
		if p.Privilege != nil {
			p.Privilege.Rules[0].Action = api.ActionAllow
		}
	}
	first.GateStrict[SectionPrivilege] = false
	plans, _, _ = c.PodPlansAt([]Binding{b})
	if got := plans["pod"]; digest(got.Policies) != want || !got.GateStrict[SectionPrivilege] {
		t.Fatalf("an edit of a returned plan reached the controller: %+v", got)
	}
}

// R1 (owner batch 18): an enforce policy with an identity section is
// gate-Strict, alone or next to http, although expandIdentity removed the
// section before classification. When the identity expands to nothing (imds
// false), no section is left for a pod mark: a Strict pod with no section,
// which the gate refuses (D1). A deny default expands to file and network
// deny rules.
func TestClassifyEnforceIdentityIsGateStrict(t *testing.T) {
	pod, facts := testPod("ns", "pod")
	no := false
	creds := identityRule("creds", api.ActionDeny, api.IdentityTarget{Path: []string{"/etc/creds"}})
	for name, tc := range map[string]struct {
		id       api.IdentitySection
		http     bool
		sections int
	}{
		"identity only, a deny default":     {id: api.IdentitySection{Default: api.ActionDeny}, sections: 2},
		"identity and http, a deny default": {id: api.IdentitySection{Default: api.ActionDeny}, http: true, sections: 2},
		"identity only, imds false":         {id: api.IdentitySection{Default: api.ActionAllow, Rules: []api.IdentityRule{{Rule: api.Rule{Name: "imds", Action: api.ActionDeny}, Target: api.IdentityTarget{IMDS: &no}}}}},
		"identity and http, imds false":     {id: api.IdentitySection{Default: api.ActionAllow, Rules: []api.IdentityRule{{Rule: api.Rule{Name: "imds", Action: api.ActionDeny}, Target: api.IdentityTarget{IMDS: &no}}}}, http: true},
		"identity only, a path deny":        {id: api.IdentitySection{Default: api.ActionAllow, Rules: []api.IdentityRule{creds}}, sections: 1},
		"identity and http, a path deny":    {id: api.IdentitySection{Default: api.ActionAllow, Rules: []api.IdentityRule{creds}}, http: true, sections: 1},
	} {
		p := policy("id", "ns")
		p.Spec.Exec = nil
		p.Spec.Mode = api.ModeEnforce
		p.Spec.Identity = &tc.id
		if tc.http {
			p.Spec.HTTP = httpSection("")
		}
		got := classifyOne(t, syncedController(t, p), pod, facts)
		if got.Class != PodSelected || !got.Strict || len(got.Sections) != tc.sections {
			t.Errorf("%s: %+v", name, got)
		}
	}
}

// While binding discovery fails, the snapshot keeps the last reconcile's
// network and file documents (podInputs) while the policies move on. A
// same-identity Audit replacement that drops the enforce override compiles,
// but the plan still serves the old, enforcing document: its section stays
// gate-Strict until the documents are rebuilt (Copilot 4811715164).
func TestPodPlansAtBindingErrorKeepsServedOverride(t *testing.T) {
	ctx := context.Background()
	b := Binding{PodUID: "pod", Namespace: "ns", PodName: "pod", ContainerName: "app", Kind: "regular", PodLabels: map[string]string{"app": "test"}}
	netPolicy := policy("p", "ns")
	netPolicy.Spec.PolicySpec = netSpec(api.ActionAllow)
	netPolicy.Spec.Network.DefaultMode = &api.NetworkDefaultModes{Egress: api.RuleEnforce}
	filePolicy := policy("p", "ns")
	filePolicy.Spec.PolicySpec = fileSpec(api.ActionAllow, api.FileRule{Rule: api.Rule{Name: "no-etc", Action: api.ActionDeny, Mode: api.RuleEnforce}, Target: api.FileTarget{PathTarget: api.PathTarget{Path: []string{"/etc/**"}}, Access: []string{"write"}}})
	for name, tc := range map[string]struct {
		p       *api.SandboxPolicy
		section string
		drop    func(*api.SandboxPolicy)
		served  func(Plan) bool
	}{
		"network": {netPolicy, SectionNetwork,
			func(p *api.SandboxPolicy) { p.Spec.Network.DefaultMode = nil },
			func(plan Plan) bool { return plan.Policies[0].Network.Egress.Policy.Egress.DefaultMode == "enforce" }},
		"file": {filePolicy, SectionFile,
			func(p *api.SandboxPolicy) { p.Spec.File.Rules[0].Mode = "" },
			func(plan Plan) bool { return plan.Policies[0].File.Doc.Policy.File.Rules[0].Mode == "enforce" }},
	} {
		t.Run(name, func(t *testing.T) {
			p := tc.p.DeepCopy()
			p.Spec.Mode = api.ModeAudit
			c := syncedController(t, p)
			if plans, _, ok := c.PodPlansAt([]Binding{b}); !ok || !plans["pod"].GateStrict[tc.section] {
				t.Fatalf("before: %v %+v", ok, plans["pod"])
			}
			if err := c.ReportBindingFailure(ctx, errors.New("discovery incomplete")); err == nil {
				t.Fatal("binding failure hidden")
			}
			dropped := p.DeepCopy()
			tc.drop(dropped)
			c.ModifyHandler(ctx, dropped)
			for i := 0; i < 2; i++ {
				plans, _, ok := c.PodPlansAt([]Binding{b})
				got := plans["pod"]
				if !ok || len(got.Policies) != 1 || !tc.served(got) {
					t.Fatalf("refresh %d: the old enforcing document is not served (the scenario): %v %+v", i, ok, got)
				}
				if !got.GateStrict[tc.section] {
					t.Fatalf("refresh %d: %s served enforcing but not gate-Strict: %+v", i, tc.section, got.GateStrict)
				}
			}
			// Discovery recovers: the document is rebuilt from the current
			// spec, which enforces nothing, and the class follows.
			if err := c.SetBindings(ctx, nil); err != nil {
				t.Fatal(err)
			}
			plans, _, ok := c.PodPlansAt([]Binding{b})
			if got := plans["pod"]; !ok || len(got.Policies) != 1 || tc.served(got) || got.GateStrict[tc.section] {
				t.Fatalf("after recovery: %v %+v", ok, got)
			}
		})
	}
}

// servesEnforce sees each way a served document enforces, alone: the
// document mode, the network default mode, a network rule mode, a file rule
// mode and a file per-access default (rev-b LOW-5).
func TestServesEnforce(t *testing.T) {
	network := func(edit func(*NetworkPlan)) CompiledPolicy {
		n := &NetworkPlan{Egress: netpolicy.Document{Policy: netpolicy.Policy{Mode: "audit", Egress: netpolicy.Section{Default: "allow", DefaultMode: "audit",
			Rules: []netpolicy.Rule{{Name: "r", Action: "deny", Mode: "audit"}, {Name: "s", Action: "deny"}}}}}}
		edit(n)
		return CompiledPolicy{Mode: api.ModeAudit, Network: n}
	}
	file := func(edit func(*FilePlan)) CompiledPolicy {
		f := &FilePlan{Doc: filepolicy.Document{Policy: filepolicy.Policy{Mode: "audit", File: filepolicy.Section{
			Defaults: map[string]filepolicy.Default{"read": {Action: "allow"}, "write": {Action: "deny", Mode: "audit"}},
			Rules:    []filepolicy.Rule{{Name: "r", Action: "deny", Mode: "audit"}, {Name: "s", Action: "deny"}}}}}}
		edit(f)
		return CompiledPolicy{Mode: api.ModeAudit, File: f}
	}
	for name, tc := range map[string]struct {
		p       CompiledPolicy
		section string
		want    bool
	}{
		"network audit":        {network(func(*NetworkPlan) {}), SectionNetwork, false},
		"network policy mode":  {network(func(n *NetworkPlan) { n.Egress.Policy.Mode = "enforce" }), SectionNetwork, true},
		"network default mode": {network(func(n *NetworkPlan) { n.Egress.Policy.Egress.DefaultMode = "enforce" }), SectionNetwork, true},
		"network rule mode":    {network(func(n *NetworkPlan) { n.Egress.Policy.Egress.Rules[1].Mode = "enforce" }), SectionNetwork, true},
		"file audit":           {file(func(*FilePlan) {}), SectionFile, false},
		"file policy mode":     {file(func(f *FilePlan) { f.Doc.Policy.Mode = "enforce" }), SectionFile, true},
		"file rule mode":       {file(func(f *FilePlan) { f.Doc.Policy.File.Rules[1].Mode = "enforce" }), SectionFile, true},
		"file access default": {file(func(f *FilePlan) {
			f.Doc.Policy.File.Defaults["write"] = filepolicy.Default{Action: "deny", Mode: "enforce"}
		}), SectionFile, true},
		"network for file": {network(func(n *NetworkPlan) { n.Egress.Policy.Mode = "enforce" }), SectionFile, false},
		"file for network": {file(func(f *FilePlan) { f.Doc.Policy.Mode = "enforce" }), SectionNetwork, false},
		"privilege":        {network(func(n *NetworkPlan) { n.Egress.Policy.Mode = "enforce" }), SectionPrivilege, false},
	} {
		if got := servesEnforce(tc.p, tc.section); got != tc.want {
			t.Errorf("%s: servesEnforce = %v, want %v", name, got, tc.want)
		}
	}
}
