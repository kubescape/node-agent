package sandboxpolicy

import (
	"context"
	"fmt"
	"reflect"
	"strings"
	"testing"

	api "github.com/kubescape/storage/pkg/apis/sandbox/v1alpha1"
	"k8s.io/apimachinery/pkg/types"
)

type resolverFunc func(context.Context, string, string, string) ([]api.ExecRule, error)

func (f resolverFunc) ResolveExecs(ctx context.Context, namespace, name, container string) ([]api.ExecRule, error) {
	return f(ctx, namespace, name, container)
}

func execSpec() api.PolicySpec {
	return api.PolicySpec{Containers: []string{"*"}, Mode: api.ModeEnforce, Exec: &api.ExecSection{Default: api.ActionDeny, Rules: []api.ExecRule{{Rule: api.Rule{Name: "shell", Action: api.ActionAllow}, Target: api.ExecTarget{PathTarget: api.PathTarget{Path: []string{"/bin/sh"}}}}}}}
}

func TestCompilePreservesVocabularyAndExpandsClasses(t *testing.T) {
	spec := execSpec()
	yes, no := true, false
	rule := &spec.Exec.Rules[0]
	rule.Actor = &api.Actor{Path: []string{"/bin/parent"}, FromImage: &yes, Ancestor: &api.Ancestor{Path: []string{"/bin/root"}, Depth: 3}, Role: []string{"builder"}, UID: []int64{1000}, Container: []string{"app"}}
	rule.Mode = api.RuleAudit
	origin := "authored"
	rule.Origin = &origin
	rule.Target = api.ExecTarget{PathTarget: api.PathTarget{Path: []string{"/bin/direct"}, PathClass: []string{"tools"}, FromImage: &no, FSType: []string{"overlay"}}, Argv: &api.ArgvPredicate{Contains: []string{"--test"}, Prefix: []string{"sh", "-c"}, StdinIsPipe: &yes}, SetRole: "child"}
	spec.RootRole = "root"
	spec.Classes = &api.PolicyClasses{PathClasses: map[string][]string{"tools": {"/bin/local", "/bin/direct"}}}
	before := digest(spec)
	got, err := Compile(context.Background(), PolicyIdentity{UID: "p"}, spec, api.PolicyClasses{PathClasses: map[string][]string{"tools": {"/bin/global"}}}, Binding{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if digest(spec) != before {
		t.Fatal("compiler mutated input")
	}
	actual := got.Exec.Rules[0]
	if !reflect.DeepEqual(actual.Actor, rule.Actor) || !reflect.DeepEqual(actual.Target.Argv, rule.Target.Argv) || actual.Target.SetRole != "child" || actual.Mode != api.RuleAudit || actual.Origin == nil || *actual.Origin != "authored" || got.RootRole != "root" {
		t.Fatalf("lost predicates: %#v", got)
	}
	if !reflect.DeepEqual(actual.Target.Path, []string{"/bin/direct", "/bin/global", "/bin/local"}) || len(actual.Target.PathClass) != 0 || actual.Target.FromImage == nil || *actual.Target.FromImage || actual.Target.FSType[0] != "overlay" {
		t.Fatalf("bad expansion: %#v", actual.Target)
	}
}

func TestCompileRejectsUnsupportedMissingAndLimits(t *testing.T) {
	cases := map[string]func(*api.PolicySpec){
		"identity":     func(s *api.PolicySpec) { s.Identity = &api.IdentitySection{Default: api.ActionAllow} },
		"default mode": func(s *api.PolicySpec) { s.Exec.DefaultMode = api.RuleAudit },
		"exception": func(s *api.PolicySpec) {
			s.Exec.Rules[0].Action = api.ActionDeny
			s.Exec.Rules[0].Except = []api.ExecException{{Target: &api.ExecExceptionTarget{PathTarget: api.PathTarget{PathClass: []string{"missing"}}}}}
		},
		"class": func(s *api.PolicySpec) { s.Exec.Rules[0].Target.PathClass = []string{"missing"} },
		"source section": func(s *api.PolicySpec) {
			s.Sources = []api.PolicySource{{ContainerProfile: api.ContainerProfileReference{Name: "p"}, Include: []string{"opens"}}}
		},
		"source unavailable": func(s *api.PolicySpec) {
			s.Sources = []api.PolicySource{{ContainerProfile: api.ContainerProfileReference{Name: "p"}, Include: []string{"execs"}}}
		},
		"paths": func(s *api.PolicySpec) {
			for i := 0; i <= MaxPathsPerRule; i++ {
				s.Exec.Rules[0].Target.Path = append(s.Exec.Rules[0].Target.Path, fmt.Sprintf("/bin/%d", i))
			}
		},
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			s := execSpec()
			change(&s)
			if _, err := Compile(context.Background(), PolicyIdentity{}, s, api.PolicyClasses{}, Binding{}, nil); err == nil {
				t.Fatal("accepted unsupported revision")
			}
		})
	}
	s := execSpec()
	s.Exec.Rules[0].Target.Path = nil
	for i := 0; i < MaxPathsPerRule; i++ {
		s.Exec.Rules[0].Target.Path = append(s.Exec.Rules[0].Target.Path, fmt.Sprintf("/bin/%d", i))
	}
	result, err := Compile(context.Background(), PolicyIdentity{}, s, api.PolicyClasses{}, Binding{}, nil)
	if err != nil || len(result.Exec.Rules[0].Target.Path) != MaxPathsPerRule {
		t.Fatalf("boundary: %v", err)
	}
}

func TestCompileImportsReadOnly(t *testing.T) {
	s := execSpec()
	s.Sources = []api.PolicySource{{ContainerProfile: api.ContainerProfileReference{Name: "profile"}, Include: []string{"execs"}}}
	imported := []api.ExecRule{{Rule: api.Rule{Name: "original", Action: api.ActionAllow}, Target: api.ExecTarget{PathTarget: api.PathTarget{Path: []string{"/z", "/a"}}}}}
	before := digest(imported)
	resolver := resolverFunc(func(_ context.Context, namespace, name, container string) ([]api.ExecRule, error) {
		if namespace != "ns" || name != "profile" || container != "app" {
			t.Fatal("wrong source scope")
		}
		return imported, nil
	})
	got, err := Compile(context.Background(), PolicyIdentity{}, s, api.PolicyClasses{}, Binding{Namespace: "ns", ContainerName: "app"}, resolver)
	if err != nil {
		t.Fatal(err)
	}
	if digest(imported) != before {
		t.Fatal("mutated resolver objects")
	}
	if got.Exec.Rules[1].Name != "source-0-exec-0" || got.Exec.Rules[1].Origin == nil || *got.Exec.Rules[1].Origin != "ContainerProfile/ns/profile" {
		t.Fatalf("missing provenance: %+v", got.Exec.Rules[1])
	}
}

func TestCompileOriginPresence(t *testing.T) {
	for _, tc := range []struct {
		name   string
		origin *string
	}{
		{"omitted", nil},
		{"explicit empty", testOriginString("")},
		{"nonempty", testOriginString("authored")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := execSpec()
			s.Exec.DefaultOrigin = tc.origin
			s.Exec.Rules[0].Origin = tc.origin
			got, err := Compile(context.Background(), PolicyIdentity{}, s, api.PolicyClasses{}, Binding{}, nil)
			if err != nil {
				t.Fatal(err)
			}
			if (got.Exec.DefaultOrigin == nil) != (tc.origin == nil) || (got.Exec.Rules[0].Origin == nil) != (tc.origin == nil) {
				t.Fatalf("lost presence: %+v", got.Exec)
			}
			if tc.origin != nil {
				*tc.origin = "mutated"
				if *got.Exec.DefaultOrigin == "mutated" || *got.Exec.Rules[0].Origin == "mutated" {
					t.Fatal("compiler aliases authored origin")
				}
			}
		})
	}
}
func testOriginString(value string) *string { return &value }

func TestCompileLoaderRuleSlotAfterResolution(t *testing.T) {
	for _, tc := range []struct {
		name      string
		count     int
		def       api.Action
		classDeny bool
		source    string
		over      bool
	}{
		{"default deny at limit", 256, api.ActionDeny, false, "", true},
		{"default deny with room", 255, api.ActionDeny, false, "", false},
		{"default allow at limit", 256, api.ActionAllow, false, "", false},
		{"expanded deny and imported rule", 255, api.ActionAllow, true, "/bin/tool", true},
		{"imported loader allow", 255, api.ActionDeny, false, "/lib/ld-linux-x86-64.so.2", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			spec := execSpec()
			spec.Exec.Default = tc.def
			rule := spec.Exec.Rules[0]
			spec.Exec.Rules = nil
			for i := 0; i < tc.count; i++ {
				rule.Name = fmt.Sprintf("rule-%d", i)
				spec.Exec.Rules = append(spec.Exec.Rules, rule)
			}
			classes := api.PolicyClasses{PathClasses: map[string][]string{"tools": {"/bin/id"}}}
			if tc.classDeny {
				spec.Exec.Rules[0].Action = api.ActionDeny
				spec.Exec.Rules[0].Target.PathTarget = api.PathTarget{PathClass: []string{"tools"}}
			}
			if tc.source != "" {
				spec.Sources = []api.PolicySource{{ContainerProfile: api.ContainerProfileReference{Name: "profile"}, Include: []string{"execs"}}}
			}
			resolver := resolverFunc(func(context.Context, string, string, string) ([]api.ExecRule, error) {
				rule.Target.Path = []string{tc.source}
				return []api.ExecRule{rule}, nil
			})
			_, err := Compile(t.Context(), PolicyIdentity{}, spec, classes, Binding{}, resolver)
			if tc.over {
				if err == nil || !strings.Contains(err.Error(), "256 resolved exec rules plus the generated loader deny") {
					t.Fatalf("capacity error = %v", err)
				}
			} else if err != nil {
				t.Fatal(err)
			}
		})
	}
}

// Each compiled placeholder rule owns its path slice (SUB-10631 review at
// 9859c0d6): a shared package-level slice let one policy's edit change
// another's path after its revision was computed, and let concurrent
// compiles race on it.
func TestCompileSourcePlaceholderOwnsItsPath(t *testing.T) {
	spec := api.PolicySpec{Containers: []string{"*"}, Mode: api.ModeEnforce, Sources: []api.PolicySource{{ContainerProfile: api.ContainerProfileReference{Name: "profile"}, Include: []string{"execs"}}}}
	none := resolverFunc(func(context.Context, string, string, string) ([]api.ExecRule, error) { return nil, nil })
	compile := func(uid types.UID) CompiledPolicy {
		p, err := Compile(context.Background(), PolicyIdentity{UID: uid}, spec, api.PolicyClasses{}, Binding{Namespace: "ns", ContainerName: "app"}, none)
		if err != nil || len(p.Exec.Rules) != 1 || p.Exec.Rules[0].Name != sourcePlaceholderName {
			t.Fatalf("compile %s: %+v, %v", uid, p.Exec, err)
		}
		return p
	}
	a, b := compile("a"), compile("b")
	want := b.Exec.Rules[0].Target.Path[0]
	a.Exec.Rules[0].Target.Path[0] = "/edited"
	if got := b.Exec.Rules[0].Target.Path[0]; got != want {
		t.Fatalf("editing one policy's placeholder path changed another's: %q, want %q", got, want)
	}
	if got := compile("c").Exec.Rules[0].Target.Path[0]; got != want {
		t.Fatalf("editing a compiled placeholder path changed the next compile: %q, want %q", got, want)
	}
}

// The placeholder rule never takes a name an authored rule of another
// section has (SUB-10631 review at 22ae5ad7): rule names are unique across
// the policy, so a network rule named source-none would reject the whole
// policy, its network section included, until the profile records an exec.
func TestCompileSourcePlaceholderAvoidsAuthoredNames(t *testing.T) {
	spec := netSpec(api.ActionDeny, netRule(sourcePlaceholderName, api.ActionAllow, api.NetworkTarget{DNSName: []string{"api.example.com"}}))
	spec.File = fileSpec(api.ActionAllow, fileRule(sourcePlaceholderName+"-1", api.ActionDeny, api.FileTarget{PathTarget: api.PathTarget{Path: []string{"/etc/shadow"}}})).File
	spec.Sources = []api.PolicySource{{ContainerProfile: api.ContainerProfileReference{Name: "profile"}, Include: []string{"execs"}}}
	none := resolverFunc(func(context.Context, string, string, string) ([]api.ExecRule, error) { return nil, nil })
	p, err := Compile(context.Background(), PolicyIdentity{UID: "p"}, spec, api.PolicyClasses{}, Binding{Namespace: "ns", ContainerName: "app"}, none)
	if err != nil {
		t.Fatalf("policy rejected: %v", err)
	}
	if len(p.Exec.Rules) != 1 || p.Exec.Rules[0].Name != sourcePlaceholderName+"-2" {
		t.Fatalf("placeholder: %+v", p.Exec.Rules)
	}
}
