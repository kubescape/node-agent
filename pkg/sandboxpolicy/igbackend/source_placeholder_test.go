package igbackend

import (
	"context"
	"slices"
	"testing"

	"github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/fullpolicy"
	"github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/fullruntime"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
	api "github.com/kubescape/storage/pkg/apis/sandbox/v1alpha1"
)

// sourcesOnly compiles a sources policy without an exec section whose
// profiles resolve no exec rule: Compile gives it the placeholder rule.
func sourcesOnly(t *testing.T, mode api.PolicyMode) sandboxpolicy.CompiledPolicy {
	t.Helper()
	spec := api.PolicySpec{Containers: []string{"*"}, Mode: mode, Sources: []api.PolicySource{{ContainerProfile: api.ContainerProfileReference{Name: "profile"}, Include: []string{"execs"}}}}
	p, err := sandboxpolicy.Compile(context.Background(), sandboxpolicy.PolicyIdentity{UID: "uid-s", Generation: 1}, spec, api.PolicyClasses{}, sandboxpolicy.Binding{Namespace: "ns", ContainerName: "app"}, noExecs{})
	if err != nil || len(p.Exec.Rules) != 1 || !p.ExecPlaceholder(p.Exec.Rules[0].Name) {
		t.Fatalf("placeholder policy: %+v %v", p.Exec, err)
	}
	p.RootRole, p.Revision = "root", "r-new"
	return p
}

// The placeholder of a sources policy with no resolved profile never decides
// an exec, on a Strict and on an Audit route, as IG's reference evaluator
// judges it: an exec whose target path is unknown (a deleted file, past 255
// bytes, outside the container root) is no evaluation error and is not
// blocked, and a file written at the placeholder's path (with or without a
// trailing '/') is not matched. Before the fix the rule was an allow of
// /.kubescape-no-source-exec: the file there matched it, and an unknown
// target made it an evaluation error that blocks on a Strict route.
func TestSourcePlaceholderNeverDecides(t *testing.T) {
	if fullruntime.SharedProductFactSupport()[fullruntime.SharedPredicateActorContainer] != fullruntime.SharedFactSupported {
		t.Fatal("the shared product does not support actor.container")
	}
	yes, no := true, false
	for _, mode := range []api.PolicyMode{api.ModeEnforce, api.ModeAudit} {
		t.Run(string(mode), func(t *testing.T) {
			p := sourcesOnly(t, mode)
			policies, err := fullPolicies(sandboxpolicy.Binding{Namespace: "ns", ContainerName: "app"}, sandboxpolicy.Plan{Revision: "x", Policies: []sandboxpolicy.CompiledPolicy{p}})
			if err != nil || len(policies) != 1 {
				t.Fatalf("convert: %+v %v", policies, err)
			}
			object, err := fullpolicy.CompileSharedPolicy(policies[0])
			if err != nil {
				t.Fatal(err)
			}
			// The route keeps the policy's class (Strict for enforce).
			if class, err := object.ExecutionClass(); err != nil || (class == 2) != (mode == api.ModeEnforce) {
				t.Fatalf("class %d %v", class, err)
			}
			prog, err := fullpolicy.Compile(policies)
			if err != nil {
				t.Fatal(err)
			}
			for _, f := range []fullpolicy.Facts{
				{TargetPath: "", TargetFromImage: &no},
				{TargetPath: "/.kubescape-no-source-exec", TargetFromImage: &no},
				{TargetPath: "/.kubescape-no-source-exec/", TargetFromImage: &yes},
				{TargetPath: "/bin/sh", TargetFromImage: &yes},
			} {
				f.ActorPath, f.ActorFromImage, f.RoleBootstrap, f.Container = "/bin/x", &yes, true, "app"
				d, err := prog.Evaluate(f)
				if err != nil || d.Block || len(d.Matches) != 0 {
					t.Errorf("target %q: %+v %v, want no match, no block, no error", f.TargetPath, d, err)
				}
			}
		})
	}
}

// A policy compiled with the earlier placeholder (an allow of
// /.kubescape-no-source-exec) switches to the never-matching one in place:
// the same session and route publish the new revision in the same class
// under the same policy ID, with no withdrawal.
func TestSourcePlaceholderRepublishedInPlace(t *testing.T) {
	old := rule5Policy("uid-s", api.ModeEnforce, "", nil, rule5Rule("source-none", "allow", "", "/.kubescape-no-source-exec"))
	f := newSharedFixture(t)
	ctx := context.Background()
	if r, err := f.backend.Replace(ctx, f.binding, sandboxpolicy.Plan{Revision: "old", Policies: []sandboxpolicy.CompiledPolicy{old}}); err != nil || !r.Committed {
		t.Fatalf("bind the earlier placeholder: %+v %v", r, err)
	}
	session := f.node.sessions[0]
	inputs, route, class := len(session.inputs), session.route, session.inputs[len(session.inputs)-1].Class
	r, err := f.backend.Replace(ctx, f.binding, sandboxpolicy.Plan{Revision: "new", Policies: []sandboxpolicy.CompiledPolicy{sourcesOnly(t, api.ModeEnforce)}})
	if err != nil || !r.Committed || r.ActiveRevision != "new" {
		t.Fatalf("republish: %+v %v", r, err)
	}
	if len(f.node.sessions) != 1 || session.withdrawn || len(session.inputs) != inputs+1 || session.route <= route {
		t.Fatalf("not in place: sessions %d withdrawn %v inputs %d/%d route %d/%d", len(f.node.sessions), session.withdrawn, len(session.inputs), inputs, session.route, route)
	}
	in := session.inputs[len(session.inputs)-1]
	if in.Class != class || in.Source.ID != "uid-s" || len(in.Source.Rules) != 1 {
		t.Fatalf("published %+v (class %d, was %d)", in.Source, in.Class, class)
	}
	if rule := in.Source.Rules[0]; !slices.Equal(rule.Target.Path, []string{"/.kubescape-no-source-exec/"}) || !slices.Equal(rule.Actor.Container, []string{"kubescape.io/no-source-exec"}) {
		t.Fatalf("published rule %+v, want the never-matching placeholder", rule)
	}
}
