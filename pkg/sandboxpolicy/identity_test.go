package sandboxpolicy

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"

	filepolicy "github.com/kubescape/node-agent/pkg/ebpf/gadgets/enforce_file/policy"
	api "github.com/kubescape/storage/pkg/apis/sandbox/v1alpha1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
)

const saToken = "/var/run/secrets/kubernetes.io/serviceaccount/token"

func strPtr(s string) *string { return &s }

func identityRule(name string, action api.Action, target api.IdentityTarget) api.IdentityRule {
	return api.IdentityRule{Rule: api.Rule{Name: name, Action: action}, Target: target}
}

// crdIdentityExample is the identity section of sandbox-policy-crd.md
// section 5.5.
func crdIdentityExample() api.PolicySpec {
	yes := true
	harvest := identityRule("no-credential-harvesting", api.ActionDeny, api.IdentityTarget{PathClass: []string{"credentialStore", "sshKeys", "cloudConfig"}})
	harvest.Mode, harvest.Origin = api.RuleEnforce, strPtr("catalog/B1")
	provisioned := identityRule("provisioned-identity-only", api.ActionAllow, api.IdentityTarget{Path: []string{saToken}})
	provisioned.Origin = strPtr("catalog/B3")
	imds := identityRule("no-imds", api.ActionDeny, api.IdentityTarget{IMDS: &yes})
	imds.Mode, imds.Origin = api.RuleEnforce, strPtr("catalog/B2")
	environ := identityRule("no-environ-scrape", api.ActionDeny, api.IdentityTarget{EnvRead: &yes})
	environ.Origin = strPtr("catalog/B1")
	return api.PolicySpec{Containers: []string{"*"}, Mode: api.ModeAudit,
		Identity: &api.IdentitySection{Default: api.ActionAllow, Rules: []api.IdentityRule{harvest, provisioned, imds, environ}}}
}

func expand(t *testing.T, spec api.PolicySpec) (api.PolicySpec, identityReport) {
	t.Helper()
	if err := api.ValidatePolicySpec(spec); err != nil {
		t.Fatal(err)
	}
	out, report, err := expandIdentity(spec)
	if err != nil {
		t.Fatal(err)
	}
	if out.Identity != nil {
		t.Fatal("identity section kept")
	}
	return out, report
}

// readDenied is the gadget's decision for one rule and one read: a path of
// the rule matches and no except does.
func readDenied(t *testing.T, r *filepolicy.Rule, path string) bool {
	t.Helper()
	match := func(globs []string) bool {
		for _, g := range globs {
			p, err := filepolicy.ParsePattern(g)
			if err != nil {
				t.Fatal(err)
			}
			if p.MatchPath(path) {
				return true
			}
		}
		return false
	}
	return match(r.Paths) && !match(r.Except)
}

func TestExpandIdentityCRDExample(t *testing.T) {
	spec := crdIdentityExample()
	out, report := expand(t, spec)
	if len(report.Notes) != 0 {
		t.Fatalf("report %+v", report)
	}
	if out.File == nil || out.File.Default != api.ActionAllow || out.Network == nil || out.Network.Default.Egress != api.ActionAllow || out.Network.Default.Listen != api.ActionAllow {
		t.Fatalf("neutral sections: %+v %+v", out.File, out.Network)
	}
	plan, err := TranslateFile(out, nil, FileNode{}, IdentityFileRules{OtherProcess: report.OtherProcess, Provisioned: report.Provisioned})
	if err != nil {
		t.Fatal(err)
	}
	environ := fileRuleByName(plan, "no-environ-scrape")
	if environ == nil || environ.Action != "deny" || environ.Mode != "" || environ.Origin == nil || *environ.Origin != "catalog/B1" || !environ.OtherProcess || !environ.ProcessMemory ||
		!reflect.DeepEqual(environ.Access, []string{"read"}) || !readDenied(t, environ, "/proc/42/environ") || !readDenied(t, environ, "/proc/42/task/43/environ") ||
		!readDenied(t, environ, "/host/proc/42/environ") {
		t.Fatalf("envRead rule %+v", environ)
	}
	harvest := fileRuleByName(plan, "no-credential-harvesting")
	if harvest == nil || harvest.Action != "deny" || harvest.Mode != "enforce" || harvest.Origin == nil || *harvest.Origin != "catalog/B1" || !reflect.DeepEqual(harvest.Access, []string{"read"}) {
		t.Fatalf("deny rule %+v", harvest)
	}
	allow := fileRuleByName(plan, "provisioned-identity-only")
	if allow == nil || allow.Action != "allow" || allow.Mode != "" || allow.Origin == nil || *allow.Origin != "catalog/B3" || !reflect.DeepEqual(allow.Access, []string{"read"}) {
		t.Fatalf("allow rule %+v", allow)
	}
	// Every name the kernel can show for the token is lifted from the
	// deny; the other members of the classes stay denied.
	for _, path := range []string{saToken, "/run/secrets/kubernetes.io/serviceaccount/token",
		"/var/run/secrets/kubernetes.io/serviceaccount/..2026_11_05_10_00_00.123456789/token",
		"/run/secrets/kubernetes.io/serviceaccount/..2026_11_05_10_00_00.123456789/token"} {
		if readDenied(t, harvest, path) {
			t.Errorf("provisioned %s is denied", path)
		}
		if p := (filepolicy.Rule{Paths: allow.Paths}); !readDenied(t, &p, path) {
			t.Errorf("allow rule does not cover %s", path)
		}
	}
	for _, path := range []string{"/root/.aws/credentials", "/home/dev/.ssh/id_ed25519", "/root/.aws/config", "/app/.env",
		"/var/run/secrets/kubernetes.io/serviceaccount/namespace"} {
		if path == "/var/run/secrets/kubernetes.io/serviceaccount/namespace" {
			if readDenied(t, harvest, path) {
				t.Errorf("%s is not in a class but is denied", path)
			}
			continue
		}
		if !readDenied(t, harvest, path) {
			t.Errorf("%s is not denied", path)
		}
	}

	net, err := TranslateNetwork(out, DestClasses{})
	if err != nil {
		t.Fatal(err)
	}
	rules := net.Egress.Policy.Egress.Rules
	if len(rules) != 1 || rules[0].Name != "no-imds" || rules[0].Action != "deny" || rules[0].Mode != "enforce" || rules[0].Origin == nil || *rules[0].Origin != "catalog/B2" ||
		!reflect.DeepEqual(rules[0].CIDRs, []string{"169.254.169.254/32", "fd00:ec2::254/128"}) {
		t.Fatalf("imds rule %+v", rules)
	}
	if net.Egress.Policy.Egress.Default != "allow" {
		t.Fatalf("egress default %q", net.Egress.Policy.Egress.Default)
	}

	// The input is not changed.
	if spec.Identity == nil || spec.File != nil || spec.Network != nil {
		t.Fatal("expandIdentity mutated its input")
	}
}

func TestExpandIdentityMergesIntoOwnSections(t *testing.T) {
	spec := crdIdentityExample()
	spec.Identity.Rules = spec.Identity.Rules[:3]
	spec.File = &api.FileSection{DefaultByAccess: writesConfined(), Rules: []api.FileRule{fileRule("workspace", api.ActionAllow, api.FileTarget{PathTarget: api.PathTarget{Path: []string{"/workspace/**"}}})}}
	spec.File.DefaultByAccess.Read = api.ActionDeny
	spec.Network = &api.NetworkSection{Default: api.NetworkDefault{Egress: api.ActionDeny, Listen: api.ActionDeny},
		Rules: []api.NetworkRule{{Rule: api.Rule{Name: "https", Action: api.ActionAllow}, Target: api.NetworkTarget{CIDR: []string{"0.0.0.0/0"}}}}}
	before := digest(spec)
	out, report := expand(t, spec)
	notes := report.Notes
	if digest(spec) != before {
		t.Fatal("expandIdentity mutated its input")
	}
	if len(notes) != 0 {
		t.Fatalf("notes %q", notes)
	}
	if out.File.DefaultByAccess.Read != api.ActionDeny || len(out.File.Rules) != 3 || out.File.Rules[0].Name != "workspace" {
		t.Fatalf("file section %+v", out.File)
	}
	if out.Network.Default.Egress != api.ActionDeny || len(out.Network.Rules) != 2 || out.Network.Rules[0].Name != "https" {
		t.Fatalf("network section %+v", out.Network)
	}
	plan := translateFile(t, out, nil)
	if fileRuleByName(plan, "provisioned-identity-only") == nil || plan.Doc.Policy.File.Defaults["read"].Action != "deny" {
		t.Fatal("identity allow is not a read allow under the read default deny")
	}
}

func TestExpandIdentityExplicitDenyPathsAreNotSubtracted(t *testing.T) {
	deny := identityRule("creds", api.ActionDeny, api.IdentityTarget{Path: []string{"/root/.aws/**"}, PathClass: []string{"sshKeys"}})
	allow := identityRule("aws", api.ActionAllow, api.IdentityTarget{Path: []string{"/root/.aws/credentials", "/root/.ssh/id_deploy"}})
	taken := fileRule("creds/path", api.ActionDeny, api.FileTarget{PathTarget: api.PathTarget{Path: []string{"/x"}}})
	spec := api.PolicySpec{Containers: []string{"*"}, Mode: api.ModeEnforce, File: &api.FileSection{Default: api.ActionAllow, Rules: []api.FileRule{taken}},
		Identity: &api.IdentitySection{Default: api.ActionAllow, Rules: []api.IdentityRule{deny, allow}}}
	out, _ := expand(t, spec)
	plan := translateFile(t, out, nil)
	classes, explicit := fileRuleByName(plan, "creds"), fileRuleByName(plan, "creds/path~1")
	if classes == nil || explicit == nil || len(explicit.Except) != 0 {
		t.Fatalf("split rules %+v %+v", classes, explicit)
	}
	if readDenied(t, classes, "/root/.ssh/id_deploy") || !readDenied(t, classes, "/root/.ssh/id_rsa") {
		t.Error("class part: the provisioned key is not lifted, or another key is")
	}
	if !readDenied(t, explicit, "/root/.aws/credentials") {
		t.Error("explicit deny path is lifted by an allow")
	}
}

func TestExpandIdentityUnresolvedAndNotExpressible(t *testing.T) {
	no := false
	yes := true
	deny := identityRule("creds", api.ActionDeny, api.IdentityTarget{PathClass: []string{"credentialStore"}})
	deny.Except = []api.IdentityException{{Target: &api.IdentityTarget{IMDS: &yes}}, {Target: &api.IdentityTarget{Path: []string{"/app/.env"}}}}
	allow := identityRule("vault", api.ActionAllow, api.IdentityTarget{PathClass: []string{"vaultAgent"}})
	imdsOff := identityRule("imds-off", api.ActionDeny, api.IdentityTarget{IMDS: &no})
	imds := identityRule("imds", api.ActionDeny, api.IdentityTarget{IMDS: &yes})
	imds.Except = []api.IdentityException{{Target: &api.IdentityTarget{IMDS: &no}}}
	spec := api.PolicySpec{Containers: []string{"*"}, Mode: api.ModeEnforce,
		Identity: &api.IdentitySection{Default: api.ActionDeny, Rules: []api.IdentityRule{deny, allow, imdsOff, imds}}}
	out, report := expand(t, spec)
	got := strings.Join(report.Notes, ";")
	for _, want := range []string{"rule creds: except 0 is disabled", "rule imds-off: imds false selects nothing", "rule imds: except 0 is disabled"} {
		if !strings.Contains(got, want) {
			t.Errorf("notes %q lack %q", got, want)
		}
	}
	if r := out.Network.Rules[0]; r.Name != "imds" || len(r.Except) != 0 {
		t.Fatalf("imds rule %+v", r)
	}
	plan := translateFile(t, out, nil)
	// The allow's class is unresolved: its except entry on the deny is
	// disabled (the deny applies there), and the read default keeps its mode.
	if plan.Report.NotReady != "ClassUnresolved" || plan.Doc.Policy.File.Defaults["read"].Mode == "audit" {
		t.Fatalf("report %+v defaults %+v", plan.Report, plan.Doc.Policy.File.Defaults)
	}
	if d := fileDegraded(plan, "creds"); d == nil || d.Reason != "except-class-unresolved" {
		t.Fatalf("degraded %+v", plan.Report.Degraded)
	}
	if d := fileDegraded(plan, "vault"); d == nil || d.Reason != "class-unresolved" {
		t.Fatalf("degraded %+v", plan.Report.Degraded)
	}
	creds := fileRuleByName(plan, "creds")
	if readDenied(t, creds, "/app/.env") || !readDenied(t, creds, "/app/.npmrc") {
		t.Fatalf("own except: %+v", creds)
	}
}

func TestExpandIdentityRejects(t *testing.T) {
	yes := true
	actor := identityRule("a", api.ActionDeny, api.IdentityTarget{IMDS: &yes})
	actor.Actor = &api.Actor{Path: []string{"/bin/sh"}}
	mode := identityRule("m", api.ActionDeny, api.IdentityTarget{IMDS: &yes})
	mode.Mode = "strict"
	for name, section := range map[string]api.IdentitySection{
		"actor":   {Default: api.ActionAllow, Rules: []api.IdentityRule{actor}},
		"mode":    {Default: api.ActionAllow, Rules: []api.IdentityRule{mode}},
		"default": {Default: "maybe"},
		"target":  {Default: api.ActionAllow, Rules: []api.IdentityRule{identityRule("t", api.ActionDeny, api.IdentityTarget{})}},
	} {
		t.Run(name, func(t *testing.T) {
			s := section
			if _, _, err := expandIdentity(api.PolicySpec{Identity: &s}); err == nil {
				t.Fatal("accepted")
			}
		})
	}
}

func identityPolicyObject(name string, spec api.PolicySpec) *unstructured.Unstructured {
	p := &api.SandboxPolicy{TypeMeta: metav1.TypeMeta{APIVersion: api.SchemeGroupVersion.String(), Kind: "SandboxPolicy"}, ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "ns", UID: types.UID("uid-" + name), Generation: 1},
		Spec: api.SandboxPolicySpec{PolicySpec: spec}}
	raw, _ := runtime.DefaultUnstructuredConverter.ToUnstructured(p)
	return &unstructured.Unstructured{Object: raw}
}

func TestIdentityPolicyCompiles(t *testing.T) {
	obj := identityPolicyObject("identity", crdIdentityExample())
	p := parsePolicy(obj)
	if p.err != nil {
		t.Fatal(p.err)
	}
	if p.spec.Identity != nil || p.spec.File == nil || p.spec.Network == nil || len(p.identityStatus.Notes) != 0 || !p.identityStatus.OtherProcess["no-environ-scrape"] {
		t.Fatalf("parsed %+v report %+v", p.spec, p.identityStatus)
	}
	if _, err := Compile(context.Background(), p.identity, p.spec, api.PolicyClasses{}, Binding{}, nil); err != nil {
		t.Fatal(err)
	}
	off := crdIdentityExample()
	off.Mode = api.ModeOff
	if p := parsePolicy(identityPolicyObject("off", off)); p.err != nil || p.spec.File != nil || p.identityStatus.Notes != nil {
		t.Fatalf("off policy expanded: %+v", p)
	}
}

func TestControllerIdentityPlanAndStatus(t *testing.T) {
	ctx := context.Background()
	c, backend, w, _ := setup(t)
	spec := crdIdentityExample()
	spec.Identity.Rules[3].Mode = api.RuleEnforce
	obj := identityPolicyObject("identity", spec)
	c.objects[objectKey(obj)] = obj
	if err := c.SetBindings(ctx, []Binding{binding()}); err != nil {
		t.Fatal(err)
	}
	plan := backend.plans[bindingKey(binding())]
	if len(plan.Policies) != 1 || plan.Policies[0].File == nil || plan.Policies[0].Network == nil ||
		fileRuleByName(plan.Policies[0].File, "no-credential-harvesting") == nil {
		t.Fatalf("identity plan not sent to the backend: %+v", plan)
	}
	if r := fileRuleByName(plan.Policies[0].File, "no-environ-scrape"); r == nil || !r.OtherProcess || !r.ProcessMemory || r.Mode != "enforce" {
		t.Fatalf("envRead rule %+v", r)
	}
	report := w.reports["uid-identity"]
	for _, cond := range report.Status.Conditions {
		if cond.Type == "IdentityNotEnforced" {
			t.Fatalf("condition %+v", cond)
		}
	}
	if report.Status.Conditions[0].Status != metav1.ConditionTrue || len(report.Status.Degraded) != 0 {
		t.Fatalf("status %+v", report.Status)
	}
}

func TestExpandIdentitySplitKeepsExplicitPathsWithUnresolvedClass(t *testing.T) {
	deny := identityRule("creds", api.ActionDeny, api.IdentityTarget{Path: []string{"/etc/creds"}, PathClass: []string{"emptyClass"}})
	deny.Except = []api.IdentityException{{Target: &api.IdentityTarget{Path: []string{"/etc/creds.pub"}}}}
	spec := api.PolicySpec{Containers: []string{"*"}, Mode: api.ModeEnforce,
		Identity: &api.IdentitySection{Default: api.ActionAllow, Rules: []api.IdentityRule{deny}}}
	out, _ := expand(t, spec)
	plan := translateFile(t, out, nil)
	if fileRuleByName(plan, "creds") != nil {
		t.Fatal("the unresolved class part must keep no path")
	}
	if d := fileDegraded(plan, "creds"); d == nil || d.Reason != "class-unresolved" {
		t.Fatalf("degraded %+v", plan.Report.Degraded)
	}
	explicit := fileRuleByName(plan, "creds/path")
	if explicit == nil || explicit.Mode != "" || !readDenied(t, explicit, "/etc/creds") || readDenied(t, explicit, "/etc/creds.pub") {
		t.Fatalf("explicit part %+v", explicit)
	}
}

func TestExpandIdentitySplitNameFitsTheLimit(t *testing.T) {
	long := strings.Repeat("n", api.MaxRuleNameLength)
	deny := identityRule(long, api.ActionDeny, api.IdentityTarget{Path: []string{"/etc/creds"}, PathClass: []string{"sshKeys"}})
	spec := api.PolicySpec{Containers: []string{"*"}, Mode: api.ModeEnforce,
		Identity: &api.IdentitySection{Default: api.ActionAllow, Rules: []api.IdentityRule{deny}}}
	out, _ := expand(t, spec)
	if err := api.ValidatePolicySpec(out); err != nil {
		t.Fatal(err)
	}
	if name := out.File.Rules[1].Name; len(name) != api.MaxRuleNameLength || !strings.HasSuffix(name, "/path") {
		t.Fatalf("split name %q", name)
	}
}

func TestExpandIdentityEnvRead(t *testing.T) {
	yes := true
	deny := identityRule("env", api.ActionDeny, api.IdentityTarget{EnvRead: &yes})
	deny.Mode = api.RuleEnforce
	lifted := identityRule("env-lifted", api.ActionDeny, api.IdentityTarget{EnvRead: &yes})
	lifted.Except = []api.IdentityException{{Target: &api.IdentityTarget{EnvRead: &yes}}}
	allow := identityRule("env-allow", api.ActionAllow, api.IdentityTarget{EnvRead: &yes})
	spec := api.PolicySpec{Containers: []string{"*"}, Mode: api.ModeEnforce,
		File:     &api.FileSection{DefaultByAccess: writesConfined()},
		Identity: &api.IdentitySection{Default: api.ActionAllow, Rules: []api.IdentityRule{deny, lifted, allow}}}
	out, report := expand(t, spec)
	if len(report.Notes) != 0 || len(report.OtherProcess) != 3 {
		t.Fatalf("report %+v", report)
	}
	plan, err := TranslateFile(out, nil, FileNode{}, IdentityFileRules{OtherProcess: report.OtherProcess, Provisioned: report.Provisioned})
	if err != nil {
		t.Fatal(err)
	}
	if r := fileRuleByName(plan, "env"); r == nil || !r.OtherProcess || !r.ProcessMemory || r.Mode != "enforce" || !readDenied(t, r, "/proc/1/environ") {
		t.Fatalf("deny %+v", r)
	}
	// An envRead except lifts every environ file, and the memory reads.
	if r := fileRuleByName(plan, "env-lifted"); r == nil || r.ProcessMemory || readDenied(t, r, "/proc/1/environ") || readDenied(t, r, "/proc/1/task/2/environ") {
		t.Fatalf("lifted %+v", r)
	}
	if r := fileRuleByName(plan, "env-allow"); r == nil || r.Action != "allow" || !r.OtherProcess || !r.ProcessMemory {
		t.Fatalf("allow %+v", r)
	}
	if plan.Report.NotReady != "" || len(plan.Report.Degraded) != 0 {
		t.Fatalf("report on a node that judges memory reads: %+v", plan.Report)
	}
	// A node whose kernel cannot judge the memory reads: the enforce deny is
	// degraded and not ready, an audit deny and an allow only noted; the
	// lifted rule judges no memory read, so it reports nothing.
	auditDeny := identityRule("env-audit", api.ActionDeny, api.IdentityTarget{EnvRead: &yes})
	auditDeny.Mode = api.RuleAudit
	spec.Identity.Rules = append(spec.Identity.Rules, auditDeny)
	out, report = expand(t, spec)
	gap, err := TranslateFile(out, nil, FileNode{ProcessMemoryUnavailable: "LSM hook ptrace_access_check has 3 arguments"},
		IdentityFileRules{OtherProcess: report.OtherProcess, Provisioned: report.Provisioned})
	if err != nil {
		t.Fatal(err)
	}
	if gap.Report.NotReady != "NotEnforceable" || len(gap.Report.Degraded) != 1 || gap.Report.Degraded[0].Rule != "env" ||
		gap.Report.Degraded[0].Reason != "envread-memory-unavailable" || gap.Report.Degraded[0].Effective != "enforce" {
		t.Fatalf("report on a node that cannot judge memory reads: %+v", gap.Report)
	}
	var noted []string
	for _, n := range gap.Report.NotEnforced {
		if strings.Contains(n, "envRead memory access") && strings.Contains(n, "ptrace_access_check has 3 arguments") {
			noted = append(noted, strings.Fields(n)[1])
		}
	}
	if !reflect.DeepEqual(noted, []string{"env:", "env-allow:", "env-audit:"}) {
		t.Fatalf("not enforced %q", gap.Report.NotEnforced)
	}
	// The flag stays on the envRead rules only.
	for _, r := range plan.Doc.Policy.File.Rules {
		if r.OtherProcess != report.OtherProcess[r.Name] {
			t.Errorf("rule %s otherProcess %v", r.Name, r.OtherProcess)
		}
		if r.ProcessMemory && !r.OtherProcess {
			t.Errorf("rule %s processMemory without otherProcess", r.Name)
		}
	}
}

// An identity deny default becomes deny rules at its mode and origin: reads
// of the identity classes (except the identity path allows and the service
// account token), egress to imds and envRead, each unless an allow rule
// allows its whole target. Nothing is degraded and the policy is ready.
func TestExpandIdentityDenyDefault(t *testing.T) {
	yes := true
	origin := "catalog/D1"
	deploy := identityRule("deploy-key", api.ActionAllow, api.IdentityTarget{Path: []string{"/root/.ssh/id_deploy"}})
	taken := identityRule("default/identity-paths", api.ActionDeny, api.IdentityTarget{Path: []string{"/etc/creds"}})
	spec := api.PolicySpec{Containers: []string{"*"}, Mode: api.ModeEnforce,
		Identity: &api.IdentitySection{Default: api.ActionDeny, DefaultOrigin: &origin, Rules: []api.IdentityRule{deploy, taken}}}
	out, report := expand(t, spec)
	if len(report.Notes) != 0 {
		t.Fatalf("report %+v", report)
	}
	plan, err := TranslateFile(out, nil, FileNode{}, IdentityFileRules{OtherProcess: report.OtherProcess, Provisioned: report.Provisioned})
	if err != nil {
		t.Fatal(err)
	}
	if plan.Report.NotReady != "" || len(plan.Report.Degraded) != 0 {
		t.Fatalf("file report %+v", plan.Report)
	}
	paths := fileRuleByName(plan, "default/identity-paths~1") // the name is taken
	if paths == nil || paths.Action != "deny" || paths.Mode != "" || paths.Origin == nil || *paths.Origin != origin {
		t.Fatalf("paths rule %+v", paths)
	}
	for _, p := range []string{"/root/.ssh/id_rsa", "/home/bob/.ssh/id_ed25519", "/root/.aws/credentials", "/app/.env",
		"/root/.config/gcloud/credentials.db", "/root/.azure/token"} {
		if !readDenied(t, paths, p) {
			t.Errorf("%s is not denied", p)
		}
	}
	token := "/var/run/secrets/kubernetes.io/serviceaccount/token"
	for _, p := range []string{token, "/run/secrets/kubernetes.io/serviceaccount/token",
		"/run/secrets/kubernetes.io/serviceaccount/..2026_12_24_10_00_00.1/token", "/root/.ssh/id_deploy", "/etc/passwd", "/root/.bashrc"} {
		if readDenied(t, paths, p) {
			t.Errorf("%s is denied", p)
		}
	}
	env := fileRuleByName(plan, "default/identity-envread")
	if env == nil || !env.OtherProcess || !env.ProcessMemory || !readDenied(t, env, "/proc/1/environ") || *env.Origin != origin {
		t.Fatalf("envRead rule %+v", env)
	}
	if out.Network == nil || len(out.Network.Rules) != 1 || out.Network.Rules[0].Name != "default/identity-imds" ||
		out.Network.Rules[0].Action != api.ActionDeny || !reflect.DeepEqual(out.Network.Rules[0].Target.DestClass, []string{"imds"}) ||
		out.Network.Rules[0].Mode != "" { // an empty mode is the policy mode
		t.Fatalf("network %+v", out.Network)
	}

	// An explicit deny of the token still denies it.
	tokenDeny := identityRule("no-token", api.ActionDeny, api.IdentityTarget{Path: []string{token}})
	spec.Identity.Rules = []api.IdentityRule{tokenDeny}
	out, report = expand(t, spec)
	plan, err = TranslateFile(out, nil, FileNode{}, IdentityFileRules{OtherProcess: report.OtherProcess, Provisioned: report.Provisioned})
	if err != nil {
		t.Fatal(err)
	}
	if r := fileRuleByName(plan, "no-token"); r == nil || !readDenied(t, r, token) || !readDenied(t, r, "/run/secrets/kubernetes.io/serviceaccount/token") {
		t.Fatalf("token deny %+v", r)
	}
	if readDenied(t, fileRuleByName(plan, "default/identity-paths"), token) {
		t.Fatal("the default denies the token")
	}

	// An audit default gives audit rules for imds and envRead too.
	spec.Identity = &api.IdentitySection{Default: api.ActionDeny, DefaultMode: api.RuleAudit}
	out, _ = expand(t, spec)
	if r := fileRuleByNameIn(out.File.Rules, "default/identity-envread"); r == nil || r.Mode != api.RuleAudit {
		t.Fatalf("audit envRead default %+v", r)
	}
	if out.Network == nil || len(out.Network.Rules) != 1 || out.Network.Rules[0].Name != "default/identity-imds" ||
		out.Network.Rules[0].Mode != api.RuleAudit {
		t.Fatalf("audit imds default %+v", out.Network)
	}

	// An imds or envRead allow suppresses its part; an audit default gives
	// audit rules and no degraded entry.
	spec.Identity = &api.IdentitySection{Default: api.ActionDeny, DefaultMode: api.RuleAudit, Rules: []api.IdentityRule{
		identityRule("imds-ok", api.ActionAllow, api.IdentityTarget{IMDS: &yes}),
		identityRule("env-ok", api.ActionAllow, api.IdentityTarget{EnvRead: &yes})}}
	out, report = expand(t, spec)
	plan, err = TranslateFile(out, nil, FileNode{}, IdentityFileRules{OtherProcess: report.OtherProcess, Provisioned: report.Provisioned})
	if err != nil || len(plan.Report.Degraded) != 0 || plan.Report.NotReady != "" {
		t.Fatalf("audit file report %+v %v", plan.Report, err)
	}
	for _, r := range out.File.Rules {
		if r.Name == "default/identity-envread" {
			t.Errorf("envRead default next to an envRead allow: %+v", r)
		}
		if r.Name == "default/identity-paths" && r.Mode != api.RuleAudit {
			t.Errorf("paths default mode %q", r.Mode)
		}
	}
	for _, r := range out.Network.Rules {
		if r.Name == "default/identity-imds" {
			t.Errorf("imds default next to an imds allow: %+v", r)
		}
	}
}

func fileRuleByNameIn(rules []api.FileRule, name string) *api.FileRule {
	for i := range rules {
		if rules[i].Name == name {
			return &rules[i]
		}
	}
	return nil
}

// At a stop, an identity-only deny default and a file-only policy that were
// Ready report Ready False (AgentStopping) like exec policies: the stop
// leaves no section policy Ready. The writer is told they carry no exec.
func TestStopReportingCoversSectionPolicies(t *testing.T) {
	ctx := context.Background()
	c, _, w, _ := setup(t)
	identity := identityPolicyObject("deny-default", api.PolicySpec{Containers: []string{"*"}, Mode: api.ModeEnforce,
		Identity: &api.IdentitySection{Default: api.ActionDeny}})
	file := identityPolicyObject("file-only", fileSpec(api.ActionAllow,
		fileRule("no-etc", api.ActionDeny, api.FileTarget{Access: []string{"write"}, PathTarget: api.PathTarget{Path: []string{"/etc/**"}}})))
	// Both expand to no file or network section.
	no := false
	allowDefault := identityPolicyObject("allow-default", api.PolicySpec{Containers: []string{"*"}, Mode: api.ModeEnforce,
		Identity: &api.IdentitySection{Default: api.ActionAllow}})
	imdsOff := identityPolicyObject("imds-off", api.PolicySpec{Containers: []string{"*"}, Mode: api.ModeEnforce,
		Identity: &api.IdentitySection{Default: api.ActionAllow, Rules: []api.IdentityRule{identityRule("imds-off", api.ActionDeny, api.IdentityTarget{IMDS: &no})}}})
	offSpec := fileSpec(api.ActionDeny)
	offSpec.Mode = api.ModeOff
	off := identityPolicyObject("off", offSpec)
	for _, obj := range []*unstructured.Unstructured{identity, file, allowDefault, imdsOff, off} {
		c.objects[objectKey(obj)] = obj
	}
	if err := c.SetBindings(ctx, []Binding{binding()}); err != nil {
		t.Fatal(err)
	}
	offBefore := w.reports["uid-off"].DeepCopy()
	for _, uid := range []string{"uid-deny-default", "uid-file-only", "uid-allow-default", "uid-imds-off"} {
		if r := w.reports[uid]; r == nil || r.Status.Conditions[0].Status != metav1.ConditionTrue {
			t.Fatalf("%s before the stop: %+v", uid, r)
		}
	}
	if err := c.StopReporting(ctx); err != nil {
		t.Fatal(err)
	}
	for _, uid := range []string{"uid-deny-default", "uid-file-only", "uid-allow-default", "uid-imds-off"} {
		got := w.reports[uid].Status
		if c := got.Conditions[0]; c.Status != metav1.ConditionFalse || c.Reason != AgentStoppingReason ||
			c.Message != agentStoppingWithdrawnMessage || got.AppliedGeneration != 0 {
			t.Fatalf("%s after the stop: %+v", uid, got)
		}
		if w.exec[uid] != "false" {
			t.Fatalf("%s written as exec %q", uid, w.exec[uid])
		}
	}
	// An Off policy enforces nothing: its report is not rewritten.
	if !reflect.DeepEqual(w.reports["uid-off"], offBefore) {
		t.Fatalf("off policy rewritten: %+v", w.reports["uid-off"])
	}
}

// DW1: an enforce identity deny default with no other section reaches the
// backend as file and network denies, and the policy is Ready with nothing
// degraded.
func TestControllerIdentityDenyDefaultIsReady(t *testing.T) {
	ctx := context.Background()
	c, backend, w, _ := setup(t)
	spec := api.PolicySpec{Containers: []string{"*"}, Mode: api.ModeEnforce, Identity: &api.IdentitySection{Default: api.ActionDeny}}
	obj := identityPolicyObject("deny-default", spec)
	c.objects[objectKey(obj)] = obj
	if err := c.SetBindings(ctx, []Binding{binding()}); err != nil {
		t.Fatal(err)
	}
	plan := backend.plans[bindingKey(binding())]
	if len(plan.Policies) != 1 || plan.Policies[0].File == nil || plan.Policies[0].Network == nil {
		t.Fatalf("plan %+v", plan)
	}
	for _, name := range []string{"default/identity-paths", "default/identity-envread"} {
		// An empty mode is the policy mode (enforce).
		if r := fileRuleByName(plan.Policies[0].File, name); r == nil || r.Action != "deny" || r.Mode != "" {
			t.Fatalf("%s: %+v", name, r)
		}
	}
	report := w.reports["uid-deny-default"]
	if report.Status.Conditions[0].Status != metav1.ConditionTrue || len(report.Status.Degraded) != 0 {
		t.Fatalf("status %+v", report.Status)
	}
}

// deadlineWriter records the order of the stop writes and spends the stop's
// deadline (cancel) at the first write of a policy without exec rules.
type deadlineWriter struct {
	cancel context.CancelFunc
	order  []bool // PolicyExecFrom of each write
}

func (w *deadlineWriter) WriteStatus(ctx context.Context, _ *api.SandboxPolicyNodeStatus) error {
	exec, _ := PolicyExecFrom(ctx)
	w.order = append(w.order, exec)
	if !exec {
		w.cancel()
	}
	return nil
}

// The stop writes every exec policy before the section-only ones, so section
// writes that spend the shared deadline cannot leave an exec policy Ready.
// With 10 of each, map order puts all exec policies first only once in
// C(20,10) = 184756 runs.
func TestStopReportingWritesExecPoliciesFirst(t *testing.T) {
	c, _, _, _ := setup(t)
	for i := range 10 {
		for name, spec := range map[string]api.PolicySpec{
			fmt.Sprintf("exec-%d", i): execSpec(),
			fmt.Sprintf("file-%d", i): fileSpec(api.ActionDeny),
		} {
			obj := identityPolicyObject(name, spec)
			c.objects[objectKey(obj)] = obj
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	w := &deadlineWriter{cancel: cancel}
	c.writer = w
	err := c.reportStopping(ctx, AgentStoppingReason, agentStoppingWithdrawnMessage)
	want := append(slices.Repeat([]bool{true}, 10), false)
	if !errors.Is(err, context.Canceled) || !slices.Equal(w.order, want) {
		t.Fatalf("stop writes (exec flag) %v, want %v; err %v", w.order, want, err)
	}
}
