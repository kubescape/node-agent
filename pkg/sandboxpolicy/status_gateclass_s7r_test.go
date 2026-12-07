package sandboxpolicy

import (
	"context"
	"errors"
	"testing"

	api "github.com/kubescape/storage/pkg/apis/sandbox/v1alpha1"
)

// Every status write carries its policy's start-gate class (design §12.2):
// the start-gate status writer makes only Strict policies Degraded. An
// undescribed write is Strict (fail-closed).
func TestS7RStatusWritesCarryPolicyGate(t *testing.T) {
	ctx := context.Background()
	audit := policy("audit", "ns")
	audit.Spec.Mode = api.ModeAudit
	off := policy("off", "ns")
	off.Spec.Mode = api.ModeOff
	c, _, w, _ := setup(t, policy("strict", "ns"), audit, off)
	if err := c.SetBindings(ctx, []Binding{binding()}); err != nil {
		t.Fatal(err)
	}
	if err := c.InitialSync(ctx); err != nil {
		t.Fatal(err)
	}
	for uid, want := range map[string]PolicyGateClass{"strict": PolicyGateStrict, "audit": PolicyGateAudit, "off": PolicyGateOff} {
		if got, ok := w.gate[uid]; !ok || got != want {
			t.Fatalf("%s: gate class %v (written %v), want %v", uid, got, ok, want)
		}
	}
	for _, tc := range []struct {
		name string
		p    desiredPolicy
		want PolicyGateClass
	}{
		{"enforce exec", desiredPolicy{spec: api.PolicySpec{Mode: api.ModeEnforce, Exec: &api.ExecSection{}}}, PolicyGateStrict},
		{"enforce no section", desiredPolicy{spec: api.PolicySpec{Mode: api.ModeEnforce}}, PolicyGateStrict},
		{"enforce http only", desiredPolicy{spec: api.PolicySpec{Mode: api.ModeEnforce, HTTP: &api.HTTPSection{}}}, PolicyGateAudit},
		{"audit", desiredPolicy{spec: api.PolicySpec{Mode: api.ModeAudit, File: &api.FileSection{}}}, PolicyGateAudit},
		{"audit with enforce rule", desiredPolicy{spec: api.PolicySpec{Mode: api.ModeAudit, Exec: &api.ExecSection{DefaultMode: api.RuleEnforce}}}, PolicyGateStrict},
		{"off", desiredPolicy{spec: api.PolicySpec{Mode: api.ModeOff, Exec: &api.ExecSection{}}}, PolicyGateOff},
		{"invalid", desiredPolicy{err: errors.New("decode"), spec: api.PolicySpec{Mode: api.ModeAudit}}, PolicyGateStrict},
		{"invalid off", desiredPolicy{err: errors.New("decode"), spec: api.PolicySpec{Mode: api.ModeOff}}, PolicyGateStrict},
	} {
		if got := tc.p.gateClass(); got != tc.want {
			t.Fatalf("%s: gate class %v, want %v", tc.name, got, tc.want)
		}
	}
	if got := PolicyGateFrom(ctx); got != PolicyGateStrict {
		t.Fatalf("undescribed write: %v, want Strict", got)
	}
}
