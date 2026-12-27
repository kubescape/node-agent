package igbackend

import (
	"context"
	"testing"

	"github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/fullruntime"
	api "github.com/kubescape/storage/pkg/apis/sandbox/v1alpha1"
)

// SUB-10871: an argv plan binds on an image that advertises argv facts
// (imageArgv, the enforce-exec-shared-argv annotation); TestSharedEngineRefusesArgvPlans
// covers the image without it.
func TestSharedEngineBindsArgvPlansOnArgvImage(t *testing.T) {
	for _, argv := range []*api.ArgvPredicate{{Contains: []string{"--x"}}, {Prefix: []string{"sh"}}} {
		f := newSharedFixture(t)
		f.engine.imageArgv = true
		plan := singlePlan()
		plan.Policies[0].Exec.Rules[1].Target.Argv = argv
		if _, err := f.backend.Replace(context.Background(), f.binding, plan); err != nil || len(f.node.sessions) != 1 {
			t.Fatalf("argv plan %+v on an argv image: %v, %d sessions", argv, err, len(f.node.sessions))
		}
	}
}

// The argv outcomes of a shared event get their own reason: the commit
// check (changed or unverified) on a fault, an argv over its bound on a
// fault or an uncertain decision. Other unknown facts keep theirs.
func TestFullVerdictArgvReasons(t *testing.T) {
	d := verdictDecoder(t, verdictPlan())
	d.sharedAuditFaults = true
	fault := RawFullVerdict{RawVerdict: RawVerdict{Generation: 7, Cgroup: 19, Deny: 1, Mode: 2, PathResult: -1}, Error: 2,
		Shared: true, ExecClass: 2, Pass: sharedVerdictPassUnknown, Uncertain: 1, LoadEpoch: 11}
	argv := fullruntime.SharedVerdictUnknownArgv
	for _, c := range []struct {
		name    string
		unknown uint32
		mode    uint32
		want    string
	}{
		{"changed, Strict", argv | fullruntime.SharedVerdictArgvChanged, 2, "argv_changed"},
		{"changed, Audit", argv | fullruntime.SharedVerdictArgvChanged, 1, "argv_changed"},
		{"unverified", argv | fullruntime.SharedVerdictArgvVerifyFault, 2, "argv_unverified"},
		{"over count", argv | fullruntime.SharedVerdictArgvOverCount, 2, "argv_over_bound"},
		{"over bytes", argv | fullruntime.SharedVerdictArgvOverBytes, 2, "argv_over_bound"},
		{"over bound with another unknown fact", argv | fullruntime.SharedVerdictArgvOverCount | fullruntime.SharedVerdictUnknownAncestors, 2, "operational_error"},
		{"read fault", argv | fullruntime.SharedVerdictArgvReadFault, 2, "operational_error"},
		{"reason bit without argv", fullruntime.SharedVerdictArgvChanged, 2, "operational_error"},
		{"other fact", fullruntime.SharedVerdictUnknownTargetPath, 2, "operational_error"},
	} {
		r := fault
		r.FactsUnknown, r.Mode, r.ExecClass = c.unknown, c.mode, c.mode
		v, err := d.Decode(r)
		if err != nil || v.Reason != c.want || v.Verdict != api.ActionDeny {
			t.Errorf("%s: %+v %v, want reason %s", c.name, v, err, c.want)
		}
	}
	// Audit isolation: an uncertain decision whose argv was over its bound.
	uncertain := fault
	uncertain.Error, uncertain.Deny, uncertain.Mode, uncertain.ExecClass, uncertain.Pass, uncertain.UncertainDeny = 0, 0, 1, 1, 0, 1
	uncertain.MatchedRules = [4]uint64{}
	uncertain.FactsUnknown = argv | fullruntime.SharedVerdictArgvOverBytes
	if v, err := d.Decode(uncertain); err != nil || v.Reason != "argv_over_bound" || !v.WouldDeny || v.MatchesComplete {
		t.Errorf("uncertain over bound: %+v %v", v, err)
	}
	uncertain.FactsUnknown = argv | fullruntime.SharedVerdictArgvOverBytes | fullruntime.SharedVerdictUnknownAncestors
	if v, err := d.Decode(uncertain); err != nil || v.Reason != "uncertain_facts" {
		t.Errorf("uncertain over bound with unknown ancestors: %+v %v", v, err)
	}
	uncertain.FactsUnknown = argv | fullruntime.SharedVerdictArgvInterp
	if v, err := d.Decode(uncertain); err != nil || v.Reason != "uncertain_facts" {
		t.Errorf("uncertain interpreter pass: %+v %v", v, err)
	}
}
