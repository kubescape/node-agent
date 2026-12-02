//go:build linux && fence_retirement_helper && fence_retirement_provisioner && go1.27

// Copyright 2026 The Kubescape authors
// SPDX-License-Identifier: Apache-2.0

package integration

import (
	"encoding/json"
	"errors"
	"testing"

	rf "github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/restartfence"
)

// The serving binary decodes fence-provision's stdout without linking the
// provisioner. This contract test links it (fence_retirement_provisioner,
// test binary only; the fence-designated-build CI job runs it) and checks
// node-agent's decoder and unsupported-node reasons against IG's own type:
// every outcome IG can print decodes, and node-agent's "unsupported" is
// exactly IG's ErrUnsupportedNode mapping.
func TestFenceProvisionOutcomeContract(t *testing.T) {
	if fenceProvisionCreated != rf.NodeProvisionCreated || fenceProvisionNoOp != rf.NodeProvisionNoOp || fenceProvisionRefused != rf.NodeProvisionRefused {
		t.Fatal("outcome names differ from IG's")
	}
	// Hand-kept: sync this list (and the outcomes below) with the
	// NodeProvisionReason and NodeProvision* constants of IG's
	// gadgets/enforce_exec/restartfence/node_provision_linux.go at the pinned
	// version. IG exports no list of them (and builds that file only with
	// fence_retirement_provisioner), so a reason or outcome IG adds is not
	// caught here until it is added to this list.
	reasons := []rf.NodeProvisionReason{
		rf.ReasonInvalidRequest, rf.ReasonNotRoot, rf.ReasonBootUnknown, rf.ReasonRecordDirUntrusted,
		rf.ReasonUnsupportedArch, rf.ReasonBPFLSMInactive, rf.ReasonCgroupV1, rf.ReasonNodeCheckFailed,
		rf.ReasonFleetManaged, rf.ReasonRecordUntrusted, rf.ReasonGraphLocked, rf.ReasonGraphParent,
		rf.ReasonBootMismatch, rf.ReasonForeignEntry, rf.ReasonPendingSet, rf.ReasonUnadoptableGraph,
		rf.ReasonRetired, rf.ReasonRecordMismatch, rf.ReasonGraphNoRecord, rf.ReasonStaleRecord,
		rf.ReasonReclaimFailed, rf.ReasonCreateFailed, rf.ReasonRecordFailed, rf.ReasonCanceled,
	}
	var outcomes []rf.NodeProvisionOutcome
	for _, o := range []string{rf.NodeProvisionCreated, rf.NodeProvisionNoOp} {
		outcomes = append(outcomes, rf.NodeProvisionOutcome{Format: 1, Outcome: o, BootID: "b", Birth: "aa", ObjectSHA256: "bb", Recorded: true,
			Reclaimed: &rf.NodeReclaim{Kind: "retired", Set: "fence-v3-enrolled-v1", Counters: []rf.NodeCounter{{CgroupID: 7}}}})
	}
	for _, r := range reasons {
		outcomes = append(outcomes, rf.NodeProvisionOutcome{Format: 1, Outcome: rf.NodeProvisionRefused, Reason: r, Detail: "why", RecordError: "e"})
	}
	for _, want := range outcomes {
		raw, err := json.Marshal(want)
		if err != nil {
			t.Fatal(err)
		}
		got, err := decodeFenceProvisionOutcome(append(raw, '\n'))
		if err != nil {
			t.Fatalf("%s: %v", raw, err)
		}
		if got.Format != want.Format || got.Outcome != want.Outcome || got.Reason != string(want.Reason) || got.Detail != want.Detail ||
			got.BootID != want.BootID || got.Birth != want.Birth || got.ObjectSHA256 != want.ObjectSHA256 ||
			got.Recorded != want.Recorded || got.RecordError != want.RecordError || (got.Reclaimed == nil) != (want.Reclaimed == nil) {
			t.Fatalf("decoded %+v from %s", got, raw)
		}
		p := &execFenceProvision{outcome: got}
		if igUnsupported := errors.Is(want.Err(), rf.ErrUnsupportedNode); (p.unsupported() != "") != igUnsupported {
			t.Fatalf("%s: node-agent unsupported %q, IG ErrUnsupportedNode %v", want.Reason, p.unsupported(), igUnsupported)
		}
	}
}
