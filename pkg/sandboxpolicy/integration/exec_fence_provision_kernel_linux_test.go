//go:build linux && fence_designated_agent && fence_retirement_helper && go1.27

// Copyright 2026 The Kubescape authors
// SPDX-License-Identifier: Apache-2.0

package integration

import (
	"os"
	"testing"
)

// The child-process flow on a real kernel: IG's fence-provision command
// creates (or finds) this boot's graph and record, a second run is a no-op,
// and the designated open adopts the graph. It changes the HOST
// (/sys/fs/bpf/kubescape, /run/kubescape/fence-enrollment-v1): run it only
// on a disposable BPF LSM VM, as root, with the command built from this
// module's IG version, for example
//
//	go build -tags fence_retirement_helper,fence_retirement_provisioner -o /tmp/fence-provision \
//	  github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/restartfence/cmd/fence-provision
//	go test -exec "sudo env NODE_AGENT_FENCE_PROVISION_KERNEL_TEST=1 FENCE_PROVISION_BIN=/tmp/fence-provision" \
//	  -tags fence_designated_agent,fence_retirement_helper -run TestFenceProvisionKernel ./pkg/sandboxpolicy/integration/
//
// The graph is left registered but unarmed (Close without Arm); the next
// run on that boot is a no-op.
func TestFenceProvisionKernel(t *testing.T) {
	if os.Getenv("NODE_AGENT_FENCE_PROVISION_KERNEL_TEST") != "1" {
		t.Skip("set NODE_AGENT_FENCE_PROVISION_KERNEL_TEST=1 on a disposable BPF LSM host")
	}
	bin := os.Getenv("FENCE_PROVISION_BIN")
	if os.Geteuid() != 0 || bin == "" {
		t.Skip("needs root and FENCE_PROVISION_BIN")
	}
	first := runExecFenceProvision(t.Context(), bin, []string{"-node", "kernel-test"}, execFenceProvisionTimeout)
	if first.err != nil || (first.outcome.Outcome != fenceProvisionCreated && first.outcome.Outcome != fenceProvisionNoOp) || !first.outcome.Recorded {
		t.Fatalf("first run: %s (%+v)", first.String(), first.outcome)
	}
	second := runExecFenceProvision(t.Context(), bin, []string{"-node", "kernel-test"}, execFenceProvisionTimeout)
	if second.err != nil || second.outcome.Outcome != fenceProvisionNoOp || second.outcome.Birth != first.outcome.Birth {
		t.Fatalf("second run: %s (%+v)", second.String(), second.outcome)
	}
	m := newExecFenceManager(t.Context(), "", "/proc", "/sys/fs/cgroup", openExecFence)
	if !m.Adopted() {
		fallback, cause := m.Fallback()
		t.Fatalf("not adopted: %v (%v %q)", m.Refusal(), fallback, cause)
	}
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
}
