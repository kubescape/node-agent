//go:build linux && fence_retirement_helper && go1.27

// Copyright 2026 The Kubescape authors
// SPDX-License-Identifier: Apache-2.0

package integration

import (
	"context"
	"errors"
	"fmt"
	"os"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
	_ "unsafe" // go:linkname

	"github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/fullruntime"
	rf "github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/restartfence"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/runtime/local"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy/igbackend"
	api "github.com/kubescape/storage/pkg/apis/sandbox/v1alpha1"
	"golang.org/x/sys/unix"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	orasoci "oras.land/oras-go/v2/content/oci"
)

// TestExecFenceSwitchKernel runs the live Strict to Audit switch (SUB-10615)
// on a real exec restart fence and the shared product engine, for one CRI
// pod under a kubelet pod cgroup, in the controller's order (census,
// BeforeReplace, native publication through the fence's guard,
// VerifyAndMove). It changes the HOST (fence graph, BPF LSM programs): run
// it only on a disposable BPF LSM VM, as root; see
// docs/features/sandbox-policy-kernel-e2e.md.
//
// FENCE_SWITCH_PHASE:
//   - clean: Strict is enforced and handed over (child Strict, bound); the
//     switch publishes Audit with no refence and weakens the child with
//     IG's CommitClassWeaken (child Audit, bound at the new generation);
//     the denied path then runs (would-deny). After a graceful stop the
//     Audit child allows every exec.
//   - kill: as clean, but the process kills itself (SIGKILL) after the
//     Audit publication committed and before VerifyAndMove.
//   - after-kill: a new agent process adopts the fence. The child is still
//     Strict and bound to the dead incarnation, so every exec in the
//     container is refused until this agent's Audit route commits and the
//     fence releases the child (fenceAdoptedReleasePhase, below).
//
// Audit to Strict (SUB-10616), each from an Audit route handed over to this
// incarnation (child Audit, bound):
//   - strengthen: the Strict plan with the intent: the census keeps the
//     child Audit (no refence), the class-change guard strengthens it in
//     place (StrengthenChild: child Strict, still bound, at no point an
//     unbound Strict child), IG commits the class change and VerifyAndMove
//     moves the child to the Strict generation; the denied path is refused,
//     the allowed one runs.
//   - rollback: as strengthen, but a live process started by a would-deny
//     exec under Audit ("taint") is Audit history: the backend's census
//     reads it, IG refuses the class change at the commit
//     (ExecModeSwitchTaintedError), and RollbackClassStrengthen binds the
//     child Audit again (CommitClassWeaken at the committed Audit
//     generation); the denied path runs (Audit).
//   - release: as rollback, but the binding ends first (the route is
//     withdrawn, as when IG withdraws it): the rollback cannot attest an
//     Audit route and the Strict child denies every exec. The plan goes
//     back to Audit: ReleaseStrictChild refences the child and commits it
//     Off, the next census republishes it Audit, and every exec in the
//     container runs again with no restart.
//   - strengthen-kill: as strengthen, but the process kills itself right
//     after the guard strengthened the child, before IG's commit.
//   - after-strengthen-kill (and after-kill): a new process adopts the
//     fence: the child is Strict, bound to the dead incarnation, so every
//     exec in the container is refused (fail-closed). The policy is Audit:
//     the census adopts the child, the Audit route commits over it (still
//     refused), the fence releases it after IG attests the commit, and the
//     next census republishes it Audit: every exec runs, no restart
//     (fenceAdoptedReleasePhase).
//
// With the real controller on top (fenceControllerPhases), a fresh pod each:
//   - bind-audit: a failed attestation leaves the Audit child unbound; a
//     Strict edit does not switch while it fails, and switches the running
//     container at the first refresh after it heals (BindCommittedAudit).
//   - withdrawn: a switch is refused with the child strengthened (Strict,
//     bound) and its rollback pending; IG's session then withdraws the
//     route (injected: IG never does this to a committed route by itself).
//     Every exec then runs unchecked; the Audit edit releases the child.
//   - held-census: the first census is held (injected lease error), so the
//     Audit route is published with no fence child; a Strict edit then
//     creates the child Audit and switches the running container.
//   - adopted-edit (same pod, right after strengthen-kill): the Audit route
//     commits over the killed agent's Strict child and fails its
//     attestation (injected), so the child is not released; after a Strict
//     edit every exec stays denied until the route attests, then the child
//     is bound Audit and the running container switches.
//
// Environment: NODE_AGENT_FENCE_SWITCH_KERNEL_TEST=1, FENCE_PROVISION_BIN,
// FENCE_SWITCH_PHASE, FENCE_SWITCH_CONTAINER_ID, FENCE_SWITCH_PID and FENCE_SWITCH_POD_UID (a
// pods.sh serve pod created with POD_UID set), IG_EXEC_E2E_LAYOUT,
// IG_EXEC_E2E_IMAGE, IG_EXEC_E2E_DIGEST.
func TestExecFenceSwitchKernel(t *testing.T) {
	if os.Getenv("NODE_AGENT_FENCE_SWITCH_KERNEL_TEST") != "1" {
		t.Skip("set NODE_AGENT_FENCE_SWITCH_KERNEL_TEST=1 on a disposable BPF LSM host")
	}
	phase, bin := os.Getenv("FENCE_SWITCH_PHASE"), os.Getenv("FENCE_PROVISION_BIN")
	phases := []string{"clean", "kill", "after-kill", "strengthen", "rollback", "release", "strengthen-kill", "after-strengthen-kill", "bind-audit", "withdrawn", "held-census", "adopted-edit"}
	if os.Geteuid() != 0 || bin == "" || !slices.Contains(phases, phase) {
		t.Fatalf("needs root, FENCE_PROVISION_BIN and FENCE_SWITCH_PHASE (%s)", strings.Join(phases, " | "))
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()

	if p := runExecFenceProvision(ctx, bin, []string{"-node=kernel-test"}, execFenceProvisionTimeout); p.err != nil {
		t.Fatalf("provision: %s", p.String())
	}
	m := newExecFenceManager(ctx, "", "/proc", "/sys/fs/cgroup", openExecFence)
	if !m.Adopted() {
		fallback, cause := m.Fallback()
		t.Fatalf("fence not adopted: %v (%v %q)", m.Refusal(), fallback, cause)
	}
	if !m.ClassWeakenSupported() {
		t.Fatal("the real fence has no CommitClassWeaken")
	}

	b := fenceSwitchBinding(t)
	podRow := func(label string) rf.ChildState {
		t.Helper()
		for _, ref := range m.pods {
			state, ok, err := m.kernel.ReadPod(ref.ID)
			if err != nil || !ok {
				t.Fatalf("%s: read pod: %v %v", label, ok, err)
			}
			for _, c := range state.Children {
				if c.Identity == fenceBindingID(b) {
					t.Logf("ROW %s: mode %v owner %d generation %d fallback %v", label, c.Mode, c.Owner, c.Generation, state.Fallback)
					return c
				}
			}
		}
		t.Fatalf("%s: no fence child for the binding", label)
		return rf.ChildState{}
	}
	snapshot, err := m.kernel.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	self := snapshot.LiveIncarnation

	store, err := orasoci.New(os.Getenv("IG_EXEC_E2E_LAYOUT"))
	if err != nil {
		t.Fatal(err)
	}
	var profile *fullruntime.SharedProfile
	for _, pin := range fullruntime.SharedProductImagePins() {
		if pin.Image == os.Getenv("IG_EXEC_E2E_IMAGE") {
			profile = &pin.SharedProfile
		}
	}
	rt := local.New()
	if err := rt.Init(nil); err != nil {
		t.Fatal(err)
	}
	engine, err := igbackend.NewSharedProductEngine(ctx, rt, igbackend.SharedProductConfig{
		Image: igbackend.SharedProductImage{Image: os.Getenv("IG_EXEC_E2E_IMAGE"), ManifestDigest: os.Getenv("IG_EXEC_E2E_DIGEST"), Profile: profile},
		Store: store, ContainerdAddress: "/run/containerd/containerd.sock", ImageProcRoot: "/proc", ImageHostRoot: "/",
	}, func(err error) { t.Logf("engine report: %v", err) })
	if err != nil {
		t.Fatal(err)
	}
	// The capability comes from the image before any node starts: after a
	// restart the fence refuses a Strict-kept child's publication under any
	// plan but an adopted Audit one, so a binding may never start the node,
	// and the controller needs it to report ExecModeSwitchInterrupted
	// rather than ProtectionUnconfirmed.
	if !engine.ExecModeSwitchSupported() {
		t.Fatal("product engine does not advertise the class change before its node starts")
	}
	source, err := igbackend.NewContainerdFullSource("/run/containerd/containerd.sock", "/", "/proc", "/sys/fs/cgroup", igbackend.ImageIndexLimits{})
	if err != nil {
		t.Fatal(err)
	}
	verdicts := &deniedPathVerdicts{}
	full, err := igbackend.NewFull(engine, source, verdicts, func(err error) { t.Logf("backend report: %v", err) })
	if err != nil {
		t.Fatal(err)
	}
	attester := &failingAttester{FullBackend: full}
	m.SetAttester(attester)
	var guard igbackend.NativeChangeGuard = m
	if phase == "strengthen-kill" {
		guard = killAfterStrengthen{ExecFenceManager: m, row: func() rf.ChildState { return podRow("strengthened, before the commit") }}
	}
	if phase == "withdrawn" {
		guard = taintAfterStrengthen{ExecFenceManager: m, taint: func() { fenceSwitchCommand(ctx, t, b.PID, "taint"); attester.fail = true }}
	}
	if err := full.SetNativeChangeGuard(guard); err != nil {
		t.Fatal(err)
	}
	// publish runs one revision in the controller's order.
	publish := func(label string, plan sandboxpolicy.Plan, mayStrict bool, beforeMove func()) {
		t.Helper()
		c := sandboxpolicy.ExecFenceCandidate{Binding: b, Plan: plan, Known: true, Scope: true, MayStrict: mayStrict}
		if err := prepareAll(ctx, m, []sandboxpolicy.ExecFenceCandidate{c}); err != nil {
			t.Fatalf("%s: census: %v", label, err)
		}
		if err := m.BeforeReplace(ctx, b, plan.Revision); err != nil {
			t.Fatalf("%s: BeforeReplace: %v", label, err)
		}
		r, err := full.Replace(ctx, b, plan)
		if err != nil || !r.Committed || r.ProtectionUnconfirmed {
			t.Fatalf("%s: publication %+v %v", label, r, err)
		}
		if beforeMove != nil {
			beforeMove()
		}
		if err := m.VerifyAndMove(ctx, b, plan.Revision); err != nil {
			t.Fatalf("%s: VerifyAndMove: %v", label, err)
		}
	}

	if phase == "after-kill" || phase == "after-strengthen-kill" {
		fenceAdoptedReleasePhase(ctx, t, m, full, b, self, podRow)
		if _, err := m.ArmAndVerify(); err != nil {
			t.Logf("arm: %v", err)
		}
		closeCtx, closeCancel := context.WithTimeout(context.Background(), time.Minute)
		defer closeCancel()
		if err := full.Close(closeCtx); err != nil {
			t.Logf("backend close: %v", err)
		}
		_ = source.Close()
		_ = rt.Close()
		_ = m.Close()
		return
	}
	if phase == "bind-audit" || phase == "withdrawn" || phase == "held-census" || phase == "adopted-edit" {
		fenceControllerPhases(ctx, t, phase, m, full, attester, verdicts, b, self, podRow)
	}
	if phase == "strengthen" || phase == "rollback" || phase == "release" || phase == "strengthen-kill" {
		fenceStrengthenPhases(ctx, t, phase, m, full, b, self, podRow, publish)
	}
	if phase != "clean" && phase != "kill" {
		if _, err := m.ArmAndVerify(); err != nil {
			t.Logf("arm: %v", err)
		}
		closeCtx, closeCancel := context.WithTimeout(context.Background(), time.Minute)
		defer closeCancel()
		if err := full.Close(closeCtx); err != nil {
			t.Logf("backend close: %v", err)
		}
		_ = source.Close()
		_ = rt.Close()
		_ = m.Close()
		return
	}

	publish("strict", fenceSwitchPlan(api.ModeEnforce, "s1"), true, nil)
	strict := podRow("strict")
	if strict.Mode != rf.Strict || strict.Owner != self || strict.Generation == 0 {
		t.Fatalf("Strict child %+v, want Strict bound to this incarnation", strict)
	}
	if out := fenceSwitchProbe(ctx, t, b.PID); !strings.Contains(out, "deny rc=126") || !strings.Contains(out, "allow rc=0") {
		t.Fatalf("Strict: %q", out)
	}

	plan := fenceSwitchPlan(api.ModeAudit, "a1")
	plan.ExecClassChange = true
	var kill func()
	if phase == "kill" {
		kill = func() {
			row := podRow("committed, before the weaken")
			t.Logf("KILL after the commit: child mode %v generation %d", row.Mode, row.Generation)
			_ = syscall.Kill(os.Getpid(), syscall.SIGKILL)
			select {}
		}
	}
	publish("switch", plan, false, kill)
	audit := podRow("switched")
	if audit.Mode != rf.Audit || audit.Owner != self || audit.Generation <= strict.Generation {
		t.Fatalf("child after the switch %+v, want Audit bound past generation %d", audit, strict.Generation)
	}
	if out := fenceSwitchProbe(ctx, t, b.PID); !strings.Contains(out, "deny rc=0") || !strings.Contains(out, "allow rc=0") {
		t.Fatalf("Audit: %q", out)
	}

	// Graceful stop: arm, then close the backend. The child stays Audit
	// with no owner, so the fence allows every exec.
	if _, err := m.ArmAndVerify(); err != nil {
		t.Fatalf("arm: %v", err)
	}
	closeCtx, closeCancel := context.WithTimeout(context.Background(), time.Minute)
	defer closeCancel()
	if err := full.Close(closeCtx); err != nil {
		t.Logf("backend close: %v", err)
	}
	_ = source.Close()
	_ = rt.Close()
	if out := fenceSwitchProbe(ctx, t, b.PID); !strings.Contains(out, "deny rc=0") || !strings.Contains(out, "allow rc=0") {
		t.Fatalf("after the stop, Audit child: %q, want every exec allowed", out)
	}
	_ = m.Close()
}

// fenceAdoptedReleasePhase is after-kill and after-strengthen-kill: a new
// agent finds the child Strict, bound to the dead incarnation (every exec
// in the container refused), and the policy is Audit (reverted). Its
// census adopts the child (kept Strict), its Audit publication commits
// over it, and VerifyAndMove releases it once IG attests the committed
// route Audit (ExecFenceAdoptedError, Released); the next census
// republishes it Audit and every exec runs again, with no container
// restart (review round 21 #4). Before, the Audit publication was refused
// as keeps-Strict until the container restarted.
func fenceAdoptedReleasePhase(ctx context.Context, t *testing.T, m *ExecFenceManager, full *igbackend.FullBackend, b sandboxpolicy.Binding, self uint64, podRow func(string) rf.ChildState) {
	t.Helper()
	plan := fenceSwitchPlan(api.ModeAudit, "a2")
	audit := sandboxpolicy.ExecFenceCandidate{Binding: b, Plan: plan, Known: true, Scope: true}
	if err := prepareAll(ctx, m, []sandboxpolicy.ExecFenceCandidate{audit}); err != nil {
		t.Fatalf("census: %v", err)
	}
	row := podRow("after the kill")
	if row.Mode != rf.Strict || row.Owner == 0 || row.Owner == self {
		t.Fatalf("child after the kill: mode %v owner %d (this incarnation %d), want Strict bound to the dead one", row.Mode, row.Owner, self)
	}
	if out := fenceSwitchProbe(ctx, t, b.PID); !strings.Contains(out, "deny rc=126") || strings.Contains(out, "allow rc=0") {
		t.Fatalf("exec in the container after the kill: %q, want every exec refused", out)
	}
	if !m.AdoptedStrictChild(ctx, b) {
		t.Fatal("census did not adopt the dead incarnation's Strict child")
	}
	if err := m.BeforeReplace(ctx, b, plan.Revision); err != nil {
		t.Fatalf("Audit publication over the adopted child: %v, want admitted", err)
	}
	r, err := full.Replace(ctx, b, plan)
	if err != nil || !r.Committed {
		t.Fatalf("Audit publication: %+v %v", r, err)
	}
	if out := fenceSwitchProbe(ctx, t, b.PID); !strings.Contains(out, "deny rc=126") || strings.Contains(out, "allow rc=0") {
		t.Fatalf("exec after the Audit commit, before the release: %q, want every exec refused (child still Strict)", out)
	}
	var adopted *sandboxpolicy.ExecFenceAdoptedError
	if err := m.VerifyAndMove(ctx, b, plan.Revision); !errors.As(err, &adopted) || !adopted.Released {
		t.Fatalf("VerifyAndMove: %v, want the adopted child released", err)
	}
	if row := podRow("released"); row.Mode != rf.Off {
		t.Fatalf("released child %+v, want Off", row)
	}
	if err := prepareAll(ctx, m, []sandboxpolicy.ExecFenceCandidate{audit}); err != nil {
		t.Fatalf("republish census: %v", err)
	}
	if row := podRow("republished"); row.Mode != rf.Audit || !m.StrictChildReleased(ctx, b) {
		t.Fatalf("republished child %+v, released %v, want Audit", row, m.StrictChildReleased(ctx, b))
	}
	if out := fenceSwitchProbe(ctx, t, b.PID); !strings.Contains(out, "deny rc=0") || !strings.Contains(out, "allow rc=0") {
		t.Fatalf("exec after the release: %q, want every exec run (Audit), no container restart", out)
	}
}

// killAfterStrengthen is the fence as the backend's guard, killing the
// process (SIGKILL) right after the class-change guard strengthened the
// child, before IG commits the Strict publication.
type killAfterStrengthen struct {
	*ExecFenceManager
	row func() rf.ChildState
}

func (k killAfterStrengthen) BeforeNativeClassChange(ctx context.Context, b sandboxpolicy.Binding, revision string) (bool, error) {
	kept, err := k.ExecFenceManager.BeforeNativeClassChange(ctx, b, revision)
	row := k.row()
	fmt.Printf("KILL after the strengthen: kept %v err %v child mode %v owner %d\n", kept, err, row.Mode, row.Owner)
	_ = syscall.Kill(os.Getpid(), syscall.SIGKILL)
	select {}
}

// fenceStrengthenPhases runs the Audit to Strict phases from an Audit route
// handed over to this incarnation.
func fenceStrengthenPhases(ctx context.Context, t *testing.T, phase string, m *ExecFenceManager, full *igbackend.FullBackend, b sandboxpolicy.Binding, self uint64,
	podRow func(string) rf.ChildState, publish func(string, sandboxpolicy.Plan, bool, func())) {
	t.Helper()
	publish("audit", fenceSwitchPlan(api.ModeAudit, "a1"), false, nil)
	audit := podRow("audit")
	if audit.Mode != rf.Audit || audit.Owner != self || audit.Generation == 0 {
		t.Fatalf("Audit child %+v, want Audit bound to this incarnation", audit)
	}
	if out := fenceSwitchProbe(ctx, t, b.PID); !strings.Contains(out, "deny rc=0") || !strings.Contains(out, "allow rc=0") {
		t.Fatalf("Audit: %q", out)
	}
	refused := phase == "rollback" || phase == "release"
	if refused {
		if out := fenceSwitchCommand(ctx, t, b.PID, "taint"); !strings.Contains(out, "taint rc=0") {
			t.Fatalf("taint: %q", out)
		}
		defer fenceSwitchCommand(ctx, t, b.PID, "untaint")
	}
	census, err := full.ExecStrictEligibility(ctx, b)
	t.Logf("CENSUS %+v eligible %v err %v", census, census.Eligible(), err)
	if err != nil || census.Eligible() != !refused {
		t.Fatalf("census %+v err %v, want eligible %v", census, err, !refused)
	}

	plan := fenceSwitchPlan(api.ModeEnforce, "s1")
	plan.ExecClassChange = true
	c := sandboxpolicy.ExecFenceCandidate{Binding: b, Plan: plan, Known: true, Scope: true, MayStrict: true}
	if err := prepareAll(ctx, m, []sandboxpolicy.ExecFenceCandidate{c}); err != nil {
		t.Fatalf("census: %v", err)
	}
	if row := podRow("prepared"); row.Mode != rf.Audit || row.Owner != self {
		t.Fatalf("prepared child %+v, want Audit and bound (no refence)", row)
	}
	if err := m.BeforeReplace(ctx, b, plan.Revision); err != nil {
		t.Fatalf("BeforeReplace: %v", err)
	}
	r, err := full.Replace(ctx, b, plan)
	if phase == "release" {
		fenceReleasePhase(ctx, t, m, full, b, self, podRow, r, err)
		return
	}
	if phase == "rollback" {
		var tainted *sandboxpolicy.ExecModeSwitchTaintedError
		if r.Committed || !errors.As(err, &tainted) {
			t.Fatalf("tainted switch: %+v %v, want IG's census refusal", r, err)
		}
		t.Logf("REFUSED %v", err)
		if row := podRow("refused"); row.Mode != rf.Strict || row.Owner != self {
			t.Fatalf("child after the refusal %+v, want Strict and bound (strengthened)", row)
		}
		if err := m.RollbackClassStrengthen(ctx, b); err != nil {
			t.Fatalf("rollback: %v", err)
		}
		if row := podRow("rolled back"); row.Mode != rf.Audit || row.Owner != self || row.Generation != audit.Generation {
			t.Fatalf("child after the rollback %+v, want Audit bound at generation %d", row, audit.Generation)
		}
		if out := fenceSwitchProbe(ctx, t, b.PID); !strings.Contains(out, "deny rc=0") || !strings.Contains(out, "allow rc=0") {
			t.Fatalf("after the rollback: %q, want Audit", out)
		}
		return
	}
	if err != nil || !r.Committed || r.ProtectionUnconfirmed {
		t.Fatalf("switch publication %+v %v", r, err)
	}
	if err := m.VerifyAndMove(ctx, b, plan.Revision); err != nil {
		t.Fatalf("VerifyAndMove: %v", err)
	}
	strict := podRow("switched")
	if strict.Mode != rf.Strict || strict.Owner != self || strict.Generation <= audit.Generation {
		t.Fatalf("child after the switch %+v, want Strict bound past generation %d", strict, audit.Generation)
	}
	if out := fenceSwitchProbe(ctx, t, b.PID); !strings.Contains(out, "deny rc=126") || !strings.Contains(out, "allow rc=0") {
		t.Fatalf("Strict after the switch: %q", out)
	}
}

// fenceReleasePhase is the release phase after IG refused the tainted
// switch (the child strengthened, Strict and bound).
func fenceReleasePhase(ctx context.Context, t *testing.T, m *ExecFenceManager, full *igbackend.FullBackend, b sandboxpolicy.Binding, self uint64,
	podRow func(string) rf.ChildState, r sandboxpolicy.ReplaceResult, err error) {
	t.Helper()
	if r.Committed || !errors.As(err, new(*sandboxpolicy.ExecModeSwitchTaintedError)) {
		t.Fatalf("tainted switch: %+v %v, want IG's census refusal", r, err)
	}
	if row := podRow("refused"); row.Mode != rf.Strict || row.Owner != self {
		t.Fatalf("child after the refusal %+v, want Strict and bound (strengthened)", row)
	}
	// The binding ends: its route is withdrawn with the child strengthened.
	w, err := full.Withdraw(ctx, b)
	t.Logf("WITHDRAW %+v %v", w, err)
	if err != nil {
		t.Fatalf("withdraw: %v", err)
	}
	if err := m.RollbackClassStrengthen(ctx, b); !errors.Is(err, sandboxpolicy.ErrExecFenceRouteGone) {
		t.Fatalf("rollback with the route withdrawn: %v, want ErrExecFenceRouteGone", err)
	}
	audit := fenceSwitchPlan(api.ModeAudit, "a2")
	if err := prepareAll(ctx, m, []sandboxpolicy.ExecFenceCandidate{{Binding: b, Plan: audit, Known: true, Scope: true}}); err != nil {
		t.Fatalf("Audit census: %v", err)
	}
	if row := podRow("reverted to Audit"); row.Mode != rf.Strict {
		t.Fatalf("child after the Audit census %+v, want kept Strict", row)
	}
	if out := fenceSwitchProbe(ctx, t, b.PID); !strings.Contains(out, "allow rc=126") {
		t.Fatalf("Strict child with the route gone: %q, want every exec denied", out)
	}
	if err := m.ReleaseStrictChild(ctx, b); err != nil {
		t.Fatalf("release: %v", err)
	}
	if row := podRow("released"); row.Mode != rf.Off || row.Owner != 0 {
		t.Fatalf("child after the release %+v, want Off and unbound", row)
	}
	audit.Revision = "a3"
	if err := prepareAll(ctx, m, []sandboxpolicy.ExecFenceCandidate{{Binding: b, Plan: audit, Known: true, Scope: true}}); err != nil {
		t.Fatalf("republish census: %v", err)
	}
	if row := podRow("republished"); row.Mode != rf.Audit || !m.StrictChildReleased(ctx, b) {
		t.Fatalf("child after the republish %+v released %v, want Audit", row, m.StrictChildReleased(ctx, b))
	}
	if out := fenceSwitchProbe(ctx, t, b.PID); !strings.Contains(out, "deny rc=0") || !strings.Contains(out, "allow rc=0") {
		t.Fatalf("after the release: %q, want every exec allowed with no restart", out)
	}
}

// failingAttester is the backend as the fence's attester; every attestation
// fails while fail is set.
type failingAttester struct {
	*igbackend.FullBackend
	fail bool
}

var errAttesterInjected = errors.New("injected attestation failure")

func (a *failingAttester) AttestFenceGeneration(ctx context.Context, b sandboxpolicy.Binding, revision string) (uint64, error) {
	if a.fail {
		return 0, errAttesterInjected
	}
	return a.FullBackend.AttestFenceGeneration(ctx, b, revision)
}

func (a *failingAttester) AttestCommittedAuditGeneration(ctx context.Context, b sandboxpolicy.Binding) (uint64, error) {
	if a.fail {
		return 0, errAttesterInjected
	}
	return a.FullBackend.AttestCommittedAuditGeneration(ctx, b)
}

// taintAfterStrengthen gives the container Audit history right after the
// guard strengthened the child, so IG's census at the commit refuses the
// switch that the controller's own census read as eligible.
type taintAfterStrengthen struct {
	*ExecFenceManager
	taint func()
}

func (g taintAfterStrengthen) BeforeNativeClassChange(ctx context.Context, b sandboxpolicy.Binding, revision string) (bool, error) {
	kept, err := g.ExecFenceManager.BeforeNativeClassChange(ctx, b, revision)
	g.taint()
	return kept, err
}

// igWithdrawLiveRoute is IG's own route withdrawal (the kernel command and
// the session's terminal latch) without ending the session.
//
//go:linkname igWithdrawLiveRoute github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/fullruntime.(*BindingSession).withdrawLiveRoute
func igWithdrawLiveRoute(*fullruntime.BindingSession, context.Context) error

// fenceIGSession is the backend's only live IG session (unexported fields).
func fenceIGSession(t *testing.T, full *igbackend.FullBackend) *fullruntime.BindingSession {
	t.Helper()
	records := reflect.ValueOf(full).Elem().FieldByName("records")
	if records.Len() != 1 {
		t.Fatalf("%d backend records, want 1", records.Len())
	}
	it := records.MapRange()
	it.Next()
	session := it.Value().Elem().FieldByName("instance").Elem().Elem().FieldByName("session").Elem()
	if session.Type() != reflect.TypeFor[*fullruntime.BindingSession]() {
		t.Fatalf("session is a %v", session.Type())
	}
	return (*fullruntime.BindingSession)(session.UnsafePointer())
}

// fenceControllerPhases is bind-audit, withdrawn and held-census: policy edits and
// refreshes of the real controller over the fence, the backend and IG.
func fenceControllerPhases(ctx context.Context, t *testing.T, phase string, m *ExecFenceManager, full *igbackend.FullBackend, attester *failingAttester, verdicts *deniedPathVerdicts,
	b sandboxpolicy.Binding, self uint64, podRow func(string) rf.ChildState) {
	t.Helper()
	policy := func(mode api.PolicyMode, generation int64) *unstructured.Unstructured {
		compiled := fenceSwitchPlan(mode, "").Policies[0]
		raw, err := runtime.DefaultUnstructuredConverter.ToUnstructured(&api.SandboxPolicy{TypeMeta: metav1.TypeMeta{APIVersion: api.SchemeGroupVersion.String(), Kind: "SandboxPolicy"},
			ObjectMeta: metav1.ObjectMeta{Name: compiled.Identity.Name, Namespace: compiled.Identity.Namespace, UID: compiled.Identity.UID, Generation: generation},
			Spec:       api.SandboxPolicySpec{PolicySpec: api.PolicySpec{Containers: []string{"*"}, Mode: mode, Exec: &compiled.Exec}}})
		if err != nil {
			t.Fatal(err)
		}
		return &unstructured.Unstructured{Object: raw}
	}
	client := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), map[schema.GroupVersionResource]string{sandboxpolicy.PolicyGVR: "SandboxPolicyList", sandboxpolicy.ClusterPolicyGVR: "ClusterSandboxPolicyList", sandboxpolicy.ClassesGVR: "SandboxPolicyClassesList"})
	policies := client.Resource(sandboxpolicy.PolicyGVR).Namespace("rc")
	if _, err := policies.Create(ctx, policy(api.ModeAudit, 1), metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	sections, err := sandboxpolicy.NewSectionBackend(full, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	status, now := &capturingStatusWriter{}, time.Now()
	controller, err := sandboxpolicy.NewController(client, sections, nil, status, sandboxpolicy.Options{Node: api.NodeReference{Name: "node", UID: "node-uid"}, AgentNamespace: "agent", ExecFence: m, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	edit := func(mode api.PolicyMode, generation int64) {
		if _, err := policies.Update(ctx, policy(mode, generation), metav1.UpdateOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	condition := func(name string) metav1.Condition {
		for _, c := range status.got.Status.Conditions {
			if c.Type == name {
				return c
			}
		}
		return metav1.Condition{}
	}
	// refresh is one refresh, a retry backoff after the last.
	refresh := func(label string) {
		t.Helper()
		now = now.Add(10 * time.Minute)
		err := controller.Refresh(ctx, func(context.Context, func(sandboxpolicy.Binding) bool) ([]sandboxpolicy.Binding, error) {
			return []sandboxpolicy.Binding{b}, nil
		})
		r, e := condition("Ready"), condition(sandboxpolicy.ExecStrictEligible)
		t.Logf("REFRESH %s: err %v\n  Ready %s/%s %s\n  ExecStrictEligible %s/%s %s", label, err, r.Status, r.Reason, r.Message, e.Status, e.Reason, e.Message)
	}
	// probe checks the exec outcomes (the denied path's exit code; the
	// allowed one runs) and whether IG judged the denied path (a verdict).
	probe := func(label, deny string, judged bool) {
		t.Helper()
		before := verdicts.n.Load()
		if out := fenceSwitchProbe(ctx, t, b.PID); !strings.Contains(out, "deny rc="+deny+"\n") || !strings.Contains(out, "allow rc=0\n") {
			t.Fatalf("%s: %q, want the denied path rc %s and the allowed one run", label, out, deny)
		}
		for deadline := time.Now().Add(3 * time.Second); verdicts.n.Load() == before && time.Now().Before(deadline); {
			time.Sleep(50 * time.Millisecond)
		}
		if got := verdicts.n.Load() > before; got != judged {
			t.Fatalf("%s: IG verdict on the denied path %v, want %v", label, got, judged)
		}
	}
	// step refreshes once and checks the child, the execs and Ready.
	step := func(label string, mode rf.Mode, bound bool, deny string, judged bool, ready metav1.ConditionStatus) {
		t.Helper()
		refresh(label)
		if row := podRow(label); row.Mode != mode || (row.Owner == self) != bound {
			t.Fatalf("%s: child %+v, want mode %v bound %v", label, row, mode, bound)
		}
		probe(label, deny, judged)
		r, e := condition("Ready"), condition(sandboxpolicy.ExecStrictEligible)
		if r.Status != ready || e.Status == metav1.ConditionTrue {
			t.Fatalf("%s: Ready %q, want %q; ExecStrictEligible %q, want not True", label, r.Status, ready, e.Status)
		}
	}
	if phase == "held-census" {
		held := &holdingValidator{Validator: m.validator, held: true}
		m.validator = held
		refresh("first census held")
		if r := condition("Ready"); r.Status != metav1.ConditionFalse || !m.NativeOnly(ctx, b) {
			t.Fatalf("held census: Ready %s, native-only %v, want False and no fence child", r.Status, m.NativeOnly(ctx, b))
		}
		probe("first census held", "0", true)
		held.held = false
		edit(api.ModeEnforce, 2)
		step("Strict edit", rf.Strict, true, "126", true, metav1.ConditionTrue)
		return
	}
	if phase == "adopted-edit" {
		// denied: the killed agent's Strict child denies every exec.
		denied := func(label string) {
			t.Helper()
			refresh(label)
			if row := podRow(label); row.Mode != rf.Strict || row.Owner == 0 || row.Owner == self {
				t.Fatalf("%s: child %+v, want Strict bound to the dead incarnation", label, row)
			}
			if out := fenceSwitchProbe(ctx, t, b.PID); !strings.Contains(out, "deny rc=126") || !strings.Contains(out, "allow rc=126") {
				t.Fatalf("%s: %q, want every exec refused", label, out)
			}
			if r := condition("Ready"); r.Status != metav1.ConditionFalse || !saysDenied(r.Message) {
				t.Fatalf("%s: Ready %s %q, want False and every exec said denied", label, r.Status, r.Message)
			}
		}
		attester.fail = true
		denied("audit committed, not attested")
		edit(api.ModeEnforce, 2)
		denied("Strict edit, attestation still failing")
		attester.fail = false
		step("healed", rf.Strict, true, "126", true, metav1.ConditionTrue)
		return
	}
	step("audit", rf.Audit, true, "0", true, metav1.ConditionTrue)
	if phase == "bind-audit" {
		attester.fail = true
		step("attestation failed", rf.Audit, false, "0", true, metav1.ConditionFalse)
		edit(api.ModeEnforce, 2)
		step("Strict edit, attestation still failing", rf.Audit, false, "0", true, metav1.ConditionFalse)
		if e := condition(sandboxpolicy.ExecStrictEligible); e.Status != metav1.ConditionUnknown || !strings.Contains(e.Message, errAttesterInjected.Error()) {
			t.Fatalf("ExecStrictEligible %s %q, want Unknown with the cause", e.Status, e.Message)
		}
		attester.fail = false
		step("healed", rf.Strict, true, "126", true, metav1.ConditionTrue)
		return
	}
	defer fenceSwitchCommand(ctx, t, b.PID, "untaint")
	edit(api.ModeEnforce, 2)
	step("switch refused, rollback pending", rf.Strict, true, "0", true, metav1.ConditionFalse)
	if err := igWithdrawLiveRoute(fenceIGSession(t, full), ctx); err != nil {
		t.Fatalf("IG withdrawal: %v", err)
	}
	attester.fail = false
	step("route withdrawn", rf.Strict, true, "0", false, metav1.ConditionFalse)
	if r := condition("Ready"); !strings.Contains(r.Message, "IG withdrew this exec binding") {
		t.Fatalf("Ready %q, want the withdrawal named", r.Message)
	}
	edit(api.ModeAudit, 3)
	// The release needs a census that classified the container Audit, so it
	// comes at the refresh after the edit's; the same refresh republishes
	// the child. IG refuses the cgroup for the container's life: no exec is
	// judged until it restarts, and Ready stays False.
	step("Audit edit", rf.Strict, true, "0", false, metav1.ConditionFalse)
	step("released", rf.Audit, false, "0", false, metav1.ConditionFalse)
}

// holdingValidator refuses every lease while held, which holds the census.
type holdingValidator struct {
	igbackend.Validator
	held bool
}

func (v *holdingValidator) Acquire(ctx context.Context, b sandboxpolicy.Binding) (igbackend.Lease, error) {
	if v.held {
		return nil, errors.New("injected lease error")
	}
	return v.Validator.Acquire(ctx, b)
}

// deniedPathVerdicts counts IG's verdicts on the probe's denied path.
type deniedPathVerdicts struct{ n atomic.Int64 }

func (d *deniedPathVerdicts) ReportVerdict(_ context.Context, v sandboxpolicy.Verdict) error {
	if v.TargetPath == "/tmp/x/true" {
		d.n.Add(1)
	}
	return nil
}

func fenceSwitchPlan(mode api.PolicyMode, revision string) sandboxpolicy.Plan {
	return sandboxpolicy.Plan{Revision: revision, Policies: []sandboxpolicy.CompiledPolicy{{
		Identity: sandboxpolicy.PolicyIdentity{UID: "uid-switch", Namespace: "rc", Name: "switch"}, Revision: revision, Mode: mode, RootRole: "root",
		Exec: api.ExecSection{Default: api.ActionAllow, Rules: []api.ExecRule{{Rule: api.Rule{Name: "deny-x", Action: api.ActionDeny}, Target: api.ExecTarget{PathTarget: api.PathTarget{Path: []string{"/tmp/x/true", "/tmp/x/sleep"}}}}}},
	}}}
}

// fenceSwitchBinding is the binding of the pods.sh serve pod.
func fenceSwitchBinding(t *testing.T) sandboxpolicy.Binding {
	t.Helper()
	id, uid := os.Getenv("FENCE_SWITCH_CONTAINER_ID"), os.Getenv("FENCE_SWITCH_POD_UID")
	pid := fenceSwitchPID(t, id)
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/cgroup", pid))
	if err != nil {
		t.Fatal(err)
	}
	var cg string
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "0::") {
			cg = strings.TrimPrefix(line, "0::")
		}
	}
	var cgroup, mountns unix.Stat_t
	if err := unix.Stat("/sys/fs/cgroup"+cg, &cgroup); err != nil {
		t.Fatal(err)
	}
	if err := unix.Stat(fmt.Sprintf("/proc/%d/ns/mnt", pid), &mountns); err != nil {
		t.Fatal(err)
	}
	return sandboxpolicy.Binding{Runtime: "containerd", ContainerID: id, PID: pid, CgroupID: cgroup.Ino, CgroupPath: cg, MountNamespace: mountns.Ino,
		ContainerName: "c", PodUID: types.UID(uid), Namespace: "rc", PodName: "slot-fsw", Kind: "regular"}
}

// fenceSwitchPID is the container's init PID (FENCE_SWITCH_PID, from
// crictl inspect).
func fenceSwitchPID(t *testing.T, _ string) uint32 {
	t.Helper()
	var pid uint32
	if _, err := fmt.Sscan(os.Getenv("FENCE_SWITCH_PID"), &pid); err != nil || pid == 0 {
		t.Fatalf("FENCE_SWITCH_PID: %v", err)
	}
	return pid
}

// fenceSwitchProbe runs the serve pod's "go" command once: it runs the
// denied path /tmp/x/true and the allowed /tmp/y/true and appends their
// exit codes ("deny rc=N", "allow rc=N") to /tmp/result.
func fenceSwitchProbe(ctx context.Context, t *testing.T, pid uint32) string {
	t.Helper()
	return fenceSwitchCommand(ctx, t, pid, "go")
}

// fenceSwitchCommand sends one serve pod command and returns what it
// appended to /tmp/result ("go": two lines, any other: one).
func fenceSwitchCommand(ctx context.Context, t *testing.T, pid uint32, cmd string) string {
	t.Helper()
	lines := 1
	if cmd == "go" {
		lines = 2
	}
	result := fmt.Sprintf("/proc/%d/root/tmp/result", pid)
	before, _ := os.ReadFile(result)
	fd, err := unix.Open(fmt.Sprintf("/proc/%d/root/tmp/ctl", pid), unix.O_WRONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("open the pod's control FIFO: %v", err)
	}
	_, err = unix.Write(fd, []byte(cmd+"\n"))
	unix.Close(fd)
	if err != nil {
		t.Fatal(err)
	}
	var out string
	for range 200 {
		data, _ := os.ReadFile(result)
		if out = strings.TrimPrefix(string(data), string(before)); strings.Count(out, "\n") >= lines || ctx.Err() != nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Logf("EXEC %s %q", cmd, out)
	return out
}
