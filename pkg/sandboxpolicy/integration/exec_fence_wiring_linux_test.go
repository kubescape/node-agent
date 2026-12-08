// Copyright 2026 The Kubescape authors
// SPDX-License-Identifier: Apache-2.0

package integration

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
	api "github.com/kubescape/storage/pkg/apis/sandbox/v1alpha1"
	"golang.org/x/sys/unix"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// NewService's exec fence wiring by runtime gate. A dormant fence never runs
// the provisioner or opens anything: with no fence-* entry it leaves no
// trace (no manager, the status writer unchanged and no controller
// ExecFence, a nil interface), and with one in either view it reports the
// leftover graph as orphaned. The active fence attaches (here refused: no
// enrollment, canceled context), wraps the status writer with the fence's
// status and classifies the refusal from both fence views (under the host
// root, and the injected parent the open uses), independent of the real
// host: a fence-* entry in either view is orphaned. Neither hands a refused
// fence to the controller (TestWireExecFenceControllerOnlyWhenAdopted covers
// the adopted manager).
func TestServiceExecFenceWiringByMode(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	inner := &sandboxpolicy.DynamicStatusWriter{}
	// The temporary host root and adoption parent stand in for the host
	// bpffs and the container's own /sys/fs/bpf; every probed path must be
	// under one of them.
	var probed []string
	prev := fenceFsType
	fenceFsType = func(p string) (int64, error) { probed = append(probed, p); return unix.BPF_FS_MAGIC, nil }
	t.Cleanup(func() { fenceFsType = prev })
	// The container's /sys/fs/bpf is the host bpffs (TestServiceExecFencePrivateBPFFS
	// covers a private one).
	stubFenceStatDev(t, func(string) (uint64, error) { return 1, nil })
	for _, tc := range []struct {
		name       string
		host, open []string // fence-* entries in each view
		want       execFenceFallback
		cause      string
	}{
		{"absent", nil, nil, execFenceUnavailable, "not provisioned"},
		{"pending set in both views", []string{"fence-v3-enrolled-v1_tmp"}, []string{"fence-v3-enrolled-v1_tmp"}, execFenceOrphaned, ""},
		{"graph only on the host", []string{"fence-v3-enrolled-v1"}, nil, execFenceOrphaned, ""},
		{"pending set only in the adoption view", nil, []string{"fence-v3-enrolled-v1_tmp"}, execFenceOrphaned, ""},
	} {
		for _, active := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s active=%v", tc.name, active), func(t *testing.T) {
				stubExecFenceGate(t, sandboxpolicy.ExecFenceGate{Active: active})
				// The dormant fence's IG inspection never reads this host's
				// bpffs in a unit test; here it is an armed graph.
				stubDormantRetired(t, func(context.Context) (bool, string) { return false, "" })
				stubFenceStatID(t, func(string) ([2]uint64, error) { return [2]uint64{1, 7}, nil })
				// A host root whose BPF LSM is active and whose cgroup mount is
				// absent (not provably v1): the class depends only on the fence-*
				// entries under it.
				host := t.TempDir()
				lsm := filepath.Join(host, "sys/kernel/security/lsm")
				if err := os.MkdirAll(filepath.Dir(lsm), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(lsm, []byte("capability,bpf\n"), 0o600); err != nil {
					t.Fatal(err)
				}
				adopt := t.TempDir()
				parent := filepath.Join(adopt, "kubescape")
				for dir, entries := range map[string][]string{filepath.Join(host, execFenceParent): tc.host, parent: tc.open} {
					for _, e := range entries {
						if err := os.MkdirAll(filepath.Join(dir, e), 0o700); err != nil {
							t.Fatal(err)
						}
					}
				}
				probed = nil
				// The provisioner runs only with the active fence, before the
				// open; a crashed child neither fails the wiring nor changes the
				// class, it only adds its cause.
				provisions := 0
				crashed := &execFenceProvision{err: errors.New("signal: segmentation fault")}
				fence, writer, controllerFence, err := serviceExecFence(ctx, host, parent, "/", inner, func(context.Context) *execFenceProvision {
					provisions++
					return crashed
				})
				if err != nil {
					t.Fatal(err)
				}
				if !active {
					if provisions != 0 {
						t.Fatalf("the dormant fence ran the provisioner %d times", provisions)
					}
					if tc.want != execFenceOrphaned {
						if fence != nil || writer != sandboxpolicy.StatusWriter(inner) || controllerFence != nil {
							t.Fatalf("dormant wiring: fence %v, writer %T, controller fence %v; want none", fence, writer, controllerFence)
						}
						return
					}
					if fence == nil || !fence.Dormant() || !errors.Is(fence.Refusal(), errExecFenceDormant) || fence.kernel != nil || controllerFence != nil {
						t.Fatalf("dormant fence %+v, controller fence %v: want a dormant manager", fence, controllerFence)
					}
					if got, cause := fence.Fallback(); got != execFenceOrphaned || !strings.HasPrefix(cause, "a fence graph is pinned on this node but the exec restart fence is not enabled") {
						t.Fatalf("dormant fallback %v %q, want orphaned", got, cause)
					}
					if w, ok := writer.(execFenceStatusWriter); !ok || w.inner != sandboxpolicy.StatusWriter(inner) || w.fence != execFenceStatus(fence) {
						t.Fatalf("dormant writer %#v: want the fence status over inner", writer)
					}
					return
				}
				if fence == nil || fence.Refusal() == nil || fence.kernel != nil || fence.Dormant() {
					t.Fatalf("active fence %v: want a refused manager without enrollment", fence)
				}
				w, ok := writer.(execFenceStatusWriter)
				if !ok || w.inner != sandboxpolicy.StatusWriter(inner) || w.fence != execFenceStatus(fence) {
					t.Fatalf("active writer %#v: want the fence status over inner", writer)
				}
				if len(probed) == 0 {
					t.Fatal("the host bpffs was not probed")
				}
				for _, p := range probed {
					if !strings.HasPrefix(p, host+string(filepath.Separator)) && !strings.HasPrefix(p, adopt) {
						t.Fatalf("probed %s outside the host root %s and the adoption parent %s", p, host, parent)
					}
				}
				got, cause := fence.Fallback()
				if got != tc.want || controllerFence != nil {
					t.Fatalf("fallback %v %q, controller fence %v; want %v and no controller fence", got, cause, controllerFence, tc.want)
				}
				// Where IG embeds a fence object (amd64, arm64) the canceled
				// open is refused after the object loads; elsewhere the
				// missing object names an unsupported node. The
				// provisioning summary is kept apart from the cause.
				if provisions != 1 || fence.ProvisionNote() != crashed.String() {
					t.Fatalf("provisioner ran %d times, note %q", provisions, fence.ProvisionNote())
				}
				if fenceObjectEmbedded() && cause != tc.cause {
					t.Fatalf("cause %q, want %q", cause, tc.cause)
				}
			})
		}
	}
}

func stubFenceStatDev(t *testing.T, fn func(string) (uint64, error)) {
	t.Helper()
	saved := fenceStatDev
	fenceStatDev = fn
	t.Cleanup(func() { fenceStatDev = saved })
}

// The fence view (the container's /sys/fs/bpf) must be the host bpffs: the
// host path is bpffs and both are the same filesystem (st_dev). The
// container's /run, which holds the per-boot record, must be the host /run
// (the same directory, device and inode; a tmpfs has no type to check, and a
// subdirectory of it has the same device: FU-S6-2). Any doubt is an error.
func TestExecFenceHostView(t *testing.T) {
	const host, view, run = "/host", "/sys/fs/bpf", "/run"
	statErr := errors.New("stat failed")
	hostViews := func(bpf uint64, run [2]uint64) map[string][2]uint64 {
		return map[string][2]uint64{"/host/sys/fs/bpf": {7}, view: {bpf}, "/host/run": {5, 11}, "/run": run}
	}
	bpfOnly := func(host, container uint64) map[string][2]uint64 {
		m := map[string][2]uint64{"/host/sys/fs/bpf": {host}, view: {container}}
		if host == 0 {
			delete(m, "/host/sys/fs/bpf")
		}
		if container == 0 {
			delete(m, view)
		}
		return m
	}
	for _, tc := range []struct {
		name    string
		fsType  int64
		fsErr   error
		devs    map[string][2]uint64 // bpffs paths: {device}; /run paths: {device, inode}
		devErr  string               // path whose stat fails
		errPart string               // "" : the host view
	}{
		{name: "host bpffs and /run", fsType: unix.BPF_FS_MAGIC, devs: hostViews(7, [2]uint64{5, 11})},
		{name: "host bpffs not mounted", fsType: unix.SYSFS_MAGIC, devs: bpfOnly(7, 7), errPart: "host bpffs not mounted"},
		{name: "host statfs fails", fsErr: statErr, errPart: "cannot verify the host bpffs"},
		{name: "private bpffs in the container", fsType: unix.BPF_FS_MAGIC, devs: bpfOnly(7, 9), errPart: "is not the host bpffs"},
		{name: "host stat fails", fsType: unix.BPF_FS_MAGIC, devs: bpfOnly(0, 7), devErr: "/host/sys/fs/bpf", errPart: "cannot verify the host bpffs"},
		{name: "container stat fails", fsType: unix.BPF_FS_MAGIC, devs: bpfOnly(7, 0), devErr: view, errPart: "cannot verify the container bpffs"},
		// /run: a custom mount set that drops the host /run loses the record
		// at every restart.
		{name: "private /run in the container", fsType: unix.BPF_FS_MAGIC, devs: hostViews(7, [2]uint64{6, 11}), errPart: "container /run is not the host /run (/host/run)"},
		// FU-S6-2: a /run bound from a subdirectory of the host /run (or
		// any directory on that tmpfs) has the host /run's device but
		// another inode.
		{name: "/run from a directory on the host /run tmpfs", fsType: unix.BPF_FS_MAGIC, devs: hostViews(7, [2]uint64{5, 12}), errPart: "container /run is not the host /run (/host/run)"},
		{name: "host /run stat fails", fsType: unix.BPF_FS_MAGIC, devs: hostViews(7, [2]uint64{5, 11}), devErr: "/host/run", errPart: "cannot verify the host /run at /host/run"},
		{name: "container /run stat fails", fsType: unix.BPF_FS_MAGIC, devs: hostViews(7, [2]uint64{5, 11}), devErr: "/run", errPart: "cannot verify the container /run at /run"},
		// The bpffs is checked first: a private bpffs is named even when /run
		// is private too.
		{name: "private bpffs and /run", fsType: unix.BPF_FS_MAGIC, devs: hostViews(9, [2]uint64{6, 11}), errPart: "is not the host bpffs"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			prev := fenceFsType
			fenceFsType = func(p string) (int64, error) {
				if p != "/host/sys/fs/bpf" {
					t.Fatalf("statfs of %s", p)
				}
				return tc.fsType, tc.fsErr
			}
			t.Cleanup(func() { fenceFsType = prev })
			stat := func(p string) ([2]uint64, error) {
				if p == tc.devErr {
					return [2]uint64{}, statErr
				}
				id, ok := tc.devs[p]
				if !ok {
					t.Fatalf("stat of %s", p)
				}
				return id, nil
			}
			// The bpffs half compares devices; the /run half the device
			// and inode.
			stubFenceStatDev(t, func(p string) (uint64, error) {
				if p == "/host/run" || p == run {
					t.Fatalf("device-only stat of %s", p)
				}
				id, err := stat(p)
				return id[0], err
			})
			stubFenceStatID(t, func(p string) ([2]uint64, error) {
				if p != "/host/run" && p != run {
					t.Fatalf("identity stat of %s", p)
				}
				return stat(p)
			})
			err := execFenceHostView(host, view, run)
			if (tc.errPart == "") != (err == nil) || (err != nil && !strings.Contains(err.Error(), tc.errPart)) {
				t.Fatalf("execFenceHostView: %v, want %q", err, tc.errPart)
			}
		})
	}
}

// A container whose /sys/fs/bpf is not the host bpffs (the validator mounted
// a private one), or whose /run is not the host /run (a custom mount set): the
// active fence neither runs the provisioner nor opens the fence, and
// fails closed as orphaned, never claiming restart protection from a graph or
// a per-boot record that dies with the container.
func TestServiceExecFencePrivateBPFFS(t *testing.T) {
	stubExecFenceGate(t, sandboxpolicy.ExecFenceGate{Active: true})
	prev := fenceFsType
	fenceFsType = func(string) (int64, error) { return unix.BPF_FS_MAGIC, nil }
	t.Cleanup(func() { fenceFsType = prev })
	for _, tc := range []struct {
		name, private, errPart string
	}{
		{name: "private bpffs", errPart: "is not the host bpffs"},
		{name: "private /run", private: execFenceRunView, errPart: "container /run is not the host /run"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			host, adopt := t.TempDir(), t.TempDir()
			parent := filepath.Join(adopt, "kubescape")
			private := tc.private
			if private == "" {
				private = adopt
			}
			stubFenceStatDev(t, func(p string) (uint64, error) {
				if p == private {
					return 2, nil
				}
				return 1, nil
			})
			stubFenceStatID(t, func(p string) ([2]uint64, error) {
				if p == private {
					return [2]uint64{2, 1}, nil
				}
				return [2]uint64{1, 1}, nil
			})
			inner := &sandboxpolicy.DynamicStatusWriter{}
			fence, writer, controllerFence, err := serviceExecFence(t.Context(), host, parent, "/", inner, func(context.Context) *execFenceProvision {
				t.Fatal("the provisioner ran on a private view")
				return nil
			})
			if err != nil || controllerFence != nil || fence == nil || fence.Adopted() || fence.kernel != nil {
				t.Fatalf("wiring: fence %v, controller fence %v, err %v; want a refused manager", fence, controllerFence, err)
			}
			if refusal := fence.Refusal(); refusal == nil || !strings.Contains(refusal.Error(), tc.errPart) {
				t.Fatalf("refusal %v: want the view error %q (the fence was not opened)", refusal, tc.errPart)
			}
			got, cause := fence.Fallback()
			if got != execFenceOrphaned || !strings.Contains(cause, "neither provisioned nor opened") || fence.ProvisionNote() != "" {
				t.Fatalf("fallback %v %q, note %q; want orphaned", got, cause, fence.ProvisionNote())
			}
			if _, ok := writer.(execFenceStatusWriter); !ok {
				t.Fatalf("writer %T", writer)
			}
			report := &api.SandboxPolicyNodeStatus{Status: &api.NodeStatus{AppliedGeneration: 5, Conditions: []metav1.Condition{
				{Type: "Ready", Status: metav1.ConditionTrue, Reason: "Reconciled"},
			}}}
			capture := &fenceStatusCapture{}
			if err := (execFenceStatusWriter{inner: capture, fence: fence}).WriteStatus(context.Background(), report); err != nil {
				t.Fatal(err)
			}
			ready, _ := condition(capture.last.Status, "Ready")
			degraded, _ := condition(capture.last.Status, "Degraded")
			viewErr := fence.Refusal().Error()
			wantMsg := "the exec restart fence was neither provisioned nor opened: " + viewErr + "; exec policies are enforced only while node-agent runs, and " + execFenceOrphanedStopNote + " until the node reboots or the fence is retired"
			if ready.Status != metav1.ConditionFalse || ready.Reason != ExecFenceOrphanedReason || degraded.Reason != ExecFenceOrphanedReason {
				t.Fatalf("Ready %+v Degraded %+v; want Ready False %s", ready, degraded, ExecFenceOrphanedReason)
			}
			if degraded.Message != wantMsg || strings.Count(degraded.Message, viewErr) != 1 || len(degraded.Message) >= api.MaxStatusDiagnosticLength {
				t.Fatalf("message %q (%d chars), want %q", degraded.Message, len(degraded.Message), wantMsg)
			}
		})
	}
}
