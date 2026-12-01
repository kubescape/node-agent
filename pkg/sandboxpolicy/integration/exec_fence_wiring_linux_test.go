// Copyright 2026 The Kubescape authors
// SPDX-License-Identifier: Apache-2.0

package integration

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
	api "github.com/kubescape/storage/pkg/apis/sandbox/v1alpha1"
	"golang.org/x/sys/unix"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// NewService's build-dependent exec fence wiring. The default build has no
// fence: no manager, the status writer unchanged and no controller ExecFence
// (a nil interface, so the controller never coordinates). The designated
// build attaches the fence (here refused: no enrollment, canceled context),
// wraps the status writer with the fence's status and classifies the refusal
// from both fence views (under the host root, and the injected parent the
// designated open uses), independent of the real host: a fence-* entry in
// either view is orphaned. A refused
// fence is not handed to the controller (TestWireExecFenceControllerOnlyWhenAdopted
// covers the adopted manager).
func TestServiceExecFenceWiringByBuild(t *testing.T) {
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
		t.Run(tc.name, func(t *testing.T) {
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
			// The provisioner runs only in the designated build, before the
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
			if !sandboxpolicy.ExecFenceDesignatedBuild {
				if provisions != 0 {
					t.Fatalf("the default build ran the provisioner %d times", provisions)
				}
				if fence != nil || writer != sandboxpolicy.StatusWriter(inner) || controllerFence != nil {
					t.Fatalf("default build wiring: fence %v, writer %T, controller fence %v; want none", fence, writer, controllerFence)
				}
				return
			}
			if fence == nil || fence.Refusal() == nil || fence.kernel != nil {
				t.Fatalf("designated build fence %v: want a refused manager without enrollment", fence)
			}
			w, ok := writer.(execFenceStatusWriter)
			if !ok || w.inner != sandboxpolicy.StatusWriter(inner) || w.fence != execFenceStatus(fence) {
				t.Fatalf("designated build writer %#v: want the fence status over inner", writer)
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
			// On amd64 the canceled open is refused after the object loads;
			// elsewhere the missing object names an unsupported node. The
			// provisioning summary is kept apart from the cause.
			if provisions != 1 || fence.ProvisionNote() != crashed.String() {
				t.Fatalf("provisioner ran %d times, note %q", provisions, fence.ProvisionNote())
			}
			if runtime.GOARCH == "amd64" && cause != tc.cause {
				t.Fatalf("cause %q, want %q", cause, tc.cause)
			}
		})
	}
}

func stubFenceStatDev(t *testing.T, fn func(string) (uint64, error)) {
	t.Helper()
	saved := fenceStatDev
	fenceStatDev = fn
	t.Cleanup(func() { fenceStatDev = saved })
}

// The fence view (the container's /sys/fs/bpf) must be the host bpffs: the
// host path is bpffs and both are the same filesystem (st_dev). Any doubt is
// an error.
func TestExecFenceHostView(t *testing.T) {
	const host, view = "/host", "/sys/fs/bpf"
	statErr := errors.New("stat failed")
	for _, tc := range []struct {
		name    string
		fsType  int64
		fsErr   error
		devs    map[string]uint64
		devErr  string // path whose stat fails
		errPart string // "" : the host view
	}{
		{name: "host bpffs", fsType: unix.BPF_FS_MAGIC, devs: map[string]uint64{"/host/sys/fs/bpf": 7, view: 7}},
		{name: "host bpffs not mounted", fsType: unix.SYSFS_MAGIC, devs: map[string]uint64{"/host/sys/fs/bpf": 7, view: 7}, errPart: "host bpffs not mounted"},
		{name: "host statfs fails", fsErr: statErr, errPart: "cannot verify the host bpffs"},
		{name: "private bpffs in the container", fsType: unix.BPF_FS_MAGIC, devs: map[string]uint64{"/host/sys/fs/bpf": 7, view: 9}, errPart: "is not the host bpffs"},
		{name: "host stat fails", fsType: unix.BPF_FS_MAGIC, devs: map[string]uint64{view: 7}, devErr: "/host/sys/fs/bpf", errPart: "cannot verify the host bpffs"},
		{name: "container stat fails", fsType: unix.BPF_FS_MAGIC, devs: map[string]uint64{"/host/sys/fs/bpf": 7}, devErr: view, errPart: "cannot verify the container bpffs"},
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
			stubFenceStatDev(t, func(p string) (uint64, error) {
				if p == tc.devErr {
					return 0, statErr
				}
				dev, ok := tc.devs[p]
				if !ok {
					t.Fatalf("stat of %s", p)
				}
				return dev, nil
			})
			err := execFenceHostView(host, view)
			if (tc.errPart == "") != (err == nil) || (err != nil && !strings.Contains(err.Error(), tc.errPart)) {
				t.Fatalf("execFenceHostView: %v, want %q", err, tc.errPart)
			}
		})
	}
}

// A container whose /sys/fs/bpf is not the host bpffs (the validator mounted
// a private one): the designated build neither runs the provisioner nor opens
// the fence, and fails closed as orphaned, never claiming restart protection
// from a graph that dies with the container.
func TestServiceExecFencePrivateBPFFS(t *testing.T) {
	if !sandboxpolicy.ExecFenceDesignatedBuild {
		t.Skip("the default build has no fence")
	}
	prev := fenceFsType
	fenceFsType = func(string) (int64, error) { return unix.BPF_FS_MAGIC, nil }
	t.Cleanup(func() { fenceFsType = prev })
	host, adopt := t.TempDir(), t.TempDir()
	parent := filepath.Join(adopt, "kubescape")
	stubFenceStatDev(t, func(p string) (uint64, error) {
		if p == adopt {
			return 2, nil
		}
		return 1, nil
	})
	inner := &sandboxpolicy.DynamicStatusWriter{}
	fence, writer, controllerFence, err := serviceExecFence(t.Context(), host, parent, "/", inner, func(context.Context) *execFenceProvision {
		t.Fatal("the provisioner ran on a private bpffs")
		return nil
	})
	if err != nil || controllerFence != nil || fence == nil || fence.Adopted() || fence.kernel != nil {
		t.Fatalf("wiring: fence %v, controller fence %v, err %v; want a refused manager", fence, controllerFence, err)
	}
	if refusal := fence.Refusal(); refusal == nil || !strings.Contains(refusal.Error(), "is not the host bpffs") {
		t.Fatalf("refusal %v: want the view error (the fence was not opened)", refusal)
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
	degraded, _ := condition(capture.last.Status, "Degraded")
	viewErr := fence.Refusal().Error()
	wantMsg := "the exec restart fence was neither provisioned nor opened: " + viewErr + "; exec policies are enforced only while node-agent runs, and " + execFenceOrphanedStopNote + " until the node reboots or the fence is retired"
	if degraded.Message != wantMsg || strings.Count(degraded.Message, viewErr) != 1 || len(degraded.Message) >= api.MaxStatusDiagnosticLength {
		t.Fatalf("message %q (%d chars), want %q", degraded.Message, len(degraded.Message), wantMsg)
	}
}
