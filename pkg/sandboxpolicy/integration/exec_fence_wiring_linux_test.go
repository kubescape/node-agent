// Copyright 2026 The Kubescape authors
// SPDX-License-Identifier: Apache-2.0

package integration

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
	"golang.org/x/sys/unix"
)

// NewService's build-dependent exec fence wiring. The default build has no
// fence: no manager, the status writer unchanged and no controller ExecFence
// (a nil interface, so the controller never coordinates). The designated
// build attaches the fence (here refused: no enrollment, canceled context),
// wraps the status writer with the fence's status and classifies the refusal
// from the injected fence parent, independent of the host. A refused fence
// is not handed to the controller (TestWireExecFenceControllerOnlyWhenAdopted
// covers the adopted manager).
func TestServiceExecFenceWiringByBuild(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	inner := &sandboxpolicy.DynamicStatusWriter{}
	// The temporary fence parent stands in for the host bpffs.
	prev := fenceFsType
	fenceFsType = func(string) (int64, error) { return unix.BPF_FS_MAGIC, nil }
	t.Cleanup(func() { fenceFsType = prev })
	// A host root whose BPF LSM is active and whose cgroup mount is absent
	// (not provably v1), and an injected fence parent: the class depends
	// only on the fence-* entries.
	host := t.TempDir()
	lsm := filepath.Join(host, "sys/kernel/security/lsm")
	if err := os.MkdirAll(filepath.Dir(lsm), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(lsm, []byte("capability,bpf\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name    string
		entries []string
		want    execFenceFallback
		cause   string
	}{
		{"absent", nil, execFenceUnavailable, "not provisioned"},
		{"pending set", []string{"fence-v3-enrolled-v1_tmp"}, execFenceOrphaned, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			parent := filepath.Join(t.TempDir(), "kubescape")
			for _, e := range tc.entries {
				if err := os.MkdirAll(filepath.Join(parent, e), 0o700); err != nil {
					t.Fatal(err)
				}
			}
			fence, writer, controllerFence, err := serviceExecFence(ctx, host, parent, "/", inner)
			if err != nil {
				t.Fatal(err)
			}
			if !sandboxpolicy.ExecFenceDesignatedBuild {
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
			got, cause := fence.Fallback()
			if got != tc.want || controllerFence != nil {
				t.Fatalf("fallback %v %q, controller fence %v; want %v and no controller fence", got, cause, controllerFence, tc.want)
			}
			// On amd64 the canceled open is refused after the object loads;
			// elsewhere the missing object names an unsupported node.
			if runtime.GOARCH == "amd64" && cause != tc.cause {
				t.Fatalf("cause %q, want %q", cause, tc.cause)
			}
		})
	}
}
