// Copyright 2026 The Kubescape authors
// SPDX-License-Identifier: Apache-2.0

package integration

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
	"golang.org/x/sys/unix"
)

// NewService's build-dependent exec fence wiring. The default build has no
// fence: no manager, the status writer unchanged and no controller ExecFence
// (a nil interface, so the controller never coordinates). The designated
// build attaches the fence (here refused: no enrollment, canceled context),
// wraps the status writer with the fence's status and classifies the refusal
// from the fence parent under the host root (the host bpffs, never the
// container's own /sys/fs/bpf), independent of the real host. A refused
// fence is not handed to the controller (TestWireExecFenceControllerOnlyWhenAdopted
// covers the adopted manager).
func TestServiceExecFenceWiringByBuild(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	inner := &sandboxpolicy.DynamicStatusWriter{}
	// The temporary host root stands in for the host bpffs; every probed
	// path must be under it.
	var probed []string
	prev := fenceFsType
	fenceFsType = func(p string) (int64, error) { probed = append(probed, p); return unix.BPF_FS_MAGIC, nil }
	t.Cleanup(func() { fenceFsType = prev })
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
			parent := filepath.Join(host, execFenceParent)
			for _, e := range tc.entries {
				if err := os.MkdirAll(filepath.Join(parent, e), 0o700); err != nil {
					t.Fatal(err)
				}
			}
			probed = nil
			fence, writer, controllerFence, err := serviceExecFence(ctx, host, "/", inner)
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
			if len(probed) == 0 {
				t.Fatal("the host bpffs was not probed")
			}
			for _, p := range probed {
				if !strings.HasPrefix(p, host+string(filepath.Separator)) {
					t.Fatalf("probed %s outside the host root %s", p, host)
				}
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
