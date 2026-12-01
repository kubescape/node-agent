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
	"golang.org/x/sys/unix"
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
			// elsewhere the missing object names an unsupported node.
			if provisions != 1 || !strings.HasSuffix(cause, crashed.String()) {
				t.Fatalf("provisioner ran %d times, cause %q", provisions, cause)
			}
			want := crashed.String()
			if tc.cause != "" {
				want = tc.cause + "; " + want
			}
			if runtime.GOARCH == "amd64" && cause != want {
				t.Fatalf("cause %q, want %q", cause, want)
			}
		})
	}
}
