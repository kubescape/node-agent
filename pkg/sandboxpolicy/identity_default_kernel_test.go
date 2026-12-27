//go:build linux && sandboxpolicy_kernel

// Copyright 2026 The Kubescape Authors
// SPDX-License-Identifier: Apache-2.0

package sandboxpolicy_test

// Opt-in kernel test of an identity deny default with the real file and
// network gadget images. Requires root, BPF LSM and a disposable Docker
// container with bash, cat and mkdir, started with --cap-add SYS_PTRACE (so
// that only the gadget can deny another process's environ):
//
//	IG_SECTION_KERNEL_TEST=1
//	IG_SECTION_IMAGE_ARCHIVE  OCI archive from `ig image export` with both images
//	IG_NETWORK_IMAGE, IG_FILE_IMAGE  image names in the archive
//	IG_SECTION_CONTAINER_ID   full Docker container ID
//	IG_SECTION_CGROUP_PATH    its cgroup v2 path, with a leading "/"
//
// It removes the file and network sections' pinned maps: run it alone.

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/inspektor-gadget/inspektor-gadget/pkg/operators/simple"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/runtime/local"
	"github.com/kubescape/node-agent/pkg/ebpf/gadgets/common/enforcement"
	fileruntime "github.com/kubescape/node-agent/pkg/ebpf/gadgets/enforce_file/runtime"
	netruntime "github.com/kubescape/node-agent/pkg/ebpf/gadgets/enforce_network/runtime"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy/igbackend"
	api "github.com/kubescape/storage/pkg/apis/sandbox/v1alpha1"
	"golang.org/x/sys/unix"
	"k8s.io/apimachinery/pkg/types"
	orasoci "oras.land/oras-go/v2/content/oci"
)

// TestIdentityDenyDefaultKernel: an identity section with only a deny default
// denies, in enforce mode, an ssh key read, an IMDS connect and another
// process's environ, while the service account token stays readable; its
// plans are ready. An explicit identity deny of the token denies it. In audit
// mode nothing is denied.
func TestIdentityDenyDefaultKernel(t *testing.T) {
	if os.Getenv("IG_SECTION_KERNEL_TEST") != "1" {
		t.Skip("explicit disposable kernel fixture opt-in required")
	}
	if err := igbackend.CheckBPFLSM("/"); err != nil {
		t.Fatalf("this test needs an active BPF LSM: %v", err)
	}
	clean := func() {
		for _, prefix := range []string{netruntime.MapPrefix, fileruntime.MapPrefix} {
			if err := enforcement.RemovePinnedMaps(prefix); err != nil {
				t.Errorf("removing the %s pins: %v", prefix, err)
			}
		}
	}
	clean()
	t.Cleanup(clean)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	id, cgroupPath := os.Getenv("IG_SECTION_CONTAINER_ID"), os.Getenv("IG_SECTION_CGROUP_PATH")
	var st unix.Stat_t
	if err := unix.Stat(filepath.Join("/sys/fs/cgroup", cgroupPath), &st); err != nil {
		t.Fatal(err)
	}
	binding := sandboxpolicy.Binding{Runtime: "docker", ContainerID: id, CgroupID: st.Ino, CgroupPath: cgroupPath, Namespace: "ns", PodName: "pod", ContainerName: "app"}
	sh := func(cmd string) (bool, string) {
		c, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		out, err := exec.CommandContext(c, "docker", "exec", id, "bash", "-c", cmd).CombinedOutput()
		return err == nil, strings.TrimSpace(string(out))
	}
	const token = "/var/run/secrets/kubernetes.io/serviceaccount/token"
	if ok, out := sh("mkdir -p /root/.ssh " + filepath.Dir(token) + " && echo k > /root/.ssh/id_rsa && echo t > " + token); !ok {
		t.Fatalf("setup: %s", out)
	}
	type check struct {
		name, cmd string
		denied    bool
		// mayFail: the call can fail for another reason when it is not
		// refused (nothing answers on the IMDS address in the fixture).
		mayFail bool
	}
	checks := []check{
		{"ssh key", "cat /root/.ssh/id_rsa", true, false},
		{"imds", "timeout 3 bash -c 'exec 3<>/dev/tcp/169.254.169.254/80'", true, true},
		{"environ", "cat /proc/1/environ >/dev/null", true, false},
		{"token", "cat " + token, false, false},
		{"other file", "cat /etc/hostname", false, false},
	}
	// expect runs c: refused must fail with EPERM; otherwise it must succeed
	// (or, for mayFail, fail without EPERM).
	expect := func(t *testing.T, c check, refused bool) {
		t.Helper()
		ok, out := sh(c.cmd)
		eperm := strings.Contains(out, "Operation not permitted")
		t.Logf("%s: %s -> ok %v %s", c.name, c.cmd, ok, out)
		switch {
		case refused && (ok || !eperm):
			t.Errorf("%s: want EPERM, got ok %v: %s", c.name, ok, out)
		case !refused && eperm:
			t.Errorf("%s: refused: %s", c.name, out)
		case !refused && !ok && !c.mayFail:
			t.Errorf("%s failed: %s", c.name, out)
		}
	}
	// Without a policy nothing is refused, and every read succeeds.
	for _, c := range checks {
		expect(t, c, false)
	}
	if t.Failed() {
		t.FailNow()
	}

	store, err := orasoci.NewFromTar(ctx, os.Getenv("IG_SECTION_IMAGE_ARCHIVE"))
	if err != nil {
		t.Fatal(err)
	}
	rt := local.New()
	if err := rt.Init(nil); err != nil {
		t.Fatal(err)
	}
	defer rt.Close()
	fileEngine, err := igbackend.NewNativeFileEngine(rt, simple.New("no-kubernetes"), store, os.Getenv("IG_FILE_IMAGE"), nil)
	if err != nil {
		t.Fatal(err)
	}
	files, err := igbackend.NewFile(fileEngine, nil, "identity-test")
	if err != nil {
		t.Fatal(err)
	}
	defer files.Close(context.Background())
	netEngine, err := igbackend.NewNativeNetworkEngine(rt, simple.New("no-kubernetes"), store, os.Getenv("IG_NETWORK_IMAGE"), nil)
	if err != nil {
		t.Fatal(err)
	}
	network, err := igbackend.NewNetwork(netEngine, nil, "identity-test")
	if err != nil {
		t.Fatal(err)
	}
	defer network.Close(context.Background())

	for _, tc := range []struct {
		name      string
		mode      api.RuleMode
		denyToken bool
	}{{"enforce", api.RuleEnforce, false}, {"audit", api.RuleAudit, false}, {"enforce-token-deny", api.RuleEnforce, true}} {
		mode := tc.mode
		t.Run(tc.name, func(t *testing.T) {
			spec := api.PolicySpec{Containers: []string{"*"}, Mode: api.ModeEnforce,
				Identity: &api.IdentitySection{Default: api.ActionDeny, DefaultMode: mode}}
			if tc.denyToken {
				spec.Identity.Rules = []api.IdentityRule{{Rule: api.Rule{Name: "no-token", Action: api.ActionDeny},
					Target: api.IdentityTarget{Path: []string{token}}}}
			}
			out, names, notes, err := sandboxpolicy.ExpandIdentityForTest(spec)
			if err != nil || len(notes) != 0 {
				t.Fatalf("expand: %v notes %q", err, notes)
			}
			filePlan, err := sandboxpolicy.TranslateFile(out, nil, igbackend.FileNode(), names)
			if err != nil || filePlan.Report.NotReady != "" || len(filePlan.Report.Degraded) != 0 {
				t.Fatalf("file plan: %v %+v", err, filePlan.Report)
			}
			netPlan, err := sandboxpolicy.TranslateNetwork(out, sandboxpolicy.DestClasses{})
			if err != nil || netPlan.Report.NotReady != "" || len(netPlan.Report.Degraded) != 0 {
				t.Fatalf("network plan: %v %+v", err, netPlan.Report)
			}
			policy := sandboxpolicy.CompiledPolicy{Identity: sandboxpolicy.PolicyIdentity{Kind: "SandboxPolicy", Namespace: "ns", Name: "id",
				UID: types.UID("uid-id"), Generation: 1}, Revision: tc.name, Mode: api.ModeEnforce, File: filePlan, Network: netPlan}
			plan := sandboxpolicy.Plan{Revision: tc.name, Policies: []sandboxpolicy.CompiledPolicy{policy}}
			for name, b := range map[string]sandboxpolicy.Backend{"file": files, "network": network} {
				if r, err := b.Replace(ctx, binding, plan); err != nil || !r.Committed {
					t.Fatalf("%s plan: %+v %v", name, r, err)
				}
			}
			for _, c := range checks {
				denied := c.denied || (tc.denyToken && c.name == "token")
				expect(t, c, denied && mode == api.RuleEnforce)
			}
			for name, b := range map[string]sandboxpolicy.Backend{"file": files, "network": network} {
				if r, err := b.Withdraw(ctx, binding); err != nil || !r.Committed {
					t.Fatalf("%s withdraw: %+v %v", name, r, err)
				}
			}
		})
	}
}
