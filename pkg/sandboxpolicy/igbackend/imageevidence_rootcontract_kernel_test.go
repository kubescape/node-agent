package igbackend

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// TestContainerdRootContractKernel runs the production Prepare and Check of
// the combined containerd lease against one running container and checks the
// outcome. It is opt-in, needs root on a disposable containerd host, and never
// creates, changes or deletes containers. The driver creates the container
// (for example a CRI pod through crictl) and sets:
//
//   - IG_ROOT_CONTRACT_KERNEL_TEST=1
//   - IG_IMAGE_EVIDENCE_CONTAINER_ID: the 64-hex container ID (k8s.io namespace)
//   - IG_ROOT_CONTRACT_EXPECT: "ok" (Prepare and two Checks pass),
//     "refused:<Reason>" (Prepare refused with that exec BindingRefusedError
//     reason), "error:<text>" (Prepare fails with that text), or "any" (only
//     log the outcome).
func TestContainerdRootContractKernel(t *testing.T) {
	if os.Getenv("IG_ROOT_CONTRACT_KERNEL_TEST") != "1" {
		t.Skip("explicit disposable containerd guest opt-in required")
	}
	socket := os.Getenv("IG_IMAGE_EVIDENCE_SOCKET")
	if socket == "" {
		socket = "/run/containerd/containerd.sock"
	}
	id := os.Getenv("IG_IMAGE_EVIDENCE_CONTAINER_ID")
	expect := os.Getenv("IG_ROOT_CONTRACT_EXPECT")
	require.True(t, fullContainerID(id))
	switch {
	case expect == "ok", expect == "any":
	case strings.HasPrefix(expect, "refused:") && expect != "refused:", strings.HasPrefix(expect, "error:") && expect != "error:":
	default:
		t.Fatalf("IG_ROOT_CONTRACT_EXPECT %q: want ok, any, refused:<Reason> or error:<text>", expect)
	}
	source, err := NewContainerdFullSource(socket, "/", "/proc", "/sys/fs/cgroup", ImageIndexLimits{})
	require.NoError(t, err)
	defer func() {
		if err := source.Close(); err != nil {
			t.Error(err)
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	evidence, err := source.source.Evidence(ctx, id)
	require.NoError(t, err)
	pid := evidence.PID
	for _, name := range []string{"status", "mountinfo"} {
		data, err := os.ReadFile(fmt.Sprintf("/proc/%d/%s", pid, name))
		require.NoError(t, err)
		for _, line := range strings.Split(string(data), "\n") {
			fields := strings.Fields(line)
			switch {
			case name == "status" && len(fields) == 2 && (strings.HasPrefix(fields[0], "Cap") || fields[0] == "Seccomp:" || fields[0] == "NoNewPrivs:"):
				t.Logf("init %s %s", fields[0], fields[1])
			case name == "mountinfo" && len(fields) > 4 && (fields[4] == "/" || fields[4] == "/dev/shm"):
				t.Logf("init mountinfo: %s", line)
			}
		}
	}
	for _, ns := range []string{"user", "mnt"} {
		own, _ := os.Readlink("/proc/1/ns/" + ns)
		workload, _ := os.Readlink(fmt.Sprintf("/proc/%d/ns/%s", pid, ns))
		t.Logf("ns %s: host %s workload %s", ns, own, workload)
	}
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/cgroup", pid))
	require.NoError(t, err)
	var cg string
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "0::") {
			cg = strings.TrimPrefix(line, "0::")
		}
	}
	require.NotEmpty(t, cg)
	var cgroup, mountns unix.Stat_t
	require.NoError(t, unix.Stat("/sys/fs/cgroup"+cg, &cgroup))
	require.NoError(t, unix.Stat(fmt.Sprintf("/proc/%d/ns/mnt", pid), &mountns))
	binding := sandboxpolicy.Binding{Runtime: "containerd", ContainerID: id, PID: pid, CgroupID: cgroup.Ino, CgroupPath: cg, MountNamespace: mountns.Ino}
	lease, err := source.Prepare(ctx, binding)
	var refused *sandboxpolicy.BindingRefusedError
	reason := ""
	if errors.As(err, &refused) {
		reason = refused.Reason
	}
	t.Logf("RESULT id=%s pid=%d prepare_err=%v reason=%q", id, pid, err, reason)
	if lease != nil {
		defer func() {
			if err := lease.Close(); err != nil {
				t.Error(err)
			}
		}()
	}
	switch {
	case expect == "any":
	case expect == "ok":
		require.NoError(t, err)
		require.NoError(t, lease.Check(ctx))
		time.Sleep(time.Second)
		require.NoError(t, lease.Check(ctx))
		origins := lease.ImageOrigins()
		require.NotNil(t, origins)
		t.Logf("RESULT ok: Prepare and two Checks passed, image origins=%d", len(origins.Keys))
	case strings.HasPrefix(expect, "refused:"):
		require.Error(t, err)
		require.Equal(t, strings.TrimPrefix(expect, "refused:"), reason, "prepare error: %v", err)
	case strings.HasPrefix(expect, "error:"):
		require.ErrorContains(t, err, strings.TrimPrefix(expect, "error:"))
	default:
		t.Fatalf("unknown IG_ROOT_CONTRACT_EXPECT %q", expect)
	}
}
