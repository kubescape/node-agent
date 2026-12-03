package igbackend

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/containerd/containerd/v2/core/mount"
	"github.com/containerd/containerd/v2/core/snapshots"
	"github.com/containerd/errdefs"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
	"github.com/opencontainers/go-digest"
	imageidentity "github.com/opencontainers/image-spec/identity"
	specs "github.com/opencontainers/runtime-spec/specs-go"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func goodImageEvidence() containerdImageEvidence {
	diff := digest.FromString("layer")
	chain := imageidentity.ChainID([]digest.Digest{diff}).String()
	return containerdImageEvidence{Namespace: "k8s.io", RuntimeName: "io.containerd.runc.v2", ID: strings.Repeat("a", 64), Image: "registry/image@sha256:" + strings.Repeat("b", 64), Snapshotter: "overlayfs", SnapshotKey: "active", PID: 42, Running: true,
		Spec:    &specs.Spec{Root: &specs.Root{Path: "rootfs"}, Process: &specs.Process{Capabilities: &specs.LinuxCapabilities{Bounding: []string{"CAP_CHOWN"}}}, Linux: &specs.Linux{Seccomp: runtimeDefaultSeccomp(), Namespaces: []specs.LinuxNamespace{{Type: specs.MountNamespace}, {Type: specs.PIDNamespace}}}},
		DiffIDs: []digest.Digest{diff}, Active: snapshots.Info{Name: "active", Kind: snapshots.KindActive, Parent: chain}, Parents: []snapshots.Info{{Name: chain, Kind: snapshots.KindCommitted}},
		Mounts: []mount.Mount{{Type: "overlay", Source: "overlay", Options: []string{"lowerdir=/snapshots/1/fs", "upperdir=/snapshots/2/fs", "workdir=/snapshots/2/work"}}}}
}

type fakeImageEvidenceSource struct {
	evidence containerdImageEvidence
	err      error
}

func (f fakeImageEvidenceSource) Evidence(ctx context.Context, _ string) (containerdImageEvidence, error) {
	if err := ctx.Err(); err != nil {
		return containerdImageEvidence{}, err
	}
	return f.evidence, f.err
}
func TestContainerdImageEvidenceRejectsForgedInputs(t *testing.T) {
	tests := map[string]func(*containerdImageEvidence){
		"namespace": func(e *containerdImageEvidence) { e.Namespace = "default" }, "id": func(e *containerdImageEvidence) { e.ID = strings.Repeat("b", 64) }, "pid": func(e *containerdImageEvidence) { e.PID++ }, "stopped": func(e *containerdImageEvidence) { e.Running = false },
		"spec": func(e *containerdImageEvidence) { e.Spec = nil }, "snapshotter": func(e *containerdImageEvidence) { e.Snapshotter = "native" }, "active-kind": func(e *containerdImageEvidence) { e.Active.Kind = snapshots.KindCommitted }, "active-name": func(e *containerdImageEvidence) { e.Active.Name = "other" }, "active-parent": func(e *containerdImageEvidence) { e.Active.Parent = "other" },
		"parent-kind": func(e *containerdImageEvidence) { e.Parents[0].Kind = snapshots.KindActive }, "parent-chain": func(e *containerdImageEvidence) { e.Parents[0].Parent = "cycle" }, "parent-name": func(e *containerdImageEvidence) { e.Parents[0].Name = "wrong" }, "diff-id": func(e *containerdImageEvidence) { e.DiffIDs[0] = "invalid" }, "chain-budget": func(e *containerdImageEvidence) { e.DiffIDs = make([]digest.Digest, 129) },
		"root": func(e *containerdImageEvidence) { e.Spec.Root.Path = "../outside" }, "mount-spec": func(e *containerdImageEvidence) { e.Mounts[0].Type = "bind" }, "mount-options": func(e *containerdImageEvidence) { e.Mounts[0].Options = append(e.Mounts[0].Options, "redirect_dir=on") }, "mount-layers": func(e *containerdImageEvidence) { e.Mounts[0].Options[0] = "lowerdir=/a:/b" },
		"host-pid": func(e *containerdImageEvidence) { e.Spec.Linux.Namespaces[1].Path = "/proc/1/ns/pid" }, "host-mount": func(e *containerdImageEvidence) { e.Spec.Linux.Namespaces[0].Path = "/proc/1/ns/mnt" }, "missing-ns": func(e *containerdImageEvidence) { e.Spec.Linux.Namespaces = nil },
		"sysadmin": func(e *containerdImageEvidence) { e.Spec.Process.Capabilities.Bounding = []string{"CAP_SYS_ADMIN"} }, "checkpoint": func(e *containerdImageEvidence) {
			e.Spec.Process.Capabilities.Ambient = []string{"CAP_CHECKPOINT_RESTORE"}
		}, "block": func(e *containerdImageEvidence) { e.Spec.Linux.Devices = []specs.LinuxDevice{{Type: "b", Major: 8}} }, "privileged": func(e *containerdImageEvidence) {
			e.Spec.Linux.Resources = &specs.LinuxResources{Devices: []specs.LinuxDeviceCgroup{{Allow: true}}}
		},
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			e := goodImageEvidence()
			mutate(&e)
			_, err := validateContainerdEvidence(e, strings.Repeat("a", 64), 42)
			require.Error(t, err)
			// Rejection occurs before any process root/index can be marked Complete.
			process := &linuxLease{identity: sandboxpolicy.Binding{Runtime: "containerd", ContainerID: strings.Repeat("a", 64), PID: 42}}
			lease, err := acquireImageEvidence(context.Background(), fakeImageEvidenceSource{evidence: e}, process, "/", ImageIndexLimits{})
			require.Error(t, err)
			require.Nil(t, lease)
		})
	}
	e := goodImageEvidence()
	overlay, err := validateContainerdEvidence(e, e.ID, e.PID)
	require.NoError(t, err)
	require.Equal(t, []string{"/snapshots/1/fs"}, overlay.Lower)
}
func TestOverlayEvidenceStrictSyntax(t *testing.T) {
	for _, option := range []string{"lowerdir=relative", "lowerdir=/a::/b", "lowerdir=/a\\040b", "lowerdir=/a/../b", "lowerdir=/a%2fb", "lowerdir=/a:/a", "lowerdir=/snapshots/2/fs", "upperdir=/a,b", "redirect_dir=on", "data-only=/a", "metacopy=maybe", "unknown=1"} {
		options := []string{"lowerdir=/snapshots/1/fs", "upperdir=/snapshots/2/fs", "workdir=/snapshots/2/work"}
		key, _, _ := strings.Cut(option, "=")
		replaced := false
		for i, old := range options {
			if strings.HasPrefix(old, key+"=") {
				options[i] = option
				replaced = true
			}
		}
		if !replaced {
			options = append(options, option)
		}
		_, err := parseOverlayEvidence(options)
		require.Error(t, err, option)
	}
}
func TestPinnedRootMountEvidence(t *testing.T) {
	good := "123 2 0:7 / / rw,relatime - overlay overlay rw,lowerdir=/a,upperdir=/b,workdir=/c\n"
	root, err := parseProcessRootEvidence([]byte(good), 123)
	require.NoError(t, err)
	require.Equal(t, "/b", root.Upper)
	for _, data := range []string{strings.Replace(good, " / / ", " /subtree / ", 1), strings.Replace(good, " / / ", " / /elsewhere ", 1), strings.Replace(good, "- overlay overlay", "- ext4 disk", 1), good + good, "broken", strings.Repeat("x", 65537)} {
		_, err := parseProcessRootEvidence([]byte(data), 123)
		require.Error(t, err)
	}
	_, err = parseProcessRootEvidence([]byte(good), 124)
	require.Error(t, err)
	require.False(t, sameOverlay(root, overlayEvidence{Lower: []string{"/forged"}, Upper: "/b", Work: "/c"}))
}
func TestImageEvidenceCancellationAndSourceFailure(t *testing.T) {
	process := &linuxLease{identity: sandboxpolicy.Binding{Runtime: "containerd", ContainerID: strings.Repeat("a", 64), PID: 42}}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	lease, err := acquireImageEvidence(ctx, fakeImageEvidenceSource{}, process, "/", ImageIndexLimits{})
	require.ErrorIs(t, err, context.Canceled)
	require.Nil(t, lease)
	fault := errors.New("runtime unavailable")
	lease, err = acquireImageEvidence(context.Background(), fakeImageEvidenceSource{err: fault}, process, "/", ImageIndexLimits{})
	require.ErrorIs(t, err, fault)
	require.Nil(t, lease)
}
func TestVolumePolicyAndAliasChecks(t *testing.T) {
	e := goodImageEvidence()
	e.Spec.Mounts = []specs.Mount{{Type: "bind", Source: "/var/lib/kubelet/pods/uid/hosts", Destination: "/etc/hosts", Options: []string{"rbind", "rw"}}, {Type: "bind", Source: "/var/lib/kubelet/pods/uid/projected", Destination: "/var/run/secrets/kubernetes.io/serviceaccount", Options: []string{"rbind", "ro"}}}
	require.NoError(t, validateImageSpec(e.Spec))
	for _, source := range []string{"/etc", "/etc/passwd", "/run/containerd/containerd.sock", "/var/lib/containerd", "/snapshots/1/fs", "/snapshots"} {
		require.True(t, sensitiveVolumeSource(source, []lowerLayer{{name: "/snapshots/1/fs"}}), source)
	}
	require.False(t, sensitiveVolumeSource("/var/lib/kubelet/pods/uid/volume", []lowerLayer{{name: "/snapshots/1/fs"}}))
	root, lower := indexFixture(t)
	indexFiles(t, lower)
	file, err := os.Open(filepath.Join(lower, "plain"))
	require.NoError(t, err)
	defer func() {
		if err := file.Close(); err != nil {
			t.Error(err)
		}
	}()
	stat, err := indexStat(file)
	require.NoError(t, err)
	key := ImageInode{stat.Ino, unix.Major(stat.Dev), unix.Minor(stat.Dev)}
	walker := volumeWalker{ctx: context.Background(), lower: map[ImageInode]bool{key: true}, writable: true}
	require.ErrorContains(t, walker.walk(file, "/", 0, sha256.New()), "aliases")
	walker.writable = false
	require.NoError(t, walker.walk(file, "/", 0, sha256.New()))
	projected := filepath.Join(root, "projected")
	require.NoError(t, os.MkdirAll(filepath.Join(projected, "..version"), 0700))
	require.NoError(t, os.WriteFile(filepath.Join(projected, "..version", "token"), []byte("token"), 0600))
	require.NoError(t, os.Symlink("..version", filepath.Join(projected, "..data")))
	require.NoError(t, os.Symlink("..data/token", filepath.Join(projected, "token")))
	directory, err := os.Open(projected)
	require.NoError(t, err)
	defer func() {
		if err := directory.Close(); err != nil {
			t.Error(err)
		}
	}()
	require.NoError(t, walker.walk(directory, "/", 0, sha256.New()))
	require.NoError(t, unix.Mkfifo(filepath.Join(projected, "unsafe"), 0600))
	require.ErrorContains(t, walker.walk(directory, "/", 0, sha256.New()), "socket/device/special")
	walker.entries = 262144
	require.Error(t, walker.walk(directory, "/", 0, sha256.New()))
}
func TestContainerdSocketRequiresExplicitRealSocket(t *testing.T) {
	for _, socket := range []string{"relative", "unix:///run/containerd/containerd.sock", "/tmp/../socket", "/proc/self/status"} {
		source, err := newContainerdImageSource(socket)
		require.Error(t, err, fmt.Sprint(socket))
		require.Nil(t, source)
	}
}

func TestLowerRedirectEvidenceRefusal(t *testing.T) {
	_, lower := indexFixture(t)
	indexFiles(t, lower)
	file, err := os.Open(lower)
	require.NoError(t, err)
	defer func() {
		if err := file.Close(); err != nil {
			t.Error(err)
		}
	}()
	walker := volumeWalker{ctx: context.Background(), rejectRedirect: true, allowSpecial: true}
	require.NoError(t, walker.walk(file, "/", 0, sha256.New()))
	require.NoError(t, unix.Setxattr(lower, "user.overlay.redirect", []byte("/elsewhere"), 0))
	require.ErrorContains(t, walker.walk(file, "/", 0, sha256.New()), "redirected")
}
func TestContainerSideSymlinkRootResolution(t *testing.T) {
	root, _ := indexFixture(t)
	require.NoError(t, os.MkdirAll(filepath.Join(root, "run", "secrets"), 0700))
	require.NoError(t, os.Mkdir(filepath.Join(root, "var"), 0700))
	require.NoError(t, os.Symlink("/run", filepath.Join(root, "var", "run")))
	require.NoError(t, os.WriteFile(filepath.Join(root, "run", "secrets", "token"), []byte("data"), 0600))
	file, err := os.Open(root)
	require.NoError(t, err)
	defer func() {
		if err := file.Close(); err != nil {
			t.Error(err)
		}
	}()
	fd, err := unix.Openat2(int(file.Fd()), "/var/run/secrets/token", &unix.OpenHow{Flags: unix.O_PATH | unix.O_CLOEXEC, Resolve: unix.RESOLVE_IN_ROOT | unix.RESOLVE_NO_MAGICLINKS})
	require.NoError(t, err)
	require.NoError(t, unix.Close(fd))
	require.NoError(t, os.Symlink("/proc/self/fd/0", filepath.Join(root, "escape")))
	fd, err = unix.Openat2(int(file.Fd()), "/escape", &unix.OpenHow{Flags: unix.O_PATH | unix.O_CLOEXEC, Resolve: unix.RESOLVE_IN_ROOT | unix.RESOLVE_NO_MAGICLINKS})
	require.Error(t, err)
	require.Equal(t, -1, fd)
}

func TestStandardSHMAndOverlayUUID(t *testing.T) {
	e := goodImageEvidence()
	e.Spec.Mounts = []specs.Mount{{Type: "tmpfs", Source: "shm", Destination: "/dev/shm", Options: []string{"nosuid", "noexec", "nodev", "mode=1777", "size=65536k"}}}
	require.NoError(t, validateImageSpec(e.Spec))
	e.Spec.Mounts[0].Destination = "/run"
	require.Error(t, validateImageSpec(e.Spec))
	e.Spec.Mounts[0].Destination = "/dev/shm"
	e.Spec.Mounts[0].Source = "/host/shm"
	require.Error(t, validateImageSpec(e.Spec))
	options := append(goodImageEvidence().Mounts[0].Options, "uuid=on")
	_, err := parseOverlayEvidence(options)
	require.NoError(t, err)
	options[len(options)-1] = "uuid=anything"
	_, err = parseOverlayEvidence(options)
	require.Error(t, err)
}
func TestAuthenticatedSandboxGeneratedFiles(t *testing.T) {
	id, sandbox := strings.Repeat("a", 64), strings.Repeat("b", 64)
	raw := []byte(fmt.Sprintf(`{"Version":"v1","Metadata":{"ID":%q,"SandboxID":%q}}`, id, sandbox))
	actual, err := criContainerSandbox(raw, id)
	require.NoError(t, err)
	require.Equal(t, sandbox, actual)
	_, err = criContainerSandbox(raw, sandbox)
	require.Error(t, err)
	pod := []byte(fmt.Sprintf(`{"Version":"v1","Metadata":{"ID":%q,"Config":{"Metadata":{"UID":"pod-uid","Namespace":"tenant"}}}}`, sandbox))
	uid, namespace, err := criSandboxIdentity(pod, sandbox)
	require.NoError(t, err)
	require.Equal(t, "pod-uid", uid)
	require.Equal(t, "tenant", namespace)
	_, _, err = criSandboxIdentity(pod, id)
	require.Error(t, err)
	e := goodImageEvidence()
	e.SandboxID = sandbox
	e.PodUID = uid
	e.PodNamespace = namespace
	e.Spec.Annotations = map[string]string{"io.kubernetes.cri.sandbox-id": sandbox, "io.kubernetes.cri.container-type": "container"}
	lower := []lowerLayer{{name: "/var/lib/containerd/io.containerd.snapshotter.v1.overlayfs/snapshots/123/fs"}}
	for _, name := range []string{"hosts", "hostname", "resolv.conf"} {
		m := specs.Mount{Type: "bind", Source: "/var/lib/containerd/io.containerd.grpc.v1.cri/sandboxes/" + sandbox + "/" + name, Destination: "/etc/" + name}
		require.True(t, validatedSandboxFile(e, m, lower))
		m.Source = strings.Replace(m.Source, sandbox, id, 1)
		require.False(t, validatedSandboxFile(e, m, lower))
	}
	m := specs.Mount{Source: "/var/lib/containerd/io.containerd.metadata.v1.bolt/meta.db", Destination: "/etc/hosts"}
	require.False(t, validatedSandboxFile(e, m, lower))
	m = specs.Mount{Source: "/run/containerd/containerd.sock", Destination: "/etc/hosts"}
	require.False(t, validatedSandboxFile(e, m, lower))
	_, err = validateContainerdEvidence(e, id, 42)
	require.NoError(t, err)
	e.Spec.Annotations["io.kubernetes.cri.sandbox-id"] = id
	_, err = validateContainerdEvidence(e, id, 42)
	require.Error(t, err)
	process := &linuxLease{identity: sandboxpolicy.Binding{Namespace: "other"}}
	require.Error(t, validateEvidencePodIdentity(e, process))
}

// runtimeDefaultSeccomp is a deny-by-default profile of containerd's
// RuntimeDefault shape.
func runtimeDefaultSeccomp() *specs.LinuxSeccomp {
	enosys := uint(unix.ENOSYS)
	return &specs.LinuxSeccomp{DefaultAction: specs.ActErrno, DefaultErrnoRet: &enosys,
		Architectures: []specs.Arch{specs.ArchX86_64, specs.ArchX86, specs.ArchX32},
		Syscalls:      []specs.LinuxSyscall{{Names: []string{"read", "write", "chroot"}, Action: specs.ActAllow}}}
}

func canonicalRootSeccomp() *specs.LinuxSeccomp {
	errno, enosys := uint(unix.EPERM), uint(unix.ENOSYS)
	return &specs.LinuxSeccomp{DefaultAction: specs.ActAllow, Architectures: []specs.Arch{specs.ArchX86_64}, Syscalls: []specs.LinuxSyscall{
		{Names: []string{"chroot", "pivot_root", "unshare", "setns"}, Action: specs.ActErrno, ErrnoRet: &errno},
		{Names: []string{"clone3"}, Action: specs.ActErrno, ErrnoRet: &enosys},
		{Names: []string{"clone"}, Action: specs.ActErrno, ErrnoRet: &errno, Args: []specs.LinuxSeccompArg{{Index: 0, Value: uint64(unix.CLONE_NEWUSER), ValueTwo: uint64(unix.CLONE_NEWUSER), Op: specs.OpMaskedEqual}}},
		{Names: []string{"clone"}, Action: specs.ActErrno, ErrnoRet: &errno, Args: []specs.LinuxSeccompArg{{Index: 0, Value: uint64(unix.CLONE_NEWNS), ValueTwo: uint64(unix.CLONE_NEWNS), Op: specs.OpMaskedEqual}}},
	}}
}

// containerdDefaultCaps is containerd's and runc's default capability set
// (containerd oci.defaultUnixCaps), the set of a default Kubernetes pod.
var containerdDefaultCaps = []string{"CAP_CHOWN", "CAP_DAC_OVERRIDE", "CAP_FSETID", "CAP_FOWNER", "CAP_MKNOD", "CAP_NET_RAW", "CAP_SETGID", "CAP_SETUID", "CAP_SETFCAP", "CAP_SETPCAP", "CAP_NET_BIND_SERVICE", "CAP_SYS_CHROOT", "CAP_KILL", "CAP_AUDIT_WRITE"}

func requireExecRefusal(t *testing.T, err error, reason, contains string) {
	t.Helper()
	var refused *sandboxpolicy.BindingRefusedError
	require.ErrorAs(t, err, &refused)
	require.Equal(t, "exec", refused.Section)
	require.Equal(t, reason, refused.Reason)
	require.ErrorContains(t, err, contains)
}

func TestImageSpecAcceptsContainerdDefaultCapabilities(t *testing.T) {
	e := goodImageEvidence()
	set := append([]string(nil), containerdDefaultCaps...)
	e.Spec.Process.Capabilities = &specs.LinuxCapabilities{Bounding: set, Effective: set, Permitted: set}
	require.NoError(t, validateImageSpec(e.Spec))
}

func TestImageSpecRefusesRootChangingAndUnknownCapabilities(t *testing.T) {
	for _, capability := range []string{"CAP_SYS_ADMIN", "CAP_CHECKPOINT_RESTORE", "CAP_SYS_PTRACE", "CAP_DAC_READ_SEARCH", "CAP_NOT_A_CAPABILITY"} {
		for set := 0; set < 5; set++ {
			e := goodImageEvidence()
			caps := &specs.LinuxCapabilities{}
			target := []*[]string{&caps.Bounding, &caps.Effective, &caps.Permitted, &caps.Inheritable, &caps.Ambient}[set]
			*target = append(append([]string(nil), containerdDefaultCaps...), capability)
			e.Spec.Process.Capabilities = caps
			requireExecRefusal(t, validateImageSpec(e.Spec), ExecCapabilityUnsupported, capability)
		}
	}
}

// Every seccomp shape is accepted, Unconfined and allow-by-default included:
// the root contract does not depend on seccomp, and IG releases the slot of
// an adoption it refuses after an unshare (kubescape/inspektor-gadget#52).
// Only a user-space notifier is refused (TestImageSpecRefusesSeccompNotify).
func TestImageSpecSeccompShapes(t *testing.T) {
	errno := uint(unix.EPERM)
	for name, tc := range map[string]struct {
		profile *specs.LinuxSeccomp
	}{
		"runtime default":           {runtimeDefaultSeccomp()},
		"localhost deny by default": {&specs.LinuxSeccomp{DefaultAction: specs.ActErrno, DefaultErrnoRet: &errno, Syscalls: []specs.LinuxSyscall{{Names: []string{"unshare", "read"}, Action: specs.ActAllow}}}},
		"localhost kill by default": {&specs.LinuxSeccomp{DefaultAction: specs.ActKillProcess}},
		"unconfined (no profile)":   {nil},
		"allow by default":          {canonicalRootSeccomp()},
		"log by default":            {&specs.LinuxSeccomp{DefaultAction: specs.ActLog}},
	} {
		e := goodImageEvidence()
		set := append([]string(nil), containerdDefaultCaps...)
		e.Spec.Process.Capabilities = &specs.LinuxCapabilities{Bounding: set, Effective: set, Permitted: set}
		e.Spec.Linux.Seccomp = tc.profile
		require.NoError(t, validateImageSpec(e.Spec), name)
	}
}

func liveCapStatus(bnd, eff, prm, inh, amb uint64) string {
	return fmt.Sprintf("Seccomp:\t2\nCapInh:\t%016x\nCapPrm:\t%016x\nCapEff:\t%016x\nCapBnd:\t%016x\nCapAmb:\t%016x\n", inh, prm, eff, bnd, amb)
}

func TestLiveRootBarrierStatus(t *testing.T) {
	defaults := uint64(0)
	for _, bit := range []int{unix.CAP_CHOWN, unix.CAP_DAC_OVERRIDE, unix.CAP_FSETID, unix.CAP_FOWNER, unix.CAP_MKNOD, unix.CAP_NET_RAW, unix.CAP_SETGID, unix.CAP_SETUID, unix.CAP_SETFCAP, unix.CAP_SETPCAP, unix.CAP_NET_BIND_SERVICE, unix.CAP_SYS_CHROOT, unix.CAP_KILL, unix.CAP_AUDIT_WRITE} {
		defaults |= uint64(1) << bit
	}
	require.Equal(t, uint64(0xa80425fb), defaults)
	// A default pod's live init: CAP_SYS_CHROOT held. The seccomp mode is not
	// part of the live check (an Unconfined init is accepted).
	for _, mode := range []string{"0", "1", "2"} {
		require.NoError(t, validateLiveRootBarrier([]byte(strings.Replace(liveCapStatus(defaults, defaults, defaults, 0, 0), "Seccomp:\t2", "Seccomp:\t"+mode, 1))), mode)
	}
	for name, bit := range map[string]int{"CAP_SYS_ADMIN": unix.CAP_SYS_ADMIN, "CAP_CHECKPOINT_RESTORE": unix.CAP_CHECKPOINT_RESTORE} {
		held := defaults | uint64(1)<<bit
		for _, status := range []string{
			liveCapStatus(held, defaults, defaults, 0, 0), liveCapStatus(defaults, held, defaults, 0, 0), liveCapStatus(defaults, defaults, held, 0, 0),
			liveCapStatus(defaults, defaults, defaults, held, 0), liveCapStatus(defaults, defaults, defaults, 0, held),
		} {
			requireExecRefusal(t, validateLiveRootBarrier([]byte(status)), ExecCapabilityUnsupported, "retains "+name)
		}
	}
	require.ErrorContains(t, validateLiveRootBarrier([]byte("Seccomp:\t2\nCapBnd:\t0\n")), "incomplete live capability state")
	require.ErrorContains(t, validateLiveRootBarrier([]byte(liveCapStatus(0, 0, 0, 0, 0)+"CapEff:\t0\n")), "ambiguous live capability state")
	require.Error(t, validateLiveRootBarrier([]byte(strings.Replace(liveCapStatus(0, 0, 0, 0, 0), "CapEff:\t0000000000000000", "CapEff:\tzz", 1))))
}

func TestProcessRootRequiresHostUserNamespacePin(t *testing.T) {
	_, _, err := observeProcessRoot(&linuxLease{})
	require.ErrorContains(t, err, "host user namespace pin required")
}

func TestMovedProcessRootHasDistinctReason(t *testing.T) {
	good := "123 2 0:7 / / rw,relatime - overlay overlay rw,lowerdir=/a,upperdir=/b,workdir=/c\n"
	_, err := parseProcessRootEvidence([]byte(good), 124)
	requireExecRefusal(t, err, ExecContainerRootMoved, "pinned process root mount missing")
	_, err = parseProcessRootEvidence([]byte(strings.Replace(good, " / / ", " /w/fake / ", 1)), 123)
	requireExecRefusal(t, err, ExecContainerRootMoved, "pivoted/ambiguous process root")
	// K1 on Debian 13 and Ubuntu 26.04: chroot into a writable directory
	// leaves an empty mountinfo.
	for _, empty := range []string{"", "\n"} {
		_, err = parseProcessRootEvidence([]byte(empty), 123)
		requireExecRefusal(t, err, ExecContainerRootMoved, "process mountinfo shows no mount")
	}
	_, err = parseProcessRootEvidence([]byte("broken\n"), 123)
	require.ErrorContains(t, err, "malformed mountinfo")
}

func sandboxShmEvidence() (containerdImageEvidence, specs.Mount) {
	e := goodImageEvidence()
	e.SandboxID = strings.Repeat("b", 64)
	e.PodUID = "pod-uid"
	e.PodNamespace = "test"
	m := specs.Mount{Type: "bind", Source: "/run/containerd/io.containerd.grpc.v1.cri/sandboxes/" + e.SandboxID + "/shm", Destination: "/dev/shm", Options: []string{"rbind"}}
	e.SandboxSpec = &specs.Spec{Linux: &specs.Linux{Namespaces: []specs.LinuxNamespace{{Type: specs.IPCNamespace}, {Type: specs.MountNamespace}}}, Mounts: []specs.Mount{{Type: "bind", Source: m.Source, Destination: "/dev/shm", Options: []string{"rbind", "ro", "nosuid", "nodev", "noexec"}}}}
	return e, m
}
func TestAuthenticatedSandboxShmMetadata(t *testing.T) {
	e, m := sandboxShmEvidence()
	require.True(t, validatedSandboxShm(e, m))
	// StateDir is authenticated by the sandbox spec, not guessed from RootDir.
	m.Source = "/custom-state/sandboxes/" + e.SandboxID + "/shm"
	e.SandboxSpec.Mounts[0].Source = m.Source
	require.True(t, validatedSandboxShm(e, m))
	for name, mutate := range map[string]func(*containerdImageEvidence, *specs.Mount){
		"wrong-sandbox":    func(e *containerdImageEvidence, m *specs.Mount) { e.SandboxID = strings.Repeat("c", 64) },
		"missing-metadata": func(e *containerdImageEvidence, m *specs.Mount) { e.PodUID = "" },
		"missing-spec":     func(e *containerdImageEvidence, m *specs.Mount) { e.SandboxSpec = nil },
		"missing-linux":    func(e *containerdImageEvidence, m *specs.Mount) { e.SandboxSpec.Linux = nil },
		"host-source": func(e *containerdImageEvidence, m *specs.Mount) {
			m.Source = "/dev/shm"
			e.SandboxSpec.Mounts[0].Source = m.Source
		},
		"wrong-source":        func(e *containerdImageEvidence, m *specs.Mount) { e.SandboxSpec.Mounts[0].Source = "/elsewhere" },
		"wrong-destination":   func(e *containerdImageEvidence, m *specs.Mount) { m.Destination = "/etc/hosts" },
		"not-bind":            func(e *containerdImageEvidence, m *specs.Mount) { m.Type = "tmpfs" },
		"missing-bind-option": func(e *containerdImageEvidence, m *specs.Mount) { m.Options = nil },
		"unknown-options":     func(e *containerdImageEvidence, m *specs.Mount) { m.Options = append(m.Options, "remount") },
		"writable-sandbox": func(e *containerdImageEvidence, m *specs.Mount) {
			e.SandboxSpec.Mounts[0].Options = []string{"rbind", "rw", "nosuid", "nodev", "noexec"}
		},
		"exec-sandbox": func(e *containerdImageEvidence, m *specs.Mount) {
			e.SandboxSpec.Mounts[0].Options = []string{"rbind", "ro", "nosuid", "nodev"}
		},
		"missing-nosuid": func(e *containerdImageEvidence, m *specs.Mount) {
			e.SandboxSpec.Mounts[0].Options = []string{"rbind", "ro", "nodev", "noexec"}
		},
		"missing-nodev": func(e *containerdImageEvidence, m *specs.Mount) {
			e.SandboxSpec.Mounts[0].Options = []string{"rbind", "ro", "nosuid", "noexec"}
		},
		"duplicate-mount": func(e *containerdImageEvidence, m *specs.Mount) {
			e.SandboxSpec.Mounts = append(e.SandboxSpec.Mounts, e.SandboxSpec.Mounts[0])
		},
		"mount-budget": func(e *containerdImageEvidence, m *specs.Mount) { e.SandboxSpec.Mounts = make([]specs.Mount, 129) },
		"host-ipc": func(e *containerdImageEvidence, m *specs.Mount) {
			e.SandboxSpec.Linux.Namespaces[0].Path = "/proc/1/ns/ipc"
		},
		"host-mount": func(e *containerdImageEvidence, m *specs.Mount) {
			e.SandboxSpec.Linux.Namespaces[1].Path = "/proc/1/ns/mnt"
		},
		"missing-ipc": func(e *containerdImageEvidence, m *specs.Mount) {
			e.SandboxSpec.Linux.Namespaces = e.SandboxSpec.Linux.Namespaces[1:]
		},
		"duplicate-ipc": func(e *containerdImageEvidence, m *specs.Mount) {
			e.SandboxSpec.Linux.Namespaces = append(e.SandboxSpec.Linux.Namespaces, e.SandboxSpec.Linux.Namespaces[0])
		},
	} {
		t.Run(name, func(t *testing.T) {
			e, m := sandboxShmEvidence()
			mutate(&e, &m)
			require.False(t, validatedSandboxShm(e, m))
		})
	}
}
func TestSandboxShmRequiresActualRestrictedTmpfsRoot(t *testing.T) {
	const entry = "123 1 0:42 / /run/containerd/sandboxes/id/shm rw,nosuid,nodev,noexec,relatime - tmpfs shm rw,size=65536k\n"
	good := unix.Statfs_t{Type: unix.TMPFS_MAGIC, Flags: unix.ST_NOSUID | unix.ST_NODEV | unix.ST_NOEXEC}
	require.NoError(t, validateSandboxShmFacts(good, unix.S_IFDIR|01777, []byte(entry), 123))
	for name, tc := range map[string]struct {
		fs   unix.Statfs_t
		mode uint32
		info string
		id   uint64
	}{
		"ordinary-filesystem": {unix.Statfs_t{Type: unix.EXT4_SUPER_MAGIC, Flags: good.Flags}, unix.S_IFDIR, entry, 123},
		"regular-file":        {good, unix.S_IFREG, entry, 123},
		"missing-fs-flags":    {unix.Statfs_t{Type: unix.TMPFS_MAGIC}, unix.S_IFDIR, entry, 123},
		"subtree":             {good, unix.S_IFDIR, strings.Replace(entry, "0:42 / ", "0:42 /subtree ", 1), 123},
		"exec-mount":          {good, unix.S_IFDIR, strings.Replace(entry, ",noexec", "", 1), 123},
		"suid-mount":          {good, unix.S_IFDIR, strings.Replace(entry, ",nosuid", "", 1), 123},
		"device-mount":        {good, unix.S_IFDIR, strings.Replace(entry, ",nodev", "", 1), 123},
		"wrong-fstype":        {good, unix.S_IFDIR, strings.Replace(entry, "- tmpfs", "- ext4", 1), 123},
		"missing-id":          {good, unix.S_IFDIR, entry, 124},
		"duplicate-id":        {good, unix.S_IFDIR, entry + entry, 123},
		"malformed":           {good, unix.S_IFDIR, "123 1\n", 123},
		"missing-separator":   {good, unix.S_IFDIR, strings.Replace(entry, "- tmpfs", "tmpfs", 1), 123},
	} {
		t.Run(name, func(t *testing.T) { require.Error(t, validateSandboxShmFacts(tc.fs, tc.mode, []byte(tc.info), tc.id)) })
	}
}
func TestSandboxShmPinsRejectOrdinaryFiles(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "not-shm")
	require.NoError(t, err)
	defer func() {
		if err := f.Close(); err != nil {
			t.Error(err)
		}
	}()
	require.Error(t, validateSandboxShmPins(f, f, nil, nil, containerdImageEvidence{}, nil))
}
func TestSandboxShmSpecParticipatesInEvidenceHash(t *testing.T) {
	e, _ := sandboxShmEvidence()
	before, err := evidenceHash(e)
	require.NoError(t, err)
	e.SandboxSpec.Mounts[0].Source = "/changed"
	after, err := evidenceHash(e)
	require.NoError(t, err)
	require.NotEqual(t, before, after)
}

func TestRuntimeCgroupMountRequiresCanonicalReadOnlySpec(t *testing.T) {
	good := specs.Mount{Type: "cgroup", Source: "cgroup", Destination: "/sys/fs/cgroup", Options: []string{"nosuid", "noexec", "nodev", "relatime", "ro"}}
	require.True(t, validCgroupMount(good))
	e := goodImageEvidence()
	e.Spec.Mounts = []specs.Mount{good}
	require.NoError(t, validateImageSpec(e.Spec))
	for name, mutate := range map[string]func(*specs.Mount){
		"writable":    func(m *specs.Mount) { m.Options = []string{"nosuid", "nodev", "noexec", "rw"} },
		"exec":        func(m *specs.Mount) { m.Options = []string{"nosuid", "nodev", "ro"} },
		"devices":     func(m *specs.Mount) { m.Options = []string{"nosuid", "noexec", "ro"} },
		"suid":        func(m *specs.Mount) { m.Options = []string{"nodev", "noexec", "ro"} },
		"source":      func(m *specs.Mount) { m.Source = "/sys/fs/cgroup" },
		"destination": func(m *specs.Mount) { m.Destination = "/sys" },
		"remount":     func(m *specs.Mount) { m.Options = append(m.Options, "remount") },
		"duplicate":   func(m *specs.Mount) { m.Options = []string{"nosuid", "nodev", "noexec", "ro", "ro"} },
	} {
		t.Run(name, func(t *testing.T) {
			m := good
			m.Options = append([]string(nil), good.Options...)
			mutate(&m)
			require.False(t, validCgroupMount(m))
			e := goodImageEvidence()
			e.Spec.Mounts = []specs.Mount{m}
			require.Error(t, validateImageSpec(e.Spec))
		})
	}
}
func TestRuntimeCgroupMountRequiresActualRestrictedCgroup2(t *testing.T) {
	const entry = "123 1 0:42 /kubepods/test /sys/fs/cgroup ro,nosuid,nodev,noexec,relatime - cgroup2 cgroup rw\n"
	good := unix.Statfs_t{Type: unix.CGROUP2_SUPER_MAGIC, Flags: unix.ST_RDONLY | unix.ST_NOSUID | unix.ST_NODEV | unix.ST_NOEXEC}
	require.NoError(t, validateCgroupMountFacts(good, unix.S_IFDIR, []byte(entry), 123))
	for name, tc := range map[string]struct {
		fs   unix.Statfs_t
		mode uint32
		info string
	}{
		"cgroup-v1":      {unix.Statfs_t{Type: unix.CGROUP_SUPER_MAGIC, Flags: good.Flags}, unix.S_IFDIR, entry},
		"writable-facts": {unix.Statfs_t{Type: good.Type, Flags: good.Flags &^ unix.ST_RDONLY}, unix.S_IFDIR, entry},
		"regular-file":   {good, unix.S_IFREG, entry},
		"writable-mount": {good, unix.S_IFDIR, strings.Replace(entry, "ro,nosuid", "rw,nosuid", 1)},
		"wrong-fstype":   {good, unix.S_IFDIR, strings.Replace(entry, "- cgroup2", "- cgroup", 1)},
		"missing-mount":  {good, unix.S_IFDIR, strings.Replace(entry, "123 1", "124 1", 1)},
	} {
		t.Run(name, func(t *testing.T) { require.Error(t, validateCgroupMountFacts(tc.fs, tc.mode, []byte(tc.info), 123)) })
	}
}
func TestRuntimeCgroupMountRejectsOrdinaryDestination(t *testing.T) {
	root, err := os.Open(t.TempDir())
	require.NoError(t, err)
	defer func() {
		if err := root.Close(); err != nil {
			t.Error(err)
		}
	}()
	require.NoError(t, os.MkdirAll(filepath.Join(root.Name(), "sys/fs/cgroup"), 0700))
	spec := &specs.Spec{Mounts: []specs.Mount{{Type: "cgroup", Source: "cgroup", Destination: "/sys/fs/cgroup", Options: []string{"ro", "nosuid", "nodev", "noexec"}}}}
	require.Error(t, validateCgroupMounts(spec, root, nil))
}

func unprivilegedShmSpec() *specs.Spec {
	spec := goodImageEvidence().Spec
	spec.Process.NoNewPrivileges = true
	spec.Process.Capabilities = &specs.LinuxCapabilities{}
	spec.Linux.Resources = &specs.LinuxResources{Devices: []specs.LinuxDeviceCgroup{{Allow: false, Access: "rwm"}}}
	return spec
}

// A default pod's live status: containerd's default caps (CAP_SYS_CHROOT
// included), no no_new_privs, no seccomp filter.
const unprivilegedShmStatus = "Seccomp:\t0\nNoNewPrivs:\t0\nCapBnd:\t00000000a80425fb\nCapEff:\t00000000a80425fb\nCapPrm:\t00000000a80425fb\nCapInh:\t0000000000000000\nCapAmb:\t0000000000000000\n"

// shmPinnedLease is a process lease with a host user namespace pin.
func shmPinnedLease(t *testing.T) *linuxLease {
	t.Helper()
	pin, err := os.Open("/proc/self/ns/user")
	require.NoError(t, err)
	t.Cleanup(func() { _ = pin.Close() })
	return &linuxLease{hostUser: pin}
}

func TestSandboxShmDestinationRequiresNarrowUnprivilegedMatrix(t *testing.T) {
	lease := shmPinnedLease(t)
	require.NoError(t, validateSandboxShmUnprivileged(unprivilegedShmSpec(), []byte(unprivilegedShmStatus), lease))
	spec := unprivilegedShmSpec()
	spec.Linux.Resources.Devices[0].Type = "a"
	require.NoError(t, validateSandboxShmUnprivileged(spec, []byte(unprivilegedShmStatus), lease))
	// Default OCI capabilities and no no-new-privileges are accepted.
	spec = unprivilegedShmSpec()
	spec.Process.NoNewPrivileges = false
	spec.Process.Capabilities = &specs.LinuxCapabilities{Bounding: containerdDefaultCaps, Effective: containerdDefaultCaps, Permitted: containerdDefaultCaps}
	require.NoError(t, validateSandboxShmUnprivileged(spec, []byte(unprivilegedShmStatus), lease))
	require.ErrorContains(t, validateSandboxShmUnprivileged(unprivilegedShmSpec(), []byte(unprivilegedShmStatus), nil), "host user namespace pin")
	require.ErrorContains(t, validateSandboxShmUnprivileged(unprivilegedShmSpec(), []byte(unprivilegedShmStatus), &linuxLease{}), "host user namespace pin")
	pointer := func(v int64) *int64 { return &v }
	for name, mutate := range map[string]func(*specs.Spec){
		"capabilities-missing": func(s *specs.Spec) { s.Process.Capabilities = nil },
		"resources-missing":    func(s *specs.Spec) { s.Linux.Resources = nil },
		"devices-missing":      func(s *specs.Spec) { s.Linux.Resources.Devices = nil },
		"baseline-allow":       func(s *specs.Spec) { s.Linux.Resources.Devices[0].Allow = true },
		"typed-char-baseline":  func(s *specs.Spec) { s.Linux.Resources.Devices[0].Type = "c" },
		"typed-block-baseline": func(s *specs.Spec) { s.Linux.Resources.Devices[0].Type = "b" },
		"major-zero-pointer":   func(s *specs.Spec) { s.Linux.Resources.Devices[0].Major = pointer(0) },
		"minor-pointer":        func(s *specs.Spec) { s.Linux.Resources.Devices[0].Minor = pointer(1) },
		"narrow-access":        func(s *specs.Spec) { s.Linux.Resources.Devices[0].Access = "rw" },
		"reordered-access":     func(s *specs.Spec) { s.Linux.Resources.Devices[0].Access = "mrw" },
		"appended-allow": func(s *specs.Spec) {
			s.Linux.Resources.Devices = append(s.Linux.Resources.Devices, specs.LinuxDeviceCgroup{Allow: true, Type: "c", Access: "rwm"})
		},
		"appended-deny": func(s *specs.Spec) {
			s.Linux.Resources.Devices = append(s.Linux.Resources.Devices, specs.LinuxDeviceCgroup{Allow: false, Access: "rwm"})
		},
	} {
		t.Run(name, func(t *testing.T) {
			spec := unprivilegedShmSpec()
			mutate(spec)
			require.Error(t, validateSandboxShmUnprivileged(spec, []byte(unprivilegedShmStatus), lease))
		})
	}
}
func TestSandboxShmDestinationRequiresLiveBoundingWithoutRootCaps(t *testing.T) {
	lease := shmPinnedLease(t)
	for name, bit := range map[string]int{"sys-admin": unix.CAP_SYS_ADMIN, "checkpoint-restore": unix.CAP_CHECKPOINT_RESTORE} {
		t.Run(name, func(t *testing.T) {
			status := strings.Replace(unprivilegedShmStatus, "CapBnd:\t00000000a80425fb", fmt.Sprintf("CapBnd:\t%016x", uint64(0xa80425fb)|uint64(1)<<bit), 1)
			require.ErrorContains(t, validateSandboxShmUnprivileged(unprivilegedShmSpec(), []byte(status), lease), "bounding set without CAP_SYS_ADMIN")
		})
	}
	for name, status := range map[string]string{
		"cap-missing":   strings.Replace(unprivilegedShmStatus, "CapBnd:\t00000000a80425fb\n", "", 1),
		"cap-duplicate": unprivilegedShmStatus + "CapBnd:\t0\n",
		"cap-malformed": strings.Replace(unprivilegedShmStatus, "CapBnd:\t00000000a80425fb", "CapBnd:\tgarbage", 1),
		"cap-overflow":  strings.Replace(unprivilegedShmStatus, "CapBnd:\t00000000a80425fb", "CapBnd:\t10000000000000000", 1),
		"oversized":     strings.Repeat("x", 65537),
	} {
		t.Run(name, func(t *testing.T) {
			require.Error(t, validateSandboxShmUnprivileged(unprivilegedShmSpec(), []byte(status), lease))
		})
	}
}
func TestSandboxShmDestinationWaivesOnlyMountFlags(t *testing.T) {
	const mounts = "123 1 0:42 / /dev/shm rw,relatime - tmpfs shm rw,size=65536k\n"
	fs := unix.Statfs_t{Type: unix.TMPFS_MAGIC}
	require.Error(t, validateSandboxShmFacts(fs, unix.S_IFDIR, []byte(mounts), 123), "source must always retain restrictive flags")
	lease := shmPinnedLease(t)
	require.NoError(t, validateSandboxShmDestinationFacts(fs, unix.S_IFDIR, []byte(mounts), 123, unprivilegedShmSpec(), []byte(unprivilegedShmStatus), lease))
	require.Error(t, validateSandboxShmDestinationFacts(fs, unix.S_IFDIR, []byte(mounts), 123, goodImageEvidence().Spec, []byte(unprivilegedShmStatus), lease))
	for name, tc := range map[string]struct {
		fs     unix.Statfs_t
		mode   uint32
		mounts string
		id     uint64
	}{
		"not-tmpfs":          {unix.Statfs_t{Type: unix.EXT4_SUPER_MAGIC}, unix.S_IFDIR, mounts, 123},
		"not-dir":            {fs, unix.S_IFREG, mounts, 123},
		"subtree":            {fs, unix.S_IFDIR, strings.Replace(mounts, "0:42 / ", "0:42 /subtree ", 1), 123},
		"wrong-mount":        {fs, unix.S_IFDIR, mounts, 124},
		"wrong-mount-fstype": {fs, unix.S_IFDIR, strings.Replace(mounts, "- tmpfs", "- ext4", 1), 123},
	} {
		t.Run(name, func(t *testing.T) {
			require.Error(t, validateSandboxShmDestinationFacts(tc.fs, tc.mode, []byte(tc.mounts), tc.id, unprivilegedShmSpec(), []byte(unprivilegedShmStatus), lease))
		})
	}
}

// Callback source lets tests observe retries without recreating the image lease.
type callbackImageEvidenceSource func(context.Context, string) (containerdImageEvidence, error)

func (f callbackImageEvidenceSource) Evidence(ctx context.Context, id string) (containerdImageEvidence, error) {
	return f(ctx, id)
}

func TestImageEvidenceTransientRetrievalRetriesSameLease(t *testing.T) {
	for name, fault := range map[string]error{
		"grpc unavailable":         status.Error(codes.Unavailable, "runtime restarting"),
		"wrapped grpc unavailable": fmt.Errorf("runtime lookup: %w", status.Error(codes.Unavailable, "runtime restarting")),
		"containerd unavailable":   fmt.Errorf("runtime lookup: %w", errdefs.ErrUnavailable),
		"connection refused":       &net.OpError{Op: "dial", Net: "unix", Err: unix.ECONNREFUSED},
		"connection reset":         &net.OpError{Op: "read", Net: "unix", Err: unix.ECONNRESET},
		"broken pipe":              &net.OpError{Op: "write", Net: "unix", Err: unix.EPIPE},
		"connection eof":           &net.OpError{Op: "read", Net: "unix", Err: io.EOF},
	} {
		t.Run(name, func(t *testing.T) {
			evidence := goodImageEvidence()
			process := &linuxLease{identity: sandboxpolicy.Binding{Runtime: "containerd", ContainerID: evidence.ID, PID: evidence.PID}}
			identity := process.identity
			calls := 0
			lease := &trustedImageLease{Complete: true, process: process}
			lease.source = callbackImageEvidenceSource(func(ctx context.Context, id string) (containerdImageEvidence, error) {
				require.Equal(t, evidence.ID, id)
				calls++
				if calls == 1 {
					return containerdImageEvidence{}, fault
				}
				return evidence, nil
			})
			require.ErrorIs(t, lease.CheckContext(context.Background()), fault)
			require.True(t, lease.Complete)
			require.Nil(t, lease.failure)
			require.Equal(t, 1, calls)
			require.Same(t, process, lease.process)
			require.Equal(t, identity, process.identity)
			// This unprivileged fixture has no pinned overlay root. Returning
			// real valid evidence proves the next call reaches re-attestation:
			// its deliberately missing baseline hash must now fail closed.
			err := lease.CheckContext(context.Background())
			require.EqualError(t, err, "runtime image evidence changed")
			require.Equal(t, 2, calls)
			require.False(t, lease.Complete)
			require.ErrorIs(t, lease.failure, err)
			require.ErrorIs(t, lease.CheckContext(context.Background()), err)
			require.Equal(t, 2, calls, "confirmed evidence mismatch must remain sticky")
		})
	}
}

func TestImageEvidenceSemanticSourceFailuresRemainSticky(t *testing.T) {
	for name, fault := range map[string]error{
		"metadata mismatch":         errors.New("CRI container/sandbox metadata mismatch"),
		"unsupported runtime":       errors.New("only containerd overlayfs snapshotter is supported"),
		"capacity":                  errors.New("snapshot ancestry budget exceeded"),
		"malformed data eof":        io.EOF,
		"bare io failure":           unix.EIO,
		"not found":                 errdefs.ErrNotFound,
		"resource exhausted":        status.Error(codes.ResourceExhausted, "budget exceeded"),
		"invalid argument":          status.Error(codes.InvalidArgument, "invalid metadata"),
		"failed precondition":       status.Error(codes.FailedPrecondition, "invalid runtime"),
		"network permission denied": &net.OpError{Op: "dial", Net: "unix", Err: unix.EACCES},
	} {
		t.Run(name, func(t *testing.T) {
			calls := 0
			lease := &trustedImageLease{Complete: true, process: &linuxLease{}}
			lease.source = callbackImageEvidenceSource(func(context.Context, string) (containerdImageEvidence, error) {
				calls++
				return containerdImageEvidence{}, fault
			})
			require.ErrorIs(t, lease.CheckContext(context.Background()), fault)
			require.False(t, lease.Complete)
			require.ErrorIs(t, lease.failure, fault)
			require.ErrorIs(t, lease.CheckContext(context.Background()), fault)
			require.Equal(t, 1, calls)
		})
	}
}

func TestOverlayEvidenceLowerdirBoundaryAndErrorOrder(t *testing.T) {
	paths := make([]string, 129)
	for i := range paths {
		paths[i] = fmt.Sprintf("/lower/%03d", i)
	}
	for _, count := range []int{1, 127, 128} {
		t.Run(fmt.Sprintf("accepted-%d", count), func(t *testing.T) {
			got, err := parseOverlayEvidence([]string{"lowerdir=" + strings.Join(paths[:count], ":"), "upperdir=/upper", "workdir=/work"})
			require.NoError(t, err)
			require.Equal(t, paths[:count], got.Lower)
		})
	}
	oversized := "lowerdir=" + strings.Join(paths, ":")
	tests := []struct {
		name    string
		options []string
		want    string
	}{
		{"129", []string{oversized}, "lowerdir budget exceeded"},
		{"empty", []string{"lowerdir="}, "unsupported encoded/relative/data-only lowerdir"},
		{"missing-value", []string{"lowerdir"}, "missing lowerdir"},
		{"malformed-128", []string{"lowerdir=relative:" + strings.Join(paths[:127], ":")}, "unsupported encoded/relative/data-only lowerdir"},
		{"malformed-129", []string{"lowerdir=relative:" + strings.Join(paths[:128], ":")}, "lowerdir budget exceeded"},
		{"empty-components-128", []string{"lowerdir=" + strings.Repeat(":", 127)}, "unsupported encoded/relative/data-only lowerdir"},
		{"empty-components-129", []string{"lowerdir=" + strings.Repeat(":", 128)}, "lowerdir budget exceeded"},
		{"duplicate-first", []string{"lowerdir=/valid", oversized}, "duplicate overlay option \"lowerdir\""},
		{"budget-first", []string{oversized, "lowerdir=/valid"}, "lowerdir budget exceeded"},
		{"earlier-upper", []string{"upperdir=relative", oversized}, "invalid upperdir"},
		{"earlier-unknown", []string{"unknown", oversized}, "unsupported overlay option \"unknown\"\nlowerdir budget exceeded"},
		{"overlap-128", []string{"lowerdir=" + strings.TrimSuffix(strings.Repeat("/lower:", 128), ":"), "upperdir=/upper", "workdir=/work"}, "overlapping overlay directories"},
		{"option-budget-first", append([]string{oversized}, make([]string, 32)...), "overlay option budget exceeded"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := parseOverlayEvidence(tt.options)
			require.EqualError(t, err, tt.want)
		})
	}
}

// A host with SELinux permissive, CONFIG_OVERLAY_FS_REDIRECT_ALWAYS_FOLLOW=y,
// index/xino/metacopy defaults off, with containerd's overlay snapshotter.
func TestOverlayEvidenceDefaultOptionMatrix(t *testing.T) {
	const dirs = "lowerdir=/snapshots/1/fs,upperdir=/snapshots/2/fs,workdir=/snapshots/2/work"
	line := func(super string) []byte {
		return []byte("123 2 0:7 / / rw,relatime - overlay overlay " + super + "\n")
	}
	for _, super := range []string{
		"rw,seclabel," + dirs,
		"rw,seclabel," + dirs + ",redirect_dir=nofollow",
		"rw," + dirs + ",index=off,redirect_dir=off,xino=off,metacopy=off,uuid=on",
		// Linux 7.0 (Ubuntu 26.04) prints the default xattr namespace.
		"rw," + dirs + ",uuid=on,nouserxattr",
	} {
		got, err := parseProcessRootEvidence(line(super), 123)
		require.NoError(t, err, super)
		require.Equal(t, []string{"/snapshots/1/fs"}, got.Lower, super)
	}
	base := strings.Split(dirs, ",")
	for _, tt := range []struct {
		name  string
		extra []string
		want  string
	}{
		{"seclabel-value", []string{"seclabel=1"}, "invalid overlay flag"},
		// Layer-composition, inode-identity or xattr-trust changes stay refused.
		{"index-on", []string{"index=on"}, "unsupported overlay option \"index=on\""},
		{"redirect-on", []string{"redirect_dir=on"}, "unsupported overlay option \"redirect_dir=on\""},
		{"redirect-follow", []string{"redirect_dir=follow"}, "unsupported overlay option \"redirect_dir=follow\""},
		{"xino-auto", []string{"xino=auto"}, "unsupported overlay option \"xino=auto\""},
		{"xino-on", []string{"xino=on"}, "unsupported overlay option \"xino=on\""},
		{"userxattr", []string{"userxattr"}, "unsupported overlay option \"userxattr\""},
		{"nouserxattr-value", []string{"nouserxattr=1"}, "invalid overlay flag"},
		{"volatile", []string{"fsync=volatile"}, "unsupported overlay option \"fsync\""},
		{"lowerdir-add", []string{"lowerdir+=/snapshots/3/fs"}, "unsupported overlay option \"lowerdir+\""},
		{"datadir-add", []string{"datadir+=/snapshots/3/fs"}, "unsupported overlay option \"datadir+\""},
		{"verity", []string{"verity=on"}, "unsupported overlay option \"verity\""},
		{"nfs-export", []string{"nfs_export=on"}, "unsupported overlay option \"nfs_export\""},
		{"uuid-null", []string{"uuid=null"}, "unsupported overlay option \"uuid=null\""},
		// metacopy=on without redirect_dir forces redirect_mode ON (params.c).
		{"metacopy-on", []string{"metacopy=on"}, "unsupported overlay option \"metacopy=on\""},
		// SELinux mount contexts stay refused: the kernel quotes comma-bearing
		// MCS values, which a comma split would fragment.
		{"context", []string{"context=system_u:object_r:container_file_t:s0"}, "unsupported overlay option \"context\""},
		{"fscontext", []string{"fscontext=system_u:object_r:container_file_t:s0"}, "unsupported overlay option \"fscontext\""},
		{"defcontext", []string{"defcontext=system_u:object_r:container_file_t:s0"}, "unsupported overlay option \"defcontext\""},
		{"rootcontext", []string{"rootcontext=system_u:object_r:container_file_t:s0"}, "unsupported overlay option \"rootcontext\""},
		// Every unsupported option is named in one refusal.
		{"aggregate", []string{"seclabel", `context="system_u:object_r:container_file_t:s0:c1`, `c2"`, "redirect_dir=on", "userxattr", "xino=auto"}, `unsupported overlay options "context", "c2\"", "redirect_dir=on", "userxattr", "xino=auto"`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, err := parseOverlayEvidence(append(append([]string{}, base...), tt.extra...))
			require.EqualError(t, err, tt.want)
		})
	}
	// A structural error still refuses, and carries the options seen before it.
	_, err := parseOverlayEvidence([]string{base[0], "userxattr", "xino=on", "upperdir=relative"})
	require.EqualError(t, err, "unsupported overlay options \"userxattr\", \"xino=on\"\ninvalid upperdir")
}

func TestSnapshotMetacopyIsImplicitRedirect(t *testing.T) {
	e := goodImageEvidence()
	e.Mounts[0].Options = append(e.Mounts[0].Options, "metacopy=on")
	_, err := validateContainerdEvidence(e, e.ID, e.PID)
	require.EqualError(t, err, "unsupported overlay option \"metacopy=on\"")
	e = goodImageEvidence()
	e.Mounts[0].Options = append(e.Mounts[0].Options, "metacopy=off")
	_, err = validateContainerdEvidence(e, e.ID, e.PID)
	require.NoError(t, err)
}

func TestOverlayModuleDefaults(t *testing.T) {
	defaults := map[string]string{"index": "N", "xino_auto": "N", "redirect_dir": "N", "metacopy": "N", "nfs_export": "N", "redirect_always_follow": "Y"}
	reader := func(values map[string]string) func(string) (string, error) {
		return func(name string) (string, error) {
			v, ok := values[name]
			if !ok {
				return "", os.ErrNotExist
			}
			return v, nil
		}
	}
	with := func(name, value string) map[string]string {
		out := map[string]string{}
		for k, v := range defaults {
			out[k] = v
		}
		if value == "" {
			delete(out, name)
		} else {
			out[name] = value
		}
		return out
	}
	require.NoError(t, checkOverlayModuleParameters(reader(defaults), false))
	require.NoError(t, checkOverlayModuleParameters(reader(with("redirect_always_follow", "N")), false))
	for _, name := range []string{"index", "xino_auto", "redirect_dir", "metacopy", "nfs_export"} {
		require.EqualError(t, checkOverlayModuleParameters(reader(with(name, "Y")), false), "unsupported overlay module defaults \""+name+"=Y\"", name)
		require.ErrorIs(t, checkOverlayModuleParameters(reader(with(name, "")), false), os.ErrNotExist, name)
	}
	// xino_auto=Y only when the upper and every lower share one filesystem
	// (the kernel then never enables xino); the other defaults never.
	require.NoError(t, checkOverlayModuleParameters(reader(with("xino_auto", "Y")), true))
	for _, name := range []string{"index", "redirect_dir", "metacopy", "nfs_export"} {
		require.EqualError(t, checkOverlayModuleParameters(reader(with(name, "Y")), true), "unsupported overlay module defaults \""+name+"=Y\"", name)
	}
	require.EqualError(t, checkOverlayModuleParameters(reader(with("xino_auto", "?")), true), "unsupported overlay module defaults \"xino_auto=?\"")
	require.EqualError(t, checkOverlayModuleParameters(reader(with("redirect_always_follow", "YY")), false), "unsupported overlay module defaults \"redirect_always_follow=YY\"")
	both := with("index", "Y")
	both["metacopy"] = "Y"
	require.EqualError(t, checkOverlayModuleParameters(reader(both), false), "unsupported overlay module defaults \"index=Y\", \"metacopy=Y\"")

	require.EqualError(t, validateOverlayModuleDefaults(nil, false), "pinned host root required for overlay module defaults")
	fake := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(fake, "sys/module/overlay/parameters"), 0o700))
	for name, value := range defaults {
		require.NoError(t, os.WriteFile(filepath.Join(fake, "sys/module/overlay/parameters", name), []byte(value+"\n"), 0o600))
	}
	host, err := os.Open(fake)
	require.NoError(t, err)
	defer host.Close()
	require.EqualError(t, validateOverlayModuleDefaults(host, false), "overlay module parameters are not on sysfs")
	missing, err := os.Open(t.TempDir())
	require.NoError(t, err)
	defer missing.Close()
	require.ErrorIs(t, validateOverlayModuleDefaults(missing, false), os.ErrNotExist)
	if _, err := os.Stat("/sys/module/overlay/parameters/index"); err != nil {
		skipUnlessCI(t, "overlay module parameters not present on this host: %v", err)
	}
	root, err := os.Open("/")
	require.NoError(t, err)
	defer root.Close()
	if err := validateOverlayModuleDefaults(root, false); err != nil {
		require.Contains(t, err.Error(), "unsupported overlay module defaults", "real sysfs must be readable")
	}
}

func TestOverlayEvidenceOversizedLowerdirNotMaterialized(t *testing.T) {
	for _, separators := range []int{128, 65536} {
		got, err := parseOverlayEvidence([]string{"upperdir=/upper", "lowerdir=" + strings.Repeat(":", separators)})
		require.EqualError(t, err, "lowerdir budget exceeded")
		require.Equal(t, "/upper", got.Upper)
		require.Nil(t, got.Lower, "rejected lowerdir must not be split into a slice")
	}
}

func TestOverlaySameFilesystem(t *testing.T) {
	// tmpfs-backed like the other index tests: buildLowerIndex refuses an
	// overlayfs t.TempDir() (containerized runs), and any other error is a failure.
	host, _ := indexFixture(t)
	for _, dir := range []string{"l2", "upper"} {
		require.NoError(t, os.Mkdir(filepath.Join(host, dir), 0o700))
	}
	index, err := buildLowerIndex(context.Background(), host, []string{"/layer", "/l2"}, ImageIndexLimits{})
	require.NoError(t, err)
	defer index.Close()
	same, err := overlaySameFilesystem(index, "/upper")
	require.NoError(t, err)
	require.True(t, same)
	index.layers[1].identity.Dev++
	same, err = overlaySameFilesystem(index, "/upper")
	require.NoError(t, err)
	require.False(t, same, "a lower on another filesystem keeps xino_auto=Y refused")
	_, err = overlaySameFilesystem(index, "/missing")
	require.Error(t, err)
	_, err = overlaySameFilesystem(index, "relative")
	require.Error(t, err)
	_, err = overlaySameFilesystem(nil, "/upper")
	require.Error(t, err)
}

func TestRequireMountRoot(t *testing.T) {
	require.ErrorContains(t, requireMountRoot(unix.Statx_t{}), "does not report STATX_ATTR_MOUNT_ROOT")
	requireExecRefusal(t, requireMountRoot(unix.Statx_t{Attributes_mask: unix.STATX_ATTR_MOUNT_ROOT}), ExecContainerRootMoved, "not a mount root")
	require.NoError(t, requireMountRoot(unix.Statx_t{Attributes_mask: unix.STATX_ATTR_MOUNT_ROOT, Attributes: unix.STATX_ATTR_MOUNT_ROOT}))
	// Real kernel: "/" is a mount root, a fresh subdirectory is not.
	var root, sub unix.Statx_t
	require.NoError(t, unix.Statx(unix.AT_FDCWD, "/", 0, unix.STATX_BASIC_STATS, &root))
	if root.Attributes_mask&unix.STATX_ATTR_MOUNT_ROOT == 0 {
		skipUnlessCI(t, "kernel does not report STATX_ATTR_MOUNT_ROOT")
	}
	require.NoError(t, requireMountRoot(root))
	dir := filepath.Join(t.TempDir(), "fake")
	require.NoError(t, os.Mkdir(dir, 0o700))
	require.NoError(t, unix.Statx(unix.AT_FDCWD, dir, 0, unix.STATX_BASIC_STATS, &sub))
	requireExecRefusal(t, requireMountRoot(sub), ExecContainerRootMoved, "not a mount root")
}

func TestImageSpecRefusesSeccompNotify(t *testing.T) {
	for name, profile := range map[string]*specs.LinuxSeccomp{
		"listener path":  {DefaultAction: specs.ActAllow, ListenerPath: "/run/agent.sock"},
		"notify rule":    {DefaultAction: specs.ActAllow, Syscalls: []specs.LinuxSyscall{{Names: []string{"mount"}, Action: specs.ActNotify}}},
		"notify default": {DefaultAction: specs.ActNotify},
	} {
		e := goodImageEvidence()
		e.Spec.Linux.Seccomp = profile
		t.Run(name, func(t *testing.T) {
			requireExecRefusal(t, validateImageSpec(e.Spec), ExecSeccompNotifyUnsupported, "user-space supervisor")
		})
	}
	e := goodImageEvidence()
	e.Spec.Linux.Seccomp = &specs.LinuxSeccomp{DefaultAction: specs.ActErrno, Syscalls: []specs.LinuxSyscall{{Names: []string{"read"}, Action: specs.ActAllow}}}
	require.NoError(t, validateImageSpec(e.Spec))
}
