//go:build linux && file_kernel

// Copyright 2026 The Kubescape Authors
// SPDX-License-Identifier: Apache-2.0

package runtime

// Opt-in test of the gadget with Inspektor Gadget alone: it starts the gadget
// from an OCI archive and binds Docker containers through this package's
// operator. Requires root, BPF LSM, cgroup v2, an overlay root file system,
// and disposable containers of a Debian-like image (sh, coreutils), started
// before the test:
//
//	FILE_KERNEL_TEST=1
//	FILE_IMAGE_ARCHIVE       OCI archive from `ig image export`
//	FILE_IMAGE               image name in the archive
//	FILE_CONTAINER_ID        full ID of the container to bind; it should have a
//	                         healthcheck such as `cat /etc/hostname >/dev/null`
//	FILE_CGROUP_PATH         its cgroup v2 path, for example /system.slice/docker-<id>.scope
//	FILE_OTHER_CONTAINER_ID  a container that is never bound
//
// The TestGadgetProcessMemory* tests need
// FILE_MEMORY_HELPER, testdata/memread.c built static on the host (they copy
// it into the bound container), and a bound container that may read another
// process's memory without the gadget: CAP_SYS_PTRACE (docker run --cap-add
// SYS_PTRACE, which also lets Docker's seccomp profile allow
// process_vm_readv) or Yama ptrace_scope 0.
//
// Optional: FILE_BENCH_BINARY, a static
// open+close loop in the bound container (arguments: iterations, path; output:
// ns per open+close), measures the cost
// with no program loaded, unbound, and bound to a ~50 pattern policy.
// FILE_HELPER_BINARY, a static helper in the bound container (`exchange A B`:
// renameat2 with RENAME_EXCHANGE; `chroot-read DIR PATH`: chroot, then read;
// `setcap P`, `setacl P`, `setuser P`, `setsec P`: setxattr of
// security.capability, system.posix_acl_access (u::rw,g::r,o::rw), user.r2,
// security.test; `rmuser P`, `rmacl P`: removexattr of user.r2 and
// system.posix_acl_access; `futime P`: futimens to the epoch on P opened
// read-only; `tmpfile-link DIR N`:
// an O_TMPFILE file in DIR linked to N through /proc/self/fd), runs the
// exchange, chroot, extended attribute and O_TMPFILE cases; the same path in
// the unbound container, and python3 on the host, run the security.*
// attribute case.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"
	"github.com/cilium/ebpf/link"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/datasource"
	gadgetcontext "github.com/inspektor-gadget/inspektor-gadget/pkg/gadget-context"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/gadget-service/api"
	apihelpers "github.com/inspektor-gadget/inspektor-gadget/pkg/gadget-service/api-helpers"
	instancemanager "github.com/inspektor-gadget/inspektor-gadget/pkg/gadget-service/instance-manager"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/operators"
	_ "github.com/inspektor-gadget/inspektor-gadget/pkg/operators/ebpf"
	ocihandler "github.com/inspektor-gadget/inspektor-gadget/pkg/operators/oci-handler"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/operators/simple"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/runtime/local"
	"golang.org/x/sys/unix"
	orasoci "oras.land/oras-go/v2/content/oci"

	"github.com/kubescape/node-agent/pkg/ebpf/gadgets/common/enforcement"
	filepolicy "github.com/kubescape/node-agent/pkg/ebpf/gadgets/enforce_file/policy"
)

// skipOrFail skips a test whose fixture or kernel feature is missing, and
// fails it when CI is set: the kernel test job (scripts/kernel-tests) provides
// every fixture of the tests it does not exclude by name.
func skipOrFail(t *testing.T, format string, args ...any) {
	t.Helper()
	if os.Getenv("CI") != "" {
		t.Fatalf(format+" (CI is set)", args...)
	}
	t.Skipf(format, args...)
}

// Values of enum file_access in the verdict event.
const (
	accessRead uint32 = iota
	accessWrite
	accessCreate
	accessDelete
	accessRename
	accessChmod
	accessMoveSource
	accessNewName
	anyAccess = 99
)

type kernelFixture struct {
	ctx       context.Context
	id, other string
	container ContainerIdentity
	compiled  filepolicy.Compiled
	bindings  *enforcement.Bindings
	barrier   *Barrier
	mu        sync.Mutex
	verdicts  []verdict
	hooks     []string // the hook of each verdict, in order
}

func identity(t *testing.T, runtime, id, cgroupPath string) ContainerIdentity {
	t.Helper()
	var st unix.Stat_t
	if err := unix.Stat(filepath.Join("/sys/fs/cgroup", cgroupPath), &st); err != nil {
		t.Fatal(err)
	}
	return ContainerIdentity{Runtime: runtime, ID: id, CgroupID: st.Ino, CgroupPath: cgroupPath}
}

func newKernelFixture(t *testing.T) *kernelFixture {
	t.Helper()
	if os.Getenv("FILE_KERNEL_TEST") != "1" {
		skipOrFail(t, "explicit disposable kernel fixture opt-in required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	t.Cleanup(cancel)
	id := os.Getenv("FILE_CONTAINER_ID")
	return &kernelFixture{ctx: ctx, id: id, other: os.Getenv("FILE_OTHER_CONTAINER_ID"),
		container: identity(t, "docker", id, os.Getenv("FILE_CGROUP_PATH"))}
}

// cleanPins gives the test empty state: every load of the gadget re-opens the
// section's pinned maps (../../common/pin.h).
func cleanPins(t *testing.T) {
	t.Helper()
	if err := enforcement.RemovePinnedMaps(MapPrefix); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { enforcement.RemovePinnedMaps(MapPrefix) })
}

func (f *kernelFixture) start(t *testing.T, compiled filepolicy.Compiled) {
	t.Helper()
	f.startExtra(t, compiled, nil)
}

// startExtra starts the gadget with extra gadget parameters (test switches):
// a start with any admits fault injection.
func (f *kernelFixture) startExtra(t *testing.T, compiled filepolicy.Compiled, extra map[string]string) {
	t.Helper()
	if err := f.startConfig(t, "file-kernel-test", Config{Policy: compiled, FaultInjection: len(extra) > 0}, extra); err != nil {
		t.Fatal(err)
	}
}

// startConfig starts the gadget with config and the extra gadget parameters.
func (f *kernelFixture) startConfig(t *testing.T, name string, config Config, extra map[string]string) error {
	t.Helper()
	cleanPins(t)
	f.compiled = config.Policy
	store, err := orasoci.NewFromTar(f.ctx, os.Getenv("FILE_IMAGE_ARCHIVE"))
	if err != nil {
		t.Fatal(err)
	}
	rt := local.New()
	if err := rt.Init(nil); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { rt.Close() })
	manager, err := instancemanager.New(rt)
	if err != nil {
		t.Fatal(err)
	}
	handler := ocihandler.New()
	params := apihelpers.ToParamDescs(handler.GlobalParams()).ToParams()
	if err := params.Set("allow-enforcement", "true"); err != nil {
		t.Fatal(err)
	}
	if err := handler.Init(params); err != nil {
		t.Fatal(err)
	}
	events := simple.New("file-test-verdicts", simple.WithPriority(100), simple.OnInit(func(gc operators.GadgetContext) error {
		var err error
		if f.bindings, err = GetBindings(gc); err != nil {
			return err
		}
		if f.barrier, err = GetBarrier(gc); err != nil {
			return err
		}
		ds := gc.GetDataSources()["verdict"]
		ruleID, deny, mode, isDef := ds.GetField("rule_id"), ds.GetField("deny"), ds.GetField("mode"), ds.GetField("is_default")
		access, path, fromImage := ds.GetField("access_raw"), ds.GetField("path"), ds.GetField("from_image")
		hook, target := ds.GetField("hook"), ds.GetField("target_tgid")
		return ds.Subscribe(func(_ datasource.DataSource, data datasource.Data) error {
			var v verdict
			r, _ := ruleID.Uint32(data)
			v.deny, _ = deny.Uint32(data)
			v.mode, _ = mode.Uint32(data)
			v.isDef, _ = isDef.Uint32(data)
			v.fromImage, _ = fromImage.Uint32(data)
			v.access, _ = access.Uint32(data)
			v.path, _ = path.String(data)
			v.target, _ = target.Uint32(data)
			if int(r) < len(f.compiled.RuleNames) {
				v.rule = f.compiled.RuleNames[r]
			}
			h, _ := hook.String(data)
			f.mu.Lock()
			f.verdicts = append(f.verdicts, v)
			f.hooks = append(f.hooks, h)
			f.mu.Unlock()
			return nil
		}, 100)
	}))
	values := map[string]string{}
	for k, v := range extra {
		values["operator.oci.ebpf."+k] = v
	}
	t.Logf("gadget parameters: %v", values)
	desired := &api.GadgetInstance{Id: name, GadgetConfig: &api.GadgetRunRequest{Version: api.VersionGadgetRunProtocol,
		ImageName: os.Getenv("FILE_IMAGE"), ParamValues: values}}
	if err := manager.StartGadget(f.ctx, desired, gadgetcontext.WithOrasReadonlyTarget(store),
		gadgetcontext.WithAdditionalDataOperators(handler, New(), events),
		WithConfig(config)); err != nil {
		return err
	}
	t.Cleanup(func() { manager.StopGadget(context.Background(), desired.Id) })
	return nil
}

// sh runs a shell command in a container and returns its exit code and output.
func (f *kernelFixture) sh(t *testing.T, container, cmd string) (int, string) {
	t.Helper()
	out, err := exec.CommandContext(f.ctx, "docker", "exec", container, "sh", "-c", cmd).CombinedOutput()
	code := 0
	if err != nil {
		ee, ok := err.(*exec.ExitError)
		if !ok {
			t.Fatalf("docker exec: %v: %s", err, out)
		}
		code = ee.ExitCode()
	}
	return code, strings.TrimSpace(string(out))
}

// ok expects the command to succeed.
func (f *kernelFixture) ok(t *testing.T, container, cmd string) string {
	t.Helper()
	code, out := f.sh(t, container, cmd)
	t.Logf("%.12s: %s -> rc %d %s", container, cmd, code, out)
	if code != 0 {
		t.Errorf("%s: rc %d: %s", cmd, code, out)
	}
	return out
}

// denied expects the command to fail and the gadget to deny one of the paths
// it names (judgeDenied): by the exit status and the verdicts, not the
// message.
func (f *kernelFixture) denied(t *testing.T, container, cmd string) {
	t.Helper()
	f.deniedAt(t, container, cmd, pathsIn(cmd))
}

// pathless, as the paths of deniedAt: only a deny verdict with no path (a
// fault, the root barrier, an unresolved path).
var pathless = []string{""}

// deniedAt is denied with the paths a deny verdict may name; nil: any.
// When the only denies have no path (errAmbiguous), it runs the command
// again, up to 3 times, each with a new mark: every command given to
// denied and deniedAt must be safe to repeat.
func (f *kernelFixture) deniedAt(t *testing.T, container, cmd string, paths []string) {
	t.Helper()
	for try := 1; ; try++ {
		from := f.mark()
		code, out := f.sh(t, container, cmd)
		t.Logf("%.12s: %s -> rc %d %s", container, cmd, code, out)
		err := judgeDenied(code, f.verdictsSince(from, code != 0, paths), paths)
		if errors.Is(err, errAmbiguous) && try < 3 {
			t.Logf("%s: %v; again", cmd, err)
			continue
		}
		if err != nil {
			t.Errorf("%s: want a deny: %v (rc %d: %s, try %d)", cmd, err, code, out, try)
		}
		return
	}
}

// helperErrno expects the file helper command to fail with errno want (as
// the helper reports it, judgeErrno), whoever denied it.
func (f *kernelFixture) helperErrno(t *testing.T, container, cmd string, want syscall.Errno) {
	t.Helper()
	code, out := f.sh(t, container, cmd)
	t.Logf("%.12s: %s -> rc %d %s", container, cmd, code, out)
	if err := judgeErrno(code, out, want); err != nil {
		t.Errorf("%s: %v", cmd, err)
	}
}

// verdictsSince returns the verdicts after from. With wait, it first waits
// up to 3 seconds for an enforced deny of one of paths among them: the event
// can arrive after the command exits.
func (f *kernelFixture) verdictsSince(from int, wait bool, paths []string) []verdict {
	for i := 0; ; i++ {
		f.mu.Lock()
		vs := append([]verdict(nil), f.verdicts[from:]...)
		f.mu.Unlock()
		if !wait || i == 30 || judgeDenied(1, vs, paths) == nil {
			return vs
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// waitVerdict waits for a verdict event that matches want (fields left empty
// in want are not compared, except deny and mode).
func (f *kernelFixture) waitVerdict(t *testing.T, want verdict) {
	t.Helper()
	f.waitVerdictSince(t, 0, want)
}

// mark is the number of verdicts so far: waitVerdictSince(mark) looks only
// at the verdicts after it.
func (f *kernelFixture) mark() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.verdicts)
}

// waitVerdictSince waits for a verdict like want among those after from.
func (f *kernelFixture) waitVerdictSince(t *testing.T, from int, want verdict) {
	t.Helper()
	for i := 0; i < 30; i++ {
		f.mu.Lock()
		for _, v := range f.verdicts[from:] {
			if v.rule == want.rule && v.deny == want.deny && v.mode == want.mode &&
				(want.access == anyAccess || v.access == want.access) && (want.path == "" || v.path == want.path) &&
				(want.fromImage == 0 || v.fromImage == 1) && (want.target == 0 || v.target == want.target) {
				f.mu.Unlock()
				return
			}
		}
		f.mu.Unlock()
		time.Sleep(100 * time.Millisecond)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	t.Errorf("no verdict event %+v; have %+v", want, f.verdicts)
}

// labDocument is the policy of the matrix: write default deny with a
// workspace, a read deny, agent configuration and image files protected.
func labDocument(name, mode string) filepolicy.Document {
	all := []string{filepolicy.AccessWrite, filepolicy.AccessCreate, filepolicy.AccessDelete, filepolicy.AccessRename, filepolicy.AccessChmod}
	deny := filepolicy.Default{Action: "deny"}
	return filepolicy.Document{Version: 1, Name: name, Policy: filepolicy.Policy{Mode: mode, File: filepolicy.Section{
		Defaults: map[string]filepolicy.Default{filepolicy.AccessRead: {Action: "allow"}, filepolicy.AccessWrite: deny,
			filepolicy.AccessCreate: deny, filepolicy.AccessDelete: deny, filepolicy.AccessRename: deny, filepolicy.AccessChmod: deny},
		Rules: []filepolicy.Rule{
			{Name: "workspace", Action: "allow", Access: all, Paths: []string{"/work/**", "/tmp/**"}},
			{Name: "etc", Action: "allow", Access: all, Paths: []string{"/etc/**"}},
			{Name: "devices", Action: "allow", Access: []string{filepolicy.AccessRead, filepolicy.AccessWrite},
				Paths: []string{"/dev/null", "/dev/zero", "/dev/full", "/dev/random", "/dev/urandom", "/dev/tty", "/dev/ptmx", "/dev/pts/**"}},
			{Name: "secret-read", Action: "deny", Access: []string{filepolicy.AccessRead},
				Paths: []string{"/etc/shadow", "/work/secret/**", "/work/deep/x/**"}},
			{Name: "agent-config", Action: "deny", Access: []string{filepolicy.AccessWrite, filepolicy.AccessCreate, filepolicy.AccessDelete, filepolicy.AccessRename},
				Paths: []string{"**/.claude/**"}, Except: []string{"/work/.claude/ok"}},
			{Name: "image", Action: "deny", Access: []string{filepolicy.AccessWrite, filepolicy.AccessDelete, filepolicy.AccessRename}, FromImage: true},
		},
	}}}
}

// moveDocuments are the policies of the move cases (review findings 3 to 5):
// a chmod deny on /etc/**, a pathless delete deny (the owner writes /**), and
// a write default deny with rename allowed and a writable /tmp.
func moveDocuments() []filepolicy.Document {
	open := func(name string, rules ...filepolicy.Rule) filepolicy.Document {
		d := filepolicy.Document{Version: 1, Name: name, Policy: filepolicy.Policy{Mode: "enforce", File: filepolicy.Section{
			Defaults: map[string]filepolicy.Default{}, Rules: rules}}}
		for _, k := range filepolicy.AccessKinds {
			d.Policy.File.Defaults[k] = filepolicy.Default{Action: "allow"}
		}
		return d
	}
	writeDeny := open("write-deny",
		filepolicy.Rule{Name: "tmp", Action: "allow", Access: []string{filepolicy.AccessCreate, filepolicy.AccessWrite, filepolicy.AccessDelete},
			Paths: []string{"/tmp/**"}},
		filepolicy.Rule{Name: "devices", Action: "allow", Access: []string{filepolicy.AccessRead, filepolicy.AccessWrite}, Paths: []string{"/dev/null"}})
	writeDeny.Policy.File.Defaults[filepolicy.AccessWrite] = filepolicy.Default{Action: "deny"}
	return []filepolicy.Document{
		open("chmod-etc", filepolicy.Rule{Name: "nochmod", Action: "deny", Access: []string{filepolicy.AccessChmod}, Paths: []string{"/etc/**"}}),
		open("no-delete", filepolicy.Rule{Name: "nodel", Action: "deny", Access: []string{filepolicy.AccessDelete}, Paths: []string{"/**"}}),
		writeDeny,
		// Review 2 findings 3 and 4: new names.
		open("new-names",
			filepolicy.Rule{Name: "aws", Action: "deny", Access: []string{filepolicy.AccessWrite, filepolicy.AccessCreate}, Paths: []string{"/root/.aws/config"}},
			filepolicy.Rule{Name: "preload", Action: "deny", Access: []string{filepolicy.AccessWrite}, Paths: []string{"/etc/ld.so.preload"}}),
	}
}

// Slots of the move documents.
const (
	slotChmodEtc = 3 + iota
	slotNoDelete
	slotWriteDeny
	slotNewNames
)

// rules50 is the ~50 pattern policy of the cost measurement.
func rules50(t *testing.T) filepolicy.Document {
	t.Helper()
	data, err := os.ReadFile("../policy/testdata/rules50.txt")
	if err != nil {
		t.Fatal(err)
	}
	d := filepolicy.Document{Version: 1, Name: "rules50", Policy: filepolicy.Policy{Mode: "enforce", File: filepolicy.Section{Defaults: map[string]filepolicy.Default{}}}}
	for _, k := range filepolicy.AccessKinds {
		d.Policy.File.Defaults[k] = filepolicy.Default{Action: "allow"}
	}
	d.Policy.File.Defaults[filepolicy.AccessWrite] = filepolicy.Default{Action: "deny"}
	for _, line := range strings.Split(string(data), "\n") {
		f := strings.Fields(line)
		if len(f) != 3 || strings.HasPrefix(line, "#") {
			continue
		}
		kinds := map[string][]string{"rw": {filepolicy.AccessRead, filepolicy.AccessWrite}, "read": {filepolicy.AccessRead}, "write": {filepolicy.AccessWrite}}[f[1]]
		d.Policy.File.Rules = append(d.Policy.File.Rules, filepolicy.Rule{Name: fmt.Sprint(len(d.Policy.File.Rules)), Action: f[0], Access: kinds, Paths: []string{f[2]}})
	}
	return d
}

const benchPath = "/work/project/src/main/file.txt"

// bench returns the median ns per open+close of 5 runs in the bound container.
func (f *kernelFixture) bench(t *testing.T) float64 {
	t.Helper()
	bin := os.Getenv("FILE_BENCH_BINARY")
	var runs []float64
	for i := 0; i < 5; i++ {
		out, err := exec.CommandContext(f.ctx, "docker", "exec", f.id, bin, "1000000", benchPath).CombinedOutput()
		if err != nil {
			t.Fatalf("bench: %v: %s", err, out)
		}
		v, err := strconv.ParseFloat(strings.TrimSpace(string(out)), 64)
		if err != nil {
			t.Fatalf("bench output %q", out)
		}
		runs = append(runs, v)
	}
	sort.Float64s(runs)
	return runs[2]
}

func TestGadgetWithInspektorGadgetAlone(t *testing.T) {
	f := newKernelFixture(t)

	// Fixture files, made before the gadget loads: the bound container's
	// writable layer only.
	f.ok(t, f.id, "mkdir -p /work/secret /work/deep/x /work/.claude /work/project/src/main && echo k > /work/secret/key && "+
		"echo f > /work/deep/x/f && echo u > /var/upper.txt && echo b > /work/b && echo a > /work/a && "+
		"echo s > /work/.claude/settings.json && echo o > /work/.claude/ok && echo m > "+benchPath+" && rm -f /newfile && "+
		"echo v > /dev/shm/volume-file")
	var baseline float64
	if os.Getenv("FILE_BENCH_BINARY") != "" {
		baseline = f.bench(t)
		t.Logf("BENCH no program: %.0f ns per open+close", baseline)
	}

	moves := moveDocuments()
	compiled, err := filepolicy.CompileSlots([][]filepolicy.Document{
		{labDocument("lab", "enforce")}, {labDocument("lab-audit", "audit")}, {rules50(t)}, {moves[0]}, {moves[1]}, {moves[2]}, {moves[3]}}, 1)
	if err != nil {
		t.Fatal(err)
	}
	// fromImage needs the overlay inode layout the program reads.
	if why := FromImageUnavailable(); why != "" {
		t.Errorf("fromImage is unavailable on this kernel: %s", why)
	}
	f.start(t, compiled)
	helper := os.Getenv("FILE_HELPER_BINARY")

	if os.Getenv("FILE_BENCH_BINARY") != "" {
		unbound := f.bench(t)
		t.Logf("BENCH loaded, not bound: %.0f ns (%+.0f)", unbound, unbound-baseline)
		if err := f.bindings.Bind(enforcement.Binding{Container: f.container, Slot: 2}); err != nil {
			t.Fatal(err)
		}
		boundNs := f.bench(t)
		t.Logf("BENCH bound, 51 rules: %.0f ns (%+.0f over not bound)", boundNs, boundNs-unbound)
	}

	// Healthchecks from here on run under slot 0 (the bench policy has no
	// /dev/null allow).
	bound := time.Now()
	if err := f.bindings.Bind(enforcement.Binding{Container: f.container, Slot: 0}); err != nil {
		t.Fatal(err)
	}

	t.Run("read deny", func(t *testing.T) {
		f.denied(t, f.id, "cat /etc/shadow")
		f.ok(t, f.id, "cat /etc/passwd >/dev/null")
		f.waitVerdict(t, verdict{rule: "lab/secret-read", deny: 1, mode: 2, access: accessRead, path: "/etc/shadow"})
	})
	t.Run("write default deny, workspace allow", func(t *testing.T) {
		f.denied(t, f.id, "echo x >> /var/upper.txt")
		f.ok(t, f.id, "echo x >> /work/a && echo y > /tmp/t")
		f.waitVerdict(t, verdict{rule: "default", deny: 1, mode: 2, access: accessWrite, path: "/var/upper.txt"})
	})
	t.Run("create denied at path_mknod", func(t *testing.T) {
		f.denied(t, f.id, "echo x > /newfile")
		f.denied(t, f.id, "mkdir /newdir")
		f.denied(t, f.id, "mkfifo /newfifo")
		f.denied(t, f.id, "ln -s /etc/passwd /newlink")
		f.ok(t, f.id, "test ! -e /newfile && test ! -e /newdir && test ! -e /newfifo && test ! -L /newlink")
		f.ok(t, f.id, "echo x > /work/new && mkdir /work/newdir")
		f.waitVerdict(t, verdict{rule: "default", deny: 1, mode: 2, access: accessCreate, path: "/newfile"})
	})
	t.Run("delete", func(t *testing.T) {
		f.denied(t, f.id, "rm /var/upper.txt")
		f.ok(t, f.id, "rm /work/new && rmdir /work/newdir")
		f.waitVerdict(t, verdict{rule: "default", deny: 1, mode: 2, access: accessDelete, path: "/var/upper.txt"})
	})
	t.Run("rename both ends", func(t *testing.T) {
		f.denied(t, f.id, "mv /work/b /var/b")         // new name
		f.denied(t, f.id, "mv /var/upper.txt /work/u") // old name
		f.ok(t, f.id, "mv /work/b /work/c && mv /work/c /work/b")
		f.ok(t, f.id, "test -e /work/b && test -e /var/upper.txt && test ! -e /var/b && test ! -e /work/u")
	})
	t.Run("chmod", func(t *testing.T) {
		f.denied(t, f.id, "chmod 600 /var/upper.txt")
		f.ok(t, f.id, "chmod 600 /work/a")
		f.waitVerdict(t, verdict{rule: "default", deny: 1, mode: 2, access: accessChmod, path: "/var/upper.txt"})
	})
	t.Run("hard link and rename source", func(t *testing.T) {
		// The workspace allows create and rename there; the old name is
		// judged as a read too, and the read deny refuses a second name for
		// the protected file.
		f.denied(t, f.id, "ln /work/secret/key /work/key2")
		f.denied(t, f.id, "mv /work/secret/key /work/key3")
		f.ok(t, f.id, "test ! -e /work/key2 && test ! -e /work/key3")
		f.ok(t, f.id, "ln /work/a /work/a2 && rm /work/a2")
		f.waitVerdict(t, verdict{rule: "lab/secret-read", deny: 1, mode: 2, access: accessRead, path: "/work/secret/key"})
	})
	t.Run("parent directory rename guard", func(t *testing.T) {
		// /work/secret matches /work/secret/** (read); /work/deep is a
		// parent written in /work/deep/x/** (the guard).
		f.denied(t, f.id, "mv /work/secret /work/s2")
		f.denied(t, f.id, "mv /work/deep /work/deep2")
		f.ok(t, f.id, "mkdir /work/plain && mv /work/plain /work/plain2 && rmdir /work/plain2")
		f.waitVerdict(t, verdict{rule: "lab/secret-read", deny: 1, mode: 2, access: accessMoveSource, path: "/work/deep"})
	})
	t.Run("agent config except", func(t *testing.T) {
		f.denied(t, f.id, "echo x >> /work/.claude/settings.json")
		f.ok(t, f.id, "echo x >> /work/.claude/ok")
	})
	t.Run("fromImage", func(t *testing.T) {
		// /etc is writable by rule; its image files are not.
		f.denied(t, f.id, "echo x >> /etc/issue")
		f.denied(t, f.id, ": > /etc/debian_version")
		f.ok(t, f.id, "echo x > /etc/upper.conf && echo y >> /etc/upper.conf")
		f.waitVerdict(t, verdict{rule: "lab/image", deny: 1, mode: 2, access: accessWrite, path: "/etc/issue", fromImage: 1})
	})
	t.Run("overlay copy-up keeps fromImage", func(t *testing.T) {
		// chmod of an image file under an allow: overlayfs copies it up with
		// internal opens in this task, which are not judged.
		f.ok(t, f.id, "chmod 600 /etc/issue.net && test \"$(stat -c %a /etc/issue.net)\" = 600")
		// The copy keeps its lower-layer origin: still an image file.
		f.denied(t, f.id, "echo x >> /etc/issue.net")
		f.waitVerdict(t, verdict{rule: "lab/image", deny: 1, mode: 2, access: accessWrite, path: "/etc/issue.net", fromImage: 1})
		// A time change of an image file is a write (inode_setattr).
		from := f.mark()
		f.denied(t, f.id, "touch -c /etc/debian_version")
		f.waitVerdictSince(t, from, verdict{rule: "lab/image", deny: 1, mode: 2, access: accessWrite, path: "/etc/debian_version", fromImage: 1})
		// A file created in the container is not an image file.
		f.ok(t, f.id, "echo x > /etc/created.conf && echo y >> /etc/created.conf")
	})
	t.Run("file capabilities and ACLs are chmod", func(t *testing.T) {
		if helper == "" {
			skipOrFail(t, "FILE_HELPER_BINARY is not set")
		}
		// Review 2 finding 2: setfacl and setcap change what a file allows
		// without path_chmod. chmod is denied by default here.
		f.denied(t, f.id, helper+" setacl /var/upper.txt")
		f.denied(t, f.id, helper+" setcap /var/upper.txt")
		f.ok(t, f.id, "test \"$(stat -c %a /var/upper.txt)\" = 644")
		f.waitVerdict(t, verdict{rule: "default", deny: 1, mode: 2, access: accessChmod, path: "/var/upper.txt"})
		// Other extended attributes are the file's data: write (the write
		// default denies here).
		from := f.mark()
		f.denied(t, f.id, helper+" setuser /var/upper.txt")
		f.waitVerdictSince(t, from, verdict{rule: "default", deny: 1, mode: 2, access: accessWrite, path: "/var/upper.txt"})
		// Allowed in the workspace and in /etc (rule etc), where an image
		// file is copied up: overlayfs' inner calls on the upper file
		// system are not judged.
		f.mu.Lock()
		before := len(f.verdicts)
		f.mu.Unlock()
		f.ok(t, f.id, helper+" setacl /work/a && test \"$(stat -c %a /work/a)\" = 646 && "+helper+" setcap /work/a")
		f.ok(t, f.id, helper+" setacl /etc/host.conf && test \"$(stat -c %a /etc/host.conf)\" = 646 && "+helper+" setcap /etc/bash.bashrc")
		time.Sleep(300 * time.Millisecond)
		f.mu.Lock()
		for _, v := range f.verdicts[before:] {
			t.Errorf("verdict for an allowed attribute change: %+v", v)
		}
		f.mu.Unlock()
	})
	t.Run("times and extended attributes are write", func(t *testing.T) {
		// Pen-test pilot: a time change and a user.* attribute of a
		// protected file left no verdict and worked. They are writes now
		// (inode_setattr, inode_setxattr, inode_removexattr); removing an
		// ACL is chmod (inode_remove_acl).
		judged := func(cmd string, want verdict) {
			t.Helper()
			from := f.mark()
			f.denied(t, f.id, cmd)
			f.waitVerdictSince(t, from, want)
		}
		upper := verdict{rule: "default", deny: 1, mode: 2, access: accessWrite, path: "/var/upper.txt"}
		agent := verdict{rule: "lab/agent-config", deny: 1, mode: 2, access: accessWrite, path: "/work/.claude/settings.json"}
		judged("touch -c -d @0 /var/upper.txt", upper)
		f.ok(t, f.id, "test \"$(stat -c %Y /var/upper.txt)\" != 0") // not changed
		judged("touch -c /work/.claude/settings.json", agent)
		noVerdict := func(from int) {
			t.Helper()
			time.Sleep(300 * time.Millisecond)
			f.mu.Lock()
			defer f.mu.Unlock()
			for _, v := range f.verdicts[from:] {
				t.Errorf("verdict for an allowed time or attribute change: %+v", v)
			}
		}
		// Allowed, and a tmpfs file (/dev in the container): a time change
		// there is not judged (no path from the dentry); a write deny
		// default would refuse it otherwise.
		from := f.mark()
		f.ok(t, f.id, "touch -c -d @0 /work/a && test \"$(stat -c %Y /work/a)\" = 0 && touch -c /work/.claude/ok && touch -c /dev/null /dev/zero")
		noVerdict(from)
		if helper == "" {
			skipOrFail(t, "FILE_HELPER_BINARY is not set")
		}
		from = f.mark()
		f.ok(t, f.id, helper+" setuser /work/a && "+helper+" rmuser /work/a && "+helper+" setacl /work/a && "+helper+" rmacl /work/a")
		noVerdict(from)
		judged(helper+" futime /var/upper.txt", upper)
		judged(helper+" setuser /work/.claude/settings.json", agent)
		judged(helper+" rmuser /var/upper.txt", upper)
		judged(helper+" rmacl /var/upper.txt", verdict{rule: "default", deny: 1, mode: 2, access: accessChmod, path: "/var/upper.txt"})
	})
	t.Run("security attributes keep the capability check", func(t *testing.T) {
		// Review 3 finding 1: from Linux 6.11 the kernel checks
		// CAP_SYS_ADMIN for security.* names before the inode_setxattr
		// hooks. Neither container has CAP_SYS_ADMIN, and the name is not
		// judged: EPERM comes from the capability check, for a bound task,
		// a task of an unbound container and a host task.
		if helper == "" {
			skipOrFail(t, "FILE_HELPER_BINARY is not set")
		}
		f.mu.Lock()
		before := len(f.verdicts)
		f.mu.Unlock()
		f.helperErrno(t, f.id, helper+" setsec /work/a", syscall.EPERM)
		f.helperErrno(t, f.id, helper+" setsec /usr/lib/os-release", syscall.EPERM)
		if code, _ := f.sh(t, f.other, "test -x "+helper); code == 0 {
			f.helperErrno(t, f.other, helper+" setsec /etc/hostname", syscall.EPERM)
		} else {
			t.Errorf("the helper is not in the unbound container")
		}
		dir, err := os.MkdirTemp("/var/tmp", "file-setsec-")
		if err != nil {
			t.Fatal(err)
		}
		defer os.RemoveAll(dir)
		owned, rootOwned := filepath.Join(dir, "owned"), filepath.Join(dir, "root-666")
		for _, p := range []string{owned, rootOwned} {
			if err := os.WriteFile(p, nil, 0o666); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.Chmod(rootOwned, 0o666); err != nil {
			t.Fatal(err)
		}
		if err := os.Chown(owned, 65534, 65534); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		for _, p := range []string{owned, rootOwned} {
			cmd := exec.CommandContext(f.ctx, "python3", "-c", "import os,sys; os.setxattr(sys.argv[1], 'security.test', b'1')", p)
			cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 65534, Gid: 65534}}
			out, err := cmd.CombinedOutput()
			t.Logf("host uid 65534: setxattr security.test %s -> %v %s", p, err, strings.TrimSpace(string(out)))
			if err == nil || !strings.Contains(string(out), "Operation not permitted") {
				t.Errorf("host uid 65534: setxattr security.test %s: want EPERM, got %v: %s", p, err, out)
			}
		}
		// Root in the bound container keeps user.* and security.capability.
		f.ok(t, f.id, helper+" setuser /work/a && "+helper+" setcap /work/a")
		time.Sleep(300 * time.Millisecond)
		f.mu.Lock()
		for _, v := range f.verdicts[before:] {
			t.Errorf("verdict for a security attribute: %+v", v)
		}
		f.mu.Unlock()
	})
	t.Run("root barrier in an enforcing slot", func(t *testing.T) {
		if err := f.barrier.Err(); err != nil {
			t.Fatalf("root barrier not attested: %v", err)
		}
		// The barrier denies the chroot itself, so a task of an enforcing
		// slot cannot change the paths it opens. Even a chroot to / is
		// denied: the barrier judges the call, not the target.
		// The barrier's verdict has no path (pathless); the hooks check below
		// ties it to the barrier.
		f.deniedAt(t, f.id, "chroot /etc /bin/true", pathless)
		f.deniedAt(t, f.id, "chroot / true", pathless)
		// Each barrier denial is exported as a file verdict.
		found := false
		for i := 0; i < 20 && !found; i++ {
			f.mu.Lock()
			for _, h := range f.hooks {
				found = found || h == "FILE_HOOK_ROOT_BARRIER"
			}
			f.mu.Unlock()
			time.Sleep(100 * time.Millisecond)
		}
		if !found {
			t.Error("no file verdict for the root barrier denial")
		}
	})
	t.Run("chroot is an unresolved path in an audit slot", func(t *testing.T) {
		// An audit slot is not covered by the barrier: the chroot works.
		if err := f.bindings.Bind(enforcement.Binding{Container: f.container, Slot: 1}); err != nil {
			t.Fatal(err)
		}
		defer func() {
			if err := f.bindings.Bind(enforcement.Binding{Container: f.container, Slot: 0}); err != nil {
				t.Fatal(err)
			}
		}()
		f.ok(t, f.id, "chroot / true")
		if helper == "" {
			skipOrFail(t, "FILE_HELPER_BINARY is not set")
		}
		// In a chroot to /etc, /etc/shadow is /shadow: the path cannot be
		// trusted, so the read takes the most limiting read rule, in audit.
		f.ok(t, f.id, helper+" chroot-read /etc /shadow")
		f.waitVerdict(t, verdict{rule: "unresolved-path", deny: 1, mode: 1, access: accessRead})
	})
	t.Run("unresolved path fails closed", func(t *testing.T) {
		// 16 levels of 250-byte names fit in 4096 bytes, the 17th does not.
		code, out := f.sh(t, f.id, `n=$(printf 'd%.0s' $(seq 250)); cd /work; i=0; while [ $i -lt 17 ]; do mkdir $n 2>&1 || break; cd $n; i=$((i+1)); done; echo levels=$i`)
		t.Logf("long path: rc %d %s", code, out)
		// The 17th mkdir fails; the unresolved-path deny below is its verdict.
		if !strings.Contains(out, "levels=16") {
			t.Errorf("want 16 levels, got %s", out)
		}
		f.waitVerdict(t, verdict{rule: "unresolved-path", deny: 1, mode: 2, access: accessCreate})
	})
	t.Run("exec and healthcheck under write default deny", func(t *testing.T) {
		f.ok(t, f.id, "true")
		f.ok(t, f.id, "echo hi >/dev/null")
		out, err := exec.CommandContext(f.ctx, "docker", "inspect", "-f", "{{if .State.Health}}{{.State.Health.Status}}{{end}}", f.id).CombinedOutput()
		if err != nil || strings.TrimSpace(string(out)) == "" {
			skipOrFail(t, "no healthcheck on the bound container: %s", out)
		}
		since := bound
		time.Sleep(7 * time.Second)
		out, _ = exec.CommandContext(f.ctx, "docker", "inspect", "-f",
			`{{.State.Health.Status}}{{range .State.Health.Log}} {{.Start.UnixNano}}:{{.ExitCode}}{{end}}`, f.id).CombinedOutput()
		t.Logf("health: %s", out)
		fields := strings.Fields(string(out))
		if len(fields) == 0 || fields[0] != "healthy" {
			t.Errorf("container is not healthy: %s", out)
		}
		checked := 0
		for _, entry := range fields[1:] {
			start, code, _ := strings.Cut(entry, ":")
			s, _ := strconv.ParseInt(start, 10, 64)
			if s > since.UnixNano() {
				checked++
				if code != "0" {
					t.Errorf("healthcheck failed while bound: %s", entry)
				}
			}
		}
		if checked == 0 {
			t.Error("no healthcheck ran while bound")
		}
		f.mu.Lock()
		for _, v := range f.verdicts {
			if v.path == "/dev/null" {
				t.Logf("verdict on /dev/null: %+v", v)
			}
		}
		f.mu.Unlock()
	})
	t.Run("unselected container", func(t *testing.T) {
		f.ok(t, f.other, "cat /etc/shadow >/dev/null && echo x > /newfile && rm /newfile && echo x >> /etc/issue")
	})
	t.Run("chmod deny on /etc/** keeps sed -i", func(t *testing.T) {
		if err := f.bindings.Bind(enforcement.Binding{Container: f.container, Slot: slotChmodEtc}); err != nil {
			t.Fatal(err)
		}
		f.ok(t, f.id, "echo a > /etc/sedtest && sed -i s/a/b/ /etc/sedtest && grep -q b /etc/sedtest && mv /etc/sedtest /etc/sedtest2")
		f.denied(t, f.id, "chmod 600 /etc/sedtest2")
		if helper == "" {
			skipOrFail(t, "FILE_HELPER_BINARY is not set")
		}
		f.denied(t, f.id, helper+" setacl /etc/sedtest2")
		f.denied(t, f.id, helper+" setcap /etc/sedtest2")
		f.denied(t, f.id, helper+" setacl /etc/passwd") // an image file: denied before any copy-up
		f.waitVerdict(t, verdict{rule: "chmod-etc/nochmod", deny: 1, mode: 2, access: accessChmod, path: "/etc/passwd", fromImage: 1})
		// Outside /etc an image file is copied up. The program judges the
		// overlay call and skips overlayfs' inner calls on the upper file
		// system; judged as unresolved, they would take the chmod deny.
		f.ok(t, f.id, helper+" setcap /usr/bin/tail && "+helper+" setacl /usr/lib/os-release && test \"$(stat -c %a /usr/lib/os-release)\" = 646")
		f.ok(t, f.id, "tail -n1 /etc/sedtest2")
		// A volume (the /dev/shm tmpfs) is another file system: unresolved.
		// An unresolved path has no path in its verdict (pathless); the
		// waitVerdict below checks its rule.
		f.deniedAt(t, f.id, helper+" setcap /dev/shm/volume-file", pathless)
		f.waitVerdict(t, verdict{rule: "unresolved-path", deny: 1, mode: 2, access: accessChmod})
	})
	t.Run("pathless delete deny keeps rename and link", func(t *testing.T) {
		if err := f.bindings.Bind(enforcement.Binding{Container: f.container, Slot: slotNoDelete}); err != nil {
			t.Fatal(err)
		}
		f.ok(t, f.id, "echo a > /work/m1 && mv /work/m1 /work/m2 && ln /work/m2 /work/m3")
		f.denied(t, f.id, "rm /work/m3")
	})
	t.Run("move out of a write default deny", func(t *testing.T) {
		if err := f.bindings.Bind(enforcement.Binding{Container: f.container, Slot: slotWriteDeny}); err != nil {
			t.Fatal(err)
		}
		// Rename is allowed by default; the old name is not writable.
		f.denied(t, f.id, "ln /etc/passwd /tmp/p")
		f.waitVerdict(t, verdict{rule: "default", deny: 1, mode: 2, access: accessWrite, path: "/etc/passwd"})
		f.ok(t, f.id, "test ! -e /tmp/p && echo e > /tmp/e1 && ln /tmp/e1 /tmp/e2 && mv /tmp/e2 /tmp/e3")
		if helper == "" {
			skipOrFail(t, "FILE_HELPER_BINARY is not set")
		}
		f.denied(t, f.id, "echo evil > /tmp/evil && "+helper+" exchange /tmp/evil /etc/passwd")
		f.ok(t, f.id, "grep -q '^root:' /etc/passwd && grep -qx evil /tmp/evil")
		f.ok(t, f.id, "echo f > /tmp/f && "+helper+" exchange /tmp/evil /tmp/f && grep -qx evil /tmp/f")
	})
	t.Run("new names: guard and write", func(t *testing.T) {
		if err := f.bindings.Bind(enforcement.Binding{Container: f.container, Slot: slotNewNames}); err != nil {
			t.Fatal(err)
		}
		// Review 2 finding 3: [write, create] denied on /root/.aws/config. A
		// directory with its own config moved or linked onto /root/.aws.
		f.denied(t, f.id, "mkdir -p /tmp/aws && echo '[default]' > /tmp/aws/config && mv /tmp/aws /root/.aws")
		f.waitVerdict(t, verdict{rule: "new-names/aws", deny: 1, mode: 2, access: accessNewName, path: "/root/.aws"})
		f.denied(t, f.id, "ln -s /tmp/aws /root/.aws")
		f.ok(t, f.id, "test ! -e /root/.aws && test ! -L /root/.aws")
		// An empty /root/.aws replaced by the directory (-p: denied may run
		// the command again, and the first run made /root/.aws).
		f.denied(t, f.id, "mkdir -p /root/.aws && mv -T /tmp/aws /root/.aws")
		f.ok(t, f.id, "test ! -e /root/.aws/config && echo c > /root/.aws/credentials && rm -r /root/.aws && mv /tmp/aws /root/aws2 && rm -r /root/aws2")
		// Review 2 finding 4: write denied on /etc/ld.so.preload, create
		// allowed. A new name that does not exist yet is a write.
		f.denied(t, f.id, "echo e > /tmp/pre && mv /tmp/pre /etc/ld.so.preload")
		f.waitVerdict(t, verdict{rule: "new-names/preload", deny: 1, mode: 2, access: accessWrite, path: "/etc/ld.so.preload"})
		f.denied(t, f.id, "ln /tmp/pre /etc/ld.so.preload")
		// Review 5: a symbolic link gives the name the content of its
		// target, so it is a write too. The verdicts so far are cleared, so
		// the write verdict is the symlink's (review 6).
		f.mu.Lock()
		f.verdicts, f.hooks = nil, nil
		f.mu.Unlock()
		f.denied(t, f.id, "ln -s /tmp/pre /etc/ld.so.preload")
		f.waitVerdict(t, verdict{rule: "new-names/preload", deny: 1, mode: 2, access: accessWrite, path: "/etc/ld.so.preload"})
		f.ok(t, f.id, "test ! -L /etc/ld.so.preload && ln -s /tmp/pre /etc/new-link.conf && rm /etc/new-link.conf")
		f.ok(t, f.id, "test ! -e /etc/ld.so.preload && mv /tmp/pre /etc/new-name.conf && ln /etc/new-name.conf /etc/new-name2.conf")
		if helper == "" {
			skipOrFail(t, "FILE_HELPER_BINARY is not set")
		}
		// O_TMPFILE, then linkat through /proc/self/fd. The helper exits 4
		// when the root file system has no O_TMPFILE (overlayfs on 6.8).
		if code, out := f.sh(t, f.id, helper+" tmpfile-link /tmp /tmp/tmpfile-probe"); code == 4 {
			skipOrFail(t, "no O_TMPFILE on the root file system: %s", out)
		}
		f.denied(t, f.id, helper+" tmpfile-link /tmp /etc/ld.so.preload")
		f.ok(t, f.id, helper+" tmpfile-link /tmp /etc/new-name3.conf && grep -qx evil /etc/new-name3.conf")
	})
	t.Run("audit reports without denying", func(t *testing.T) {
		if err := f.bindings.Bind(enforcement.Binding{Container: f.container, Slot: 1}); err != nil {
			t.Fatal(err)
		}
		f.ok(t, f.id, "cat /etc/shadow >/dev/null")
		f.ok(t, f.id, "echo x > /auditfile && rm /auditfile")
		f.waitVerdict(t, verdict{rule: "lab-audit/secret-read", deny: 1, mode: 1, access: accessRead, path: "/etc/shadow"})
		// A time change is reported as a write and runs.
		from := f.mark()
		f.ok(t, f.id, "touch -c -d @0 /var/upper.txt")
		f.waitVerdictSince(t, from, verdict{rule: "default", deny: 1, mode: 1, access: accessWrite, path: "/var/upper.txt"})
		f.waitVerdict(t, verdict{rule: "default", deny: 1, mode: 1, access: accessCreate, path: "/auditfile"})
	})
	t.Run("unbind", func(t *testing.T) {
		if err := f.bindings.Unbind(f.container); err != nil {
			t.Fatal(err)
		}
		f.ok(t, f.id, "cat /etc/shadow >/dev/null && echo x > /newfile && rm /newfile")
	})
	if faults, err := f.bindings.SlotFaults(0); err != nil || faults != 0 {
		t.Errorf("tracking faults: %d %v", faults, err)
	}
}

// workerScript runs one command at a time from /tmp/w.cmd with eval, so a
// builtin with a redirection (read x < FILE, echo x > FILE) opens the file in
// the worker's own task: the same task opens files before and after a binding
// change or a cgroup move.
const workerScript = `while :; do
	if [ -e /tmp/w.cmd ]; then
		read -r c < /tmp/w.cmd
		rm -f /tmp/w.cmd
		eval "$c" > /tmp/w.out 2>&1
		echo $? > /tmp/w.rc
	fi
	sleep 0.05
done`

const workerMarker = "file-test-worker"

type worker struct {
	f   *kernelFixture
	pid int // host pid
}

func cgroupDir(path string) string { return filepath.Join("/sys/fs/cgroup", path) }

// startWorker starts the worker in the bound container and finds its host pid.
func startWorker(t *testing.T, f *kernelFixture) *worker {
	t.Helper()
	if out, err := exec.CommandContext(f.ctx, "docker", "exec", "-d", f.id, "sh", "-c", workerScript, workerMarker).CombinedOutput(); err != nil {
		t.Fatalf("starting worker: %v: %s", err, out)
	}
	for i := 0; i < 50; i++ {
		data, err := os.ReadFile(filepath.Join(cgroupDir(f.container.CgroupPath), "cgroup.procs"))
		if err != nil {
			t.Fatal(err)
		}
		for _, field := range strings.Fields(string(data)) {
			cmdline, _ := os.ReadFile(filepath.Join("/proc", field, "cmdline"))
			args := strings.Split(strings.TrimRight(string(cmdline), "\x00"), "\x00")
			if len(args) == 4 && args[0] == "sh" && args[3] == workerMarker {
				pid, _ := strconv.Atoi(field)
				w := &worker{f: f, pid: pid}
				t.Cleanup(func() { unix.Kill(w.pid, unix.SIGKILL) })
				return w
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatal("worker not found in the container cgroup")
	return nil
}

// moveTo moves the worker to a cgroup v2 path.
func (w *worker) moveTo(t *testing.T, path string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(cgroupDir(path), "cgroup.procs"), []byte(strconv.Itoa(w.pid)), 0); err != nil {
		t.Fatalf("moving worker to %s: %v", path, err)
	}
	data, _ := os.ReadFile(filepath.Join("/proc", strconv.Itoa(w.pid), "cgroup"))
	t.Logf("worker cgroup: %s", strings.TrimSpace(string(data)))
}

// run runs one command in the worker task and returns its status and output.
func (w *worker) run(t *testing.T, cmd string) (int, string) {
	t.Helper()
	send := exec.CommandContext(w.f.ctx, "docker", "exec", "-i", w.f.id, "sh", "-c", "cat > /tmp/w.cmd.tmp && mv /tmp/w.cmd.tmp /tmp/w.cmd")
	send.Stdin = strings.NewReader(cmd + "\n")
	if out, err := send.CombinedOutput(); err != nil {
		t.Fatalf("sending %q to the worker: %v: %s", cmd, err, out)
	}
	for i := 0; i < 100; i++ {
		code, out := w.f.sh(t, w.f.id, "test -s /tmp/w.rc && cat /tmp/w.rc /tmp/w.out && rm -f /tmp/w.rc")
		if code == 0 {
			lines := strings.SplitN(out, "\n", 2)
			rc, err := strconv.Atoi(strings.TrimSpace(lines[0]))
			if err != nil {
				t.Fatalf("worker status %q", out)
			}
			rest := ""
			if len(lines) == 2 {
				rest = lines[1]
			}
			return rc, rest
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("worker did not run %q", cmd)
	return 0, ""
}

func (w *worker) ok(t *testing.T, cmd string) {
	t.Helper()
	rc, out := w.run(t, cmd)
	t.Logf("worker: %s -> rc %d %s", cmd, rc, out)
	if rc != 0 {
		t.Errorf("worker %s: rc %d: %s", cmd, rc, out)
	}
}

// denied: as kernelFixture.denied, with the same retry on errAmbiguous.
func (w *worker) denied(t *testing.T, cmd string) {
	t.Helper()
	paths := pathsIn(cmd)
	for try := 1; ; try++ {
		from := w.f.mark()
		rc, out := w.run(t, cmd)
		t.Logf("worker: %s -> rc %d %s", cmd, rc, out)
		err := judgeDenied(rc, w.f.verdictsSince(from, rc != 0, paths), paths)
		if errors.Is(err, errAmbiguous) && try < 3 {
			t.Logf("worker %s: %v; again", cmd, err)
			continue
		}
		if err != nil {
			t.Errorf("worker %s: want a deny: %v (rc %d: %s, try %d)", cmd, err, rc, out, try)
		}
		return
	}
}

// TestGadgetBindingChanges checks that a binding change or a cgroup move takes
// effect on the next open of a task that already opened files: bind after the
// task ran, moves into child cgroups of the bound container, out of it and
// back, unbind, and bind again. The binding is a subtree binding, so the child
// cgroups are covered; the last step checks the exact scope, where a task in a
// child cgroup of a Strict binding is a structural fault.
func TestGadgetBindingChanges(t *testing.T) {
	f := newKernelFixture(t)
	compiled, err := filepolicy.CompileSlots([][]filepolicy.Document{{labDocument("lab", "enforce")}}, 1)
	if err != nil {
		t.Fatal(err)
	}
	f.start(t, compiled)

	child := filepath.Join(f.container.CgroupPath, "file-test-child")
	grand := filepath.Join(child, "file-test-grand")
	outside := "/file-test-outside"
	for _, p := range []string{child, grand, outside} {
		if err := os.Mkdir(cgroupDir(p), 0o755); err != nil && !os.IsExist(err) {
			t.Fatal(err)
		}
	}
	w := startWorker(t, f)
	t.Cleanup(func() {
		unix.Kill(w.pid, unix.SIGKILL)
		for _, p := range []string{grand, child, outside} {
			for i := 0; i < 50; i++ {
				if err := os.Remove(cgroupDir(p)); err == nil || os.IsNotExist(err) {
					break
				}
				time.Sleep(100 * time.Millisecond)
			}
		}
	})

	const readSecret = "read x < /etc/shadow"
	t.Run("unbound task opens files", func(t *testing.T) {
		w.ok(t, readSecret)
		w.ok(t, readSecret)
	})
	t.Run("bind after the task opened files", func(t *testing.T) {
		if err := f.bindings.Bind(enforcement.Binding{Container: f.container, Slot: 0, Subtree: true}); err != nil {
			t.Fatal(err)
		}
		w.denied(t, readSecret)
		w.denied(t, "echo x > /file-test-new")
		w.ok(t, "read x < /etc/passwd")
	})
	t.Run("move into a child cgroup of the bound container", func(t *testing.T) {
		w.moveTo(t, child)
		w.denied(t, readSecret)
		w.moveTo(t, grand)
		w.denied(t, readSecret)
	})
	t.Run("move out of the bound container", func(t *testing.T) {
		w.moveTo(t, outside)
		w.ok(t, readSecret)
	})
	t.Run("move into the bound container", func(t *testing.T) {
		w.moveTo(t, grand)
		w.denied(t, readSecret)
		w.moveTo(t, outside)
		w.ok(t, readSecret)
		w.moveTo(t, f.container.CgroupPath)
		w.denied(t, readSecret)
	})
	t.Run("unbind", func(t *testing.T) {
		if err := f.bindings.Unbind(f.container); err != nil {
			t.Fatal(err)
		}
		w.ok(t, readSecret)
		w.moveTo(t, child)
		w.ok(t, readSecret)
		w.ok(t, "echo x > /file-test-new && rm /file-test-new")
	})
	t.Run("bind again", func(t *testing.T) {
		if err := f.bindings.Bind(enforcement.Binding{Container: f.container, Slot: 0, Subtree: true}); err != nil {
			t.Fatal(err)
		}
		w.denied(t, readSecret)
		w.moveTo(t, f.container.CgroupPath)
		w.denied(t, readSecret)
		if err := f.bindings.Unbind(f.container); err != nil {
			t.Fatal(err)
		}
		w.ok(t, readSecret)
	})
	t.Run("a child cgroup of a Strict exact binding is a structural fault", func(t *testing.T) {
		// Last step: the worker cannot answer after this (each of its
		// file accesses is denied).
		w.moveTo(t, child)
		if err := f.bindings.Bind(enforcement.Binding{Container: f.container, Slot: 0}); err != nil {
			t.Fatal(err)
		}
		defer f.bindings.Unbind(f.container)
		for i := 0; i < 50; i++ {
			if n, err := f.bindings.SlotFaults(0); err == nil && n > 0 {
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
		t.Fatal("the worker's accesses outside the exact scope must count slot faults")
	})
}

// denier attaches small BPF LSM programs that return -EACCES (the gadget
// denies with -EPERM) for one inode, to tasks in the bound container's own
// cgroup only.
type denier struct {
	fileInode, dentryInode, inodeIno uint32 // member offsets from the kernel's BTF
	cgroupID                         uint64
}

func memberOffset(t *testing.T, spec *btf.Spec, typ, member string) uint32 {
	t.Helper()
	var st *btf.Struct
	if err := spec.TypeByName(typ, &st); err != nil {
		t.Fatalf("kernel BTF struct %s: %v", typ, err)
	}
	for _, m := range st.Members {
		if m.Name == member {
			return m.Offset.Bytes()
		}
	}
	t.Fatalf("kernel BTF: no %s.%s", typ, member)
	return 0
}

func newDenier(t *testing.T, cgroupID uint64) *denier {
	t.Helper()
	spec, err := btf.LoadKernelSpec()
	if err != nil {
		t.Fatal(err)
	}
	return &denier{fileInode: memberOffset(t, spec, "file", "f_inode"), dentryInode: memberOffset(t, spec, "dentry", "d_inode"),
		inodeIno: memberOffset(t, spec, "inode", "i_ino"), cgroupID: cgroupID}
}

// attach denies hook for the inode number ino (file_open: argument 0 is the
// file; path_unlink: argument 1 is the dentry).
func (d *denier) attach(t *testing.T, hook string, ino uint64) {
	t.Helper()
	arg, toInode := int16(0), d.fileInode
	if hook == "path_unlink" {
		arg, toInode = 1, d.dentryInode
	}
	// read loads the pointer-sized value at R3 + off into R3.
	read := func(off uint32) asm.Instructions {
		return asm.Instructions{
			asm.Add.Imm(asm.R3, int32(off)),
			asm.Mov.Reg(asm.R1, asm.RFP), asm.Add.Imm(asm.R1, -8), asm.Mov.Imm(asm.R2, 8),
			asm.FnProbeReadKernel.Call(), asm.JNE.Imm(asm.R0, 0, "allow"),
			asm.LoadMem(asm.R3, asm.RFP, -8, asm.DWord),
		}
	}
	insns := asm.Instructions{
		asm.Mov.Reg(asm.R6, asm.R1),
		asm.FnGetCurrentCgroupId.Call(),
		asm.LoadImm(asm.R1, int64(d.cgroupID), asm.DWord),
		asm.JNE.Reg(asm.R0, asm.R1, "allow"),
		asm.LoadMem(asm.R3, asm.R6, arg*8, asm.DWord),
	}
	insns = append(insns, read(toInode)...)
	insns = append(insns, read(d.inodeIno)...)
	insns = append(insns,
		asm.LoadImm(asm.R1, int64(ino), asm.DWord),
		asm.JNE.Reg(asm.R3, asm.R1, "allow"),
		asm.Mov.Imm(asm.R0, -int32(unix.EACCES)),
		asm.Return(),
		asm.Mov.Imm(asm.R0, 0).WithSymbol("allow"),
		asm.Return(),
	)
	prog, err := ebpf.NewProgram(&ebpf.ProgramSpec{Name: "file_test_deny", Type: ebpf.LSM, AttachType: ebpf.AttachLSMMac,
		AttachTo: hook, Instructions: insns, License: "GPL"})
	if err != nil {
		t.Fatalf("denier for %s: %v", hook, err)
	}
	l, err := link.AttachLSM(link.LSMOptions{Program: prog})
	if err != nil {
		prog.Close()
		t.Fatalf("attaching the denier to %s: %v", hook, err)
	}
	t.Cleanup(func() { l.Close(); prog.Close() })
}

// errno expects the command in the bound container to fail with the message
// of one errno.
func (f *kernelFixture) errno(t *testing.T, cmd, msg string) {
	t.Helper()
	code, out := f.sh(t, f.id, cmd)
	t.Logf("%.12s: %s -> rc %d %s", f.id, cmd, code, out)
	if code == 0 || !strings.Contains(out, msg) {
		t.Errorf("%s: want %q, got rc %d: %s", cmd, msg, code, out)
	}
}

// TestGadgetEarlierBPFDeny checks that an allow of the gadget does not replace
// the deny of another BPF LSM program on the same hook, in both attach orders.
// The kernel runs the newest program first and stops at the first nonzero
// return, so the errno tells which program decided: EACCES the other
// program, EPERM the gadget.
func TestGadgetEarlierBPFDeny(t *testing.T) {
	f := newKernelFixture(t)
	const eacces, eperm = "Permission denied", "Operation not permitted"
	f.ok(t, f.id, "mkdir -p /work/pv /work/secret && for n in open-1 open-2 unlink-1 unlink-2 other; do echo x > /work/pv/$n; done && "+
		"echo k > /work/secret/pv-key && echo v > /var/pv-del")
	ino := func(path string) uint64 {
		t.Helper()
		out := f.ok(t, f.id, "stat -c %i "+path)
		n, err := strconv.ParseUint(out, 10, 64)
		if err != nil {
			t.Fatalf("inode of %s: %q", path, out)
		}
		return n
	}
	d := newDenier(t, f.container.CgroupID)
	// Attached before the gadget: the gadget's programs run first.
	d.attach(t, "file_open", ino("/work/pv/open-1"))
	d.attach(t, "path_unlink", ino("/work/pv/unlink-1"))
	d.attach(t, "file_open", ino("/work/secret/pv-key"))
	d.attach(t, "path_unlink", ino("/var/pv-del"))
	f.errno(t, "cat /work/pv/open-1", eacces)

	compiled, err := filepolicy.CompileSlots([][]filepolicy.Document{{labDocument("lab", "enforce")}}, 1)
	if err != nil {
		t.Fatal(err)
	}
	f.start(t, compiled)
	if err := f.bindings.Bind(enforcement.Binding{Container: f.container, Slot: 0}); err != nil {
		t.Fatal(err)
	}

	t.Run("other program attached before the gadget", func(t *testing.T) {
		// The gadget allows reads and deletes in /work.
		f.errno(t, "cat /work/pv/open-1", eacces)
		f.errno(t, "rm /work/pv/unlink-1", eacces)
		f.ok(t, f.id, "cat /work/pv/other && test -e /work/pv/unlink-1")
		// Both deny: the gadget ran first.
		f.errno(t, "cat /work/secret/pv-key", eperm)
		f.errno(t, "rm /var/pv-del", eperm)
	})
	t.Run("other program attached after the gadget", func(t *testing.T) {
		// Detached at the end of this subtest.
		d.attach(t, "file_open", ino("/work/pv/open-2"))
		d.attach(t, "path_unlink", ino("/work/pv/unlink-2"))
		d.attach(t, "file_open", ino("/work/secret/pv-key"))
		d.attach(t, "path_unlink", ino("/var/pv-del"))
		f.errno(t, "cat /work/pv/open-2", eacces)
		f.errno(t, "rm /work/pv/unlink-2", eacces)
		f.errno(t, "cat /work/pv/open-1", eacces)
		f.ok(t, f.id, "cat /work/pv/other && test -e /work/pv/unlink-2")
		// Both deny: the other program ran first.
		f.errno(t, "cat /work/secret/pv-key", eacces)
		f.errno(t, "rm /var/pv-del", eacces)
		f.denied(t, f.id, "cat /etc/shadow")
	})
	t.Run("unbound", func(t *testing.T) {
		if err := f.bindings.Unbind(f.container); err != nil {
			t.Fatal(err)
		}
		f.errno(t, "cat /work/pv/open-1", eacces)
		f.errno(t, "rm /work/pv/unlink-1", eacces)
		f.ok(t, f.id, "cat /work/pv/other && cat /etc/shadow >/dev/null")
	})
}

// TestGadgetOtherProcess checks the otherProcess rule flag (an owner uses it
// for environment reads): another process's environ is denied, the process's own
// (/proc/self, /proc/<own pid>, its own thread) is not, under any proc mount.
// The bound container needs CAP_SYS_ADMIN (it mounts a second procfs). With
// FILE_BENCH_BINARY it also measures an open with no program, loaded and not
// bound, and bound to this policy.
func TestGadgetOtherProcess(t *testing.T) {
	f := newKernelFixture(t)
	f.ok(t, f.id, "mkdir -p /work/project/src/main && echo m > "+benchPath)
	bench := os.Getenv("FILE_BENCH_BINARY") != ""
	var baseline float64
	if bench {
		baseline = f.bench(t)
		t.Logf("BENCH no program: %.0f ns per open+close", baseline)
	}
	defaults := map[string]filepolicy.Default{}
	for _, k := range filepolicy.AccessKinds {
		defaults[k] = filepolicy.Default{Action: "allow"}
	}
	env := filepolicy.Rule{Name: "env", Action: "deny", Access: []string{filepolicy.AccessRead}, OtherProcess: true,
		Paths: []string{"/**/environ"}}
	identity := func(mode string) filepolicy.Document {
		return filepolicy.Document{Version: 1, Name: "identity",
			Policy: filepolicy.Policy{Mode: mode, File: filepolicy.Section{Defaults: defaults, Rules: []filepolicy.Rule{env}}}}
	}
	// Slot 1 is the same policy in audit: the barrier does not cover it, so
	// the chroot cases below run there.
	compiled, err := filepolicy.CompileSlots([][]filepolicy.Document{{identity("enforce")}, {identity("audit")}}, 1)
	if err != nil {
		t.Fatal(err)
	}
	// Another proc mount point, made before binding: the root barrier denies
	// a mount to a task of an enforcing slot. The bound container needs
	// CAP_SYS_ADMIN for the mount.
	f.ok(t, f.id, "mkdir -p /work/proc2 && (mountpoint -q /work/proc2 || mount -t proc proc /work/proc2)")
	f.start(t, compiled)
	if bench {
		unbound := f.bench(t)
		t.Logf("BENCH loaded, not bound: %.0f ns (%+.0f)", unbound, unbound-baseline)
	}
	if err := f.bindings.Bind(enforcement.Binding{Container: f.container, Slot: 0}); err != nil {
		t.Fatal(err)
	}
	if bench {
		t.Logf("BENCH bound, otherProcess rule: %.0f ns", f.bench(t))
	}

	// The shell opens a redirection itself, so $$ is the reading process.
	f.denied(t, f.id, "cat /proc/1/environ")
	f.denied(t, f.id, ": < /proc/1/environ")
	f.denied(t, f.id, ": < /proc/1/task/1/environ")
	f.ok(t, f.id, ": < /proc/self/environ && : < /proc/$$/environ && : < /proc/$$/task/$$/environ && cat /proc/self/environ >/dev/null")
	f.ok(t, f.id, "cat /proc/1/cmdline >/dev/null && cat /proc/1/status >/dev/null")
	f.ok(t, f.other, "cat /proc/1/environ >/dev/null")
	// The other proc mount point, and a file named environ outside procfs.
	f.denied(t, f.id, "cat /work/proc2/1/environ")
	f.ok(t, f.id, "echo e > /work/environ && cat /work/environ >/dev/null && : < /work/proc2/$$/environ")
	// The barrier: no new mount namespace for a task of an enforcing slot.
	// Its verdict has no path, so the command names none: the deny must be
	// pathless and come from the barrier hook.
	from := f.mark()
	f.deniedAt(t, f.id, "unshare -m true", pathless)
	if !f.hookSince(from, "FILE_HOOK_ROOT_BARRIER") {
		t.Error("unshare -m true: no root barrier verdict")
	}
	f.waitVerdict(t, verdict{rule: "identity/env", deny: 1, mode: 2, access: accessRead, path: "/proc/1/environ"})
	// A path that cannot be resolved (a chroot to a directory) is judged by
	// the otherProcess rule only for a file of another process. The audit
	// slot shows it: a verdict for the second read only.
	if helper := os.Getenv("FILE_HELPER_BINARY"); helper != "" {
		if err := f.bindings.Bind(enforcement.Binding{Container: f.container, Slot: 1}); err != nil {
			t.Fatal(err)
		}
		f.mu.Lock()
		before := len(f.verdicts)
		f.mu.Unlock()
		f.ok(t, f.id, helper+" chroot-read /work /environ")
		time.Sleep(300 * time.Millisecond)
		f.mu.Lock()
		if n := len(f.verdicts) - before; n != 0 {
			t.Errorf("%d verdicts for the process's own file in a chroot", n)
		}
		f.mu.Unlock()
		f.ok(t, f.id, helper+" chroot-read /work /proc2/1/environ")
		f.waitVerdict(t, verdict{rule: "unresolved-path", deny: 1, mode: 1, access: accessRead})
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, v := range f.verdicts {
		if v.path != "/proc/1/environ" && v.path != "/proc/1/task/1/environ" && v.path != "/work/proc2/1/environ" && v.path != "" {
			t.Errorf("unexpected verdict %+v", v)
		}
	}
}

// memoryFixture binds the container to an envRead-like rule with
// processMemory: slot 0 enforce, slot 1 audit. It returns the helper's path
// in the container and the host pid of the container's init (the process
// the helper reads).
func memoryFixture(t *testing.T, f *kernelFixture) (filepolicy.Compiled, string, uint32) {
	t.Helper()
	helper := os.Getenv("FILE_MEMORY_HELPER")
	if helper == "" {
		t.Fatal("set FILE_MEMORY_HELPER (testdata/memread.c, built static)")
	}
	if out, err := exec.CommandContext(f.ctx, "docker", "cp", helper, f.id+":/memread").CombinedOutput(); err != nil {
		t.Fatalf("docker cp: %v: %s", err, out)
	}
	out, err := exec.CommandContext(f.ctx, "docker", "inspect", "-f", "{{.State.Pid}}", f.id).Output()
	if err != nil {
		t.Fatal(err)
	}
	init, err := strconv.ParseUint(strings.TrimSpace(string(out)), 10, 32)
	if err != nil || init == 0 {
		t.Fatalf("init pid %q: %v", out, err)
	}
	defaults := map[string]filepolicy.Default{}
	for _, k := range filepolicy.AccessKinds {
		defaults[k] = filepolicy.Default{Action: "allow"}
	}
	env := filepolicy.Rule{Name: "env", Action: "deny", Access: []string{filepolicy.AccessRead}, OtherProcess: true,
		ProcessMemory: true, Paths: []string{"/**/environ"}}
	doc := func(mode string) filepolicy.Document {
		return filepolicy.Document{Version: 1, Name: "identity",
			Policy: filepolicy.Policy{Mode: mode, File: filepolicy.Section{Defaults: defaults, Rules: []filepolicy.Rule{env}}}}
	}
	// Slot 2: an enforce policy with no processMemory rule.
	none := filepolicy.Document{Version: 1, Name: "none",
		Policy: filepolicy.Policy{Mode: "enforce", File: filepolicy.Section{Defaults: defaults}}}
	compiled, err := filepolicy.CompileSlots([][]filepolicy.Document{{doc("enforce")}, {doc("audit")}, {none}}, 1)
	if err != nil {
		t.Fatal(err)
	}
	// Without the gadget every read of the init process is allowed: the
	// denials below are the gadget's.
	f.ok(t, f.id, "for t in 1 child; do for op in mem vm seize env; do /memread $op $t || exit 1; done; done && /memread self && /memread traceme child")
	return compiled, "/memread", uint32(init)
}

// hookSince is true when a verdict after from came from hook (the enum name).
func (f *kernelFixture) hookSince(from int, hook string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, h := range f.hooks[from:] {
		if h == hook {
			return true
		}
	}
	return false
}

// memoryReads are the reads of another process's memory the helper makes,
// on the container's init (1) and on a child it starts, the environ open
// (judged at file_open), and a child's PTRACE_TRACEME that lets the helper
// read its memory (judged at ptrace_traceme). Each is judged: a child is
// another process.
var memoryReads = []struct{ op, target, path string }{
	{"mem", "1", ""}, {"vm", "1", ""}, {"seize", "1", ""}, {"env", "1", "/proc/1/environ"},
	{"mem", "child", ""}, {"vm", "child", ""}, {"seize", "child", ""}, {"env", "child", ""},
	{"traceme", "child", ""},
}

// TestGadgetProcessMemory checks the processMemory rule flag (envRead): an
// enforce rule denies another process's environ, /proc/<pid>/mem,
// process_vm_readv, ptrace attach and a child's PTRACE_TRACEME, on a child
// too; an audit rule allows them and reports each; the process's own memory
// and read-mode reads are never judged, nor a policy with no such rule, and
// an unbound container is not judged.
func TestGadgetProcessMemory(t *testing.T) {
	f := newKernelFixture(t)
	compiled, helper, init := memoryFixture(t, f)
	f.start(t, compiled)
	want := func(r struct{ op, target, path string }, mode uint32) verdict {
		v := verdict{rule: "identity/env", deny: 1, mode: mode, access: accessRead, path: r.path}
		if r.op != "env" && r.target == "1" {
			v.target = init
		}
		return v
	}
	checkHook := func(t *testing.T, from int, op string) {
		t.Helper()
		hook := "FILE_HOOK_PTRACE"
		switch op {
		case "env":
			hook = "FILE_HOOK_FILE_OPEN"
		case "traceme":
			hook = "FILE_HOOK_PTRACE_TRACEME"
		}
		if !f.hookSince(from, hook) {
			t.Errorf("%s: no verdict of %s", op, hook)
		}
	}

	t.Run("audit", func(t *testing.T) {
		if err := f.bindings.Bind(enforcement.Binding{Container: f.container, Slot: 1}); err != nil {
			t.Fatal(err)
		}
		for _, r := range memoryReads {
			from := f.mark()
			f.ok(t, f.id, helper+" "+r.op+" "+r.target)
			f.waitVerdictSince(t, from, want(r, 1))
			checkHook(t, from, r.op)
		}
	})
	t.Run("enforce", func(t *testing.T) {
		if err := f.bindings.Bind(enforcement.Binding{Container: f.container, Slot: 0}); err != nil {
			t.Fatal(err)
		}
		for _, r := range memoryReads {
			from := f.mark()
			// /proc/<pid>/mem gives EACCES (mm_access); the others EPERM.
			code, out := f.sh(t, f.id, helper+" "+r.op+" "+r.target)
			t.Logf("%s %s %s -> rc %d %s", helper, r.op, r.target, code, out)
			if code != 1 || (!strings.Contains(out, "Operation not permitted") && !strings.Contains(out, "Permission denied")) {
				t.Errorf("%s %s: want a denial, got rc %d: %s", r.op, r.target, code, out)
			}
			f.waitVerdictSince(t, from, want(r, 2))
			checkHook(t, from, r.op)
		}
		// The process's own environ and memory, and read-mode reads (ps
		// reads /proc/<pid>/stat), stay allowed with no verdict.
		from := f.mark()
		f.ok(t, f.id, helper+" self")
		for _, probe := range []string{"cat /proc/1/stat >/dev/null", "cat /proc/1/cmdline >/dev/null", "ls -l /proc/1/fd >/dev/null"} {
			f.ok(t, f.id, probe)
		}
		time.Sleep(300 * time.Millisecond)
		f.mu.Lock()
		if n := len(f.verdicts) - from; n != 0 {
			t.Errorf("%d verdicts for the process's own memory or read-mode reads: %+v", n, f.verdicts[from:])
		}
		f.mu.Unlock()
	})
	t.Run("no memory rule", func(t *testing.T) {
		if err := f.bindings.Bind(enforcement.Binding{Container: f.container, Slot: 2}); err != nil {
			t.Fatal(err)
		}
		from := f.mark()
		f.ok(t, f.id, helper+" traceme child")
		f.ok(t, f.id, helper+" seize child")
		time.Sleep(300 * time.Millisecond)
		f.mu.Lock()
		if n := len(f.verdicts) - from; n != 0 {
			t.Errorf("%d verdicts under a policy with no processMemory rule: %+v", n, f.verdicts[from:])
		}
		f.mu.Unlock()
	})
	t.Run("unbound", func(t *testing.T) {
		if err := f.bindings.Unbind(f.container); err != nil {
			t.Fatal(err)
		}
		for _, r := range memoryReads {
			f.ok(t, f.id, helper+" "+r.op+" "+r.target)
		}
	})
}

// TestGadgetProcessMemoryStrictFault checks the hooks' structural fault: a
// Strict binding to a slot with no policy (PendingSlot) denies a ptrace
// attach and a child's PTRACE_TRACEME and reports a Strict fault; an Audit
// one allows them and reports an Audit fault. The helper (and its traceme
// child) is started first and opens no file after its signal, so the denial
// is the ptrace hooks'.
func TestGadgetProcessMemoryStrictFault(t *testing.T) {
	f := newKernelFixture(t)
	compiled, helper, _ := memoryFixture(t, f)
	f.start(t, compiled)
	t.Cleanup(func() { f.bindings.Unbind(f.container) })
	for _, tc := range []struct {
		name     string
		op, args string
		strict   bool
		want     string
		mode     uint32
	}{
		{"strict", "seize", "1", true, "seize 1: Operation not permitted", 2},
		{"audit", "seize", "1", false, "ok", 1},
		{"strict traceme", "traceme", "child", true, "traceme * Operation not permitted", 2},
		{"audit traceme", "traceme", "child", false, "ok", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f.bindings.Unbind(f.container) // the helper starts unbound; an error is "not bound"
			cmd := exec.CommandContext(f.ctx, "docker", "exec", "-i", f.id, helper, "wait", tc.op, tc.args)
			stdin, err := cmd.StdinPipe()
			if err != nil {
				t.Fatal(err)
			}
			stdout, err := cmd.StdoutPipe()
			if err != nil {
				t.Fatal(err)
			}
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			buf := make([]byte, 64)
			n, err := stdout.Read(buf)
			if err != nil || !strings.HasPrefix(string(buf[:n]), "ready") {
				t.Fatalf("helper start: %q %v", buf[:n], err)
			}
			if err := f.bindings.Bind(enforcement.Binding{Container: f.container, Slot: enforcement.PendingSlot, Strict: tc.strict}); err != nil {
				t.Fatal(err)
			}
			from := f.mark()
			if _, err := stdin.Write([]byte("go\n")); err != nil {
				t.Fatal(err)
			}
			rest, _ := io.ReadAll(stdout)
			cmd.Wait()
			// "*" stands for the child's pid.
			got := strings.TrimSpace(string(rest))
			if pre, post, wild := strings.Cut(tc.want, "*"); (wild && !(strings.HasPrefix(got, pre) && strings.HasSuffix(got, post))) || (!wild && got != tc.want) {
				t.Errorf("%s under a %s pending binding: %q, want %q", tc.op, tc.name, got, tc.want)
			}
			f.waitFaultSince(t, from, tc.mode)
		})
	}
}

// TestGadgetProcessMemoryHookUnavailable: on a kernel whose memory hooks do
// not match (forced here), the gadget starts without its memory programs;
// file rules keep enforcing (another process's environ is denied) and memory
// reads, PTRACE_TRACEME included, are not judged.
func TestGadgetProcessMemoryHookUnavailable(t *testing.T) {
	f := newKernelFixture(t)
	check := memoryCheck
	memoryCheck, memoryOnce = func() string { return "forced by the test" }, sync.Once{}
	t.Cleanup(func() { memoryCheck, memoryOnce = check, sync.Once{} })
	compiled, helper, _ := memoryFixture(t, f)
	f.start(t, compiled)
	if err := f.bindings.Bind(enforcement.Binding{Container: f.container, Slot: 0}); err != nil {
		t.Fatal(err)
	}
	defer f.bindings.Unbind(f.container)
	f.denied(t, f.id, "cat /proc/1/environ")
	for _, probe := range []string{"mem 1", "vm 1", "seize 1", "seize child", "traceme child"} {
		f.ok(t, f.id, helper+" "+probe)
	}
}

// attachPtrace adds a BPF LSM program on ptrace_access_check that refuses
// (EACCES) every attach-mode check of a task in the container whose target is
// the thread group tgid.
func (d *denier) attachPtrace(t *testing.T, tgid uint32) {
	t.Helper()
	spec, err := btf.LoadKernelSpec()
	if err != nil {
		t.Fatal(err)
	}
	off := memberOffset(t, spec, "task_struct", "tgid")
	insns := asm.Instructions{
		asm.Mov.Reg(asm.R6, asm.R1),
		// Attach modes only (argument 1, PTRACE_MODE_ATTACH): runc's exec
		// into the container reads the init's namespaces in read mode.
		asm.LoadMem(asm.R2, asm.R6, 8, asm.DWord),
		asm.And.Imm(asm.R2, 2),
		asm.JEq.Imm(asm.R2, 0, "allow"),
		asm.FnGetCurrentCgroupId.Call(),
		asm.LoadImm(asm.R1, int64(d.cgroupID), asm.DWord),
		asm.JNE.Reg(asm.R0, asm.R1, "allow"),
		asm.LoadMem(asm.R3, asm.R6, 0, asm.DWord), // the child task
		asm.Add.Imm(asm.R3, int32(off)),
		asm.Mov.Reg(asm.R1, asm.RFP), asm.Add.Imm(asm.R1, -8), asm.Mov.Imm(asm.R2, 4),
		asm.StoreImm(asm.RFP, -8, 0, asm.DWord),
		asm.FnProbeReadKernel.Call(), asm.JNE.Imm(asm.R0, 0, "allow"),
		asm.LoadMem(asm.R3, asm.RFP, -8, asm.Word),
		asm.JNE.Imm(asm.R3, int32(tgid), "allow"),
		asm.Mov.Imm(asm.R0, -int32(unix.EACCES)),
		asm.Return(),
		asm.Mov.Imm(asm.R0, 0).WithSymbol("allow"),
		asm.Return(),
	}
	prog, err := ebpf.NewProgram(&ebpf.ProgramSpec{Name: "file_test_ptrace", Type: ebpf.LSM, AttachType: ebpf.AttachLSMMac,
		AttachTo: "ptrace_access_check", Instructions: insns, License: "GPL"})
	if err != nil {
		t.Fatalf("ptrace denier: %v", err)
	}
	l, err := link.AttachLSM(link.LSMOptions{Program: prog})
	if err != nil {
		prog.Close()
		t.Fatalf("attaching the ptrace denier: %v", err)
	}
	t.Cleanup(func() { l.Close(); prog.Close() })
}

// TestGadgetProcessMemoryEarlierBPFDeny checks the ptrace hooks next to
// other BPF LSM programs on ptrace_access_check and ptrace_traceme, in both
// attach orders: an allow of the gadget (audit) never replaces the other
// program's deny, and when both deny, the errno tells which ran first (EACCES
// the other program, EPERM the gadget; the kernel runs the newest program
// first and stops at the first nonzero return).
func TestGadgetProcessMemoryEarlierBPFDeny(t *testing.T) {
	f := newKernelFixture(t)
	const eacces, eperm = "Permission denied", "Operation not permitted"
	compiled, helper, init := memoryFixture(t, f)
	d := newDenier(t, f.container.CgroupID)
	d.attachPtrace(t, init)
	d.attachTraceme(t)
	f.errno(t, helper+" seize 1", eacces)
	f.errno(t, helper+" traceme child", eacces)
	f.start(t, compiled)

	t.Run("other program attached before the gadget", func(t *testing.T) {
		if err := f.bindings.Bind(enforcement.Binding{Container: f.container, Slot: 1}); err != nil {
			t.Fatal(err)
		}
		f.errno(t, helper+" seize 1", eacces)
		f.errno(t, helper+" vm 1", eperm) // process_vm_readv turns EACCES into EPERM
		f.errno(t, helper+" traceme child", eacces)
		f.ok(t, f.id, helper+" seize child")
		if err := f.bindings.Bind(enforcement.Binding{Container: f.container, Slot: 0}); err != nil {
			t.Fatal(err)
		}
		// Both deny: the gadget ran first.
		f.errno(t, helper+" seize 1", eperm)
		f.errno(t, helper+" traceme child", eperm)
	})
	t.Run("other program attached after the gadget", func(t *testing.T) {
		d.attachPtrace(t, init)
		d.attachTraceme(t)
		// Both deny: the other program ran first.
		f.errno(t, helper+" seize 1", eacces)
		f.errno(t, helper+" traceme child", eacces)
		if err := f.bindings.Bind(enforcement.Binding{Container: f.container, Slot: 1}); err != nil {
			t.Fatal(err)
		}
		f.errno(t, helper+" seize 1", eacces)
		f.errno(t, helper+" traceme child", eacces)
		f.ok(t, f.id, helper+" seize child && "+helper+" self")
	})
	t.Run("unbound", func(t *testing.T) {
		if err := f.bindings.Unbind(f.container); err != nil {
			t.Fatal(err)
		}
		f.errno(t, helper+" seize 1", eacces)
		f.errno(t, helper+" traceme child", eacces)
		f.ok(t, f.id, helper+" seize child")
	})
}

// TestTestSwitchesForcedOff: a production instance (no FaultInjection) with a
// test-only switch set by a parameter loads with the switch at 0 (the owner
// forces it before the load): it starts, and an armed shell forks with no
// fault.
func TestTestSwitchesForcedOff(t *testing.T) {
	compiled, err := filepolicy.CompileSlots([][]filepolicy.Document{{labDocument("lab", "enforce")}}, 1)
	if err != nil {
		t.Fatal(err)
	}
	for _, param := range []string{"arming-fail-fork-marks", "arming-fail-exec-marks", "cred-record-fail", "cred-forget-fail"} {
		t.Run(param, func(t *testing.T) {
			f := newKernelFixture(t)
			if err := f.startConfig(t, "file-switch-"+param, Config{Policy: compiled}, map[string]string{param: "1"}); err != nil {
				t.Fatalf("start = %v, want the switch forced to 0", err)
			}
			if err := f.bindings.Bind(enforcement.Binding{Container: f.container}); err != nil {
				t.Fatal(err)
			}
			defer f.bindings.Unbind(f.container)
			f.ok(t, f.id, "true & wait")
			if n, err := f.bindings.SlotFaults(0); err != nil || n != 0 {
				t.Fatalf("no fault with the switch forced off: %d %v", n, err)
			}
		})
	}
}

// TestForkMarkFaultInjection makes every child arming mark fail at fork. An
// armed shell that forks is refused under Strict (a slot fault), and allowed
// under Audit (an unevaluated judgement, no fault). Both count the fork as an
// attempt.
func TestForkMarkFaultInjection(t *testing.T) {
	for _, mode := range []string{"enforce", "audit"} {
		t.Run(mode, func(t *testing.T) {
			f := newKernelFixture(t)
			compiled, err := filepolicy.CompileSlots([][]filepolicy.Document{{labDocument("fork-fault-"+mode, mode)}}, 1)
			if err != nil {
				t.Fatal(err)
			}
			f.startExtra(t, compiled, map[string]string{"arming-fail-fork-marks": "1"})
			fork := "true & wait"
			f.ok(t, f.id, fork) // unbound: not judged
			if err := f.bindings.Bind(enforcement.Binding{Container: f.container}); err != nil {
				t.Fatal(err)
			}
			defer f.bindings.Unbind(f.container)
			before, err := f.bindings.Counters(0)
			if err != nil {
				t.Fatal(err)
			}
			code, out := f.sh(t, f.id, fork)
			after, err := f.bindings.Counters(0)
			if err != nil {
				t.Fatal(err)
			}
			t.Logf("%s: rc %d %s; counters %+v -> %+v", fork, code, out, before, after)
			if after.Attempts <= before.Attempts {
				t.Errorf("the fork counts an attempt: %+v -> %+v", before, after)
			}
			switch mode {
			case "enforce":
				if code == 0 {
					t.Error("a fork whose child cannot be armed must be refused under Strict")
				}
				if after.Faults <= before.Faults {
					t.Errorf("the refused fork counts a slot fault: %+v -> %+v", before, after)
				}
			case "audit":
				if code != 0 {
					t.Errorf("audit mode must allow the fork: rc %d %s", code, out)
				}
				if after.Faults != before.Faults || after.Unevaluated <= before.Unevaluated {
					t.Errorf("a lost Audit child mark is unevaluated, not a fault: %+v -> %+v", before, after)
				}
			}
		})
	}
}

// TestExecMarkFaultInjection makes every exec mark fail. The mark is prepared
// in bprm_check_security, where the exec can still fail: a Strict binding
// refuses the exec and counts a fault; an Audit binding runs it and counts an
// unevaluated judgement, never a fault.
func TestExecMarkFaultInjection(t *testing.T) {
	for _, mode := range []string{"enforce", "audit"} {
		t.Run(mode, func(t *testing.T) {
			f := newKernelFixture(t)
			compiled, err := filepolicy.CompileSlots([][]filepolicy.Document{{labDocument("exec-fault-"+mode, mode)}}, 1)
			if err != nil {
				t.Fatal(err)
			}
			f.startExtra(t, compiled, map[string]string{"arming-fail-exec-marks": "1"})
			var out []byte
			run := func() error {
				var err error
				out, err = exec.CommandContext(f.ctx, "docker", "exec", f.id, "true").CombinedOutput()
				return err
			}
			if err := run(); err != nil {
				t.Fatalf("an unbound container must not be judged: %v %s", err, out)
			}
			if err := f.bindings.Bind(enforcement.Binding{Container: f.container}); err != nil {
				t.Fatal(err)
			}
			defer f.bindings.Unbind(f.container)
			before, err := f.bindings.Counters(0)
			if err != nil {
				t.Fatal(err)
			}
			err = run()
			after, cerr := f.bindings.Counters(0)
			if cerr != nil {
				t.Fatal(cerr)
			}
			t.Logf("docker exec true: %v %s; counters %+v -> %+v", err, out, before, after)
			if after.Attempts <= before.Attempts {
				t.Fatalf("the exec counts an attempt: %+v -> %+v", before, after)
			}
			switch mode {
			case "enforce":
				// N1: EPERM (runc reports the exec errno in lower case).
				if err == nil || !strings.Contains(strings.ToLower(string(out)), "operation not permitted") {
					t.Fatalf("an exec whose mark cannot be allocated must be refused under Strict with EPERM: %v %s", err, out)
				}
				if after.Faults <= before.Faults {
					t.Fatalf("the refused exec counts a fault: %+v -> %+v", before, after)
				}
			case "audit":
				if err != nil {
					t.Fatalf("audit mode must run the exec: %v", err)
				}
				if after.Faults != before.Faults || after.Unevaluated <= before.Unevaluated {
					t.Fatalf("a lost Audit exec mark is unevaluated, not a fault: %+v -> %+v", before, after)
				}
			}
		})
	}
}

const ioUringXattrHelper = `#define _GNU_SOURCE
#include <errno.h>
#include <linux/capability.h>
#include <linux/io_uring.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

static void fail(const char *what) { perror(what); exit(3); }

// Usage: uring-xattr personality|plain PATH. Sets the POSIX access ACL of PATH
// (u::rw,g::r,o::rw) with IORING_OP_SETXATTR (run in an io-wq worker). With
// personality, the request runs under a personality that holds the exec
// credentials, after a capset committed new ones: overridden credentials.
// Exit 0: set; 1: EPERM; 2: another error.
int main(int argc, char **argv)
{
	struct { uint32_t version; struct { uint16_t tag, perm; uint32_t id; } e[3]; } acl =
		{ 2, { { 1, 6, (uint32_t)-1 }, { 4, 4, (uint32_t)-1 }, { 0x20, 6, (uint32_t)-1 } } };
	static const char name[] = "system.posix_acl_access";
	struct __user_cap_header_struct h = { _LINUX_CAPABILITY_VERSION_3, 0 };
	struct __user_cap_data_struct d[2];
	struct io_uring_params p;
	struct io_uring_sqe *sqes, *e;
	struct io_uring_cqe *cqe;
	char *sq, *cq;
	int ring, id = 0, res;
	unsigned *tail, *head;

	if (argc != 3) return 3;
	memset(&p, 0, sizeof(p));
	ring = syscall(__NR_io_uring_setup, 4, &p);
	if (ring < 0) fail("io_uring_setup");
	sq = mmap(0, p.sq_off.array + p.sq_entries * sizeof(unsigned), PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE, ring, IORING_OFF_SQ_RING);
	cq = mmap(0, p.cq_off.cqes + p.cq_entries * sizeof(struct io_uring_cqe), PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE, ring, IORING_OFF_CQ_RING);
	sqes = mmap(0, p.sq_entries * sizeof(*sqes), PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE, ring, IORING_OFF_SQES);
	if (sq == MAP_FAILED || cq == MAP_FAILED || sqes == MAP_FAILED) fail("mmap");
	if (!strcmp(argv[1], "personality")) {
		id = syscall(__NR_io_uring_register, ring, IORING_REGISTER_PERSONALITY, NULL, 0);
		if (id < 0) fail("register personality");
		if (syscall(__NR_capget, &h, d) || syscall(__NR_capset, &h, d)) fail("capset");
	}
	e = &sqes[0];
	memset(e, 0, sizeof(*e));
	e->opcode = IORING_OP_SETXATTR;
	e->addr = (unsigned long)name;
	e->addr2 = (unsigned long)&acl;
	e->addr3 = (unsigned long)argv[2];
	e->len = sizeof(acl);
	e->personality = id;
	e->user_data = 1;
	((unsigned *)(sq + p.sq_off.array))[0] = 0;
	tail = (unsigned *)(sq + p.sq_off.tail);
	__atomic_store_n(tail, *tail + 1, __ATOMIC_RELEASE);
	if (syscall(__NR_io_uring_enter, ring, 1, 1, IORING_ENTER_GETEVENTS, NULL, 0) < 0) fail("io_uring_enter");
	head = (unsigned *)(cq + p.cq_off.head);
	cqe = &((struct io_uring_cqe *)(cq + p.cq_off.cqes))[*head & *(unsigned *)(cq + p.cq_off.ring_mask)];
	res = cqe->res;
	if (!res) { puts("acl set"); return 0; }
	printf("setxattr: %s\n", strerror(-res));
	return res == -EPERM ? 1 : 2;
}
`

// TestIoUringAttrIsJudged (review 6): an ACL change through
// IORING_OP_SETXATTR under a personality runs with overridden credentials.
// The workload holds them (the credential record), so the chmod default deny
// applies: on /etc/hostname, a bind mount from the disk that holds the
// overlay's upper layer (the super block of the copy-up skip), and on
// /dev/shm (another file system). The same request without a personality is
// judged too. Docker's default seccomp profile refuses io_uring, so the test
// starts its own container without it. On AppArmor hosts (kernel 6.8+),
// docker-default also denies io_uring override_creds (EACCES on the
// personality request before any BPF hook runs), so AppArmor is off too.
func TestIoUringAttrIsJudged(t *testing.T) {
	f := newKernelFixture(t)
	out, err := exec.CommandContext(f.ctx, "docker", "run", "-d", "--label", "qual=1", "--security-opt", "seccomp=unconfined", "--security-opt", "apparmor=unconfined",
		"debian:bookworm-slim", "sleep", "infinity").Output()
	if err != nil {
		t.Fatalf("start the io_uring container: %v", err)
	}
	id := strings.TrimSpace(string(out))
	t.Cleanup(func() { exec.Command("docker", "rm", "-f", id).Run() })
	out, err = exec.CommandContext(f.ctx, "docker", "inspect", "-f", "{{.State.Pid}}", id).Output()
	if err != nil {
		t.Fatal(err)
	}
	cg, err := os.ReadFile(filepath.Join("/proc", strings.TrimSpace(string(out)), "cgroup"))
	if err != nil {
		t.Fatal(err)
	}
	container := identity(t, "docker", id, strings.TrimSpace(strings.TrimPrefix(string(cg), "0::")))
	allow, deny := filepolicy.Default{Action: "allow"}, filepolicy.Default{Action: "deny"}
	doc := filepolicy.Document{Version: 1, Name: "uring-attr", Policy: filepolicy.Policy{Mode: "enforce", File: filepolicy.Section{
		Defaults: map[string]filepolicy.Default{filepolicy.AccessRead: allow, filepolicy.AccessWrite: allow, filepolicy.AccessCreate: allow,
			filepolicy.AccessDelete: allow, filepolicy.AccessRename: allow, filepolicy.AccessChmod: deny}}}}
	compiled, err := filepolicy.CompileSlots([][]filepolicy.Document{{doc}}, 1)
	if err != nil {
		t.Fatal(err)
	}
	helper := filepath.Join(t.TempDir(), "uring-xattr")
	if err := os.WriteFile(helper+".c", []byte(ioUringXattrHelper), 0o644); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("cc", "-O2", "-static", "-o", helper, helper+".c").CombinedOutput(); err != nil {
		t.Fatalf("build the helper: %v: %s", err, out)
	}
	if out, err := exec.CommandContext(f.ctx, "docker", "cp", helper, id+":/uring-xattr").CombinedOutput(); err != nil {
		t.Fatalf("copy the helper: %v: %s", err, out)
	}
	f.ok(t, id, "touch /dev/shm/uring-attr")
	paths := []string{"/etc/hostname", "/dev/shm/uring-attr"}
	f.start(t, compiled)
	for _, p := range paths {
		f.ok(t, id, "/uring-xattr personality "+p)
	}
	if err := f.bindings.Bind(enforcement.Binding{Container: container}); err != nil {
		t.Fatal(err)
	}
	defer f.bindings.Unbind(container)
	for _, mode := range []string{"personality", "plain"} {
		for _, p := range paths {
			if code, out := f.sh(t, id, "/uring-xattr "+mode+" "+p); code != 1 {
				t.Errorf("%s %s: the chmod deny must apply to the io_uring ACL change (exit %d): %s", mode, p, code, out)
			}
		}
	}
	// A path outside the root file system is judged as an unresolved path.
	f.waitVerdict(t, verdict{rule: "unresolved-path", deny: 1, mode: 2, access: accessChmod})
}

// attachTraceme denies every PTRACE_TRACEME of the container (EACCES), as
// another BPF LSM program on ptrace_traceme; detached at the test's end.
func (d *denier) attachTraceme(t *testing.T) {
	t.Helper()
	insns := asm.Instructions{
		asm.FnGetCurrentCgroupId.Call(),
		asm.LoadImm(asm.R1, int64(d.cgroupID), asm.DWord),
		asm.JNE.Reg(asm.R0, asm.R1, "allow"),
		asm.Mov.Imm(asm.R0, -int32(unix.EACCES)),
		asm.Return(),
		asm.Mov.Imm(asm.R0, 0).WithSymbol("allow"),
		asm.Return(),
	}
	prog, err := ebpf.NewProgram(&ebpf.ProgramSpec{Name: "file_test_traceme", Type: ebpf.LSM, AttachType: ebpf.AttachLSMMac,
		AttachTo: "ptrace_traceme", Instructions: insns, License: "GPL"})
	if err != nil {
		t.Fatalf("traceme denier: %v", err)
	}
	l, err := link.AttachLSM(link.LSMOptions{Program: prog})
	if err != nil {
		prog.Close()
		t.Fatalf("attaching the traceme denier: %v", err)
	}
	t.Cleanup(func() { l.Close(); prog.Close() })
}
