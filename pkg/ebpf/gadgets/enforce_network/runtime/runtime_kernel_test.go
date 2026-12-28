//go:build linux && network_kernel

// Copyright 2026 The Kubescape Authors
// SPDX-License-Identifier: Apache-2.0

package runtime

// Opt-in test of the gadget with Inspektor Gadget alone: it parses the example
// policy file, starts the gadget from an OCI archive and binds Docker
// containers through this package's operator. Requires root, BPF LSM, cgroup
// v2, and disposable containers with python3:
//
//	NETWORK_KERNEL_TEST=1
//	NETWORK_IMAGE_ARCHIVE       OCI archive from `ig image export`
//	NETWORK_IMAGE               image name in the archive
//	NETWORK_CONTAINER_ID        full ID of the container to bind
//	NETWORK_CGROUP_PATH         its cgroup v2 path, for example /system.slice/docker-<id>.scope
//	NETWORK_OTHER_CONTAINER_ID  a container that is never bound
//
// Or, with no container runtime (a VM kernel), NETWORK_LOCAL_CGROUPS=1 in
// place of the three container variables: the test makes two cgroup v2
// children and runs the probes in them (`docker run` cases skip).
//
// Optional, for `docker run` under a default deny: a cgroup that holds new
// containers (bound before they start) and the image to run.
//
//	NETWORK_PARENT_CGROUP       for example /netgadget.slice
//	NETWORK_CGROUP_PARENT       the docker --cgroup-parent value, for example netgadget.slice
//	NETWORK_RUN_IMAGE           an image with python3

import (
	"context"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cilium/ebpf"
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
	netpolicy "github.com/kubescape/node-agent/pkg/ebpf/gadgets/enforce_network/policy"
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

// probe runs one network call and prints OK, timeout or the errno name.
const probe = `
import ctypes, errno, socket, struct, sys
kind, host, port = sys.argv[1], sys.argv[2], int(sys.argv[3])
libc = ctypes.CDLL(None, use_errno=True)
def sin(family):
    return struct.pack("=H", family) + struct.pack("!H", port) + socket.inet_aton(host) + bytes(8)
class iovec(ctypes.Structure):
    _fields_ = [("base", ctypes.c_void_p), ("len", ctypes.c_size_t)]
class msghdr(ctypes.Structure):
    _fields_ = [("name", ctypes.c_void_p), ("namelen", ctypes.c_uint32), ("iov", ctypes.POINTER(iovec)),
                ("iovlen", ctypes.c_size_t), ("control", ctypes.c_void_p), ("controllen", ctypes.c_size_t),
                ("flags", ctypes.c_int)]
class mmsghdr(ctypes.Structure):
    _fields_ = [("hdr", msghdr), ("len", ctypes.c_uint)]
def sendmmsg(s, addrs):
    data = ctypes.create_string_buffer(b"x")
    iov = iovec(ctypes.cast(data, ctypes.c_void_p), 1)
    names = [ctypes.create_string_buffer(a, len(a)) for a in addrs]
    msgs = (mmsghdr * len(addrs))()
    for i, n in enumerate(names):
        msgs[i].hdr = msghdr(ctypes.cast(n, ctypes.c_void_p), len(addrs[i]), ctypes.pointer(iov), 1, None, 0, 0)
    n = libc.sendmmsg(s.fileno(), msgs, len(addrs), 0)
    if n < 0:
        raise OSError(ctypes.get_errno(), "sendmmsg")
    return n
def raw_sendto(s, sa):
    if libc.sendto(s.fileno(), b"x", 1, 0, sa, len(sa)) < 0:
        raise OSError(ctypes.get_errno(), "sendto")
v4, v6, tcp, udp = socket.AF_INET, socket.AF_INET6, socket.SOCK_STREAM, socket.SOCK_DGRAM
try:
    if kind == "tcp4" or kind == "tcp6":
        s = socket.socket(v4 if kind == "tcp4" else v6, tcp)
        s.settimeout(1)
        s.connect((host, port))
    elif kind == "udp-connect":
        socket.socket(v4, udp).connect((host, port))
    elif kind == "udp4-sendto":
        socket.socket(v4, udp).sendto(b"x", (host, port))
    elif kind == "udp6-sendto":
        socket.socket(v6, udp).sendto(b"x", (host, port))
    elif kind == "udp6-sendto-sockaddr_in":
        raw_sendto(socket.socket(v6, udp), sin(socket.AF_INET))
    elif kind == "udp4-sendto-unspec":
        raw_sendto(socket.socket(v4, udp), sin(socket.AF_UNSPEC))
    elif kind == "tcp4-fastopen":
        s = socket.socket(v4, tcp)
        s.settimeout(1)
        s.sendto(b"x", socket.MSG_FASTOPEN, (host, port))
    elif kind == "tcp4-connected-sendto":
        # TCP ignores the address of a send on a connected socket.
        l = socket.socket(v4, tcp)
        l.bind(("127.0.0.1", 0))
        l.listen(1)
        s = socket.socket(v4, tcp)
        s.connect(l.getsockname())
        s.sendto(b"x", (host, port))
    elif kind == "tcp4-connected-fastopen":
        # MSG_FASTOPEN on a connected socket: the kernel alone fails it
        # with EISCONN.
        l = socket.socket(v4, tcp)
        l.bind(("127.0.0.1", 0))
        l.listen(1)
        s = socket.socket(v4, tcp)
        s.connect(l.getsockname())
        s.sendto(b"x", socket.MSG_FASTOPEN, (host, port))
    elif kind == "raw6-sendto-unspec":
        sa = struct.pack("=HHI", 0, 0, 0) + socket.inet_pton(v6, host) + bytes(4)
        raw_sendto(socket.socket(v6, socket.SOCK_RAW, socket.IPPROTO_UDP), sa)
    elif kind == "udp4-sendmmsg":
        # An allowed message (loopback), then the destination: prints the
        # number of messages sent when it is not every message.
        ok = struct.pack("=H", v4) + struct.pack("!H", 9) + socket.inet_aton("127.0.0.1") + bytes(8)
        n = sendmmsg(socket.socket(v4, udp), [ok, sin(v4)])
        if n != 2:
            print("sent %d" % n)
            sys.exit(0)
    elif kind == "udp-connected-sendto":
        s = socket.socket(v4, udp)
        s.connect(("192.0.2.7", port))
        s.sendto(b"x", (host, port))
    elif kind in ("tcp4-listen", "tcp6-listen"):
        s = socket.socket(v4 if kind == "tcp4-listen" else v6, tcp)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((host, port))
        s.listen(1)
    elif kind == "unix-listen":
        # Not an inet socket: not judged, like an AF_UNIX connect.
        s = socket.socket(socket.AF_UNIX, tcp)
        s.bind("\0netgadget-%s-%d" % (host, port))
        s.listen(1)
    elif kind == "raw4-bind":
        # A raw socket: another datagram protocol, judged at bind.
        socket.socket(v4, socket.SOCK_RAW, socket.IPPROTO_UDP).bind((host, port))
    elif kind == "tcp4-bind":
        # A stream bind without a listen: judged at bind.
        s = socket.socket(v4, tcp)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((host, port))
    elif kind == "tcp4-listen-unbound":
        socket.socket(v4, tcp).listen(1)
    elif kind in ("udp4-bind", "udp6-bind"):
        socket.socket(v4 if kind == "udp4-bind" else v6, udp).bind((host, port))
    elif kind == "tcp4-accept-later":
        # Listens and queues one connection, prints READY, then accepts
        # after a line on stdin: the accept runs under the policy of then.
        l = socket.socket(v4, tcp)
        l.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        l.bind((host, port))
        l.listen(1)
        c = socket.socket(v4, tcp)
        c.connect((host if host != "0.0.0.0" else "127.0.0.1", port))
        print("READY", flush=True)
        sys.stdin.readline()
        l.settimeout(1)
        l.accept()
    print("OK")
except socket.timeout:
    print("timeout")
except OSError as e:
    print(errno.errorcode.get(e.errno, str(e.errno)))
`

type verdict struct {
	rule              string
	deny, mode, isDef uint32
}

// Hook values of the verdict event (enum net_hook in program.bpf.c). The
// fault hook (2) reports a structural fault seen in an LSM hook; 3 to 5 are
// socket_bind, socket_listen and socket_accept.
var lsmHooks = []uint32{0, 1, netHookFault, 3, 4, 5}

const netHookFault = 2

type kernelFixture struct {
	ctx       context.Context
	id, other string
	container ContainerIdentity
	compiled  netpolicy.Compiled
	bindings  *enforcement.Bindings
	publish   func(slot uint32, p netpolicy.Compiled) error
	mu        sync.Mutex
	verdicts  []verdict
	hooks     map[uint32]int
	// ports: per hook, the [dst, local] ports of its verdicts.
	ports map[uint32][][2]uint16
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
	if os.Getenv("NETWORK_KERNEL_TEST") != "1" {
		skipOrFail(t, "explicit disposable kernel fixture opt-in required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	t.Cleanup(cancel)
	if os.Getenv("NETWORK_LOCAL_CGROUPS") == "1" {
		return &kernelFixture{ctx: ctx, id: localCgroup(t, "a"), other: localCgroup(t, "b"),
			container: identity(t, "local", "cg:/netgadget-test-a", "/netgadget-test-a")}
	}
	id := os.Getenv("NETWORK_CONTAINER_ID")
	return &kernelFixture{ctx: ctx, id: id, other: os.Getenv("NETWORK_OTHER_CONTAINER_ID"),
		container: identity(t, "docker", id, os.Getenv("NETWORK_CGROUP_PATH"))}
}

// localCgroup makes the cgroup v2 child /netgadget-test-<name> (mounting
// cgroup2 first when the VM has none) and returns its probe container name,
// "cg:" and the cgroup path.
func localCgroup(t *testing.T, name string) string {
	t.Helper()
	if _, err := os.Stat("/sys/fs/cgroup/cgroup.controllers"); err != nil {
		if err := unix.Mount("cgroup2", "/sys/fs/cgroup", "cgroup2", 0, ""); err != nil {
			t.Fatalf("mount cgroup2: %v", err)
		}
	}
	path := "/netgadget-test-" + name
	if err := os.Mkdir("/sys/fs/cgroup"+path, 0o755); err != nil && !os.IsExist(err) {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Remove("/sys/fs/cgroup" + path) })
	return "cg:" + path
}

// exec returns a command that runs argv in a container: docker exec, or for
// a local cgroup ("cg:<path>") a shell that moves itself into it first.
func (f *kernelFixture) exec(container string, argv ...string) *exec.Cmd {
	if path, ok := strings.CutPrefix(container, "cg:"); ok {
		script := `echo $$ > /sys/fs/cgroup` + path + `/cgroup.procs && exec "$@"`
		return exec.CommandContext(f.ctx, "sh", append([]string{"-c", script, "sh"}, argv...)...)
	}
	return exec.CommandContext(f.ctx, "docker", append([]string{"exec", "-i", container}, argv...)...)
}

// command returns the probe command for a container.
func (f *kernelFixture) command(container string, args ...string) *exec.Cmd {
	return f.exec(container, append([]string{"python3", "-c", probe}, args...)...)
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

// start runs the gadget. It returns the StartGadget error instead of failing.
func (f *kernelFixture) start(t *testing.T, compiled netpolicy.Compiled) error {
	t.Helper()
	return f.startWith(t, compiled, nil)
}

// startWith starts the gadget with extra gadget parameters (test switches,
// which admit fault injection).
func (f *kernelFixture) startWith(t *testing.T, compiled netpolicy.Compiled, extra map[string]string) error {
	t.Helper()
	cleanPins(t)
	f.compiled = compiled
	f.hooks = map[uint32]int{}
	f.ports = map[uint32][][2]uint16{}
	store, err := orasoci.NewFromTar(f.ctx, os.Getenv("NETWORK_IMAGE_ARCHIVE"))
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
	events := simple.New("network-test-verdicts", simple.WithPriority(100), simple.OnInit(func(gc operators.GadgetContext) error {
		var err error
		if f.bindings, err = GetBindings(gc); err != nil {
			return err
		}
		if f.publish, err = GetPublisher(gc); err != nil {
			return err
		}
		ds := gc.GetDataSources()["verdict"]
		ruleID, deny, mode, isDef := ds.GetField("rule_id"), ds.GetField("deny"), ds.GetField("mode"), ds.GetField("is_default")
		hook := ds.GetField("hook_raw")
		dstPort, localPort := ds.GetField("dst.port"), ds.GetField("local.port")
		return ds.Subscribe(func(_ datasource.DataSource, data datasource.Data) error {
			var v verdict
			h, _ := hook.Uint32(data)
			r, _ := ruleID.Uint32(data)
			v.deny, _ = deny.Uint32(data)
			v.mode, _ = mode.Uint32(data)
			v.isDef, _ = isDef.Uint32(data)
			if int(r) < len(f.compiled.RuleNames) {
				v.rule = f.compiled.RuleNames[r]
			}
			f.mu.Lock()
			f.verdicts = append(f.verdicts, v)
			f.hooks[h]++
			dp, _ := dstPort.Uint16(data)
			lp, _ := localPort.Uint16(data)
			f.ports[h] = append(f.ports[h], [2]uint16{dp, lp})
			f.mu.Unlock()
			return nil
		}, 100)
	}))
	values := map[string]string{}
	for k, v := range extra {
		values["operator.oci.ebpf."+k] = v
	}
	desired := &api.GadgetInstance{Id: "network-kernel-test", GadgetConfig: &api.GadgetRunRequest{Version: api.VersionGadgetRunProtocol,
		ImageName: os.Getenv("NETWORK_IMAGE"), ParamValues: values}}
	if err := manager.StartGadget(f.ctx, desired, gadgetcontext.WithOrasReadonlyTarget(store),
		gadgetcontext.WithAdditionalDataOperators(handler, New(), events),
		WithConfig(Config{Policy: compiled, FaultInjection: len(extra) > 0})); err != nil {
		return err
	}
	t.Cleanup(func() { manager.StopGadget(context.Background(), desired.Id) })
	return nil
}

// checkHooks fails when a verdict came from a hook that is not an LSM hook.
func (f *kernelFixture) checkHooks(t *testing.T) {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	t.Logf("verdicts per hook: %v", f.hooks)
	for h := range f.hooks {
		if !slices.Contains(lsmHooks, h) {
			t.Errorf("verdict from hook %d, not an LSM hook", h)
		}
	}
}

// call runs the probe in a container and returns its result line.
func (f *kernelFixture) call(t *testing.T, container, kind, host string, port int) string {
	t.Helper()
	out, err := f.command(container, kind, host, fmt.Sprint(port)).CombinedOutput()
	if err != nil {
		t.Fatalf("probe %s: %v: %s", kind, err, out)
	}
	return strings.TrimSpace(string(out))
}

// expect runs the probe and compares its result line with want: EPERM for a
// deny, else the result of the kernel alone, read before Bind.
func (f *kernelFixture) expect(t *testing.T, container, kind, host string, port int, want string) {
	t.Helper()
	got := f.call(t, container, kind, host, port)
	t.Logf("%s %s:%d in %.12s = %s", kind, host, port, container, got)
	if got != want {
		t.Errorf("%s %s:%d in %.12s = %s, want %s", kind, host, port, container, got, want)
	}
}

// waitVerdict waits for a verdict event that matches want.
func (f *kernelFixture) waitVerdict(t *testing.T, want verdict) {
	t.Helper()
	for i := 0; i < 20; i++ {
		f.mu.Lock()
		for _, v := range f.verdicts {
			if v == want {
				f.mu.Unlock()
				return
			}
		}
		f.mu.Unlock()
		time.Sleep(100 * time.Millisecond)
	}
	t.Errorf("no verdict event %+v", want)
}

// waitFault waits for a fault verdict event (hook fault, any mode).
func (f *kernelFixture) waitFault(t *testing.T) {
	t.Helper()
	for i := 0; i < 20; i++ {
		f.mu.Lock()
		n := f.hooks[netHookFault]
		f.mu.Unlock()
		if n > 0 {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Error("no fault verdict event")
}

// defaultDeny allows only loopback.
var defaultDeny = netpolicy.Document{Version: 1, Name: "deny-all", Policy: netpolicy.Policy{Mode: "enforce", Egress: netpolicy.Section{
	Default: "deny", Rules: []netpolicy.Rule{{Name: "loopback", Action: "allow", CIDRs: []string{"127.0.0.0/8", "::1/128"}}}}}}

func TestGadgetWithInspektorGadgetAlone(t *testing.T) {
	f := newKernelFixture(t)
	compiled := matrixPolicy(t)
	if err := f.start(t, compiled); err != nil {
		t.Fatal(err)
	}
	f.matrix(t)
}

// matrixPolicy compiles slot 0: the example policy; slot 1: default deny.
func matrixPolicy(t *testing.T) netpolicy.Compiled {
	t.Helper()
	file, err := os.Open("../examples/policy.yaml")
	if err != nil {
		t.Fatal(err)
	}
	example, err := netpolicy.Parse(file)
	file.Close()
	if err != nil {
		t.Fatal(err)
	}
	compiled, err := netpolicy.CompileSlots([][]netpolicy.Document{{example}, {defaultDeny}}, 1)
	if err != nil {
		t.Fatal(err)
	}
	return compiled
}

// checkLoaded fails when an LSM program of the gadget is not loaded. It reads
// every program on the node by name, so run one instance at a time.
func checkLoaded(t *testing.T) {
	t.Helper()
	loaded := map[string]bool{}
	for id := ebpf.ProgramID(0); ; {
		next, err := ebpf.ProgramGetNextID(id)
		if err != nil {
			break
		}
		id = next
		prog, err := ebpf.NewProgramFromID(id)
		if err != nil {
			continue
		}
		if info, err := prog.Info(); err == nil {
			loaded[info.Name] = true
		}
		prog.Close()
	}
	for _, p := range slices.Sorted(maps.Keys(Programs)) {
		t.Logf("program %s loaded: %v", p, loaded[p])
		if !loaded[p] {
			t.Errorf("program %s is not loaded", p)
		}
	}
}

// probeCase is one probe call: kind, host and port.
type probeCase struct {
	kind, host string
	port       int
}

// matrix is the case matrix.
func (f *kernelFixture) matrix(t *testing.T) {
	checkLoaded(t)
	defer f.checkHooks(t)
	// Denied for the bound container.
	denied := []probeCase{
		{"tcp4", "192.0.2.1", 80},
		{"tcp4-fastopen", "192.0.2.1", 80},
		{"tcp6", "2001:db8::1", 80},
		{"tcp6", "::ffff:192.0.2.1", 80},
		{"udp-connect", "192.0.2.1", 53},
		{"udp4-sendto", "192.0.2.1", 53},
		{"udp6-sendto", "2001:db8::1", 53},
		{"udp6-sendto", "::ffff:192.0.2.1", 53},
		{"udp6-sendto-sockaddr_in", "192.0.2.1", 53},
		{"udp4-sendto-unspec", "192.0.2.1", 53},
		{"udp-connected-sendto", "192.0.2.1", 53},
		{"udp4-sendto", "203.0.113.5", 53},
		{"udp4-sendto", "203.0.113.5", 5350},
	}
	allowed := []probeCase{
		{"tcp4", "192.0.2.7", 80},          // except
		{"udp4-sendto", "203.0.113.5", 54}, // other port
		{"tcp4", "203.0.113.5", 53},        // other protocol
		{"tcp4", "127.0.0.1", 9},           // loopback
		{"tcp4-connected-sendto", "192.0.2.1", 80},
	}
	raw := probeCase{"raw6-sendto-unspec", "2001:db8::1", 0}
	connectedFastopen := probeCase{"tcp4-connected-fastopen", "192.0.2.1", 80}
	sendmmsg := probeCase{"udp4-sendmmsg", "192.0.2.1", 53}
	// kernel holds the result of the kernel alone for each case, read in
	// the container before Bind, so the test does not depend on the routes
	// and answers of the test host.
	kernel := map[probeCase]string{}
	for _, c := range append(append(denied, allowed...), raw, connectedFastopen, sendmmsg) {
		kernel[c] = f.call(t, f.id, c.kind, c.host, c.port)
		t.Logf("kernel alone: %s %s:%d = %s", c.kind, c.host, c.port, kernel[c])
		if kernel[c] == "EPERM" {
			t.Fatalf("%s %s:%d = EPERM before Bind", c.kind, c.host, c.port)
		}
	}
	if err := f.bindings.Bind(enforcement.Binding{Container: f.container, Slot: 0}); err != nil {
		t.Fatal(err)
	}
	t.Run("enforce", func(t *testing.T) {
		for _, c := range denied {
			f.expect(t, f.id, c.kind, c.host, c.port, "EPERM")
		}
		f.waitVerdict(t, verdict{rule: "example/no-test-net-1", deny: 1, mode: 2})
	})
	t.Run("raw", func(t *testing.T) {
		// rawv6_sendmsg reads an AF_UNSPEC address as AF_INET6.
		f.expect(t, f.id, raw.kind, raw.host, raw.port, "EPERM")
	})
	t.Run("sendmmsg partial", func(t *testing.T) {
		if got := f.call(t, f.id, "udp4-sendmmsg", "192.0.2.1", 53); got != "sent 1" {
			t.Errorf("sendmmsg [allowed, denied] = %s, want sent 1", got)
		}
		f.expect(t, f.other, sendmmsg.kind, sendmmsg.host, sendmmsg.port, kernel[sendmmsg])
	})
	t.Run("allowed", func(t *testing.T) {
		for _, c := range allowed {
			f.expect(t, f.id, c.kind, c.host, c.port, kernel[c])
		}
	})
	t.Run("fastopen on a connected socket", func(t *testing.T) {
		// The gadget judges every MSG_FASTOPEN send, because the socket
		// state can change before tcp_sendmsg reads it: EPERM, where the
		// kernel alone returns EISCONN.
		c := connectedFastopen
		f.expect(t, f.id, c.kind, c.host, c.port, "EPERM")
		f.expect(t, f.other, c.kind, c.host, c.port, kernel[c])
	})
	t.Run("audit", func(t *testing.T) {
		f.expect(t, f.id, "tcp4", "198.51.100.1", 80, "timeout")
		f.waitVerdict(t, verdict{rule: "example/watch-test-net-2", deny: 1, mode: 1})
	})
	t.Run("unselected container", func(t *testing.T) {
		for _, c := range append(denied, allowed...) {
			f.expect(t, f.other, c.kind, c.host, c.port, kernel[c])
		}
	})
	t.Run("live move to default deny", func(t *testing.T) {
		if err := f.bindings.Bind(enforcement.Binding{Container: f.container, Slot: 1}); err != nil {
			t.Fatal(err)
		}
		if out, err := f.exec(f.id, "true").CombinedOutput(); err != nil {
			t.Fatalf("exec under default deny: %v: %s", err, out)
		}
		f.expect(t, f.id, "tcp4", "192.0.2.7", 80, "EPERM")
		f.expect(t, f.id, "tcp4", "127.0.0.1", 9, kernel[probeCase{"tcp4", "127.0.0.1", 9}])
		f.waitVerdict(t, verdict{rule: "default", deny: 1, mode: 2, isDef: 1})
	})
	t.Run("a task in a child cgroup of a Strict exact binding is denied", func(t *testing.T) {
		// Slot 1 is Strict (enforce default deny); the binding is exact.
		parent := filepath.Join("/sys/fs/cgroup", f.container.CgroupPath)
		child := filepath.Join(parent, "moved")
		if err := os.Mkdir(child, 0o755); err != nil {
			t.Fatal(err)
		}
		defer os.Remove(child)
		before, _ := f.bindings.SlotFaults(1)
		cmd := f.exec(f.id, "sh", "-c", "sleep 2; exec python3 -c \"$0\" tcp4 127.0.0.1 9", probe)
		var out strings.Builder
		cmd.Stdout, cmd.Stderr = &out, &out
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		moved := false
		for deadline := time.Now().Add(1500 * time.Millisecond); !moved && time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
			procs, _ := os.ReadFile(filepath.Join(parent, "cgroup.procs"))
			for _, pid := range strings.Fields(string(procs)) {
				cmdline, _ := os.ReadFile(filepath.Join("/proc", pid, "cmdline"))
				if strings.Contains(string(cmdline), "sleep 2; exec python3") && os.WriteFile(filepath.Join(child, "cgroup.procs"), []byte(pid), 0o644) == nil {
					moved = true
					break
				}
			}
		}
		if !moved {
			t.Fatal("could not move the shell into the child cgroup")
		}
		cmd.Wait()
		// Loopback is allowed in the bound cgroup; outside its exact scope
		// every inet connect is denied.
		if got := strings.TrimSpace(out.String()); got != "EPERM" {
			t.Errorf("loopback connect from a child cgroup = %q, want EPERM", got)
		}
		if after, err := f.bindings.SlotFaults(1); err != nil || after <= before {
			t.Errorf("the fault must be counted: %d -> %d %v", before, after, err)
		}
		f.waitFault(t)
	})
	t.Run("unbind", func(t *testing.T) {
		if err := f.bindings.Unbind(f.container); err != nil {
			t.Fatal(err)
		}
		f.expect(t, f.id, "tcp4", "192.0.2.1", 80, kernel[denied[0]])
	})
	t.Run("docker run under default deny", func(t *testing.T) {
		if os.Getenv("NETWORK_LOCAL_CGROUPS") == "1" {
			t.Skip("docker run needs the Docker fixture, not NETWORK_LOCAL_CGROUPS")
		}
		parent, image := os.Getenv("NETWORK_PARENT_CGROUP"), os.Getenv("NETWORK_RUN_IMAGE")
		if parent == "" || image == "" {
			skipOrFail(t, "NETWORK_PARENT_CGROUP and NETWORK_RUN_IMAGE not set")
		}
		holder := identity(t, "test", "parent-cgroup", parent)
		// A parent cgroup covers the new containers below it: a subtree
		// binding.
		if err := f.bindings.Bind(enforcement.Binding{Container: holder, Slot: 1, Subtree: true}); err != nil {
			t.Fatal(err)
		}
		defer f.bindings.Unbind(holder)
		run := func(host string, port int) string {
			out, err := exec.CommandContext(f.ctx, "docker", "run", "--rm", "--cgroup-parent="+os.Getenv("NETWORK_CGROUP_PARENT"),
				image, "python3", "-c", probe, "tcp4", host, fmt.Sprint(port)).CombinedOutput()
			if err != nil {
				t.Fatalf("docker run under default deny: %v: %s", err, out)
			}
			return strings.TrimSpace(string(out))
		}
		if got := run("192.0.2.7", 80); got != "EPERM" {
			t.Errorf("new container connect = %s, want EPERM", got)
		}
		if got := run("127.0.0.1", 9); got != "ECONNREFUSED" {
			t.Errorf("new container loopback connect = %s, want ECONNREFUSED", got)
		}
	})
}
