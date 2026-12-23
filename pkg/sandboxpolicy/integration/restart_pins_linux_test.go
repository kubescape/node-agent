// Copyright 2026 The Kubescape authors
// SPDX-License-Identifier: Apache-2.0

package integration

import (
	"bufio"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/cilium/ebpf/rlimit"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy/httpgateway"
	"golang.org/x/sys/unix"
)

// pinRoot fills a pin root with the sections' sets, the gateway's pins and another entry; the gateway
// remover is a stand-in that leaves its directory, as httpgateway.Remove does while a connector
// guard still protects a live socket (TestRemoveKeepsALiveConnectorGuard).
func pinRoot(t *testing.T) (root string, gatewayCalls *int) {
	t.Helper()
	root = filepath.Join(t.TempDir(), "kubescape-sandbox")
	for _, d := range []string{"privilege/set1", "network/set1", "file/set1", gatewayPinDir + "/link_connector_7_guard_connect4", "start-gate"} {
		if err := os.MkdirAll(filepath.Join(root, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	calls := 0
	savedGW, savedRoot, savedPins := removeGatewayPins, restartPinRoot, removeRestartPins
	removeGatewayPins = func(r string) error {
		calls++
		if r != root {
			t.Errorf("gateway pins removed under %s, want %s", r, root)
		}
		return nil
	}
	restartPinRoot = func() string { return root }
	removeRestartPins = RemoveRestartPins
	t.Cleanup(func() { removeGatewayPins, restartPinRoot, removeRestartPins = savedGW, savedRoot, savedPins })
	fixtureSectionPins(t)
	return root, &calls
}

// fixtureSectionPins stands in for removeSectionPins: only the fixture's section directories go,
// never the host's section state maps under /sys/fs/bpf.
func fixtureSectionPins(t *testing.T) {
	t.Helper()
	saved := removeSectionPins
	fixtureSectionCalls = 0
	removeSectionPins = func(root string, sections ...string) error {
		fixtureSectionCalls++
		for _, s := range sections {
			if err := os.RemoveAll(filepath.Join(root, s)); err != nil {
				return err
			}
		}
		return nil
	}
	t.Cleanup(func() { removeSectionPins = saved })
}

// fixtureSectionCalls counts the cleanups that went through removeSectionPins.
var fixtureSectionCalls int

// checkPinRoot: everything is gone but what the gateway remover kept.
func checkPinRoot(t *testing.T, root string, gatewayCalls int) {
	t.Helper()
	if gatewayCalls != 1 {
		t.Errorf("the gateway's pins went through its remover %d times, want 1", gatewayCalls)
	}
	if fixtureSectionCalls != 1 {
		t.Errorf("the sections' pins went through removeSectionPins %d times, want 1", fixtureSectionCalls)
	}
	entries, err := os.ReadDir(root)
	if err != nil || len(entries) != 1 || entries[0].Name() != gatewayPinDir {
		t.Errorf("left under the pin root: %v (%v), want only %s", entries, err, gatewayPinDir)
	}
	if _, err := os.Stat(filepath.Join(root, gatewayPinDir, "link_connector_7_guard_connect4")); err != nil {
		t.Errorf("a connector guard pin the gateway remover kept is gone: %v", err)
	}
}

// TestFeatureOffKeepsLiveConnectorGuards: node-agent's start with the feature off removes every
// pinned set, but the gateway's only through its remover, never with the whole pin root.
func TestFeatureOffKeepsLiveConnectorGuards(t *testing.T) {
	liftGate(t, false)
	root, calls := pinRoot(t)
	if err := RemoveRestartPinsFeatureOff(); err != nil {
		t.Fatal(err)
	}
	checkPinRoot(t, root, *calls)
}

// TestUninstallKeepsLiveConnectorGuards: the same for the uninstall path.
func TestUninstallKeepsLiveConnectorGuards(t *testing.T) {
	root, calls := pinRoot(t)
	s, _ := testService(t)
	s.uninstallDecided, s.uninstall = true, true
	s.sectionsLifted.Store(true)
	s.removePinsOnUninstall()
	checkPinRoot(t, root, *calls)
}

// TestPinRootGoesWhenEmpty: with nothing kept, the pin root itself goes.
func TestPinRootGoesWhenEmpty(t *testing.T) {
	root, _ := pinRoot(t)
	removeGatewayPins = func(r string) error { return os.RemoveAll(filepath.Join(r, gatewayPinDir)) }
	if err := removePinRoot(root); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(root); !os.IsNotExist(err) {
		t.Errorf("the pin root stays: %v", err)
	}
}

const pinHolderEnv = "INTEGRATION_TEST_SOCKET_HOLDER"

// A helper process: makes a TCP socket in its cgroup (the stand-in connector's), moves itself to
// another cgroup so that one can be removed, and holds the socket until stdin closes.
func init() {
	v := os.Getenv(pinHolderEnv)
	if v == "" {
		return
	}
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM, 0)
	if err != nil {
		fmt.Println("socket:", err)
		os.Exit(1)
	}
	if err := os.WriteFile(filepath.Join(v, "cgroup.procs"), []byte(strconv.Itoa(os.Getpid())), 0o644); err != nil {
		fmt.Println("move:", err)
		os.Exit(1)
	}
	fmt.Println("ready")
	_, _ = io.Copy(io.Discard, os.Stdin)
	_ = unix.Close(fd)
	os.Exit(0)
}

// TestCleanupKeepsALiveConnectorGuard: the real redirect, a connector cgroup with node-agent's guard,
// and a socket made there that outlives the cgroup. Both full cleanups (the feature off at start, and
// an uninstall, the start gate inactive) remove the redirect's other pins but keep the guard until
// the socket closes; then the next cleanup takes the rest.
func TestCleanupKeepsALiveConnectorGuard(t *testing.T) {
	var st unix.Statfs_t
	if os.Geteuid() != 0 || unix.Statfs("/sys/fs/bpf", &st) != nil || uint32(st.Type) != unix.BPF_FS_MAGIC ||
		unix.Statfs("/sys/fs/cgroup", &st) != nil || st.Type != unix.CGROUP2_SUPER_MAGIC {
		t.Skip("needs root, a bpffs at /sys/fs/bpf and cgroup v2 at /sys/fs/cgroup")
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Fatal(err)
	}
	for _, uninstall := range []bool{false, true} {
		name := fmt.Sprintf("feature off at start, uninstall %v", uninstall)
		t.Run(name, func(t *testing.T) {
			tag := fmt.Sprintf("pinroot-%d-%v", os.Getpid(), uninstall)
			root := filepath.Join("/sys/fs/bpf", tag)
			cg := filepath.Join("/sys/fs/cgroup", tag)
			for _, d := range []string{"connector", "other"} {
				if err := os.MkdirAll(filepath.Join(cg, d), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			t.Cleanup(func() {
				_ = unix.Rmdir(filepath.Join(cg, "connector"))
				_ = unix.Rmdir(filepath.Join(cg, "other"))
				_ = unix.Rmdir(cg)
				_ = os.RemoveAll(root)
			})
			r, err := httpgateway.Load(httpgateway.Options{PinDir: filepath.Join(root, gatewayPinDir), CgroupRoot: "/sys/fs/cgroup", AttachCgroup: "/" + tag,
				Gateway: netip.MustParseAddrPort("10.97.0.1:18700")})
			if err != nil {
				t.Fatal(err)
			}
			if err := r.ReplaceConnectorCgroups([]string{"/" + tag + "/connector"}); err != nil {
				t.Fatal(err)
			}
			r.Close() // node-agent stops; the pins stay
			if err := os.MkdirAll(filepath.Join(root, "privilege", "set1"), 0o700); err != nil {
				t.Fatal(err)
			}

			cgf, err := os.Open(filepath.Join(cg, "connector"))
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = cgf.Close() }()
			holder := exec.Command(os.Args[0], "-test.run=^$")
			holder.Env = append(os.Environ(), pinHolderEnv+"="+filepath.Join(cg, "other"))
			holder.SysProcAttr = &syscall.SysProcAttr{UseCgroupFD: true, CgroupFD: int(cgf.Fd())}
			in, _ := holder.StdinPipe()
			out, _ := holder.StdoutPipe()
			if err := holder.Start(); err != nil {
				t.Fatal(err)
			}
			if line, _ := bufio.NewReader(out).ReadString('\n'); strings.TrimSpace(line) != "ready" {
				t.Fatalf("holder: %q", line)
			}
			if err := unix.Rmdir(filepath.Join(cg, "connector")); err != nil {
				t.Fatal(err)
			}

			savedRoot, savedPins := restartPinRoot, removeRestartPins
			restartPinRoot = func() string { return root }
			removeRestartPins = RemoveRestartPins
			t.Cleanup(func() { restartPinRoot, removeRestartPins = savedRoot, savedPins })
			liftGate(t, false)
			fixtureSectionPins(t)
			cleanup := func() {
				if uninstall {
					s, _ := testService(t)
					s.uninstallDecided, s.uninstall = true, true
					s.sectionsLifted.Store(true)
					s.removePinsOnUninstall()
					return
				}
				_ = RemoveRestartPinsFeatureOff()
			}
			guardPins := func() int {
				got, _ := filepath.Glob(filepath.Join(root, gatewayPinDir, "link_connector_*"))
				return len(got)
			}
			before := guardPins()
			if before == 0 {
				t.Fatal("no guard pins to keep")
			}
			cleanup()
			if got := guardPins(); got != before {
				t.Fatalf("the cleanup took the guard of a cgroup whose socket lives: %d of %d pins left", got, before)
			}
			if _, err := os.Stat(filepath.Join(root, "privilege")); !os.IsNotExist(err) {
				t.Errorf("the sections' sets stay: %v", err)
			}
			_ = in.Close()
			_ = holder.Wait()
			deadline := time.Now().Add(10 * time.Second)
			for {
				cleanup()
				if _, err := os.Stat(root); os.IsNotExist(err) {
					break
				}
				if time.Now().After(deadline) {
					t.Fatalf("pins left after the last socket closed: %d", guardPins())
				}
				time.Sleep(100 * time.Millisecond)
			}
		})
	}
}
