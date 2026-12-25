// Copyright 2026 The Kubescape Authors
// SPDX-License-Identifier: Apache-2.0

package httpgateway

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

const ownerRoleEnv = "HTTPGW_TEST_OWNER_ROLE"

func init() {
	if role := os.Getenv(ownerRoleEnv); role != "" {
		runGatewayPodRole(role)
		os.Exit(0)
	}
}

// runGatewayPodRole is a gateway pod for "listener,health,uid": it accepts on listener and answers the health paths
// on health ("-": none) with uid.
func runGatewayPodRole(role string) {
	parts := strings.Split(role, ",")
	l, err := net.Listen("tcp", parts[0])
	if err != nil {
		fmt.Println("listen:", err)
		return
	}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	if parts[1] == "-" {
		fmt.Println("ready")
		select {}
	}
	h, err := net.Listen("tcp", parts[1])
	if err != nil {
		fmt.Println("listen:", err)
		return
	}
	started := time.Now()
	ok := func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok")) }
	mux := http.NewServeMux()
	mux.HandleFunc(HealthPathEnvoy, ok)
	mux.HandleFunc(HealthPathProcessor, ok)
	mux.HandleFunc(HealthPathCerts, func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"canDecrypt": true, "decryptValidUntil": time.Now().Add(time.Hour),
			"rootFingerprint": "aa11", "podUID": parts[2], "startedAt": started})
	})
	fmt.Println("ready")
	_ = http.Serve(h, mux)
}

// startGatewayPod runs runGatewayPodRole in the cgroup at dir until the returned stop.
func startGatewayPod(t *testing.T, dir string, listener netip.AddrPort, health, uid string) (stop func()) {
	t.Helper()
	cg, err := os.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cg.Close() }()
	cmd := exec.Command(os.Args[0], "-test.run=^$")
	cmd.Env = append(os.Environ(), ownerRoleEnv+"="+strings.Join([]string{listener.String(), health, uid}, ","))
	cmd.SysProcAttr = &syscall.SysProcAttr{UseCgroupFD: true, CgroupFD: int(cg.Fd())}
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	stopped := false
	stop = func() {
		if !stopped {
			stopped = true
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	}
	t.Cleanup(stop)
	if line, _ := bufio.NewReader(out).ReadString('\n'); strings.TrimSpace(line) != "ready" {
		t.Fatalf("gateway pod: %q", line)
	}
	return stop
}

// testCgroups makes a cgroup tree for the test under the cgroup root, removed at the end.
func testCgroups(t *testing.T, rels ...string) map[string]string {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	var st unix.Statfs_t
	if unix.Statfs(testCgroupRoot, &st) != nil || st.Type != unix.CGROUP2_SUPER_MAGIC {
		t.Skip("needs cgroup v2 at " + testCgroupRoot)
	}
	root := filepath.Join(testCgroupRoot, fmt.Sprintf("httpgw-owner-%d-%d", os.Getpid(), time.Now().UnixNano()))
	t.Cleanup(func() { removeCgroups(root) })
	out := map[string]string{}
	for _, r := range rels {
		out[r] = filepath.Join(root, r)
		if err := os.MkdirAll(out[r], 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return out
}

// The standby pair is bound to the pod it claims: every socket listening on its two ports must come from that pod's
// cgroup or one below it. A process in another cgroup answering on the pair, claiming the pod's UID, is refused.
func TestPodOwnsPair(t *testing.T) {
	cg := testCgroups(t, "pod", "pod/ctr", "other", "other/ctr", "old", "old/ctr", "rogue")
	m := &Manager{redirect: &Redirect{cgroupRoot: testCgroupRoot}}
	m.proxyState.Store(&proxyState{ready: true, pods: map[string]string{"uid-pod": rel(cg["pod"]), "uid-gw": rel(cg["other"])}, terminating: []string{rel(cg["old"])}})
	lo, lo2 := netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("127.0.0.2")
	pair := PortPair{Listener: 18481, Health: 18482}
	health := netip.AddrPortFrom(lo, pair.Health).String()
	listener := netip.AddrPortFrom(lo, pair.Listener)

	if err := m.podOwnsPair(context.Background(), pair, "uid-pod"); err == nil || !strings.Contains(err.Error(), "no socket of the pod listens") {
		t.Fatalf("an empty pair: %v", err)
	}
	stop := startGatewayPod(t, cg["rogue"], listener, health, "uid-pod")
	if err := m.podOwnsPair(context.Background(), pair, "uid-pod"); err == nil || !strings.Contains(err.Error(), "outside the gateway pods") {
		t.Fatalf("a process in another cgroup claiming the pod: %v", err)
	}
	stop()
	startGatewayPod(t, cg["pod/ctr"], listener, health, "uid-pod")
	if err := m.podOwnsPair(context.Background(), pair, "uid-pod"); err != nil {
		t.Fatalf("the pod's own container: %v", err)
	}
	if err := m.podOwnsPair(context.Background(), pair, "uid-unknown"); err == nil {
		t.Fatal("a UID no refresh lists was accepted")
	}
	// Another listed gateway pod on the same port (the shared-port upgrade) is not a stranger.
	stopOther := startGatewayPod(t, cg["other/ctr"], netip.AddrPortFrom(lo2, pair.Listener), "-", "")
	if err := m.podOwnsPair(context.Background(), pair, "uid-pod"); err != nil {
		t.Fatalf("another gateway pod on the port: %v", err)
	}
	stopOther()
	// A terminating gateway pod, still limited, draining on the port.
	stopOld := startGatewayPod(t, cg["old/ctr"], netip.AddrPortFrom(lo2, pair.Listener), "-", "")
	if err := m.podOwnsPair(context.Background(), pair, "uid-pod"); err != nil {
		t.Fatalf("a terminating gateway pod on the port: %v", err)
	}
	stopOld()
	// A second listener on the port, on another address, from outside the pod.
	startGatewayPod(t, cg["rogue"], netip.AddrPortFrom(lo2, pair.Listener), "-", "")
	if err := m.podOwnsPair(context.Background(), pair, "uid-pod"); err == nil || !strings.Contains(err.Error(), "outside the gateway pods") {
		t.Fatalf("another listener on the pair's port: %v", err)
	}
}

// A refresh that did not attach every gateway pod's limit refuses the pair before any cgroup or socket check.
func TestPodOwnsPairNotReady(t *testing.T) {
	m := &Manager{redirect: &Redirect{cgroupRoot: filepath.Join(t.TempDir(), "missing")}}
	m.proxyState.Store(&proxyState{ready: false, pods: map[string]string{"uid-pod": "kubepods/pod"}})
	err := m.podOwnsPair(context.Background(), PortPair{Listener: 18481, Health: 18482}, "uid-pod")
	if err == nil || !strings.Contains(err.Error(), "did not attach every gateway pod's limit") {
		t.Fatalf("a refresh not ready: %v", err)
	}
}
