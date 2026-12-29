//go:build linux && fence_retirement_helper && go1.27

// Copyright 2026 The Kubescape authors
// SPDX-License-Identifier: Apache-2.0

package integration

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	mapset "github.com/deckarep/golang-set/v2"
	"github.com/goradd/maps"
	containercollection "github.com/inspektor-gadget/inspektor-gadget/pkg/container-collection"
	runtimeconfig "github.com/inspektor-gadget/inspektor-gadget/pkg/container-utils/types"
	tracercollection "github.com/inspektor-gadget/inspektor-gadget/pkg/tracer-collection"
	igtypes "github.com/inspektor-gadget/inspektor-gadget/pkg/types"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/utils/host"
	"github.com/kubescape/node-agent/pkg/containerwatcher"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy/startgate"
	"github.com/kubescape/node-agent/pkg/utils"
	api "github.com/kubescape/storage/pkg/apis/sandbox/v1alpha1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	kubefake "k8s.io/client-go/kubernetes/fake"
)

// The NRI start gate on a real containerd (SUB-10192), in a disposable BPF
// LSM VM, as root: docs/features/sandbox-policy-kernel-e2e.md ("NRI start
// gate across a node-agent restart"). The agent is this test binary
// (TestStartGateKernelAgent): the real Service (IG container collection,
// shared exec engine, privilege section, exec restart fence, the gate's
// NRI plugin) over fake Kubernetes clients that it seeds from files, so the
// orchestrator can stop and start it as a separate process, as a node-agent
// restart does. The pods are CRI pods (pods.sh, serve kind, under a kubelet
// pod cgroup), with an API object written before each one is created.
//
// STARTGATE_E2E_CASE:
//   - required: containerd's default validator lists the gate in
//     required_plugins. With the agent stopped a selected pod's container
//     create is refused; once the agent is back the retried create starts
//     it, and its first exec of the denied path is refused (rc 126) with an
//     enforced deny verdict; the allowed path runs.
//   - gap: no required_plugins (containerd's default). With the agent
//     stopped the pod starts and the denied path runs (rc 0, no verdict):
//     the documented gap.
//   - latency: container create and start time of pods that no policy
//     selects, STARTGATE_E2E_RUNS each (default 30), with no agent, the
//     agent with the gate off, and the agent with the gate on and
//     required_plugins.
//
// Environment: NODE_AGENT_STARTGATE_KERNEL_TEST=1, STARTGATE_E2E_CASE,
// STARTGATE_E2E_DIR (a directory outside /tmp holding tracers.tar; the
// agents' logs, states and verdicts go there), IG_EXEC_E2E_PODS (pods.sh).
// The binary is built with the product manifest -ldflags, and
// /usr/bin/fence-provision is IG's provisioner of the same IG version.
const (
	startGateE2EPolicy  = "gate-e2e"
	startGateE2ENode    = "kt"
	startGateE2EDenied  = "/tmp/x/true"
	startGateE2EGate    = startgate.PluginIndex + "-" + startgate.PluginName
	containerdConfig    = "/etc/containerd/config.toml"
	startGateE2EPrivImg = "ghcr.io/inspektor-gadget/gadget/enforce_privilege:latest"
)

func TestStartGateRestartE2EKernel(t *testing.T) {
	if os.Getenv("NODE_AGENT_STARTGATE_KERNEL_TEST") != "1" {
		t.Skip("set NODE_AGENT_STARTGATE_KERNEL_TEST=1 on a disposable BPF LSM VM with containerd 2.2+ and NRI")
	}
	dir, pods, c := os.Getenv("STARTGATE_E2E_DIR"), os.Getenv("IG_EXEC_E2E_PODS"), os.Getenv("STARTGATE_E2E_CASE")
	if os.Geteuid() != 0 || dir == "" || pods == "" || !slices.Contains([]string{"required", "gap", "latency"}, c) {
		t.Fatal("needs root, STARTGATE_E2E_DIR, IG_EXEC_E2E_PODS and STARTGATE_E2E_CASE (required | gap | latency)")
	}
	if _, err := os.Stat(filepath.Join(dir, "tracers.tar")); err != nil {
		t.Fatal(err)
	}
	e := &gateE2E{t: t, dir: dir, pods: pods}
	// Cleanups run last first: the agent stops, then containerd's
	// configuration is restored.
	t.Cleanup(func() {
		if e.restoreContainerd != nil {
			e.restoreContainerd()
		}
	})
	t.Cleanup(e.stopAgent)
	var cancel context.CancelFunc
	e.ctx, cancel = context.WithCancel(context.Background())
	t.Cleanup(cancel) // first: a pods.sh still retrying a create stops
	e.removeLeftoverPods()
	switch c {
	case "required":
		e.restartCase(true)
	case "gap":
		e.restartCase(false)
	case "latency":
		e.latencyCase()
	}
}

type gateE2E struct {
	t          *testing.T
	ctx        context.Context
	dir, pods  string
	agent      *exec.Cmd
	agentDone  chan error
	agentRun   int
	containerd func(bool)
	// restoreContainerd writes the original configuration back and
	// restarts containerd once any change was attempted (cleanup).
	restoreContainerd func()
}

// restartCase: agent up (baseline pod), agent stopped, a selected pod
// created, agent started again.
func (e *gateE2E) restartCase(required bool) {
	t := e.t
	e.setContainerd(required)
	e.startAgent(true)
	e.waitConnected(90 * time.Second)

	// Baseline: a pod created while the gate is connected.
	cid, pid := e.createPod("sg1", "rc")
	e.expectProbe("baseline (gate connected)", pid, cid, "126", true)

	e.stopAgent()
	e.logf("agent stopped; creating slot-sg2 during the outage")
	start := time.Now()
	// The worker only runs pods.sh and returns its result: the API object,
	// the container PID and every failure stay on this goroutine. A
	// cleanup cancels and joins it on any early exit; the pod's removal,
	// registered before, runs after the join.
	uid := newUUID(t)
	e.writePodObject("sg2", "rc", uid, "")
	t.Cleanup(func() { e.removePod("sg2", "rc") })
	ctx, cancel := context.WithCancel(e.ctx)
	done := make(chan podCreate, 1)
	var wg sync.WaitGroup
	wg.Go(func() { done <- runPodsCreate(ctx, e.pods, "sg2", "rc", uid, 180) })
	t.Cleanup(func() { cancel(); wg.Wait() })
	var got podCreate
	select {
	case got = <-done:
	case <-time.After(15 * time.Second):
	}
	if required {
		if got.cid != "" || got.err != nil {
			t.Fatalf("pod created during the outage with required_plugins: %+v", got)
		}
		e.logf("after %s with the agent down: %s", time.Since(start).Round(time.Millisecond), e.crictlState("slot-sg2"))
		e.startAgent(true)
		agentStart := time.Now()
		e.waitConnected(90 * time.Second)
		connected := time.Since(agentStart)
		select {
		case got = <-done:
		case <-time.After(150 * time.Second):
			t.Fatal("slot-sg2 did not start after the agent came back")
		}
		if got.err != nil {
			t.Fatalf("slot-sg2: %v\n%s", got.err, got.stderr)
		}
		pid2 := e.createdPod(got)
		refused := refusals(got.stderr)
		e.logf("slot-sg2 refused %d times while the gate was away, e.g. %q; agent connected %s after its start, container ready %s after it",
			len(refused), first(refused), connected.Round(time.Millisecond), time.Since(agentStart).Round(time.Millisecond))
		if len(refused) == 0 || !strings.Contains(first(refused), "required plugin") {
			t.Fatalf("no required-plugin refusal during the outage: %q", got.stderr)
		}
		e.expectProbe("first exec after the restart", pid2, got.cid, "126", true)
		return
	}
	if got.err != nil || got.cid == "" {
		t.Fatalf("without required_plugins the pod did not start during the outage: %+v", got)
	}
	pid2 := e.createdPod(got)
	e.logf("slot-sg2 started with the agent down in %s (%d refusals)", time.Since(start).Round(time.Millisecond), len(refusals(got.stderr)))
	e.expectProbe("during the outage (no required_plugins)", pid2, got.cid, "0", false)
	e.startAgent(true)
	e.waitConnected(90 * time.Second)
	// Recorded, not asserted: what the restarted agent makes of a container
	// it did not see start.
	time.Sleep(15 * time.Second)
	out := fenceSwitchCommand(context.Background(), t, pid2, "go")
	e.logf("slot-sg2 after the restart: %q, verdicts %d", out, len(e.verdicts(got.cid)))
}

// latencyCase measures create and start of unselected pods.
func (e *gateE2E) latencyCase() {
	runs := 30
	if v := os.Getenv("STARTGATE_E2E_RUNS"); v != "" {
		var err error
		if runs, err = strconv.Atoi(v); err != nil || runs < 1 {
			e.t.Fatalf("STARTGATE_E2E_RUNS %q", v)
		}
	}
	results := map[string][]podTiming{}
	for _, mode := range []string{"none", "off", "on"} {
		e.setContainerd(mode == "on")
		switch mode {
		case "off":
			e.startAgent(false)
			e.waitAgentStarted(90 * time.Second)
		case "on":
			e.startAgent(true)
			e.waitConnected(90 * time.Second)
		}
		// One warm-up pod (image, pause sandbox), not counted.
		for i := range runs + 1 {
			name := fmt.Sprintf("lat-%s-%d", mode, i)
			timing := e.timedPod(name)
			if i > 0 {
				results[mode] = append(results[mode], timing)
			}
		}
		e.stopAgent()
	}
	summary := map[string]any{}
	for _, mode := range []string{"none", "off", "on"} {
		var runp, createStart []int
		for _, r := range results[mode] {
			runp = append(runp, r.Runp)
			createStart = append(createStart, r.Create+r.Start)
		}
		s := map[string]any{"runs": len(runp), "runp_median_ms": pct(runp, 50), "runp_p95_ms": pct(runp, 95), "create_start_median_ms": pct(createStart, 50), "create_start_p95_ms": pct(createStart, 95), "samples": results[mode]}
		summary[mode] = s
		e.logf("LATENCY %s: runs %d, create+start median %d ms p95 %d ms, runp median %d ms p95 %d ms", mode, len(runp), s["create_start_median_ms"], s["create_start_p95_ms"], s["runp_median_ms"], s["runp_p95_ms"])
	}
	data, _ := json.MarshalIndent(summary, "", " ")
	if err := os.WriteFile(filepath.Join(e.dir, "latency.json"), data, 0o644); err != nil {
		e.t.Fatal(err)
	}
}

type podTiming struct{ Runp, Create, Start int }

var timingLine = regexp.MustCompile(`timing runp_ms=(\d+) create_ms=(\d+) start_ms=(\d+)`)

// timedPod creates one unselected pod (namespace lat), returns its pods.sh
// timing and removes it.
func (e *gateE2E) timedPod(name string) podTiming {
	t := e.t
	uid := newUUID(t)
	e.writePodObject(name, "lat", uid, "")
	cmd := exec.Command(e.pods, "create", name, "serve")
	cmd.Env = append(os.Environ(), "TIMING=1", "POD_NS=lat", "POD_UID="+uid)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("pod %s: %v\n%s", name, err, stderr.String())
	}
	// Removed on every return from here, a failed status write included
	// (pods.sh removes a pod only while its create fails).
	defer e.removePod(name, "lat")
	e.writePodObject(name, "lat", uid, strings.TrimSpace(string(out)))
	m := timingLine.FindStringSubmatch(stderr.String())
	if m == nil {
		t.Fatalf("pod %s: no timing in %q", name, stderr.String())
	}
	a, _ := strconv.Atoi(m[1])
	b, _ := strconv.Atoi(m[2])
	c, _ := strconv.Atoi(m[3])
	return podTiming{a, b, c}
}

func pct(v []int, p int) int {
	if len(v) == 0 {
		return 0
	}
	s := slices.Clone(v)
	slices.Sort(s)
	i := (len(s)*p + 99) / 100
	return s[max(i-1, 0)]
}

func refusals(stderr string) []string {
	var out []string
	for line := range strings.Lines(stderr) {
		if strings.HasPrefix(line, "create refused at ") {
			out = append(out, strings.TrimSpace(line))
		}
	}
	return out
}

func first(s []string) string {
	if len(s) == 0 {
		return ""
	}
	return s[0]
}

func (e *gateE2E) logf(format string, args ...any) {
	e.t.Helper()
	e.t.Logf("%s "+format, append([]any{time.Now().UTC().Format("15:04:05.000")}, args...)...)
}

// setContainerd sets containerd's NRI default validator: enabled with the
// gate in required_plugins, or containerd's defaults (disabled, none
// required). It restarts containerd when the configuration changes; the
// cleanup restores the original file.
func (e *gateE2E) setContainerd(required bool) {
	t := e.t
	if e.containerd == nil {
		orig, err := os.ReadFile(containerdConfig)
		if err != nil {
			t.Fatal(err)
		}
		info, err := os.Stat(containerdConfig)
		if err != nil {
			t.Fatal(err)
		}
		// applied is the file's content while known; a failed write leaves
		// it unknown (dirty), so the next call writes again.
		applied, dirty, attempted := orig, false, false
		apply := func(want []byte, label string) {
			attempted = true
			if err := writeFileAtomic(containerdConfig, want, info); err != nil {
				dirty = true
				t.Errorf("write %s: %v", containerdConfig, err)
				return
			}
			applied, dirty = want, false
			if out, err := exec.Command("systemctl", "restart", "containerd").CombinedOutput(); err != nil {
				t.Errorf("restart containerd: %v %s", err, out)
			}
			for range 100 {
				if exec.Command("crictl", "info").Run() == nil {
					break
				}
				time.Sleep(100 * time.Millisecond)
			}
			e.logf("containerd restarted, %s", label)
		}
		e.containerd = func(required bool) {
			want := orig
			if required {
				want = requiredPluginsConfig(t, orig)
			}
			if !dirty && bytes.Equal(want, applied) {
				return
			}
			apply(want, fmt.Sprintf("required_plugins %v", required))
		}
		e.restoreContainerd = func() {
			if attempted {
				apply(orig, "original configuration restored")
			}
		}
	}
	e.containerd(required)
}

// writeFileAtomic replaces path with data through a temporary file in the
// same directory (fsync, rename, directory fsync), with the mode and owner
// of info: a failed write leaves the old file in place.
func writeFileAtomic(path string, data []byte, info os.FileInfo) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp) // a no-op once renamed
	err = func() error {
		defer f.Close()
		if _, err := f.Write(data); err != nil {
			return err
		}
		if err := f.Chmod(info.Mode().Perm()); err != nil {
			return err
		}
		if st, ok := info.Sys().(*syscall.Stat_t); ok {
			if err := f.Chown(int(st.Uid), int(st.Gid)); err != nil {
				return err
			}
		}
		return f.Sync()
	}()
	if err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// requiredPluginsConfig enables the default validator and lists the gate in
// required_plugins (containerd 2.2+).
func requiredPluginsConfig(t *testing.T, orig []byte) []byte {
	t.Helper()
	block := regexp.MustCompile(`(?s)(\[plugins\.'io\.containerd\.nri\.v1\.nri'\.default_validator\]\n\s*)enable = false(.*?required_plugins = )\[\]`)
	if !block.Match(orig) {
		t.Fatalf("%s: no default_validator block with enable = false and required_plugins = []", containerdConfig)
	}
	return block.ReplaceAll(orig, []byte("${1}enable = true${2}['"+startGateE2EGate+"']"))
}

// startAgent starts TestStartGateKernelAgent as a separate process, in its
// own mount namespace with the host root bound at /host (HOST_ROOT) with
// HostToContainer propagation (rslave), as node-agent's container sees it.
func (e *gateE2E) startAgent(gate bool) {
	t := e.t
	e.agentRun++
	logPath := filepath.Join(e.dir, fmt.Sprintf("agent-%d.log", e.agentRun))
	log, err := os.Create(logPath)
	if err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(filepath.Join(e.dir, "state.json"))
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("unshare", "-m", "--propagation", "slave", "sh", "-c", `mkdir -p /host && mount --rbind / /host && mount --make-rslave /host && exec "$@"`, "sh",
		self, "-test.run", "^TestStartGateKernelAgent$", "-test.v", "-test.count=1", "-test.timeout=60m")
	cmd.Env = append(os.Environ(), "HOST_ROOT=/host", sandboxpolicy.ExecRestartFenceEnv+"="+sandboxpolicy.ExecRestartFenceEnabled,
		"STARTGATE_E2E_AGENT_DIR="+e.dir, "STARTGATE_E2E_AGENT_RUN="+strconv.Itoa(e.agentRun), fmt.Sprintf("STARTGATE_E2E_GATE=%v", gate))
	cmd.Stdout, cmd.Stderr = log, log
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	e.agent, e.agentDone = cmd, make(chan error, 1)
	go func() { e.agentDone <- cmd.Wait(); _ = log.Close() }()
	e.logf("agent %d started (gate %v), log %s", e.agentRun, gate, logPath)
}

// stopAgent stops the agent as the kubelet does: SIGTERM, then SIGKILL
// after 60 s.
// An agent that exited before the signal, exits with an error (a failed
// Close fails its test) or needs the kill fails the test (Errorf: the
// cleanups, containerd's configuration included, still run).
func (e *gateE2E) stopAgent() {
	if e.agent == nil {
		return
	}
	defer func() { e.agent = nil }()
	log := filepath.Join(e.dir, fmt.Sprintf("agent-%d.log", e.agentRun))
	select {
	case err := <-e.agentDone:
		e.t.Errorf("agent %d exited before it was stopped: %v (log %s)", e.agentRun, err, log)
		return
	default:
	}
	_ = e.agent.Process.Signal(syscall.SIGTERM)
	select {
	case err := <-e.agentDone:
		if err != nil {
			e.t.Errorf("agent %d: shutdown failed: %v (log %s)", e.agentRun, err, log)
			return
		}
		e.logf("agent %d exited", e.agentRun)
	case <-time.After(60 * time.Second):
		_ = e.agent.Process.Kill()
		e.t.Errorf("agent %d did not exit within 60 s of SIGTERM, killed: %v (log %s)", e.agentRun, <-e.agentDone, log)
	}
}

type agentState struct {
	Started bool
	Conn    startgate.ConnStatus
	Policy  map[string]any
}

func (e *gateE2E) state() (agentState, bool) {
	var s agentState
	data, err := os.ReadFile(filepath.Join(e.dir, "state.json"))
	if err != nil || json.Unmarshal(data, &s) != nil {
		return s, false
	}
	return s, true
}

func (e *gateE2E) waitAgent(timeout time.Duration, ok func(agentState) bool, what string) {
	t := e.t
	deadline := time.Now().Add(timeout)
	for {
		s, read := e.state()
		if read && ok(s) {
			e.logf("agent %d %s (%s %s)", e.agentRun, what, s.Conn.State, s.Conn.Runtime+" "+s.Conn.Version)
			return
		}
		select {
		case err := <-e.agentDone:
			e.agentDone <- err
			t.Fatalf("agent %d exited before it was %s: %v (log %s)", e.agentRun, what, err, filepath.Join(e.dir, fmt.Sprintf("agent-%d.log", e.agentRun)))
		default:
		}
		if time.Now().After(deadline) {
			t.Fatalf("agent %d not %s after %s: %+v", e.agentRun, what, timeout, s)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func (e *gateE2E) waitConnected(timeout time.Duration) {
	e.waitAgent(timeout, func(s agentState) bool { return s.Started && s.Conn.State == startgate.ConnConnected }, "connected")
}

func (e *gateE2E) waitAgentStarted(timeout time.Duration) {
	e.waitAgent(timeout, func(s agentState) bool { return s.Started }, "started")
}

// writePodObject writes the API object of pod slot-<name> for the agent
// (seeded at its start, added while it runs) and waits for the running
// agent to have created it.
func (e *gateE2E) writePodObject(name, ns, uid, cid string) {
	t := e.t
	pod := corev1.Pod{TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "Pod"},
		ObjectMeta: metav1.ObjectMeta{Name: "slot-" + name, Namespace: ns, UID: types.UID(uid)},
		Spec:       corev1.PodSpec{NodeName: startGateE2ENode, Containers: []corev1.Container{{Name: "c", Image: "docker.io/library/busybox:1.36"}}},
		Status:     corev1.PodStatus{Phase: corev1.PodPending, QOSClass: corev1.PodQOSBestEffort}}
	if cid != "" {
		// What the kubelet reports once the container runs.
		now := metav1.Now()
		pod.Status.Phase = corev1.PodRunning
		pod.Status.ContainerStatuses = []corev1.ContainerStatus{{Name: "c", ContainerID: "containerd://" + cid, Ready: true, Started: new(true),
			Image: "docker.io/library/busybox:1.36", State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{StartedAt: now}}}}
	}
	data, err := json.Marshal(pod)
	if err != nil {
		t.Fatal(err)
	}
	podDir := filepath.Join(e.dir, "pods")
	if err := os.MkdirAll(podDir, 0o755); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(podDir, ns+"_slot-"+name)
	_ = os.Remove(file + ".ack")
	if err := os.WriteFile(file+".json.tmp", data, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(file+".json.tmp", file+".json"); err != nil {
		t.Fatal(err)
	}
	if e.agent == nil {
		return
	}
	for range 100 {
		if _, err := os.Stat(file + ".ack"); err == nil {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("agent did not write pod %s/slot-%s", ns, name)
}

func newUUID(t *testing.T) string {
	data, err := os.ReadFile("/proc/sys/kernel/random/uuid")
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(data))
}

// podCreate is the result of one pods.sh create.
type podCreate struct {
	name, ns, uid string
	cid, stderr   string
	err           error
}

// runPodsCreate creates the serve pod slot-<name> under a kubelet pod cgroup
// (pods.sh, POD_UID), retrying a refused container create for up to retry
// seconds. It touches no test state, so it may run on a worker goroutine.
func runPodsCreate(ctx context.Context, pods, name, ns, uid string, retry int) podCreate {
	cmd := exec.CommandContext(ctx, pods, "create", name, "serve")
	cmd.Env = append(os.Environ(), "POD_UID="+uid, "POD_NS="+ns, fmt.Sprintf("CREATE_RETRY=%d", retry))
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	return podCreate{name: name, ns: ns, uid: uid, cid: strings.TrimSpace(string(out)), stderr: stderr.String(), err: err}
}

// createdPod finishes a successful create on the test goroutine: it reads
// the container's init PID and writes the pod's kubelet status.
func (e *gateE2E) createdPod(c podCreate) uint32 {
	t := e.t
	t.Helper()
	pidOut, err := exec.Command("crictl", "inspect", "-o", "go-template", "--template", "{{.info.pid}}", c.cid).Output()
	if err != nil {
		t.Fatalf("crictl inspect %s: %v", c.cid, err)
	}
	pid, err := strconv.ParseUint(strings.TrimSpace(string(pidOut)), 10, 32)
	if err != nil || pid == 0 {
		t.Fatalf("container %s pid %q: %v", c.cid, pidOut, err)
	}
	e.writePodObject(c.name, c.ns, c.uid, c.cid)
	return uint32(pid)
}

// createPod creates slot-<name> while the gate is connected; it must start.
func (e *gateE2E) createPod(name, ns string) (string, uint32) {
	uid := newUUID(e.t)
	e.writePodObject(name, ns, uid, "")
	e.t.Cleanup(func() { e.removePod(name, ns) })
	c := runPodsCreate(e.ctx, e.pods, name, ns, uid, 0)
	if c.err != nil {
		e.t.Fatalf("pod slot-%s: %v\n%s", name, c.err, c.stderr)
	}
	pid := e.createdPod(c)
	e.logf("pod slot-%s container %s pid %d", name, c.cid[:12], pid)
	return c.cid, pid
}

// removeLeftoverPods removes the pods of an earlier run (namespaces rc and
// lat), so that no stale sandbox fails the gate's Synchronize.
func (e *gateE2E) removeLeftoverPods() {
	for _, ns := range []string{"rc", "lat"} {
		// --namespace is a regular expression: anchored, and each pod's
		// exact namespace checked again before it is removed.
		out, err := exec.Command("crictl", "pods", "--namespace", "^"+ns+"$", "-q").Output()
		if err != nil {
			e.t.Fatalf("crictl pods: %v", err)
		}
		for id := range strings.FieldsSeq(string(out)) {
			got, err := exec.Command("crictl", "inspectp", "-o", "go-template", "--template", "{{.status.metadata.namespace}}", id).Output()
			if err != nil {
				e.t.Fatalf("crictl inspectp %s: %v", id, err)
			}
			if strings.TrimSpace(string(got)) != ns {
				e.logf("kept pod %s: namespace %q, not %q", id, strings.TrimSpace(string(got)), ns)
				continue
			}
			if out, err := exec.Command("sh", "-c", "crictl stopp "+id+" && crictl rmp "+id).CombinedOutput(); err != nil {
				e.t.Fatalf("remove leftover pod %s: %v %s", id, err, out)
			}
			e.logf("removed leftover pod %s (%s)", id, ns)
		}
	}
}

func (e *gateE2E) removePod(name, ns string) {
	cmd := exec.Command(e.pods, "remove", name)
	cmd.Env = append(os.Environ(), "POD_NS="+ns)
	if out, err := cmd.CombinedOutput(); err != nil {
		e.t.Errorf("remove slot-%s: %v %s", name, err, out)
	}
	_ = os.Remove(filepath.Join(e.dir, "pods", ns+"_slot-"+name+".json"))
}

// crictlState is what the CRI shows of a pod: its sandbox and containers.
func (e *gateE2E) crictlState(pod string) string {
	sandboxes, _ := exec.Command("crictl", "pods", "--name", "^"+pod+"$").CombinedOutput()
	containers, _ := exec.Command("crictl", "ps", "-a").CombinedOutput()
	return fmt.Sprintf("crictl pods:\n%s\ncrictl ps -a:\n%s", sandboxes, containers)
}

// expectProbe runs the serve pod's "go": the denied path's exit code must
// be deny, the allowed path must run, and an enforced deny verdict for the
// container must (verdict) or must not arrive.
func (e *gateE2E) expectProbe(label string, pid uint32, cid, deny string, verdict bool) {
	t := e.t
	before := len(e.verdicts(cid))
	out := fenceSwitchCommand(context.Background(), t, pid, "go")
	if !strings.Contains(out, "deny rc="+deny+"\n") || !strings.Contains(out, "allow rc=0\n") {
		t.Fatalf("%s: %q, want the denied path rc %s and the allowed one run", label, out, deny)
	}
	var got []sandboxpolicy.Verdict
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(100 * time.Millisecond) {
		if got = e.verdicts(cid)[before:]; len(got) != 0 {
			break
		}
	}
	if !verdict {
		if len(got) != 0 {
			t.Fatalf("%s: unexpected verdicts %+v", label, got)
		}
		e.logf("%s: %q, no verdict", label, out)
		return
	}
	if len(got) == 0 {
		t.Fatalf("%s: no verdict for the denied path", label)
	}
	v := got[0]
	if v.TargetPath != startGateE2EDenied || v.Verdict != api.ActionDeny || v.WouldDeny || v.Policy.Name != startGateE2EPolicy {
		t.Fatalf("%s: verdict %+v, want an enforced deny of %s by %s", label, v, startGateE2EDenied, startGateE2EPolicy)
	}
	e.logf("%s: %q, verdict %s %s mode %q rule %s reason %s", label, out, v.Verdict, v.TargetPath, v.Mode, v.Rule, v.Reason)
}

// verdicts are the agents' verdicts for container cid on the denied path,
// in order (every run's file).
func (e *gateE2E) verdicts(cid string) []sandboxpolicy.Verdict {
	var out []sandboxpolicy.Verdict
	files, _ := filepath.Glob(filepath.Join(e.dir, "verdicts-*.jsonl"))
	slices.SortFunc(files, func(a, b string) int { return agentRunOf(a) - agentRunOf(b) })
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		for line := range strings.Lines(string(data)) {
			var v sandboxpolicy.Verdict
			if json.Unmarshal([]byte(line), &v) == nil && v.ContainerID == cid && v.TargetPath == startGateE2EDenied {
				out = append(out, v)
			}
		}
	}
	return out
}

func agentRunOf(path string) int {
	n, _ := strconv.Atoi(strings.TrimSuffix(strings.TrimPrefix(filepath.Base(path), "verdicts-"), ".jsonl"))
	return n
}

// TestStartGateKernelAgent is the agent process of TestStartGateRestartE2EKernel
// (STARTGATE_E2E_AGENT_DIR set): it runs the Service until SIGTERM, then
// closes it.
func TestStartGateKernelAgent(t *testing.T) {
	dir := os.Getenv("STARTGATE_E2E_AGENT_DIR")
	if dir == "" || os.Getenv("NODE_AGENT_STARTGATE_KERNEL_TEST") != "1" {
		t.Skip("the agent process of TestStartGateRestartE2EKernel")
	}
	gate := os.Getenv("STARTGATE_E2E_GATE") == "true"
	run := os.Getenv("STARTGATE_E2E_AGENT_RUN")
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()

	kube := kubefake.NewClientset(
		&corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: startGateE2ENode, UID: "node-uid-kt"}},
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "rc", UID: "ns-rc"}},
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "lat", UID: "ns-lat"}},
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "kubescape", UID: "ns-kubescape"}})
	// The pod objects follow the orchestrator's files: created, updated
	// (the kubelet's status), deleted with the file.
	seen := map[string]string{}
	seed := func() {
		files, _ := filepath.Glob(filepath.Join(dir, "pods", "*.json"))
		for f, content := range seen {
			if !slices.Contains(files, f) {
				var pod corev1.Pod
				_ = json.Unmarshal([]byte(content), &pod)
				_ = kube.CoreV1().Pods(pod.Namespace).Delete(ctx, pod.Name, metav1.DeleteOptions{})
				delete(seen, f)
			}
		}
		for _, f := range files {
			data, err := os.ReadFile(f)
			var pod corev1.Pod
			if err != nil || string(data) == seen[f] || json.Unmarshal(data, &pod) != nil {
				continue
			}
			pods := kube.CoreV1().Pods(pod.Namespace)
			if _, known := seen[f]; known {
				_, err = pods.UpdateStatus(ctx, &pod, metav1.UpdateOptions{})
			} else {
				pod.CreationTimestamp = metav1.Now()
				_, err = pods.Create(ctx, &pod, metav1.CreateOptions{})
			}
			if err != nil {
				t.Logf("pod %s/%s: %v", pod.Namespace, pod.Name, err)
				continue
			}
			seen[f] = string(data)
			_ = os.WriteFile(strings.TrimSuffix(f, ".json")+".ack", nil, 0o644)
		}
	}
	seed()

	policy := &api.SandboxPolicy{TypeMeta: metav1.TypeMeta{APIVersion: api.SchemeGroupVersion.String(), Kind: "SandboxPolicy"},
		ObjectMeta: metav1.ObjectMeta{Name: startGateE2EPolicy, Namespace: "rc", UID: "uid-gate-e2e", Generation: 1},
		Spec: api.SandboxPolicySpec{PolicySpec: api.PolicySpec{Containers: []string{"*"}, Mode: api.ModeEnforce,
			Exec: &api.ExecSection{Default: api.ActionAllow, Rules: []api.ExecRule{{Rule: api.Rule{Name: "deny-x", Action: api.ActionDeny},
				Target: api.ExecTarget{PathTarget: api.PathTarget{Path: []string{startGateE2EDenied}}}}}},
			Privilege: &api.PrivilegeSection{Default: api.ActionAllow}}}}
	raw, err := runtime.DefaultUnstructuredConverter.ToUnstructured(policy)
	if err != nil {
		t.Fatal(err)
	}
	dyn := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), map[schema.GroupVersionResource]string{sandboxpolicy.PolicyGVR: "SandboxPolicyList", sandboxpolicy.ClusterPolicyGVR: "ClusterSandboxPolicyList", sandboxpolicy.ClassesGVR: "SandboxPolicyClassesList"})
	policies := dyn.Resource(sandboxpolicy.PolicyGVR).Namespace("rc")
	if _, err := policies.Create(ctx, &unstructured.Unstructured{Object: raw}, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}

	if err := host.Init(host.Config{AutoMountFilesystems: true}); err != nil {
		t.Fatal(err)
	}
	containers := &containercollection.ContainerCollection{}
	tracers, err := tracercollection.NewTracerCollection(containers)
	if err != nil {
		t.Fatal(err)
	}
	if err := containers.Initialize(
		containercollection.WithPubSub(),
		containercollection.WithOCIConfigEnrichment(),
		containercollection.WithCgroupEnrichment(),
		containercollection.WithLinuxNamespaceEnrichment(),
		containercollection.WithContainerRuntimeEnrichment(&runtimeconfig.RuntimeConfig{Name: igtypes.RuntimeNameContainerd, SocketPath: "/run/containerd/containerd.sock", RuntimeProtocol: runtimeconfig.RuntimeProtocolCRI}),
		containercollection.WithProcEnrichment(),
		containercollection.WithContainerFanotifyEbpf(),
		containercollection.WithTracerCollection(tracers),
	); err != nil {
		t.Fatal(err)
	}
	defer containers.Close()

	vf, err := os.OpenFile(filepath.Join(dir, "verdicts-"+run+".jsonl"), os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	defer vf.Close()
	receivers := &maps.SafeMap[utils.EventType, mapset.Set[containerwatcher.GenericEventReceiver]]{}
	receivers.Set(utils.ExecAuthorizationEventType, mapset.NewSet[containerwatcher.GenericEventReceiver](&jsonVerdicts{w: bufio.NewWriter(vf)}))

	s, err := NewService(ctx, ServiceOptions{Kubernetes: kube, Dynamic: dyn, Containers: containers, Tracers: tracers,
		NodeName: startGateE2ENode, AgentNamespace: "kubescape", ImageArchive: filepath.Join(dir, "tracers.tar"),
		PrivilegeImageName: startGateE2EPrivImg, ContainerdSocket: "/run/containerd/containerd.sock", Receivers: receivers,
		OnError:   func(err error) { t.Logf("DIAG %v", err) },
		OnWarning: func(err error) { t.Logf("WARN %v", err) },
		StartGate: gate})
	if err != nil {
		t.Fatal(err)
	}
	if gate {
		if err := s.EnableNRIStartGate(ctx); err != nil {
			t.Errorf("EnableNRIStartGate: %v", err)
		}
	}
	if err := s.Start(ctx); err != nil {
		t.Fatal(err)
	}
	t.Logf("agent %s started (gate %v)", run, gate)
	s.AddHandler(ctx, &unstructured.Unstructured{Object: raw})

	writeState := func() {
		st := agentState{Started: true}
		st.Conn, _ = s.startGateConn()
		if obj, err := policies.Get(ctx, startGateE2EPolicy, metav1.GetOptions{}); err == nil {
			st.Policy, _ = obj.Object["status"].(map[string]any)
		}
		data, _ := json.Marshal(st)
		_ = os.WriteFile(filepath.Join(dir, "state.json.tmp"), data, 0o644)
		_ = os.Rename(filepath.Join(dir, "state.json.tmp"), filepath.Join(dir, "state.json"))
	}
	var last string
	for tick := time.NewTicker(20 * time.Millisecond); ctx.Err() == nil; {
		select {
		case <-ctx.Done():
		case <-tick.C:
			seed()
			writeState()
			if st, _ := s.startGateConn(); string(st.State)+st.LastError != last {
				last = string(st.State) + st.LastError
				t.Logf("gate %s %s %s last error %q", st.State, st.Runtime, st.Version, st.LastError)
			}
		}
	}
	t.Log("SIGTERM: closing the service")
	closeCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := s.Close(closeCtx); err != nil {
		t.Errorf("Close: %v", err)
	}
}

// jsonVerdicts writes each exec verdict as a JSON line.
type jsonVerdicts struct {
	mu sync.Mutex
	w  *bufio.Writer
}

func (j *jsonVerdicts) ReportVerdict(_ context.Context, v sandboxpolicy.Verdict) error {
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	_, err = j.w.Write(append(data, '\n'))
	return errors.Join(err, j.w.Flush())
}
