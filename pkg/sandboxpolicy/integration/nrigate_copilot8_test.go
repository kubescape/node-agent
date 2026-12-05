package integration

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
)

// TestCopilot8UnmarkRemovesARetainedRefreshBinding (Copilot #1176
// 4800270715): a refresh bound the pod Strict before it had an NRI plan
// (the gate tracks no plan; gate.sent keeps the binding). The pod's
// Unmark must remove that binding, not report success with nothing done.
func TestCopilot8UnmarkRemovesARetainedRefreshBinding(t *testing.T) {
	s, backend := nriTestService(t)
	n := readyNRIGate(t, s, backend)
	s.nriGate = n
	c := n.Classify(t.Context(), sandboxpolicy.ClassifyRequest{Pod: sandboxpolicy.NRIPod{UID: "pod-uid", Namespace: "ns", Name: "pod"}})
	sb, err := n.Sandbox(nriTestPod("sb1", 42))
	if err != nil {
		t.Fatal(err)
	}
	seq := sandboxpolicy.Seq{Config: c.Seq.Config, Input: c.Seq.Input + 1}
	s.podSeq = &seq
	bound := []sandboxpolicy.PodBinding{{PodUID: "pod-uid", Namespace: "ns", PodName: "pod", CgroupID: sb.CgroupID, CgroupPath: sb.CgroupPath, Plan: c.Sections[sandboxpolicy.SectionPrivilege].Plan}}
	s.bindGatePodPlans(t.Context(), n.gate, bound, nil, false)
	if backend.rec("pod-uid") == nil {
		t.Fatalf("setup: the refresh did not bind the pod: %v", backend.calls)
	}
	if err := n.JoinUnselected(sb); err != nil {
		t.Fatal(err)
	}
	if !n.HoldsMark("pod-uid") {
		t.Error("a pod whose refresh binding is retained (gate.sent) is not held")
	}
	newer := sandboxpolicy.Seq{Config: c.Seq.Config, Input: c.Seq.Input + 2}
	if err := n.Unmark(t.Context(), sb, newer, soon()); err != nil {
		t.Fatal(err)
	}
	if backend.count("UnmarkPod") != 1 || backend.rec("pod-uid") != nil {
		t.Fatalf("the retained Strict binding was not unmarked: calls %v", backend.calls)
	}
}

// c8Proc is a fake procfs whose self is this process and whose status
// lists nspid (the NSpid line), with self/ns/pid naming this process's own
// PID namespace inode, as a procfs of another namespace shows it.
func c8Proc(t *testing.T, nspid string) string {
	t.Helper()
	root := t.TempDir()
	pid := strconv.Itoa(os.Getpid())
	if err := os.MkdirAll(filepath.Join(root, pid, "ns"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(pid, filepath.Join(root, "self")); err != nil {
		t.Fatal(err)
	}
	ours, err := os.Readlink("/proc/self/ns/pid")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(ours, filepath.Join(root, pid, "ns/pid")); err != nil {
		t.Fatal(err)
	}
	status := "Name:\tnode-agent\n"
	if nspid != "" {
		status += "NSpid:\t" + nspid + "\n"
	}
	if err := os.WriteFile(filepath.Join(root, pid, "status"), []byte(status), 0o644); err != nil {
		t.Fatal(err)
	}
	return root
}

// TestCopilot8PIDNamespaceOfTheProcfs (Copilot #1176 4800270766): the
// procfs must be of node-agent's own PID namespace, proven by NSpid (from
// the procfs's namespace down to this process's): exactly one level, equal
// to this process's PID. A procfs of an ancestor namespace where the
// numbers coincide lists two levels and is refused; an unprovable one
// (no NSpid) is refused. The fake trees are not a procfs, so they go
// through samePIDNamespace, the file proof HostPIDNamespace runs once its
// statfs passed (TestHostPIDNamespaceNeedsAProcfs).
func TestCopilot8PIDNamespaceOfTheProcfs(t *testing.T) {
	pid := strconv.Itoa(os.Getpid())
	if err := HostPIDNamespace("/proc"); err != nil {
		t.Fatalf("this process's own procfs: %v", err)
	}
	if err := samePIDNamespace(c8Proc(t, pid)); err != nil {
		t.Fatalf("one level, this PID: %v", err)
	}
	for name, nspid := range map[string]string{
		"an ancestor namespace, coinciding numbers": pid + "\t" + pid,
		"an ancestor namespace":                     "1234\t" + pid,
		"no NSpid line":                             "",
		"another PID at one level":                  "1",
	} {
		if err := samePIDNamespace(c8Proc(t, nspid)); err == nil || !strings.Contains(err.Error(), "not node-agent's PID namespace") && !strings.Contains(err.Error(), "NSpid") {
			t.Errorf("%s: %v, want refused", name, err)
		}
	}
}

// TestHostPIDNamespaceNeedsAProcfs (rev-a, Copilot #1176 round 8 LOW 1): a
// directory that is not a procfs is refused even when its files pass the
// NSpid proof (a crafted self link and self/status): HostPIDNamespace
// requires PROC_SUPER_MAGIC on procRoot first.
func TestHostPIDNamespaceNeedsAProcfs(t *testing.T) {
	crafted := c8Proc(t, strconv.Itoa(os.Getpid()))
	if err := samePIDNamespace(crafted); err != nil {
		t.Fatalf("fixture: the crafted files pass the file proof: %v", err)
	}
	if err := HostPIDNamespace(crafted); err == nil || !strings.Contains(err.Error(), "is not a procfs") {
		t.Fatalf("a crafted non-procfs directory: %v, want refused as not a procfs", err)
	}
	if err := HostPIDNamespace(filepath.Join(t.TempDir(), "missing")); err == nil || !strings.Contains(err.Error(), "statfs") {
		t.Fatalf("a missing procRoot: %v, want the statfs error", err)
	}
	if err := HostPIDNamespace("/proc"); err != nil {
		t.Fatalf("this process's procfs: %v", err)
	}
}
