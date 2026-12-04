package integration

import (
	"testing"
)

// TestS5PIDNamespaceInode: HostPIDNamespace proves the procfs is of
// node-agent's own PID namespace (S4 review v3, LOW 3/4: equal numbers
// alone could come from another namespace). Since Copilot #1176
// 4800270766 the proof is NSpid, not procRoot/self/ns/pid (which names the
// caller's namespace whichever procfs it is read through); the namespace
// cases are in TestCopilot8PIDNamespaceOfTheProcfs.
func TestS5PIDNamespaceInode(t *testing.T) {
	if err := samePIDNamespace("/proc"); err != nil {
		t.Fatal(err)
	}
	if err := samePIDNamespace(t.TempDir()); err == nil {
		t.Fatal("a procfs with no self passed")
	}
}
