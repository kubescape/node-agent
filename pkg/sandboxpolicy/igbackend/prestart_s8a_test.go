package igbackend

import (
	"context"
	"errors"
	"testing"

	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
)

// TestS8aPrestartEvidenceAcceptsCreatedOnlyForPrestart: a Created task is
// refused unless the binding is a prestart one; prestart still requires the
// task PID to be the binding's (NRI init) PID and refuses a stopped task.
func TestS8aPrestartEvidenceAcceptsCreatedOnlyForPrestart(t *testing.T) {
	created := goodImageEvidence()
	created.Running, created.Created = false, true
	if _, err := validateContainerdEvidenceAt(created, created.ID, created.PID, false); err == nil {
		t.Fatal("a Created task was accepted without prestart")
	}
	if _, err := validateContainerdEvidence(created, created.ID, created.PID); err == nil {
		t.Fatal("validateContainerdEvidence accepted a Created task")
	}
	if _, err := validateContainerdEvidenceAt(created, created.ID, created.PID, true); err != nil {
		t.Fatalf("prestart refused a Created task: %v", err)
	}
	if _, err := validateContainerdEvidenceAt(created, created.ID, created.PID+1, true); err == nil {
		t.Fatal("prestart accepted a task PID other than the init PID")
	}
	if _, err := validateContainerdEvidenceAt(created, created.ID, 0, true); err == nil {
		t.Fatal("prestart accepted PID 0")
	}
	stopped := goodImageEvidence()
	stopped.Running, stopped.Created = false, false
	if _, err := validateContainerdEvidenceAt(stopped, stopped.ID, stopped.PID, true); err == nil {
		t.Fatal("prestart accepted a stopped task")
	}
	running := goodImageEvidence()
	if _, err := validateContainerdEvidenceAt(running, running.ID, running.PID, true); err != nil {
		t.Fatalf("prestart refused the started (Running) task: %v", err)
	}
	// Every other check still applies under prestart.
	forged := created
	forged.Namespace = "default"
	if _, err := validateContainerdEvidenceAt(forged, forged.ID, forged.PID, true); err == nil {
		t.Fatal("prestart accepted a forged namespace")
	}
}

// TestS8aEvidenceHashIgnoresTaskStatus: the lease taken at Created survives
// the task's start (the init's exec): the hash ignores Running and Created,
// while any other change still moves it.
func TestS8aEvidenceHashIgnoresTaskStatus(t *testing.T) {
	created := goodImageEvidence()
	created.Running, created.Created = false, true
	running := goodImageEvidence()
	a, err := evidenceHash(created)
	if err != nil {
		t.Fatal(err)
	}
	b, err := evidenceHash(running)
	if err != nil {
		t.Fatal(err)
	}
	if a != b {
		t.Fatal("the evidence hash changes when the task starts")
	}
	running.PID++
	c, err := evidenceHash(running)
	if err != nil {
		t.Fatal(err)
	}
	if c == b {
		t.Fatal("the evidence hash ignores the task PID")
	}
}

// TestS8aPrestartLeaseRefusesCreatedWithoutPrestart: acquisition through the
// non-prestart path refuses a Created task before any root or index work.
func TestS8aPrestartLeaseRefusesCreatedWithoutPrestart(t *testing.T) {
	created := goodImageEvidence()
	created.Running, created.Created = false, true
	process := &linuxLease{identity: sandboxpolicy.Binding{Runtime: "containerd", ContainerID: created.ID, PID: created.PID}}
	lease, err := acquireImageEvidence(context.Background(), fakeImageEvidenceSource{evidence: created}, process, "/", ImageIndexLimits{})
	if err == nil || lease != nil {
		t.Fatalf("acquireImageEvidence = %v, %v; want a refusal", lease, err)
	}
}

// TestS8aSetPrestartPredicate: the source keeps the predicate it is given.
func TestS8aSetPrestartPredicate(t *testing.T) {
	s := &ContainerdFullSource{}
	if s.prestart != nil {
		t.Fatal("a new source has a prestart predicate")
	}
	s.SetPrestart(func(b sandboxpolicy.Binding) bool { return b.PID == 7 })
	if s.prestart == nil || !s.prestart(sandboxpolicy.Binding{PID: 7}) || s.prestart(sandboxpolicy.Binding{PID: 8}) {
		t.Fatal("predicate not kept")
	}
	s.SetPrestart(nil)
	if s.prestart != nil {
		t.Fatal("nil did not clear the predicate")
	}
}

// TestS8aStartNodeStartsOnce: StartNode starts the node once; a failed start
// is returned and retried only after the backoff.
func TestS8aStartNodeStartsOnce(t *testing.T) {
	starts := 0
	e := newSharedEngine(sharedProduct, func(context.Context) (sharedNode, error) {
		starts++
		return &fakeSharedNode{}, nil
	}, nil)
	for range 2 {
		if err := e.StartNode(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if starts != 1 || e.startedNode() == nil {
		t.Fatalf("starts %d, node %v", starts, e.startedNode())
	}
	fault := errors.New("load failed")
	failing := newSharedEngine(sharedProduct, func(context.Context) (sharedNode, error) { return nil, fault }, nil)
	if err := failing.StartNode(context.Background()); !errors.Is(err, fault) {
		t.Fatalf("StartNode = %v", err)
	}
	if failing.startedNode() != nil {
		t.Fatal("a failed start left a node")
	}
}
