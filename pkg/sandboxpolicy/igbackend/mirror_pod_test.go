package igbackend

import (
	"context"
	"testing"

	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
)

// The CRI sandbox of a mirror (static) pod carries the kubelet's UID. The
// native lease checks it against the binding's kubelet UID when the binding
// has one (the same identity the exec fence proves through the pod cgroup),
// and against the API UID otherwise. Never either one.
func TestEvidencePodIdentityMirrorPod(t *testing.T) {
	const api, kubelet = "55555555-5555-4555-8555-555555555555", "0123456789abcdef0123456789abcdef"
	e := containerdImageEvidence{PodUID: kubelet, PodNamespace: "ns"}
	lease := func(b sandboxpolicy.Binding) *linuxLease { return &linuxLease{identity: b} }
	if err := validateEvidencePodIdentity(e, lease(sandboxpolicy.Binding{Namespace: "ns", PodUID: api, KubeletPodUID: kubelet})); err != nil {
		t.Fatalf("mirror pod sandbox refused: %v", err)
	}
	for name, b := range map[string]sandboxpolicy.Binding{
		"API UID only":           {Namespace: "ns", PodUID: api},
		"other kubelet UID":      {Namespace: "ns", PodUID: api, KubeletPodUID: "fedcba9876543210fedcba9876543210"},
		"kubelet UID as API UID": {Namespace: "ns", PodUID: "other", KubeletPodUID: api},
	} {
		if err := validateEvidencePodIdentity(e, lease(b)); err == nil {
			t.Fatalf("%s: sandbox accepted", name)
		}
	}
	e.PodUID = api
	if err := validateEvidencePodIdentity(e, lease(sandboxpolicy.Binding{Namespace: "ns", PodUID: api, KubeletPodUID: kubelet})); err == nil {
		t.Fatal("API UID sandbox accepted for a binding that claims a kubelet UID")
	}
	if err := validateEvidencePodIdentity(e, lease(sandboxpolicy.Binding{Namespace: "ns", PodUID: api})); err != nil {
		t.Fatalf("normal pod sandbox refused: %v", err)
	}
}

// The native record keeps the kubelet UID, so its fence guards and custody
// see the same binding identity as the census, and a different claim for the
// same record is refused.
func TestFullBackendRecordKeepsKubeletPodUID(t *testing.T) {
	b, _, _, binding := fullBackendFixture(t)
	binding.PodUID, binding.KubeletPodUID = "55555555-5555-4555-8555-555555555555", "0123456789abcdef0123456789abcdef"
	var guarded []sandboxpolicy.Binding
	if err := b.SetNativeChangeGuard(testNativeGuard(func(_ context.Context, got sandboxpolicy.Binding) error {
		guarded = append(guarded, got)
		return nil
	})); err != nil {
		t.Fatal(err)
	}
	plan := verdictPlan()
	if r, err := b.Replace(t.Context(), binding, plan); err != nil || !r.Committed {
		t.Fatal(r, err)
	}
	other := binding
	other.KubeletPodUID = "fedcba9876543210fedcba9876543210"
	if r, err := b.Replace(t.Context(), other, plan); err == nil || r.Committed {
		t.Fatalf("another kubelet UID claim accepted: %v %v", r, err)
	}
	if r, err := b.Withdraw(t.Context(), binding); err != nil || !r.Committed {
		t.Fatal(r, err)
	}
	if len(guarded) == 0 {
		t.Fatal("withdrawal not guarded")
	}
	for _, got := range guarded {
		if got.KubeletPodUID != binding.KubeletPodUID || got.PodUID != binding.PodUID {
			t.Fatalf("guard saw %+v", got)
		}
	}
}
