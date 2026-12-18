package integration

import (
	"encoding/json"
	"errors"
	"runtime"
	"strings"
	"testing"

	"github.com/inspektor-gadget/inspektor-gadget/pkg/operators/simple"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/runtime/local"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy/igbackend"
	api "github.com/kubescape/storage/pkg/apis/sandbox/v1alpha1"
	"github.com/opencontainers/image-spec/specs-go"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"oras.land/oras-go/v2"
	"oras.land/oras-go/v2/content/memory"
)

// unpinnedPrivilegeRefusal returns the refusal of the native privilege engine
// constructor for an image referenced by a tag, not by a digest.
func unpinnedPrivilegeRefusal(t *testing.T) error {
	t.Helper()
	ctx := t.Context()
	store := memory.New()
	manifest, err := oras.PackManifest(ctx, store, oras.PackManifestVersion1_1, "application/example", oras.PackManifestOptions{})
	if err != nil {
		t.Fatal(err)
	}
	manifest.Platform = &ocispec.Platform{OS: "linux", Architecture: runtime.GOARCH}
	data, err := json.Marshal(ocispec.Index{Versioned: specs.Versioned{SchemaVersion: 2}, Manifests: []ocispec.Descriptor{manifest}})
	if err != nil {
		t.Fatal(err)
	}
	index, err := oras.PushBytes(ctx, store, ocispec.MediaTypeImageIndex, data)
	if err != nil {
		t.Fatal(err)
	}
	const ref = "ghcr.io/inspektor-gadget/gadget/enforce_privilege:latest"
	if err := store.Tag(ctx, index, ref); err != nil {
		t.Fatal(err)
	}
	engine, refusal := igbackend.NewNativePrivilegeEngine(local.New(), simple.New("no-kubernetes"), store, ref, nil)
	if engine != nil || refusal == nil {
		t.Fatal("expected the constructor to refuse the unpinned image")
	}
	return refusal
}

// syncPolicyStatus runs the initial sync of a controller over the test policy
// ("exec" deny; with privilege also "privilege" deny) and returns its single
// status report as written through writer's chain into capture.
func syncPolicyStatus(t *testing.T, privilege bool, refusal error, writer func(sandboxpolicy.StatusWriter) sandboxpolicy.StatusWriter) *api.SandboxPolicyNodeStatus {
	t.Helper()
	ctx := t.Context()
	s, exec := testService(t)
	if privilege {
		policies := s.options.Dynamic.Resource(sandboxpolicy.PolicyGVR).Namespace("ns")
		policy, err := policies.Get(ctx, "test", metav1.GetOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if err := unstructured.SetNestedMap(policy.Object, map[string]any{"default": "deny"}, "spec", "privilege"); err != nil {
			t.Fatal(err)
		}
		if _, err := policies.Update(ctx, policy, metav1.UpdateOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	sections, err := sandboxpolicy.NewSectionBackend(exec, nil, refusal)
	if err != nil {
		t.Fatal(err)
	}
	capture := &readinessCapture{}
	controller, err := sandboxpolicy.NewController(s.options.Dynamic, sections, nil, writer(capture), sandboxpolicy.Options{Node: api.NodeReference{Name: "node", UID: "node-uid"}, AgentNamespace: "agent"})
	if err != nil {
		t.Fatal(err)
	}
	if err := controller.InitialSync(ctx); err != nil {
		t.Fatal(err)
	}
	if len(capture.reports) != 1 || capture.reports[0].Status == nil {
		t.Fatalf("expected one policy status, got %+v", capture.reports)
	}
	return capture.reports[0]
}

func reportReady(t *testing.T, report *api.SandboxPolicyNodeStatus) metav1.Condition {
	t.Helper()
	for _, c := range report.Status.Conditions {
		if c.Type == "Ready" {
			return c
		}
	}
	t.Fatalf("no Ready condition in %+v", report.Status.Conditions)
	return metav1.Condition{}
}

func TestUnpinnedPrivilegeImageReportsNotReady(t *testing.T) {
	refusal := unpinnedPrivilegeRefusal(t)
	report := syncPolicyStatus(t, true, refusal, func(w sandboxpolicy.StatusWriter) sandboxpolicy.StatusWriter { return w })
	if len(report.Status.Conditions) == 0 {
		t.Fatalf("expected a policy status, got %+v", report)
	}
	ready := report.Status.Conditions[0]
	if ready.Type != "Ready" || ready.Status != metav1.ConditionFalse || ready.Reason != "SectionImageNotAdmitted" {
		t.Fatalf("unexpected readiness after image refusal: %+v", ready)
	}
}

// TestMixedPolicySectionImageRefusalThroughIdleSharedEngine covers #1192 on
// the full status path: the controller's report goes through
// engineStatusWriter with a shared exec engine that has not started. A mixed
// (exec + privilege) policy whose privilege section image was refused keeps
// the more specific SectionImageNotAdmitted reason and its detail, with the
// node state appended; an exec-only policy with nothing refused and no
// selected container keeps Ready=True.
func TestMixedPolicySectionImageRefusalThroughIdleSharedEngine(t *testing.T) {
	idle := func(w sandboxpolicy.StatusWriter) sandboxpolicy.StatusWriter {
		return engineStatusWriter(fakeSharedHealthEngine{health: igbackend.SharedNodeHealth{}}, w)
	}

	t.Run("mixed policy with refused privilege image", func(t *testing.T) {
		refusal := unpinnedPrivilegeRefusal(t)
		var unavailable *sandboxpolicy.EnforcementUnavailableError
		if !errors.As(refusal, &unavailable) || unavailable.Detail == "" {
			t.Fatalf("refusal is not a detailed EnforcementUnavailableError: %v", refusal)
		}
		ready := reportReady(t, syncPolicyStatus(t, true, refusal, idle))
		if ready.Status != metav1.ConditionFalse || ready.Reason != "SectionImageNotAdmitted" {
			t.Fatalf("refusal reason not kept through an idle shared engine: %+v", ready)
		}
		if !strings.Contains(ready.Message, unavailable.Detail) {
			t.Fatalf("message %q lost the refusal detail %q", ready.Message, unavailable.Detail)
		}
		if !strings.HasSuffix(ready.Message, "; shared node not started") {
			t.Fatalf("message %q does not end with the shared node state", ready.Message)
		}
	})

	// SUB-10719: a node that runs none of the policy's pods has nothing to
	// enforce; it keeps the controller's Ready while the node is not started.
	t.Run("exec-only policy with nothing refused", func(t *testing.T) {
		ready := reportReady(t, syncPolicyStatus(t, false, nil, idle))
		if ready.Status != metav1.ConditionTrue || ready.Reason != "Reconciled" || ready.Message != "No selected running containers; shared node not started (it starts on the first exec binding)" {
			t.Fatalf("exec-only policy on an idle shared engine: %+v", ready)
		}
	})
}
