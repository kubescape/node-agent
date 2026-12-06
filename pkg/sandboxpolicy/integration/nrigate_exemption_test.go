package integration

import (
	"strings"
	"testing"

	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
)

// testGateExemptionKey stands for the runtime's NRI default validator
// tolerate_missing_plugins_annotation.
const testGateExemptionKey = "tolerate-missing-plugins.example.com"

// TestNRIGateExemptionKeyFromOptions: the NRI gate's PodSource takes its
// ExemptionKey from ServiceOptions.StartGateExemptionAnnotation, so the NRI
// classification exempts exactly the effective forms the runtime's
// validator tolerates (<key>/container.<name>, <key>/pod, <key>); a value
// that is not a boolean is Unknown (refused), and with no key nothing is
// exempt. The pod is selected by the fixture's Strict policy.
func TestNRIGateExemptionKeyFromOptions(t *testing.T) {
	cases := []struct {
		name        string
		key         string
		annotations map[string]string
		container   string
		class       sandboxpolicy.PodClass
		exempt      bool
	}{
		{"no annotation", testGateExemptionKey, nil, "", sandboxpolicy.PodSelected, false},
		{"key", testGateExemptionKey, map[string]string{testGateExemptionKey: "true"}, "", sandboxpolicy.PodUnselected, true},
		{"pod form", testGateExemptionKey, map[string]string{testGateExemptionKey + "/pod": "true"}, "", sandboxpolicy.PodUnselected, true},
		{"key at create", testGateExemptionKey, map[string]string{testGateExemptionKey: "true"}, "app", sandboxpolicy.PodUnselected, true},
		{"container form at create", testGateExemptionKey, map[string]string{testGateExemptionKey + "/container.app": "true"}, "app", sandboxpolicy.PodUnselected, true},
		{"container form at the sandbox", testGateExemptionKey, map[string]string{testGateExemptionKey + "/container.app": "true"}, "", sandboxpolicy.PodSelected, false},
		{"another container's form", testGateExemptionKey, map[string]string{testGateExemptionKey + "/container.other": "true"}, "app", sandboxpolicy.PodSelected, false},
		{"false", testGateExemptionKey, map[string]string{testGateExemptionKey: "false"}, "", sandboxpolicy.PodSelected, false},
		{"container false before pod true", testGateExemptionKey, map[string]string{testGateExemptionKey + "/container.app": "false", testGateExemptionKey + "/pod": "true"}, "app", sandboxpolicy.PodSelected, false},
		{"another key", testGateExemptionKey, map[string]string{"other.example.com/tolerate": "true"}, "", sandboxpolicy.PodSelected, false},
		{"a prefix of the key", testGateExemptionKey, map[string]string{"tolerate-missing-plugins": "true"}, "", sandboxpolicy.PodSelected, false},
		{"not a boolean", testGateExemptionKey, map[string]string{testGateExemptionKey: "yes"}, "", sandboxpolicy.PodUnknown, false},
		{"empty value", testGateExemptionKey, map[string]string{testGateExemptionKey + "/pod": ""}, "", sandboxpolicy.PodUnknown, false},
		{"malformed container form at create", testGateExemptionKey, map[string]string{testGateExemptionKey + "/container.app": "on", testGateExemptionKey: "true"}, "app", sandboxpolicy.PodUnknown, false},
		{"no key configured", "", map[string]string{testGateExemptionKey: "true"}, "", sandboxpolicy.PodSelected, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s, backend := nriTestService(t)
			s.options.StartGateExemptionAnnotation = tc.key
			n := readyNRIGate(t, s, backend)
			if n.source.ExemptionKey != tc.key {
				t.Fatalf("PodSource.ExemptionKey = %q, want %q", n.source.ExemptionKey, tc.key)
			}
			c := n.Classify(t.Context(), sandboxpolicy.ClassifyRequest{Pod: sandboxpolicy.NRIPod{UID: "pod-uid", Namespace: "ns", Name: "pod", Annotations: tc.annotations}, Container: tc.container})
			if c.Class != tc.class || c.Exempt != tc.exempt {
				t.Fatalf("classification %+v, want class %v exempt %v", c, tc.class, tc.exempt)
			}
			if tc.exempt && (!c.ExemptButSelected || c.Strict || len(c.Sections) != 0 || len(c.Policies) != 0) {
				t.Fatalf("an exempt pod the Strict policy selects: %+v", c)
			}
			if tc.class == sandboxpolicy.PodSelected && !c.Strict {
				t.Fatalf("a non-exempt pod is no longer Strict: %+v", c)
			}
		})
	}
}

// TestNRIGateExemptionKeyValidated: a configured key that the API server
// would reject as an annotation key refuses the gate before anything is
// enabled; a valid key passes on to the gate's other checks.
func TestNRIGateExemptionKeyValidated(t *testing.T) {
	// The last three: the bare key is a qualified name, but <key>/pod is not
	// (two slashes; a prefix that is not a DNS subdomain).
	for _, key := range []string{"a/b/c", "has space", "-leading", "/name", "prefix/", strings.Repeat("k", 64), "example.com/tolerate", "Tolerate", "tolerate_missing"} {
		s := &Service{options: ServiceOptions{StartGateExemptionAnnotation: key}}
		err := s.enableNRIStartGate(t.Context(), startGateSyscalls(), "/proc", "/nonexistent")
		if err == nil || !strings.Contains(err.Error(), "exemption annotation") {
			t.Fatalf("key %q: %v", key, err)
		}
		if s.gate.Load() != nil || s.nriGate != nil || s.nriPlugin.Load() != nil {
			t.Fatalf("key %q: the gate was enabled", key)
		}
	}
	for _, key := range []string{"", testGateExemptionKey, "tolerate-missing-plugins"} {
		s := &Service{options: ServiceOptions{StartGateExemptionAnnotation: key}}
		err := s.enableNRIStartGate(t.Context(), startGateSyscalls(), "/proc", "/nonexistent")
		if err == nil || strings.Contains(err.Error(), "exemption annotation") {
			t.Fatalf("key %q: %v", key, err)
		}
	}
}
