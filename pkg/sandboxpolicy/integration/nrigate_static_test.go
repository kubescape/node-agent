package integration

import (
	"testing"

	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy/startgate"
)

// TestToGateStatic: the NRI payload's config.source marks a static pod the same
// way ClassifyPod does, so staticPodMirrors can correlate it with its mirror
// pod, and never marks an API or unannotated pod static.
func TestToGateStatic(t *testing.T) {
	for _, tc := range []struct {
		name        string
		annotations map[string]string
		want        bool
	}{
		{"no annotations", nil, false},
		{"empty source", map[string]string{sandboxpolicy.ConfigSourceAnnotation: ""}, false},
		{"api", map[string]string{sandboxpolicy.ConfigSourceAnnotation: "api"}, false},
		{"file", map[string]string{sandboxpolicy.ConfigSourceAnnotation: "file"}, true},
		{"http", map[string]string{sandboxpolicy.ConfigSourceAnnotation: "http"}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sb := startgate.Sandbox{UID: "u", Namespace: "ns", Name: "n", ID: "sb", CgroupID: 7, CgroupPath: "/p", Annotations: tc.annotations}
			g := toGate(sb)
			if g.Static != tc.want {
				t.Fatalf("Static = %v, want %v", g.Static, tc.want)
			}
			if g.UID != "u" || g.Namespace != "ns" || g.Name != "n" || g.SandboxID != "sb" || g.CgroupID != 7 || g.CgroupPath != "/p" {
				t.Fatalf("identity not copied: %+v", g)
			}
		})
	}
}
