package linkdeps

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const module = "github.com/kubescape/node-agent"

// light are node-agent packages that use IG's container types
// (containertypes: Container, PubSubEvent, the selectors) but not the
// collection, so their build graph must not reach forbidden.
var light = []string{
	"pkg/utils",
	"pkg/objectcache",
	"pkg/objectcache/containerprofilecache",
	"pkg/contextdetection",
	"pkg/dnsmanager",
	"pkg/malwaremanager",
	"pkg/processtree/container",
	"pkg/containerprofilemanager/v1",
}

// forbidden are exact package paths. IG's container-collection pulls in
// k8sutil, the container runtime clients and container-hook, and through them
// the Kubernetes clientset and the ECS SDK; its types live in
// container-collection/containertypes, which is allowed.
var forbidden = []string{
	"github.com/inspektor-gadget/inspektor-gadget/pkg/container-collection",
	"k8s.io/client-go/kubernetes",
	"github.com/aws/aws-sdk-go-v2/service/ecs",
}

func skipOrFail(t *testing.T, format string, args ...any) {
	t.Helper()
	if os.Getenv("CI") != "" {
		t.Fatalf(format, args...)
	}
	t.Skipf(format, args...)
}

// graph returns each package in the build graph of pkg (linux, cgo off, as
// the agent is built) with its direct imports.
func graph(t *testing.T, pkg string) map[string][]string {
	t.Helper()
	if _, err := exec.LookPath("go"); err != nil {
		skipOrFail(t, "go tool not found: %v", err)
	}
	cmd := exec.Command("go", "list", "-deps", "-f", "{{.ImportPath}}{{range .Imports}} {{.}}{{end}}", pkg)
	// go test runs in the package directory; the module root is three up.
	root, err := filepath.Abs(filepath.Join("..", "..", ".."))
	if err != nil {
		t.Fatalf("resolving the module root: %v", err)
	}
	cmd.Dir = root
	cmd.Env = append(os.Environ(), "GOOS=linux", "GOARCH=amd64", "CGO_ENABLED=0")
	out, err := cmd.Output()
	if err != nil {
		var stderr string
		if ee, ok := err.(*exec.ExitError); ok {
			stderr = string(ee.Stderr)
		}
		t.Fatalf("go list -deps %s: %v\n%s", pkg, err, stderr)
	}
	g := map[string][]string{}
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		g[fields[0]] = fields[1:]
	}
	return g
}

// chain is a shortest import path from root to target in g.
func chain(g map[string][]string, root, target string) string {
	parent := map[string]string{root: ""}
	queue := []string{root}
	for len(queue) > 0 {
		pkg := queue[0]
		queue = queue[1:]
		if pkg == target {
			var c []string
			for p := target; p != ""; p = parent[p] {
				c = append(c, p)
			}
			for i, j := 0, len(c)-1; i < j; i, j = i+1, j-1 {
				c[i], c[j] = c[j], c[i]
			}
			return strings.Join(c, "\n  -> ")
		}
		for _, imp := range g[pkg] {
			if _, seen := parent[imp]; !seen {
				parent[imp] = pkg
				queue = append(queue, imp)
			}
		}
	}
	return target + " (no chain found)"
}

func TestLightPackagesDoNotLinkTheCollection(t *testing.T) {
	for _, rel := range light {
		t.Run(rel, func(t *testing.T) {
			pkg := module + "/" + rel
			g := graph(t, pkg)
			if _, ok := g[pkg]; !ok {
				t.Fatalf("go list -deps %s did not list the package itself", pkg)
			}
			for _, f := range forbidden {
				if _, ok := g[f]; ok {
					t.Errorf("%s links %s:\n  %s", rel, f, chain(g, pkg, f))
				}
			}
		})
	}
}
