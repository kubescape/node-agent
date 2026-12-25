package importboundary

import (
	"go/build"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

const module = "github.com/kubescape/node-agent"

// boundary is one root package and what may not be reachable from it.
//
// The walk follows node-agent's own imports (non-test Go files, as built for
// linux/amd64 with cgo off, which is how the agent is built) and records every
// import that leaves the module. It does not walk into other modules: a
// dependency that another module brings in (for example client-go through
// Inspektor Gadget's container-collection) is that module's to cut. So each
// rule says "no node-agent package on this path imports X". Known chains
// through other modules today: (util/jsonpath only) k8s-interface
// workloadinterface -> armometadata -> Cilium; the OTel SDK through go-logger
// -> uptrace. The test in pkg/importboundary/linkdeps follows the whole build
// graph to check that the packages using IG's container types link neither
// IG container-collection nor client-go's clientset.
type boundary struct {
	root string
	// notModule are node-agent packages that must not be reachable.
	notModule []string
	// notExternal are packages outside the module that no reachable
	// node-agent package may import.
	notExternal []string
	// stdlibOnly: root itself imports only the standard library.
	stdlibOnly bool
}

// Patterns end in "/..." to match a package and everything below it.
var (
	clientGo         = "k8s.io/client-go/..."
	k8sInterface     = "github.com/kubescape/k8s-interface/k8sinterface"
	storageRegistry  = "github.com/kubescape/storage/pkg/registry/file"
	storageClientset = "github.com/kubescape/storage/pkg/generated/..."
	igDatasource     = []string{
		"github.com/inspektor-gadget/inspektor-gadget/pkg/datasource/...",
		"github.com/inspektor-gadget/inspektor-gadget/pkg/gadget-service/...",
		"github.com/inspektor-gadget/inspektor-gadget/pkg/gadgets/...",
		"github.com/inspektor-gadget/inspektor-gadget/pkg/utils/syscalls",
	}
	igInventory = "github.com/inspektor-gadget/inspektor-gadget/pkg/operators/common"
	otelSDK     = []string{
		"go.opentelemetry.io/otel/sdk/...",
		"go.opentelemetry.io/otel/exporters/...",
		"github.com/kubescape/go-logger/...",
	}
)

func m(pkg string) string { return module + "/" + pkg }

var boundaries = []boundary{
	{
		// pkg/utils sheds DatasourceEvent (IG datasource, gadgets,
		// gadget-service) and GetClusterUID (client-go).
		root:        m("pkg/utils"),
		notModule:   []string{m("pkg/utils/datasourceevent"), m("pkg/k8sclient")},
		notExternal: append([]string{clientGo}, igDatasource...),
	},
	{
		// The profile recorder: storage's profileutil instead of the file
		// registry (SQLite), a one-method K8s client, an injected
		// EndpointSlice lister and k8s inventory, the HTTP helpers and the
		// lifecycle tracker from light packages, and a config package that
		// does not link the exporters, the FIM sensor or the HTTP gateway.
		root: m("pkg/containerprofilemanager/v1"),
		notModule: []string{
			m("pkg/k8sclient"),
			m("pkg/containerwatcher/v2/tracers"),
			m("pkg/otelsetup"),
			m("pkg/storage"),
			m("pkg/utils/datasourceevent"),
			m("pkg/exporters"),
			m("pkg/hostfimsensor/v1"),
			m("pkg/sandboxpolicy/httpgateway"),
			m("pkg/containerprofilemanager/iginventory"),
		},
		notExternal: append([]string{clientGo, k8sInterface, storageRegistry, storageClientset, igInventory}, igDatasource...),
	},
	{
		root:        m("pkg/containerprofilemanager/v1/queue"),
		notModule:   []string{m("pkg/storage")},
		notExternal: []string{clientGo, storageRegistry, storageClientset},
	},
	{
		// The rule policy validator without the rule manager.
		root:        m("pkg/rulemanager/rulepolicy"),
		notModule:   []string{m("pkg/rulemanager"), m("pkg/otelsetup"), m("pkg/k8sclient")},
		notExternal: []string{clientGo, k8sInterface},
	},
	{
		// The rule binding interface package without the K8s client.
		root:        m("pkg/rulebindingmanager"),
		notModule:   []string{m("pkg/k8sclient")},
		notExternal: []string{clientGo, k8sInterface},
	},
	{
		// The profile client interfaces and the conditional-fetch names
		// (ErrProfileUnchanged, the known-checksum context) without the
		// generated clientset.
		root:        m("pkg/storage/profileclient"),
		notModule:   []string{m("pkg/storage")},
		notExternal: []string{clientGo, storageClientset},
	},
	{
		// The container profile cache: profileclient, not package storage
		// (whose StorageClient imports the generated clientset and
		// client-go's scheme).
		root:        m("pkg/objectcache/containerprofilecache"),
		notModule:   []string{m("pkg/storage"), m("pkg/k8sclient")},
		notExternal: []string{clientGo, storageClientset},
	},
	{
		// The OTel accessors and the lifecycle tracker: OTel API only.
		root:        m("pkg/otelsetup/otelapi"),
		notExternal: otelSDK,
	},
	{
		root:      m("pkg/containerwatcher/v2/tracers/httphelpers"),
		notModule: []string{m("pkg/containerwatcher/v2/tracers")},
	},
	{
		// Config without the exporters, the FIM sensor, the HTTP gateway
		// (and the client-go they import).
		root:        m("pkg/config"),
		notModule:   []string{m("pkg/exporters"), m("pkg/hostfimsensor/v1"), m("pkg/sandboxpolicy/httpgateway"), m("pkg/k8sclient")},
		notExternal: []string{clientGo, k8sInterface},
	},
	{root: m("pkg/exporters/exporterconfig"), stdlibOnly: true},
	{root: m("pkg/sandboxpolicy/httpgateway/proxyallow"), stdlibOnly: true},
	{root: m("pkg/hostfimsensor"), stdlibOnly: true},
}

// repoRoot is the module root. go test runs a test in its package directory,
// so it is two levels up. runtime.Caller is not used: under -trimpath it
// returns a module-relative path.
func repoRoot(t *testing.T) string {
	t.Helper()
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatalf("resolving the module root: %v", err)
	}
	return root
}

func buildContext() build.Context {
	ctx := build.Default
	ctx.GOOS = "linux"
	ctx.GOARCH = "amd64"
	ctx.CgoEnabled = false
	return ctx
}

func matches(path, pattern string) bool {
	if base, ok := strings.CutSuffix(pattern, "/..."); ok {
		return path == base || strings.HasPrefix(path, base+"/")
	}
	return path == pattern
}

func isStdlib(path string) bool {
	first, _, _ := strings.Cut(path, "/")
	return !strings.Contains(first, ".")
}

// walk returns, for each node-agent package reachable from root, the package
// that imported it first (root maps to ""), and each import that leaves the
// module with the node-agent package that imports it.
func walk(t *testing.T, ctx build.Context, root, rootPath string) (parent map[string]string, external map[string]string) {
	t.Helper()
	parent = map[string]string{rootPath: ""}
	external = map[string]string{}
	queue := []string{rootPath}
	for len(queue) > 0 {
		pkg := queue[0]
		queue = queue[1:]
		dir := filepath.Join(root, filepath.FromSlash(strings.TrimPrefix(pkg, module)))
		p, err := ctx.ImportDir(dir, 0)
		if err != nil {
			t.Fatalf("reading %s: %v", pkg, err)
		}
		for _, imp := range p.Imports {
			switch {
			case imp == module || strings.HasPrefix(imp, module+"/"):
				if _, seen := parent[imp]; !seen {
					parent[imp] = pkg
					queue = append(queue, imp)
				}
			case isStdlib(imp):
			default:
				if _, seen := external[imp]; !seen {
					external[imp] = pkg
				}
			}
		}
	}
	return parent, external
}

func chain(parent map[string]string, pkg string) string {
	var c []string
	for p := pkg; p != ""; p = parent[p] {
		c = append(c, strings.TrimPrefix(p, module+"/"))
	}
	for i, j := 0, len(c)-1; i < j; i, j = i+1, j-1 {
		c[i], c[j] = c[j], c[i]
	}
	return strings.Join(c, " -> ")
}

func TestImportBoundaries(t *testing.T) {
	root := repoRoot(t)
	ctx := buildContext()
	for _, b := range boundaries {
		t.Run(strings.TrimPrefix(b.root, module+"/"), func(t *testing.T) {
			if b.stdlibOnly {
				dir := filepath.Join(root, filepath.FromSlash(strings.TrimPrefix(b.root, module)))
				p, err := ctx.ImportDir(dir, 0)
				if err != nil {
					t.Fatalf("reading %s: %v", b.root, err)
				}
				for _, imp := range p.Imports {
					if !isStdlib(imp) {
						t.Errorf("%s imports %s; it may import only the standard library", b.root, imp)
					}
				}
				return
			}
			parent, external := walk(t, ctx, root, b.root)
			var reached []string
			for pkg := range parent {
				reached = append(reached, pkg)
			}
			sort.Strings(reached)
			for _, pattern := range b.notModule {
				for _, pkg := range reached {
					if matches(pkg, pattern) {
						t.Errorf("%s is reachable: %s", pkg, chain(parent, pkg))
					}
				}
			}
			var imports []string
			for imp := range external {
				imports = append(imports, imp)
			}
			sort.Strings(imports)
			for _, pattern := range b.notExternal {
				for _, imp := range imports {
					if matches(imp, pattern) {
						t.Errorf("%s imports %s: %s", external[imp], imp, chain(parent, external[imp]))
					}
				}
			}
		})
	}
}
