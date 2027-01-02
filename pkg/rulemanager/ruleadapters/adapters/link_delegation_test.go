package adapters

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/armosec/armoapi-go/armotypes"
	"github.com/armosec/armoapi-go/armotypes/common"
	"github.com/kubescape/node-agent/pkg/ebpf/events"
	"github.com/kubescape/node-agent/pkg/rulemanager/types"
	"github.com/kubescape/node-agent/pkg/utils"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// linkAdapterFiles hold the hardlink and symlink adapters, which share their
// failure metadata through setLinkFailureMetadata.
var linkAdapterFiles = map[string]string{
	"hardlink.go": "HardlinkAdapter",
	"symlink.go":  "SymlinkAdapter",
}

// packageDir is the directory of this package's sources. It comes from the
// test's own path rather than the working directory, so a compiled test
// binary run from elsewhere still finds them. With -trimpath the recorded
// path is the import path, so resolve it against the module root found from
// the working directory, and fall back to the working directory (the package
// directory under `go test`).
func packageDir(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	require.True(t, ok)

	if filepath.IsAbs(file) {
		dir := filepath.Dir(file)
		if hasLinkAdapterSources(dir) {
			return dir
		}
	} else if dir, ok := trimmedPackageDir(file); ok {
		return dir
	}

	wd, err := os.Getwd()
	require.NoError(t, err)
	require.True(t, hasLinkAdapterSources(wd), "cannot locate adapter sources from %q or %q", file, wd)
	return wd
}

func hasLinkAdapterSources(dir string) bool {
	for file := range linkAdapterFiles {
		if info, err := os.Stat(filepath.Join(dir, file)); err != nil || info.IsDir() {
			return false
		}
	}
	return true
}

func trimmedPackageDir(file string) (string, bool) {
	wd, err := os.Getwd()
	if err != nil {
		return "", false
	}
	root, ok := findModuleRoot(wd)
	if !ok {
		return "", false
	}
	modulePath, ok := modulePathFromGoMod(filepath.Join(root, "go.mod"))
	if !ok {
		return "", false
	}
	rel, ok := strings.CutPrefix(filepath.ToSlash(file), modulePath+"/")
	if !ok {
		return "", false
	}
	dir := filepath.Dir(filepath.Join(root, filepath.FromSlash(rel)))
	return dir, hasLinkAdapterSources(dir)
}

func findModuleRoot(dir string) (string, bool) {
	for {
		if info, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil && !info.IsDir() {
			return dir, true
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", false
		}
		dir = parent
	}
}

func modulePathFromGoMod(path string) (string, bool) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", false
	}
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[0] == "module" {
			return strings.Trim(fields[1], `"`), true
		}
	}
	return "", false
}

// TestLinkAdaptersDelegateToSharedHelper checks, on the syntax tree, that the
// SetFailureMetadata method of each link adapter does nothing but pass its own
// failure and event to setLinkFailureMetadata. Renaming the parameters keeps
// it passing; a copy of the helper's body, in the method or behind another
// helper, fails it however it is spelled.
func TestLinkAdaptersDelegateToSharedHelper(t *testing.T) {
	dir := packageDir(t)
	for file, adapter := range linkAdapterFiles {
		t.Run(adapter, func(t *testing.T) {
			parsed, err := parser.ParseFile(token.NewFileSet(), filepath.Join(dir, file), nil, 0)
			require.NoError(t, err)

			method := findMethod(parsed, adapter, "SetFailureMetadata")
			require.NotNil(t, method, "%s has no SetFailureMetadata method in %s", adapter, file)

			params := paramNames(method.Type.Params)
			require.GreaterOrEqual(t, len(params), 2, "SetFailureMetadata must name its failure and event parameters")

			require.Len(t, method.Body.List, 1, "%s.SetFailureMetadata must only call setLinkFailureMetadata", adapter)
			stmt, ok := method.Body.List[0].(*ast.ExprStmt)
			require.True(t, ok, "%s.SetFailureMetadata must only call setLinkFailureMetadata", adapter)
			call, ok := stmt.X.(*ast.CallExpr)
			require.True(t, ok, "%s.SetFailureMetadata must only call setLinkFailureMetadata", adapter)
			callee, ok := call.Fun.(*ast.Ident)
			require.True(t, ok && callee.Name == "setLinkFailureMetadata",
				"%s.SetFailureMetadata must call setLinkFailureMetadata directly", adapter)

			var args []string
			for _, arg := range call.Args {
				ident, ok := arg.(*ast.Ident)
				require.True(t, ok, "%s must pass its own parameters to setLinkFailureMetadata", adapter)
				args = append(args, ident.Name)
			}
			assert.Equal(t, params[:2], args, "%s must pass its failure and event to setLinkFailureMetadata", adapter)
		})
	}
}

func findMethod(file *ast.File, receiver, name string) *ast.FuncDecl {
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Recv == nil || fn.Name.Name != name || len(fn.Recv.List) != 1 {
			continue
		}
		typ := fn.Recv.List[0].Type
		if star, ok := typ.(*ast.StarExpr); ok {
			typ = star.X
		}
		if ident, ok := typ.(*ast.Ident); ok && ident.Name == receiver {
			return fn
		}
	}
	return nil
}

func paramNames(fields *ast.FieldList) []string {
	var names []string
	for _, field := range fields.List {
		for _, name := range field.Names {
			names = append(names, name.Name)
		}
	}
	return names
}

func populatedFailure() *types.GenericRuleFailure {
	return &types.GenericRuleFailure{
		BaseRuntimeAlert: armotypes.BaseRuntimeAlert{
			InfectedPID: 42,
			Arguments: map[string]any{
				"oldPath": "/etc/hosts",
				"newPath": "/tmp/hosts-link",
			},
			Identifiers: &common.Identifiers{
				Process: &common.ProcessEntity{Name: "ln"},
				File:    &common.FileEntity{Name: "hosts", Directory: "/etc"},
			},
		},
		RuntimeProcessDetails: armotypes.ProcessTree{
			ProcessTree: armotypes.Process{Comm: "ln", PID: 42, Path: "/bin/ln"},
			ContainerID: "existing-container",
		},
		RuntimeAlertK8sDetails: armotypes.RuntimeAlertK8sDetails{
			PodName:   "existing-pod",
			PodLabels: map[string]string{"app": "existing"},
		},
		RuleID: "R0001",
		Extra:  map[string]any{"existing": "value"},
	}
}

// TestLinkAdaptersMatchSharedHelper checks that both adapters set exactly the
// failure metadata setLinkFailureMetadata sets for the same event, and leave
// the failure alone for an event that is not a link event.
func TestLinkAdaptersMatchSharedHelper(t *testing.T) {
	ev := &utils.StructEvent{
		Pid:         303,
		Ppid:        1,
		Comm:        "ln",
		ExePath:     "/bin/ln",
		OldPath:     "/etc/passwd",
		NewPath:     "/tmp/passwd-link",
		UpperLayer:  true,
		Uid:         1000,
		Gid:         1000,
		ContainerID: "cid-link",
		Pod:         "pod-link",
		PodLabels:   map[string]string{"app": "test"},
	}
	want := &types.GenericRuleFailure{}
	setLinkFailureMetadata(want, &events.EnrichedEvent{Event: ev})
	require.Equal(t, uint32(303), want.GetBaseRuntimeAlert().InfectedPID, "the helper must fill in the failure")

	adapters := map[string]interface {
		SetFailureMetadata(types.RuleFailure, *events.EnrichedEvent, map[string]any)
	}{
		"hardlink": NewHardlinkAdapter(),
		"symlink":  NewSymlinkAdapter(),
	}
	for name, adapter := range adapters {
		t.Run(name, func(t *testing.T) {
			got := &types.GenericRuleFailure{}
			adapter.SetFailureMetadata(got, &events.EnrichedEvent{Event: ev}, nil)
			assert.Equal(t, want, got)

			untouched := populatedFailure()
			adapter.SetFailureMetadata(untouched, &events.EnrichedEvent{Event: &events.ProcfsEvent{}}, nil)
			assert.Equal(t, populatedFailure(), untouched)
		})
	}
}
