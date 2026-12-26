package tracers

import (
	"bytes"
	"context"
	"os"
	"runtime"
	"slices"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	gadgetcontext "github.com/inspektor-gadget/inspektor-gadget/pkg/gadget-context"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/gadget-service/api"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/oci"
	ocihandler "github.com/inspektor-gadget/inspektor-gadget/pkg/operators/oci-handler"
	"github.com/kubescape/node-agent/pkg/config"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"oras.land/oras-go/v2/content"
	orasoci "oras.land/oras-go/v2/content/oci"
)

func TestOpenFields(t *testing.T) {
	expectedFields := map[string][]string{
		"open": {
			"dfd",
			"error_raw",
			"exepath",
			"fd",
			"flags_raw",
			"fname",
			"fpath",
			"mode_raw",
			"nspid",
			"proc",
			"proc.comm",
			"proc.creds",
			"proc.creds.gid",
			"proc.creds.uid",
			"proc.mntns_id",
			"proc.parent",
			"proc.parent.comm",
			"proc.parent.pid",
			"proc.parent.tid",
			"proc.pid",
			"proc.tid",
			"timestamp_raw",
			"ustack",
			"ustack.base_addr_hash",
			"ustack.boot_timestamp",
			"ustack.inode",
			"ustack.major",
			"ustack.minor",
			"ustack.mtime_nsec",
			"ustack.mtime_sec",
			"ustack.otel_correlation_id",
			"ustack.pid_level0",
			"ustack.pid_level1",
			"ustack.pidns_level0",
			"ustack.pidns_level1",
			"ustack.stack_id",
			"ustack.tgid_level0",
		},
	}
	ociStore, err := orasoci.NewFromTar(context.Background(), "../../../../tracers.tar")
	require.NoError(t, err)
	gadgetCtx := gadgetcontext.New(
		context.TODO(),
		// This is the image that contains the gadget we want to run.
		openImageName,
		// List of operators that will be run with the gadget
		gadgetcontext.WithDataOperators(
			ocihandler.OciHandler, // pass singleton instance of the oci-handler
		),
		gadgetcontext.WithName(openTraceName),
		gadgetcontext.WithOrasReadonlyTarget(ociStore),
	)
	operator, err := ocihandler.OciHandler.InstantiateDataOperator(gadgetCtx, api.ParamValues{
		"validate-metadata": "true",
		"pull":              "missing",
		"annotate":          "",
	})
	require.NoError(t, err)
	defer operator.Close(gadgetCtx)
	dataSources := gadgetCtx.GetDataSources()
	for name, fields := range expectedFields {
		actualDS, exists := dataSources[name]
		require.True(t, exists, "data source %q not found", name)
		for _, field := range fields {
			assert.NotNilf(t, actualDS.GetField(field), "field %q not found in data source %q", field, name)
		}
		for _, field := range actualDS.Fields() {
			if !slices.Contains(fields, field.FullName) {
				t.Errorf("unexpected field %q in data source %q", field.FullName, name)
			}
		}
	}
}

// TestOpenExitProgramSize checks the built gadget, including linked BPF
// subprograms. Inlining three copies of the unrolled path walk grew each
// exit program to 23,599 instructions and broke loading on hardened x86
// kernels (#1309). Allow headroom above the shared walk's ~8,300 instructions.
// This is a regression budget, not a kernel limit.
func TestOpenExitProgramSize(t *testing.T) {
	ctx := t.Context()
	store, err := orasoci.NewFromTar(ctx, "../../../../tracers.tar")
	require.NoError(t, err)
	manifest, err := oci.GetManifestForHost(ctx, store, openImageName)
	require.NoError(t, err)
	require.Len(t, manifest.Layers, 1)
	obj, err := content.FetchAll(ctx, store, manifest.Layers[0])
	require.NoError(t, err)
	spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(obj))
	require.NoError(t, err)

	exits := []string{"ig_openat_x"}
	if runtime.GOARCH == "amd64" {
		exits = append(exits, "ig_open_x")
	}
	for _, name := range exits {
		prog := spec.Programs[name]
		require.NotNil(t, prog, "missing %s", name)
		const budget = 12_000
		if n := prog.Instructions.Size() / asm.InstructionSize; n > budget {
			t.Errorf("%s has %d instructions (budget %d), check for duplicated path walks", name, n, budget)
		}
	}
}

// Run on a kernel with net.core.bpf_jit_harden=2 to reproduce #1309.
// Start synchronously so a kernel rejection reaches the test directly.
func TestOpenFullPathKernelLoad(t *testing.T) {
	if os.Geteuid() != 0 {
		if os.Getenv("CI") != "" {
			t.Fatal("CI must run TestOpenFullPathKernelLoad as root to load the gadget")
		}
		t.Skip("needs root to load the gadget")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	store, err := orasoci.NewFromTar(ctx, "../../../../tracers.tar")
	require.NoError(t, err)
	started := false
	gadgetCtx := gadgetcontext.New(ctx, openImageName,
		gadgetcontext.WithDataOperators(fakeKubeManager(), ocihandler.OciHandler),
		gadgetcontext.WithName(openTraceName),
		gadgetcontext.WithOrasReadonlyTarget(store),
		gadgetcontext.WithOnStarted(func() error {
			started = true
			cancel()
			return nil
		}),
	)
	require.NoError(t, gadgetCtx.Run(openGadgetParams(config.Config{EnableFullPathTracing: true})))
	require.True(t, started)
}
