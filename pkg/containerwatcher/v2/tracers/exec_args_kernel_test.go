package tracers

import (
	"context"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/inspektor-gadget/inspektor-gadget/pkg/datasource"
	gadgetcontext "github.com/inspektor-gadget/inspektor-gadget/pkg/gadget-context"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/operators"
	ocihandler "github.com/inspektor-gadget/inspektor-gadget/pkg/operators/oci-handler"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/operators/simple"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/runtime/local"
	"github.com/kubescape/node-agent/pkg/utils"
	"github.com/stretchr/testify/require"
	orasoci "oras.land/oras-go/v2/content/oci"
)

// TestExecArgsDecodedByTheOperator runs the trace_exec image from tracers.tar
// with the exec tracer's NewExecOperator, and checks that argv comes back with
// its boundaries, an argument holding a space and one holding the separator
// (U+00A0) included. The vendored trace_exec has no wasm module: the operator
// alone turns the gadget's NUL-separated args buffer into the args field.
func TestExecArgsDecodedByTheOperator(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root to load the gadget")
	}
	store, err := orasoci.NewFromTar(context.Background(), "../../../../tracers.tar")
	require.NoError(t, err)

	marker := "na-exec-args-probe"
	want := []string{"/bin/echo", marker, "b c", "d e", ""}

	var mu sync.Mutex
	var got []string
	capture := simple.New("capture",
		simple.OnInit(func(gadgetCtx operators.GadgetContext) error {
			ds := gadgetCtx.GetDataSources()["exec"]
			args := ds.GetField("args")
			return ds.Subscribe(func(_ datasource.DataSource, data datasource.Data) error {
				s, _ := args.String(data)
				if split := utils.SplitExecArgs(s); slices.Contains(split, marker) {
					mu.Lock()
					got = split
					mu.Unlock()
				}
				return nil
			}, 100)
		}),
		simple.WithPriority(2),
	)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	gadgetCtx := gadgetcontext.New(ctx, execImageName,
		gadgetcontext.WithDataOperators(ocihandler.OciHandler, NewExecOperator(), capture),
		gadgetcontext.WithName(execTraceName), gadgetcontext.WithOrasReadonlyTarget(store))
	rt := local.New()
	require.NoError(t, rt.Init(nil))
	done := make(chan error, 1)
	go func() { done <- rt.RunGadget(gadgetCtx, nil, map[string]string{}) }()
	defer func() {
		gadgetCtx.Cancel()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Log("gadget did not stop within 10 s")
		}
	}()

	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		_ = exec.Command(want[0], want[1:]...).Run()
		mu.Lock()
		g := got
		mu.Unlock()
		if g != nil {
			require.Equal(t, want, g, "argv: %q", strings.Join(g, "|"))
			return
		}
		time.Sleep(200 * time.Millisecond)
	}
	t.Fatal("no exec event with the probe's argv arrived")
}
