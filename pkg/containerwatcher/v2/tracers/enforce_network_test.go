package tracers

import (
	"context"
	"slices"
	"testing"

	gadgetcontext "github.com/inspektor-gadget/inspektor-gadget/pkg/gadget-context"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/gadget-service/api"
	apihelpers "github.com/inspektor-gadget/inspektor-gadget/pkg/gadget-service/api-helpers"
	ocihandler "github.com/inspektor-gadget/inspektor-gadget/pkg/operators/oci-handler"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	orasoci "oras.land/oras-go/v2/content/oci"
)

// The sandbox network verdict: dst is the destination of an egress hook,
// local the local address of a listen hook (pkg/sandboxpolicy/igbackend
// network_native.go reads both).
func TestEnforceNetworkFields(t *testing.T) {
	expectedFields := map[string][]string{
		"verdict": {
			"generation",
			"cgroup",
			"deny",
			"mode",
			"host_pid",
			"rule_id",
			"origin_id",
			"is_default",
			"slot",
			"comm",
			"hook_raw",
			"hook",
			"dst",
			"dst.addr_raw",
			"dst.addr_raw.v4",
			"dst.addr_raw.v6",
			"dst.port",
			"dst.proto_raw",
			"dst.version",
			"local",
			"local.addr_raw",
			"local.addr_raw.v4",
			"local.addr_raw.v6",
			"local.port",
			"local.proto_raw",
			"local.version",
		},
	}
	ociStore, err := orasoci.NewFromTar(context.Background(), "../../../../tracers.tar")
	require.NoError(t, err)
	// An enforcement gadget (behavior mutator) needs allow-enforcement.
	handler := ocihandler.New()
	params := apihelpers.ToParamDescs(handler.GlobalParams()).ToParams()
	require.NoError(t, params.Set("allow-enforcement", "true"))
	require.NoError(t, handler.Init(params))
	gadgetCtx := gadgetcontext.New(
		context.TODO(),
		"ghcr.io/inspektor-gadget/gadget/enforce_network:latest",
		gadgetcontext.WithDataOperators(handler),
		gadgetcontext.WithName("enforce_network"),
		gadgetcontext.WithOrasReadonlyTarget(ociStore),
	)
	operator, err := handler.InstantiateDataOperator(gadgetCtx, api.ParamValues{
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
