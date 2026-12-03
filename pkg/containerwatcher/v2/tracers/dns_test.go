package tracers

import (
	"context"
	"slices"
	"testing"

	"github.com/inspektor-gadget/inspektor-gadget/pkg/datasource"
	gadgetcontext "github.com/inspektor-gadget/inspektor-gadget/pkg/gadget-context"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/gadget-service/api"
	ocihandler "github.com/inspektor-gadget/inspektor-gadget/pkg/operators/oci-handler"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	orasoci "oras.land/oras-go/v2/content/oci"
)

func TestDnsFields(t *testing.T) {
	expectedFields := map[string][]string{
		"dns": {
			"addresses",
			"cwd",
			"data",
			"data_len",
			"dns_off",
			"dst",
			"dst.addr_raw",
			"dst.addr_raw.v4",
			"dst.addr_raw.v6",
			"dst.port",
			"dst.proto_raw",
			"dst.version",
			"exepath",
			"id",
			"latency_ns_raw",
			"name",
			"nameserver",
			"nameserver.addr_raw",
			"nameserver.addr_raw.v4",
			"nameserver.addr_raw.v6",
			"nameserver.version",
			"netns_id",
			"num_answers",
			"pkt_type",
			"pkt_type_raw",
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
			"qr",
			"qr_raw",
			"qtype",
			"qtype_raw",
			"ra",
			"rcode",
			"rcode_raw",
			"rd",
			"src",
			"src.addr_raw",
			"src.addr_raw.v4",
			"src.addr_raw.v6",
			"src.port",
			"src.proto_raw",
			"src.version",
			"tc",
			"timestamp_raw",
		},
	}
	ociStore, err := orasoci.NewFromTar(context.Background(), "../../../../tracers.tar")
	require.NoError(t, err)
	gadgetCtx := gadgetcontext.New(
		context.TODO(),
		// This is the image that contains the gadget we want to run.
		dnsImageName,
		// List of operators that will be run with the gadget
		gadgetcontext.WithDataOperators(
			ocihandler.OciHandler, // pass singleton instance of the oci-handler
		),
		gadgetcontext.WithName(dnsTraceName),
		gadgetcontext.WithOrasReadonlyTarget(ociStore),
	)
	operator, err := ocihandler.OciHandler.InstantiateDataOperator(gadgetCtx, api.ParamValues{
		"validate-metadata": "true",
		"pull":              "missing",
		"annotate":          "",
	})
	require.NoError(t, err)
	defer operator.Close(gadgetCtx)
	dnsOperator, err := NewDnsOperator().InstantiateDataOperator(gadgetCtx, api.ParamValues{})
	require.NoError(t, err)
	defer dnsOperator.Close(gadgetCtx)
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

// The gateway's DNS operator adds the fields its hook reads, as unsigned integers of any width;
// the runtime tracer's operator (TestDnsFields) does not.
func TestDnsGatewayFields(t *testing.T) {
	ociStore, err := orasoci.NewFromTar(context.Background(), "../../../../tracers.tar")
	require.NoError(t, err)
	gadgetCtx := gadgetcontext.New(context.TODO(), dnsImageName,
		gadgetcontext.WithDataOperators(ocihandler.OciHandler), gadgetcontext.WithName(dnsGatewayTraceName), gadgetcontext.WithOrasReadonlyTarget(ociStore))
	operator, err := ocihandler.OciHandler.InstantiateDataOperator(gadgetCtx, api.ParamValues{"validate-metadata": "true", "pull": "missing", "annotate": ""})
	require.NoError(t, err)
	defer func() { _ = operator.Close(gadgetCtx) }()
	dnsOperator, err := newGatewayDnsOperator().InstantiateDataOperator(gadgetCtx, api.ParamValues{})
	require.NoError(t, err)
	defer func() { _ = dnsOperator.Close(gadgetCtx) }()
	dataSources := gadgetCtx.GetDataSources()
	// The answer hook reads these as unsigned integers of any width; the gadget must keep them so.
	f := lookupDNSFields(dataSources["dns"])
	unsigned := []api.Kind{api.Kind_Uint8, api.Kind_Uint16, api.Kind_Uint32, api.Kind_Uint64}
	for name, acc := range map[string]datasource.FieldAccessor{"answer_ttl": f.ttl, "id_raw": f.id, "pkt_type_raw": f.pktType, "netns_id": f.netns,
		"src.port": f.srcPort, "dst.port": f.dstPort, "nameserver.version": f.nsVersion, "nameserver.addr_raw.v4": f.nsV4} {
		if assert.NotNil(t, acc, name) {
			assert.Contains(t, unsigned, acc.Type(), name)
		}
	}
	if assert.NotNil(t, f.nsV6) {
		assert.Equal(t, uint32(16), f.nsV6.Size(), "nameserver.addr_raw.v6")
	}
}
