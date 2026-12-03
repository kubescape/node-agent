package tracers

import (
	"context"
	"testing"

	gadgetcontext "github.com/inspektor-gadget/inspektor-gadget/pkg/gadget-context"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/operators"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/operators/socketenricher"
	socketsmap "github.com/inspektor-gadget/inspektor-gadget/pkg/socketenricher"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The failure the gateway-only mode hit: a nil enricher handed to trace_dns panics in PreStart.
func TestNilSocketEnricherPanicsInTheGadget(t *testing.T) {
	gadgetCtx := gadgetcontext.New(context.Background(), dnsImageName)
	gadgetCtx.SetVar(socketsmap.SocketsMapName, struct{}{})
	var nilEnricher *socketenricher.SocketEnricher
	instance, err := nilEnricher.InstantiateDataOperator(gadgetCtx, nil)
	require.NoError(t, err)
	preStart, ok := instance.(operators.PreStart)
	require.True(t, ok)
	assert.Panics(t, func() { _ = preStart.PreStart(gadgetCtx) })
}

func TestDNSTracerLeavesOutANilSocketEnricher(t *testing.T) {
	dt := NewDNSTracer(nil, nil, nil, nil, nil, nil)
	for _, op := range dt.dataOperators() {
		if e, ok := op.(*socketenricher.SocketEnricher); ok {
			t.Errorf("a socket enricher (%p) is in the operators although none was given", e)
		}
	}
	enricher := &socketenricher.SocketEnricher{}
	dt = NewDNSTracer(nil, nil, nil, nil, nil, enricher)
	assert.Contains(t, dt.dataOperators(), operators.DataOperator(enricher))
}
