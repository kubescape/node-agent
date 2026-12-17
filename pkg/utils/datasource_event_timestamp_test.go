package utils

import (
	"testing"

	"github.com/inspektor-gadget/inspektor-gadget/pkg/datasource"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/gadget-service/api"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/gadgets"
	"github.com/stretchr/testify/require"
)

func TestDetectionKernelTimestamp(t *testing.T) {
	ds, err := datasource.New(datasource.TypeSingle, "exec")
	require.NoError(t, err)
	field, err := ds.AddField("timestamp_raw", api.Kind_Uint64)
	require.NoError(t, err)
	data, err := ds.NewPacketSingle()
	require.NoError(t, err)
	defer ds.Release(data)
	e := &DatasourceEvent{Data: data, Datasource: ds, EventType: ExecveEventType}
	require.NoError(t, field.PutUint64(data, 0))
	require.Zero(t, e.KernelTimestamp())
	require.NoError(t, field.PutUint64(data, 12345))
	require.Equal(t, int64(gadgets.WallTimeFromBootTime(12345)), e.KernelTimestamp())
	require.Zero(t, newExecEvent(t, ttyFields{}).KernelTimestamp(), "missing field on another datasource of the same type")
}
