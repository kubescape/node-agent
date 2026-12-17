package tracers

import (
	"testing"

	"github.com/inspektor-gadget/inspektor-gadget/pkg/datasource"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/gadget-service/api"
	"github.com/kubescape/node-agent/pkg/config"
	"github.com/kubescape/node-agent/pkg/utils"
	"github.com/stretchr/testify/require"
)

func TestSubscriberHandoffValidation(t *testing.T) {
	drop := func(*utils.DatasourceEvent, string) { t.Error("unexpected drop") }
	h, err := NewSubscriberHandoff(t.Context(), config.SubscriberQueueConfig{}, nil)
	require.NoError(t, err)
	require.Nil(t, h)
	h.Close()
	h, err = NewSubscriberHandoff(t.Context(), config.SubscriberQueueConfig{Mode: "shared", Slots: 1, MaxBytes: 4096}, drop)
	require.NoError(t, err)
	defer h.Close()
	_, err = h.bind(utils.ExitEventType, nil)
	require.ErrorContains(t, err, "no subscriber queue configured")
	for _, cfg := range []config.SubscriberQueueConfig{
		{Mode: "invalid", Slots: 3, MaxBytes: 1 << 20},
		{Mode: "shared", Slots: 0, MaxBytes: 1 << 20},
		{Mode: "perTracer", Slots: 2, MaxBytes: 1 << 20},
		{Mode: "perTracer", Slots: 3, MaxBytes: subscriberOverhead},
	} {
		h, err := NewSubscriberHandoff(t.Context(), cfg, drop)
		require.Error(t, err)
		require.Nil(t, h)
	}
}

func TestSubscriberBytesIncludesUnusedPooledCapacity(t *testing.T) {
	ds, err := datasource.New(datasource.TypeSingle, "pooled")
	require.NoError(t, err)
	data, err := ds.NewPacketSingle()
	require.NoError(t, err)
	defer ds.Release(data)
	raw := data.Raw().(*api.GadgetData)
	raw.Node = "node"
	buffers := [][]byte{make([]byte, 1, 100), make([]byte, 0, 500)}
	raw.Data.Payload = buffers[:1]
	size, ok := subscriberBytes(data)
	require.True(t, ok)
	require.Equal(t, int64(subscriberOverhead+4+2*24+100+500), size)

	// A second packet would exceed the byte budget with a slot still free.
	l := subscriberLane{jobs: make(chan subscriberJob, 2), budget: 2*size - 1}
	event := &utils.DatasourceEvent{Data: data}
	require.True(t, l.offer(event, nil))
	require.False(t, l.offer(event, nil))
	job := <-l.jobs
	require.False(t, l.offer(event, nil), "dispatch keeps its reservation")
	l.used.Add(-job.bytes)
	require.True(t, l.offer(event, nil))
	require.Equal(t, size, l.used.Load())
}
