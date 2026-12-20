package datasourceevent

import (
	"testing"

	"github.com/inspektor-gadget/inspektor-gadget/pkg/datasource"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/gadget-service/api"
	"github.com/stretchr/testify/require"
)

// TestDatasourceEventCarriesNoLostSamples pins the fact that
// ContainerWatcher.EbpfEventsDroppedAsOf relies on: no event from the pinned
// inspektor-gadget fork carries a lost-sample count, so the profile_drop part
// of the count, which asOf does not cover, is always 0. If this fails after a
// re-pin, the fork started carrying losses on events: that source must hold
// datasource.LostDataCheckedAt until its carried losses are counted (as perf
// buffer tracers do), and docs/features/ebpf-drop-count.md must be updated.
func TestDatasourceEventCarriesNoLostSamples(t *testing.T) {
	for _, typ := range []datasource.Type{datasource.TypeSingle, datasource.TypeArray} {
		ds, err := datasource.New(typ, "lost")
		require.NoError(t, err)
		_, err = ds.AddField("comm", api.Kind_String)
		require.NoError(t, err)

		var data datasource.Data
		switch typ {
		case datasource.TypeSingle:
			p, err := ds.NewPacketSingle()
			require.NoError(t, err)
			t.Cleanup(func() { ds.Release(p) })
			data = p
		case datasource.TypeArray:
			arr, err := ds.NewPacketArray()
			require.NoError(t, err)
			t.Cleanup(func() { ds.Release(arr) })
			d := arr.New()
			t.Cleanup(func() { arr.Release(d) })
			data = d
		}

		ev := &DatasourceEvent{Data: data, Datasource: ds}
		require.Zero(t, ev.LostSampleCount(), "type %v", typ)
		require.False(t, ev.HasDroppedEvents(), "type %v", typ)
	}
}
