package cel

import (
	"testing"

	"github.com/inspektor-gadget/inspektor-gadget/pkg/datasource"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/gadget-service/api"
	"github.com/kubescape/node-agent/pkg/utils"
	"github.com/kubescape/node-agent/pkg/utils/datasourceevent"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// knownProgramExpr is the shape a rule uses to exclude a known program's own
// file access: it matches on the executable, not on event.comm, which the
// process controls and unrelated programs share (".NET TP Worker").
const knownProgramExpr = `event.exepath == '/app/MyService'`

// newDatasourceOpenExepathEvent builds a synthetic "open" datasource with
// fname and comm and, when exepath is not nil, the trace_open exepath field.
func newDatasourceOpenExepathEvent(t *testing.T, comm string, exepath *string) *datasourceevent.DatasourceEvent {
	t.Helper()

	ds, err := datasource.New(datasource.TypeSingle, "open")
	require.NoError(t, err)

	fnameAcc, err := ds.AddField("fname", api.Kind_String)
	require.NoError(t, err)
	commAcc, err := ds.AddField("comm", api.Kind_String)
	require.NoError(t, err)

	var exepathAcc datasource.FieldAccessor
	if exepath != nil {
		exepathAcc, err = ds.AddField("exepath", api.Kind_String)
		require.NoError(t, err)
	}

	data, err := ds.NewPacketSingle()
	require.NoError(t, err)
	t.Cleanup(func() { ds.Release(data) })

	require.NoError(t, fnameAcc.PutString(data, "/etc/ssl/certs/ca-certificates.crt"))
	require.NoError(t, commAcc.PutString(data, comm))
	if exepath != nil {
		require.NoError(t, exepathAcc.PutString(data, *exepath))
	}

	return &datasourceevent.DatasourceEvent{Datasource: ds, Data: data, EventType: utils.OpenEventType}
}

func TestCELOpenExepath(t *testing.T) {
	str := func(v string) *string { return &v }

	tests := []struct {
		name    string
		comm    string
		exepath *string // nil: the datasource has no exepath field
		known   bool
	}{
		{name: "known program thread-pool thread", comm: ".NET TP Worker", exepath: str("/app/MyService"), known: true},
		{name: "other program with the same thread name", comm: ".NET TP Worker", exepath: str("/app/Other"), known: false},
		{name: "unknown is not the known program", comm: ".NET TP Worker", exepath: str(""), known: false},
		{name: "missing field is not the known program", comm: ".NET TP Worker", exepath: nil, known: false},
	}

	for _, tt := range tests {
		t.Run(tt.name+"/struct", func(t *testing.T) {
			e := &utils.StructEvent{EventType: utils.OpenEventType, Comm: tt.comm, Path: "/etc/ssl/certs/ca-certificates.crt"}
			if tt.exepath != nil {
				e.ExePath = *tt.exepath
			}
			assert.Equal(t, tt.known, evalTTY(t, e, knownProgramExpr))
		})
		t.Run(tt.name+"/datasource", func(t *testing.T) {
			e := newDatasourceOpenExepathEvent(t, tt.comm, tt.exepath)
			assert.Equal(t, tt.known, evalTTYEvent(t, e, utils.OpenEventType, knownProgramExpr))
		})
	}
}
