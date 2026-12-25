package datasourceevent

import (
	"testing"

	"github.com/inspektor-gadget/inspektor-gadget/pkg/datasource"
	"github.com/kubescape/node-agent/pkg/utils"
	"github.com/kubescape/storage/pkg/apis/softwarecomposition/consts"
	"github.com/stretchr/testify/assert"
)

const nbsp = "\u00a0"

type mockFieldAccessor struct {
	datasource.FieldAccessor
	val uint8
}

func (m *mockFieldAccessor) Uint8(_ datasource.Data) (uint8, error) {
	return m.val, nil
}

type mockDataSource struct {
	datasource.DataSource
	fields map[string]datasource.FieldAccessor
}

func (m *mockDataSource) GetField(name string) datasource.FieldAccessor {
	return m.fields[name]
}

func TestDatasourceEventGetDirection(t *testing.T) {
	// Create mock datasource that has a field "egress" returning a mockFieldAccessor
	dsOutgoing := &mockDataSource{
		fields: map[string]datasource.FieldAccessor{
			"egress": &mockFieldAccessor{val: 1},
		},
	}
	dsHost := &mockDataSource{
		fields: map[string]datasource.FieldAccessor{
			"egress": &mockFieldAccessor{val: 0},
		},
	}

	tests := []struct {
		name      string
		event     *DatasourceEvent
		expectDir consts.NetworkDirection
	}{
		{
			name: "Network event with egress=1 maps to Outbound",
			event: &DatasourceEvent{
				EventType:  utils.NetworkEventType,
				Datasource: dsOutgoing,
			},
			expectDir: consts.Outbound,
		},
		{
			name: "Network event with egress=0 maps to Inbound",
			event: &DatasourceEvent{
				EventType:  utils.NetworkEventType,
				Datasource: dsHost,
			},
			expectDir: consts.Inbound,
		},
		{
			name: "Non-network event doesn't map egress to outbound",
			event: &DatasourceEvent{
				EventType:  utils.HTTPEventType,
				Datasource: dsOutgoing,
			},
			expectDir: "",
		},
		{
			name: "HTTP event with explicit direction Inbound",
			event: &DatasourceEvent{
				EventType: utils.HTTPEventType,
				Direction: consts.Inbound,
			},
			expectDir: consts.Inbound,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Clear package-level fieldCaches maps so we don't bleed cache between tests
			fieldCaches.Range(func(key, _ any) bool {
				fieldCaches.Delete(key)
				return true
			})
			assert.Equal(t, tt.expectDir, tt.event.GetDirection())
		})
	}
}

type mockStringFieldAccessor struct {
	datasource.FieldAccessor
	val string
}

func (m *mockStringFieldAccessor) String(datasource.Data) (string, error) {
	return m.val, nil
}

func TestDatasourceEventExecFields(t *testing.T) {
	fieldCaches.Range(func(key, _ any) bool {
		fieldCaches.Delete(key)
		return true
	})
	t.Cleanup(func() {
		fieldCaches.Range(func(key, _ any) bool {
			fieldCaches.Delete(key)
			return true
		})
	})
	e := &DatasourceEvent{
		EventType: utils.ExecveEventType,
		Datasource: &mockDataSource{fields: map[string]datasource.FieldAccessor{
			"args":    &mockStringFieldAccessor{val: ""},
			"file":    &mockStringFieldAccessor{val: "/app/../app/run.sh"},
			"exepath": &mockStringFieldAccessor{val: "/usr/bin/dash"},
		}},
	}
	assert.Nil(t, e.GetArgs())
	assert.Equal(t, "/app/run.sh", e.GetFile())
	assert.Equal(t, "/app/run.sh", utils.GetExecPathFromEvent(e))
}

func TestDatasourceEventGetArgsKeepsSeparator(t *testing.T) {
	clearCaches := func() {
		fieldCaches.Range(func(key, _ any) bool {
			fieldCaches.Delete(key)
			return true
		})
	}
	clearCaches()
	t.Cleanup(clearCaches)

	argv := []string{"/bin/dash", "-c", "x" + nbsp + "y", `C:\path`}
	e := &DatasourceEvent{
		EventType: utils.ExecveEventType,
		Datasource: &mockDataSource{fields: map[string]datasource.FieldAccessor{
			"args": &mockStringFieldAccessor{val: utils.JoinExecArgs(argv)},
		}},
	}
	assert.Equal(t, argv, e.GetArgs())
}
