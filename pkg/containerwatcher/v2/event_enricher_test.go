package containerwatcher

import (
	"testing"
	"time"

	"github.com/armosec/armoapi-go/armotypes"
	"github.com/kubescape/node-agent/pkg/processtree"
	"github.com/kubescape/node-agent/pkg/utils"
	"github.com/stretchr/testify/require"
)

type recordingProcessTreeManager struct {
	*processtree.ProcessTreeManagerMock
	reports     int
	branchCalls int
}

func (m *recordingProcessTreeManager) ReportEvent(utils.EventType, utils.K8sEvent) error {
	m.reports++
	return nil
}

func (m *recordingProcessTreeManager) GetContainerProcessTree(string, uint32, bool) (armotypes.Process, error) {
	m.branchCalls++
	return armotypes.Process{}, nil
}

func TestEventEnricherExitWithEmptyContainerIDStillReportsEvent(t *testing.T) {
	ptm := &recordingProcessTreeManager{ProcessTreeManagerMock: processtree.NewProcessTreeManagerMock()}
	enricher := NewEventEnricher(ptm)
	event := &utils.StructEvent{
		EventType:   utils.ExitEventType,
		ContainerID: "",
		Pid:         100,
		Timestamp:   time.Now().UnixNano(),
	}

	enriched := enricher.EnrichEvents(EventEntry{
		EventType:   utils.ExitEventType,
		Event:       event,
		Timestamp:   time.Now(),
		ContainerID: "",
		ProcessID:   100,
	})

	require.Equal(t, 1, ptm.reports, "the exit must still reach the process tree for cleanup")
	require.Zero(t, ptm.branchCalls, "no container branch can be built without an unambiguous owner")
	require.Zero(t, enriched.ProcessTree.PID)
	require.Empty(t, enriched.ContainerID)

	ptm.reports = 0
	ptm.branchCalls = 0
	enricher.EnrichEvents(EventEntry{
		EventType:   utils.ExitEventType,
		Event:       &utils.StructEvent{EventType: utils.ExitEventType, ContainerID: "container-1", Pid: 101},
		Timestamp:   time.Now(),
		ContainerID: "container-1",
		ProcessID:   101,
	})
	require.Equal(t, 1, ptm.reports)
	require.Equal(t, 1, ptm.branchCalls, "a known container still gets its process-tree branch")
}
