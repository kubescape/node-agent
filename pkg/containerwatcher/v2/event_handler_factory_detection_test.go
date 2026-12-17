package containerwatcher

import (
	"testing"

	"github.com/kubescape/node-agent/pkg/dedupcache"
	"github.com/kubescape/node-agent/pkg/ebpf/events"
	"github.com/kubescape/node-agent/pkg/utils"
	"github.com/stretchr/testify/require"
)

// Detection workers rely on the general cache classifying repeats while
// still forwarding them to the rule manager. DNS rule-only events differ.
func TestDetectionDuplicatesReachRules(t *testing.T) {
	for _, typ := range []utils.EventType{utils.OpenEventType, utils.SSHEventType} {
		t.Run(string(typ), func(t *testing.T) {
			f := newDNSDispatchFixture(t, dedupcache.NewDedupCache(10))
			for range 2 {
				f.factory.ProcessEvent(&events.EnrichedEvent{
					Event:       &utils.StructEvent{EventType: typ, ContainerID: f.containerID, Pid: 42, Path: "/tmp/file", DstIP: "192.0.2.1", DstPort: 22},
					ContainerID: f.containerID, MountNamespaceID: 1001, DedupBucket: 1,
				})
			}
			require.Len(t, f.rules.received, 2)
			require.False(t, f.rules.received[0].Duplicate)
			require.True(t, f.rules.received[1].Duplicate)
		})
	}
}
