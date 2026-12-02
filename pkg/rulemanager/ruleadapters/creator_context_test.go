package ruleadapters

import (
	"os"
	"testing"

	"github.com/kubescape/node-agent/pkg/contextdetection"
	"github.com/kubescape/node-agent/pkg/ebpf/events"
	"github.com/kubescape/node-agent/pkg/rulemanager/types"
	"github.com/stretchr/testify/assert"
)

type fakeContextInfo struct {
	ctx contextdetection.EventSourceContext
}

func (f fakeContextInfo) Context() contextdetection.EventSourceContext { return f.ctx }
func (f fakeContextInfo) WorkloadID() string                           { return "test" }

// containerTrigger is a trigger event from a container with an image and a name.
type containerTrigger struct {
	MockEnrichEvent
	image string
	name  string
}

func (c *containerTrigger) GetContainerImage() string { return c.image }
func (c *containerTrigger) GetContainer() string      { return c.name }

func TestSetContextSpecificFields_SourceContext(t *testing.T) {
	hostname, err := os.Hostname()
	assert.NoError(t, err)

	tests := []struct {
		name            string
		source          contextdetection.ContextInfo
		wantContext     contextdetection.EventSourceContext
		wantContainerID string
		wantNodeName    string
	}{
		{
			name:            "ci event keeps the ci context and gets host details",
			source:          fakeContextInfo{ctx: contextdetection.CI},
			wantContext:     contextdetection.CI,
			wantContainerID: "c1",
			wantNodeName:    hostname,
		},
		{
			name:            "host event is unchanged",
			source:          fakeContextInfo{ctx: contextdetection.Host},
			wantContext:     contextdetection.Host,
			wantContainerID: "c1",
			wantNodeName:    hostname,
		},
		{
			name:        "no context defaults to kubernetes",
			source:      nil,
			wantContext: contextdetection.Kubernetes,
		},
	}

	t.Run("ci event from a container gets the container image and name", func(t *testing.T) {
		creator := &RuleFailureCreator{}
		failure := &types.GenericRuleFailure{}
		failure.SetTriggerEvent(&containerTrigger{image: "alpine:3.20", name: "step-ctr"})
		event := &events.EnrichedEvent{ContainerID: "c2", SourceContext: fakeContextInfo{ctx: contextdetection.CI}}

		creator.setContextSpecificFields(failure, event)

		details := failure.GetRuntimeAlertK8sDetails()
		assert.Equal(t, contextdetection.CI, failure.GetSourceContext())
		assert.Equal(t, "c2", details.ContainerID)
		assert.Equal(t, "alpine:3.20", details.Image)
		assert.Equal(t, "step-ctr", details.ContainerName)
	})

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			creator := &RuleFailureCreator{}
			failure := &types.GenericRuleFailure{}
			event := &events.EnrichedEvent{ContainerID: "c1", SourceContext: tt.source}

			creator.setContextSpecificFields(failure, event)

			assert.Equal(t, tt.wantContext, failure.GetSourceContext())
			details := failure.GetRuntimeAlertK8sDetails()
			assert.Equal(t, tt.wantContainerID, details.ContainerID)
			assert.Equal(t, tt.wantNodeName, details.NodeName)
		})
	}
}
