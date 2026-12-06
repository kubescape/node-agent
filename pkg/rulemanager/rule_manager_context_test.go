package rulemanager

import (
	"testing"

	"github.com/kubescape/node-agent/pkg/config"
	"github.com/kubescape/node-agent/pkg/contextdetection"
	"github.com/stretchr/testify/assert"
)

type monitoringTestContext struct {
	ctx contextdetection.EventSourceContext
}

func (m monitoringTestContext) Context() contextdetection.EventSourceContext { return m.ctx }
func (m monitoringTestContext) WorkloadID() string                           { return "test" }

func TestIsMonitoringEnabledForContext(t *testing.T) {
	tests := []struct {
		name       string
		ctx        contextdetection.EventSourceContext
		hostOn     bool
		standalone bool
		expected   bool
	}{
		{name: "ci follows the host switch when on", ctx: contextdetection.CI, hostOn: true, expected: true},
		{name: "ci follows the host switch when off", ctx: contextdetection.CI, hostOn: false, expected: false},
		{name: "host on", ctx: contextdetection.Host, hostOn: true, expected: true},
		{name: "host off", ctx: contextdetection.Host, hostOn: false, expected: false},
		{name: "standalone off", ctx: contextdetection.Standalone, standalone: false, expected: false},
		{name: "kubernetes is always on", ctx: contextdetection.Kubernetes, expected: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rm := &RuleManager{cfg: config.Config{
				HostMonitoringEnabled:       tt.hostOn,
				StandaloneMonitoringEnabled: tt.standalone,
			}}
			assert.Equal(t, tt.expected, rm.isMonitoringEnabledForContext(monitoringTestContext{ctx: tt.ctx}))
		})
	}
}
