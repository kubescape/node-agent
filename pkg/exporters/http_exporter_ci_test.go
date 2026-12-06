package exporters

import (
	"encoding/json"
	"testing"

	"github.com/armosec/armoapi-go/armotypes"
	"github.com/kubescape/node-agent/pkg/rulemanager/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestCreateRuleAlertCI checks that the CI job context of a rule failure reaches the
// runtime alert unchanged, and that an alert without one has no "ci" key at all.
func TestCreateRuleAlertCI(t *testing.T) {
	exporter, err := NewHTTPExporter(HTTPExporterConfig{URL: "http://localhost:0"}, "cluster", "node", nil, "", armotypes.AlertSourcePlatformK8sAgent)
	require.NoError(t, err)

	ci := &armotypes.CIIdentity{
		Provider: armotypes.CIProviderGitHub,
		GitHub: &armotypes.GitHubCIIdentity{
			RunnerName: "arc-k8s-test-runner-6qn6k",
			RunID:      46582544654,
			Attempt:    1,
			Job:        "k8s_container",
		},
	}

	t.Run("with CI", func(t *testing.T) {
		failure := &types.GenericRuleFailure{RuleID: "R1042"}
		failure.SetCI(ci)

		alert := exporter.createRuleAlert(failure)
		assert.Equal(t, ci, alert.CI)

		raw := marshalToMap(t, alert)
		want, err := json.Marshal(ci)
		require.NoError(t, err)
		got, err := json.Marshal(raw["ci"])
		require.NoError(t, err)
		assert.JSONEq(t, string(want), string(got))
	})

	t.Run("without CI", func(t *testing.T) {
		alert := exporter.createRuleAlert(&types.GenericRuleFailure{RuleID: "R1042"})
		assert.Nil(t, alert.CI)

		raw := marshalToMap(t, alert)
		_, present := raw["ci"]
		assert.False(t, present, "an alert without CI context must not carry a ci key")
	})
}

func marshalToMap(t *testing.T, alert armotypes.RuntimeAlert) map[string]any {
	t.Helper()
	body, err := json.Marshal(alert)
	require.NoError(t, err)
	var raw map[string]any
	require.NoError(t, json.Unmarshal(body, &raw))
	return raw
}
