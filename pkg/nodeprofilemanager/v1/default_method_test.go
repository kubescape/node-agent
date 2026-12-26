package nodeprofilemanager

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/armosec/armoapi-go/armotypes"
	"github.com/armosec/utils-k8s-go/armometadata"
	"github.com/kubescape/node-agent/pkg/config"
	"github.com/kubescape/node-agent/pkg/objectcache"
	"github.com/kubescape/node-agent/pkg/rulemanager"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The method is optional in config.json and its documented default is POST.
func TestSendProfile_MethodFromLoadedConfig(t *testing.T) {
	for _, tc := range []struct{ name, method, want string }{
		{"not set", "", http.MethodPost},
		{"empty", `, "method": ""`, http.MethodPost},
		{"set", `, "method": "PUT"`, http.MethodPut},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var got string
			server := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { got = r.Method }))
			defer server.Close()
			viper.Reset()
			t.Cleanup(viper.Reset)
			dir := t.TempDir()
			body := `{"exporters": {"httpExporterConfig": {"url": "` + server.URL + `"` + tc.method + `}}}`
			require.NoError(t, os.WriteFile(filepath.Join(dir, "config.json"), []byte(body), 0o600))
			cfg, err := config.LoadConfig(dir)
			require.NoError(t, err)

			npm := NewNodeProfileManager(cfg, armometadata.ClusterConfig{}, "test-node", &objectcache.K8sObjectCacheMock{}, rulemanager.CreateRuleManagerMock(), nil)
			require.NoError(t, npm.sendProfile(&armotypes.NodeProfile{}))
			assert.Equal(t, tc.want, got)
		})
	}
}
