package containerwatcher

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/armosec/armoapi-go/armotypes"
	containercollection "github.com/inspektor-gadget/inspektor-gadget/pkg/container-collection"
	"github.com/kubescape/go-logger"
	"github.com/kubescape/node-agent/pkg/config"
	"github.com/kubescape/node-agent/pkg/metricsmanager"
	"github.com/kubescape/workerpool"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestContainerCallbackAsync_StandaloneDoesNotAcquirePodData(t *testing.T) {
	// Cancellation makes the synchronous metadata acquisition fail immediately;
	// it must still report an error for an addressable Pod, even before container
	// name enrichment. Names, labels or sandbox IDs alone cannot address a Pod.
	// Standalone registration must never enter that acquisition path.
	cases := []struct {
		name      string
		metadata  func(*containercollection.Container)
		wantError bool
	}{
		{"standalone", func(*containercollection.Container) {}, false},
		{"namespace", func(c *containercollection.Container) { c.K8s.Namespace = "test" }, false},
		{"pod", func(c *containercollection.Container) { c.K8s.PodName = "test" }, false},
		{"container name", func(c *containercollection.Container) { c.K8s.ContainerName = "test" }, false},
		{"UID", func(c *containercollection.Container) { c.K8s.PodUID = "test-uid" }, false},
		{"labels", func(c *containercollection.Container) { c.K8s.PodLabels = map[string]string{"app": "test"} }, false},
		{"sandbox", func(c *containercollection.Container) { c.SandboxId = "test-sandbox" }, false},
		{"addressable Pod", func(c *containercollection.Container) { c.K8s.Namespace = "test"; c.K8s.PodName = "test" }, true},
	}
	log := logger.L()
	level := log.GetLevel()
	require.NoError(t, log.SetLevel("error"))
	t.Cleanup(func() { log.SetWriter(os.Stderr); _ = log.SetLevel(level) })
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			output, err := os.CreateTemp(t.TempDir(), "log")
			require.NoError(t, err)
			t.Cleanup(func() { _ = output.Close() })
			log.SetWriter(output)
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			cw := &ContainerWatcher{ctx: ctx, cfg: config.Config{NamespaceFilterFile: "namespaces"}, metrics: metricsmanager.NewMetricsMock()}
			c := &containercollection.Container{}
			c.Runtime.ContainerID = "runtime-test"
			c.Runtime.ContainerPID = uint32(os.Getpid())
			tc.metadata(c)
			cw.containerCallbackAsync(containercollection.PubSubEvent{Type: containercollection.EventTypeAddContainer, Container: c})
			data, err := os.ReadFile(output.Name())
			require.NoError(t, err)
			if tc.wantError {
				assert.Contains(t, string(data), "error getting shared watched container data")
			} else {
				assert.Empty(t, string(data), "standalone registration must not try to acquire Pod metadata")
			}
		})
	}
}

// An empty entry of excludeNamespaces, in the config file or in the environment variable, keeps standalone containers out, but not the host.
func TestContainerCallback_EmptyNamespaceExclusion(t *testing.T) {
	for _, tt := range []struct {
		file, env string
		want      []string
	}{
		{`{}`, "", []string{"standalone", armotypes.HostContainerID}},
		{`{"excludeNamespaces": [""]}`, "", []string{armotypes.HostContainerID}},
		{`{"excludeNamespaces": ["monitoring"]}`, "kube-system,", []string{armotypes.HostContainerID}},
	} {
		t.Run(tt.file+tt.env, func(t *testing.T) {
			t.Setenv("EXCLUDENAMESPACES", tt.env)
			t.Setenv("INCLUDENAMESPACES", "")
			viper.Reset()
			t.Cleanup(viper.Reset)
			dir := t.TempDir()
			require.NoError(t, os.WriteFile(filepath.Join(dir, "config.json"), []byte(tt.file), 0o644))
			cfg, err := config.LoadConfig(dir)
			require.NoError(t, err)

			var got []string
			cw := &ContainerWatcher{
				cfg:                 cfg,
				containerCollection: &containercollection.ContainerCollection{},
				objectCache:         &countingObjectCache{k8sCache: &countingK8sObjectCache{}},
				metrics:             metricsmanager.NewMetricsMock(),
				pool:                workerpool.New(1),
			}
			cw.callbacks = []containercollection.FuncNotify{func(notif containercollection.PubSubEvent) {
				got = append(got, notif.Container.Runtime.ContainerID)
			}}
			for _, id := range []string{"standalone", armotypes.HostContainerID} {
				container := &containercollection.Container{}
				container.Runtime.ContainerID = id
				cw.containerCallback(containercollection.PubSubEvent{Type: containercollection.EventTypeAddContainer, Container: container})
			}
			cw.pool.StopWait()
			assert.Equal(t, tt.want, got)
		})
	}
}
