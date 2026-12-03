package integration

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	mapset "github.com/deckarep/golang-set/v2"
	"github.com/goradd/maps"
	"github.com/kubescape/node-agent/pkg/containerwatcher"
	"github.com/kubescape/node-agent/pkg/ebpf/events"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
	"github.com/kubescape/node-agent/pkg/utils"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

type fileWriteSink struct {
	mu   sync.Mutex
	rows []sandboxpolicy.FileWriteActivityRow
}

func (s *fileWriteSink) ReportEvent(utils.EventType, utils.K8sEvent) {}
func (s *fileWriteSink) ReportFileWriteActivity(rows []sandboxpolicy.FileWriteActivityRow) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.rows = append(s.rows, rows...)
}

// The Service wiring of the file-write activity counter: a bad cap warns and
// falls back to the defaults, the counter is registered for open events, an
// annotation-only edit of the policy (same generation) selects the container
// on the next refresh, Start runs the counter, and Close delivers the open
// hour to the file receivers.
func TestServiceFileWriteActivityWiring(t *testing.T) {
	s, _ := testService(t)
	binding := serviceBinding()
	s.snapshot = func(context.Context) ([]sandboxpolicy.Binding, error) {
		return []sandboxpolicy.Binding{binding}, nil
	}
	receivers := maps.NewSafeMap[utils.EventType, mapset.Set[containerwatcher.GenericEventReceiver]]()
	sink := &fileWriteSink{}
	receivers.Set(utils.FileAuthorizationEventType, mapset.NewSet[containerwatcher.GenericEventReceiver](sink))
	var warnings []string
	options := ServiceOptions{
		Receivers:         receivers,
		OnWarning:         func(err error) { warnings = append(warnings, err.Error()) },
		FileWriteActivity: sandboxpolicy.FileWriteActivityLimits{MaxPathsPerContainer: 5000, MaxFilesPerDirectory: 20, MaxContainers: 250},
	}
	fileWrites, err := newServiceFileWrites(options, s.Controller.FileWriteActivityBinding)
	if err != nil {
		t.Fatal(err)
	}
	if len(warnings) != 1 || !strings.Contains(warnings[0], "maxPathsPerContainerHour") || !strings.Contains(warnings[0], "using the defaults") {
		t.Fatalf("bad cap warnings: %q", warnings)
	}
	s.fileWrites = fileWrites
	opens, ok := receivers.Load(utils.OpenEventType)
	if !ok || !opens.Contains(fileWrites) {
		t.Fatal("counter not registered for open events")
	}

	s.refresh(t.Context())
	if _, ok := s.Controller.FileWriteActivityBinding(binding.ContainerID); ok {
		t.Fatal("selected without the annotation")
	}
	policies := s.options.Dynamic.Resource(sandboxpolicy.PolicyGVR).Namespace("ns")
	p, err := policies.Get(t.Context(), "test", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	p.SetAnnotations(map[string]string{sandboxpolicy.FileWriteActivityAnnotation: "true"})
	if _, err := policies.Update(t.Context(), p, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	s.ModifyHandler(t.Context(), p)
	s.refresh(t.Context())
	if _, ok := s.Controller.FileWriteActivityBinding(binding.ContainerID); !ok {
		t.Fatal("an annotation-only edit did not select the container after refresh")
	}

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	if err := s.Start(ctx); err != nil {
		t.Fatal(err)
	}
	fileWrites.ReportEnrichedEvent(&events.EnrichedEvent{
		ContainerID: binding.ContainerID,
		Timestamp:   time.Now(),
		Event:       &utils.StructEvent{EventType: utils.OpenEventType, ContainerID: binding.ContainerID, FullPath: "/app/out.log", FullPathTracing: true, FlagsRaw: utils.O_WRONLY},
	})
	closeCtx, closeCancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer closeCancel()
	if err := s.Close(closeCtx); err != nil {
		t.Fatal(err)
	}
	sink.mu.Lock()
	defer sink.mu.Unlock()
	if len(sink.rows) != 1 || sink.rows[0].Path != "/app/out.log" || sink.rows[0].Count != 1 || sink.rows[0].Binding.PodUID != binding.PodUID {
		t.Fatalf("rows delivered at Close: %+v", sink.rows)
	}
}

// Close without Start does not wait for a counter that never ran.
func TestServiceCloseBeforeStartSkipsFileWriteWait(t *testing.T) {
	s, _ := testService(t)
	fileWrites, err := newServiceFileWrites(ServiceOptions{}, s.Controller.FileWriteActivityBinding)
	if err != nil {
		t.Fatal(err)
	}
	s.fileWrites = fileWrites
	start := time.Now()
	if err := s.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	if waited := time.Since(start); waited > time.Second {
		t.Fatalf("Close waited %s for a counter that never ran", waited)
	}
}
