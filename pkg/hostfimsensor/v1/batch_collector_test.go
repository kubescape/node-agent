//go:build linux

package hostfimsensor

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"

	fimtypes "github.com/kubescape/node-agent/pkg/hostfimsensor"
	"github.com/kubescape/node-agent/pkg/malwaremanager"
	"github.com/kubescape/node-agent/pkg/rulemanager/types"
)

type blockingFimExporter struct {
	entered   chan int
	completed chan int
	releases  []<-chan struct{}
	calls     atomic.Int32
}

func (e *blockingFimExporter) SendRuleAlert(types.RuleFailure)               {}
func (e *blockingFimExporter) SendMalwareAlert(malwaremanager.MalwareResult) {}
func (e *blockingFimExporter) SendFimAlerts([]fimtypes.FimEvent) {
	index := int(e.calls.Add(1)) - 1
	e.entered <- index
	<-e.releases[index]
	e.completed <- index
}

func TestBatchCollectorStopWaitsForInFlightExport(t *testing.T) {
	release := make(chan struct{})
	var releaseOnce sync.Once
	allowExportToFinish := func() { releaseOnce.Do(func() { close(release) }) }
	t.Cleanup(allowExportToFinish)

	exporter := &blockingFimExporter{entered: make(chan int, 1), completed: make(chan int, 1), releases: []<-chan struct{}{release}}
	collector := newBatchCollector(exporter, 1, time.Hour)
	collector.start()
	collector.addEvent(&fimtypes.FimEventImpl{Path: "/etc/test", EventType: fimtypes.FimEventTypeCreate})

	select {
	case <-exporter.entered:
	case <-time.After(time.Second):
		t.Fatal("batch collector did not start the exporter call")
	}

	stopped := make(chan struct{})
	go func() {
		collector.stop()
		close(stopped)
	}()
	select {
	case <-collector.stopWaitStarted:
	case <-time.After(time.Second):
		t.Fatal("batch collector did not begin waiting for its exporter call")
	}
	select {
	case <-stopped:
		t.Fatal("batch collector returned from Stop before the exporter call finished")
	default:
	}

	allowExportToFinish()
	select {
	case <-stopped:
	case <-time.After(time.Second):
		t.Fatal("batch collector did not stop after the exporter call finished")
	}
}

func TestBatchCollectorStopWaitsForAllInFlightExports(t *testing.T) {
	firstRelease, secondRelease := make(chan struct{}), make(chan struct{})
	var releaseOnce [2]sync.Once
	allowExportToFinish := func(index int) {
		releaseOnce[index].Do(func() { close([]chan struct{}{firstRelease, secondRelease}[index]) })
	}
	t.Cleanup(func() { allowExportToFinish(0); allowExportToFinish(1) })

	exporter := &blockingFimExporter{
		entered:   make(chan int, 2),
		completed: make(chan int, 2),
		releases:  []<-chan struct{}{firstRelease, secondRelease},
	}
	collector := newBatchCollector(exporter, 1, time.Hour)
	collector.start()
	collector.addEvent(&fimtypes.FimEventImpl{Path: "/etc/test", EventType: fimtypes.FimEventTypeCreate})
	collector.addEvent(&fimtypes.FimEventImpl{Path: "/etc/another", EventType: fimtypes.FimEventTypeCreate})
	entered := make(map[int]struct{}, 2)
	for range 2 {
		select {
		case index := <-exporter.entered:
			entered[index] = struct{}{}
		case <-time.After(time.Second):
			t.Fatal("batch collector did not start both exporter calls")
		}
	}

	stopped := make(chan struct{})
	go func() {
		collector.stop()
		close(stopped)
	}()
	select {
	case <-collector.stopWaitStarted:
	case <-time.After(time.Second):
		t.Fatal("batch collector did not begin waiting for its exporter calls")
	}
	select {
	case <-stopped:
		t.Fatal("batch collector returned before the in-flight exports finished")
	default:
	}
	var released, blocked int
	for index := range entered {
		released = index
		break
	}
	if released == 0 {
		blocked = 1
	}
	allowExportToFinish(released)
	select {
	case completed := <-exporter.completed:
		if completed != released {
			t.Fatalf("completed exporter %d before released exporter %d", completed, released)
		}
	case <-time.After(time.Second):
		t.Fatal("released exporter call did not finish")
	}
	select {
	case <-stopped:
		t.Fatal("batch collector returned while another exporter call was still blocked")
	default:
	}
	allowExportToFinish(blocked)
	select {
	case completed := <-exporter.completed:
		if completed != blocked {
			t.Fatalf("completed exporter %d before released exporter %d", completed, blocked)
		}
	case <-time.After(time.Second):
		t.Fatal("remaining exporter call did not finish")
	}
	select {
	case <-stopped:
	case <-time.After(time.Second):
		t.Fatal("batch collector did not stop after all exporter calls finished")
	}
}
