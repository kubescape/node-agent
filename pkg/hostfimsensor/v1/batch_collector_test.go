//go:build linux

package hostfimsensor

import (
	"sync"
	"testing"
	"time"

	fimtypes "github.com/kubescape/node-agent/pkg/hostfimsensor"
	"github.com/kubescape/node-agent/pkg/malwaremanager"
	"github.com/kubescape/node-agent/pkg/rulemanager/types"
)

type blockingFimExporter struct {
	entered chan struct{}
	release <-chan struct{}
}

func (e *blockingFimExporter) SendRuleAlert(types.RuleFailure)               {}
func (e *blockingFimExporter) SendMalwareAlert(malwaremanager.MalwareResult) {}
func (e *blockingFimExporter) SendFimAlerts([]fimtypes.FimEvent) {
	close(e.entered)
	<-e.release
}

func TestBatchCollectorStopWaitsForInFlightExport(t *testing.T) {
	release := make(chan struct{})
	var releaseOnce sync.Once
	allowExportToFinish := func() { releaseOnce.Do(func() { close(release) }) }
	t.Cleanup(allowExportToFinish)

	exporter := &blockingFimExporter{entered: make(chan struct{}), release: release}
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
	case <-stopped:
		t.Fatal("batch collector returned from Stop before the exporter call finished")
	case <-time.After(50 * time.Millisecond):
	}

	allowExportToFinish()
	select {
	case <-stopped:
	case <-time.After(time.Second):
		t.Fatal("batch collector did not stop after the exporter call finished")
	}
}

func TestBatchCollectorStopBoundsExportWait(t *testing.T) {
	release := make(chan struct{})
	var releaseOnce sync.Once
	allowExportToFinish := func() { releaseOnce.Do(func() { close(release) }) }
	t.Cleanup(allowExportToFinish)

	exporter := &blockingFimExporter{entered: make(chan struct{}), release: release}
	collector := newBatchCollector(exporter, 1, time.Hour)
	collector.shutdownTimeout = 50 * time.Millisecond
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
	case <-stopped:
		t.Fatal("batch collector returned before waiting for the in-flight export")
	case <-time.After(10 * time.Millisecond):
	}
	select {
	case <-stopped:
	case <-time.After(time.Second):
		t.Fatal("batch collector shutdown exceeded its export wait timeout")
	}
}
