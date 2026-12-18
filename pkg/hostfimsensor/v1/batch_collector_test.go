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
	entered   chan struct{}
	completed chan struct{}
	release   <-chan struct{}
}

func (e *blockingFimExporter) SendRuleAlert(types.RuleFailure)               {}
func (e *blockingFimExporter) SendMalwareAlert(malwaremanager.MalwareResult) {}
func (e *blockingFimExporter) SendFimAlerts([]fimtypes.FimEvent) {
	e.entered <- struct{}{}
	<-e.release
	e.completed <- struct{}{}
}

func TestBatchCollectorStopWaitsForInFlightExport(t *testing.T) {
	release := make(chan struct{})
	var releaseOnce sync.Once
	allowExportToFinish := func() { releaseOnce.Do(func() { close(release) }) }
	t.Cleanup(allowExportToFinish)

	exporter := &blockingFimExporter{entered: make(chan struct{}, 1), completed: make(chan struct{}, 1), release: release}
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
	release := make(chan struct{})
	var releaseOnce sync.Once
	allowExportToFinish := func() { releaseOnce.Do(func() { close(release) }) }
	t.Cleanup(allowExportToFinish)

	exporter := &blockingFimExporter{entered: make(chan struct{}, 2), completed: make(chan struct{}, 2), release: release}
	collector := newBatchCollector(exporter, 1, time.Hour)
	collector.start()
	collector.addEvent(&fimtypes.FimEventImpl{Path: "/etc/test", EventType: fimtypes.FimEventTypeCreate})
	collector.addEvent(&fimtypes.FimEventImpl{Path: "/etc/another", EventType: fimtypes.FimEventTypeCreate})
	for range 2 {
		select {
		case <-exporter.entered:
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
	allowExportToFinish()
	for range 2 {
		select {
		case <-exporter.completed:
		case <-time.After(time.Second):
			t.Fatal("an exporter call did not finish after release")
		}
	}
	select {
	case <-stopped:
	case <-time.After(time.Second):
		t.Fatal("batch collector did not stop after all exporter calls finished")
	}
}
