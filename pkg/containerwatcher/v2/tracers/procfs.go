package tracers

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/armosec/armoapi-go/armotypes"
	containercollection "github.com/inspektor-gadget/inspektor-gadget/pkg/container-collection"
	tracercollection "github.com/inspektor-gadget/inspektor-gadget/pkg/tracer-collection"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/types"
	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	"github.com/kubescape/node-agent/pkg/config"
	"github.com/kubescape/node-agent/pkg/containerwatcher"
	"github.com/kubescape/node-agent/pkg/ebpf/events"
	"github.com/kubescape/node-agent/pkg/processtree"
	"github.com/kubescape/node-agent/pkg/processtree/conversion"
	"github.com/kubescape/node-agent/pkg/processtree/feeder"
	"github.com/kubescape/node-agent/pkg/utils"
)

const (
	procfsTraceName = "trace_procfs"
)

var _ containerwatcher.TracerInterface = (*ProcfsTracer)(nil)

// ProcfsTracer implements TracerInterface for procfs events
type ProcfsTracer struct {
	containerCollection *containercollection.ContainerCollection
	tracerCollection    *tracercollection.TracerCollection
	containerSelector   containercollection.ContainerSelector
	procfsEventCallback func(utils.K8sEvent, string, uint32)
	exitEventCallback   func(utils.K8sEvent, string, uint32)
	procfsFeeder        *feeder.ProcfsFeeder
	eventChan           chan conversion.ProcessEvent
	cancel              context.CancelFunc
	consumerWg          sync.WaitGroup
	started             bool
	// firstScanMu guards firstScan, which FirstScanDone reads from other goroutines.
	firstScanMu sync.Mutex
	firstScan   *firstScanSignal
}

// firstScanSignal is a channel that is closed at most once.
type firstScanSignal struct {
	ch   chan struct{}
	once sync.Once
}

func newFirstScanSignal() *firstScanSignal {
	return &firstScanSignal{ch: make(chan struct{})}
}

func (s *firstScanSignal) markDone() {
	s.once.Do(func() { close(s.ch) })
}

var closedFirstScan = func() chan struct{} {
	ch := make(chan struct{})
	close(ch)
	return ch
}()

// FirstScanDone returns a channel that is closed when the callbacks have run
// for every process event of the feeder's first full /proc scan (see
// feeder.ProcfsFeeder.FirstScanDone for the feeder half). The callbacks may
// hand the events on to a queue that has not processed them yet.
//
// It also closes when the consumer stops (Stop, a cancelled context, or a
// failed Start) before that point, so a waiter never hangs; a waiter that needs
// to tell the two apart checks its own context. For a nil tracer or one that
// never started, the channel is already closed.
func (pt *ProcfsTracer) FirstScanDone() <-chan struct{} {
	if pt == nil {
		return closedFirstScan
	}
	pt.firstScanMu.Lock()
	defer pt.firstScanMu.Unlock()
	if pt.firstScan == nil {
		return closedFirstScan
	}
	return pt.firstScan.ch
}

// NewProcfsTracer creates a new procfs tracer
func NewProcfsTracer(
	containerCollection *containercollection.ContainerCollection,
	tracerCollection *tracercollection.TracerCollection,
	containerSelector containercollection.ContainerSelector,
	procfsEventCallback func(utils.K8sEvent, string, uint32),
	exitEventCallback containerwatcher.ResultCallback,
	cfg config.Config,
	processTreeManager processtree.ProcessTreeManager,
) *ProcfsTracer {
	return &ProcfsTracer{
		containerCollection: containerCollection,
		tracerCollection:    tracerCollection,
		containerSelector:   containerSelector,
		procfsEventCallback: procfsEventCallback,
		exitEventCallback:   exitEventCallback,
		procfsFeeder:        feeder.NewProcfsFeeder(cfg.ProcfsScanInterval, cfg.ProcfsPidScanInterval, processTreeManager),
	}
}

// Start initializes and starts the procfs tracer
func (pt *ProcfsTracer) Start(ctx context.Context) error {
	if pt.started {
		return fmt.Errorf("procfs tracer already started")
	}

	consumerCtx, cancel := context.WithCancel(ctx)
	pt.cancel = cancel

	// Subscribe to procfs events before starting the feeder so the initial scan is never missed
	pt.eventChan = make(chan conversion.ProcessEvent, 1000)
	pt.procfsFeeder.Subscribe(pt.eventChan)

	firstScan := newFirstScanSignal()
	pt.firstScanMu.Lock()
	pt.firstScan = firstScan
	pt.firstScanMu.Unlock()

	// Start the procfs feeder first, so that the consumer waits on the signal
	// of this run (a restart arms a new one). Its first scan blocks on the
	// buffered eventChan until the consumer below drains it.
	if err := pt.procfsFeeder.Start(ctx); err != nil {
		cancel()
		pt.cancel = nil
		firstScan.markDone()
		pt.procfsFeeder.Unsubscribe(pt.eventChan)
		pt.eventChan = nil
		return fmt.Errorf("starting procfs feeder: %w", err)
	}
	feederFirstScan := pt.procfsFeeder.FirstScanDone()

	pt.consumerWg.Add(1)
	eventChan := pt.eventChan
	go func() {
		defer pt.consumerWg.Done()
		pt.processEvents(consumerCtx, eventChan, feederFirstScan, firstScan)
	}()

	pt.started = true
	logger.L().Info("ProcfsTracer started successfully")
	return nil
}

// Stop gracefully stops the procfs tracer
func (pt *ProcfsTracer) Stop() error {
	if !pt.started {
		return nil
	}

	if pt.cancel != nil {
		pt.cancel()
		pt.consumerWg.Wait()
		pt.cancel = nil
	}

	if pt.procfsFeeder != nil {
		if pt.eventChan != nil {
			pt.procfsFeeder.Unsubscribe(pt.eventChan)
			pt.eventChan = nil
		}
		if err := pt.procfsFeeder.Stop(); err != nil {
			logger.L().Error("error stopping procfs feeder", helpers.Error(err))
		}
	}

	pt.started = false
	logger.L().Info("ProcfsTracer stopped successfully")
	return nil
}

// GetName returns the unique name of the tracer
func (pt *ProcfsTracer) GetName() string {
	return procfsTraceName
}

// GetEventType returns the event type this tracer produces
func (pt *ProcfsTracer) GetEventType() utils.EventType {
	return utils.ProcfsEventType
}

// IsEnabled checks if this tracer should be enabled based on configuration
func (pt *ProcfsTracer) IsEnabled(cfg config.Config) bool {
	return cfg.EnableRuntimeDetection || cfg.EnableApplicationProfile
}

// processEvents processes events from the procfs feeder and closes firstScan
// once every event of the feeder's first scan has been handled.
//
// Why counting is enough: the feeder closes feederFirstScan only after every
// blocking send of its first scan has returned, so at the moment this loop sees
// the close, each first-scan event not yet received is in eventChan. The
// channel is FIFO and this loop is its only reader, so those events are among
// the next len(eventChan) receives. Later events (periodic scans, exits) only
// queue behind them, so the count can over-wait slightly but never under-wait.
func (pt *ProcfsTracer) processEvents(ctx context.Context, eventChan <-chan conversion.ProcessEvent, feederFirstScan <-chan struct{}, firstScan *firstScanSignal) {
	defer firstScan.markDone() // the consumer stopped: never strand a waiter
	pending := 0               // first-scan events still queued after the feeder's signal
	for {
		select {
		case <-ctx.Done():
			return
		case <-feederFirstScan:
			feederFirstScan = nil // a nil channel never fires again
			pending = len(eventChan)
			if pending == 0 {
				firstScan.markDone()
			}
		case event := <-eventChan:
			if ctx.Err() != nil {
				return
			}
			switch event.Type {
			case conversion.ExitEvent:
				pt.handleExitEvent(event)
			case conversion.ProcfsEvent:
				pt.handleProcfsEvent(event)
			default:
				logger.L().Error("unknown event type", helpers.Int("eventType", int(event.Type)))
			}
			if pending > 0 {
				pending--
				if pending == 0 {
					firstScan.markDone()
				}
			}
		}
	}
}

func (pt *ProcfsTracer) handleExitEvent(event conversion.ProcessEvent) {
	exitEvent := &utils.StructEvent{
		EventType: utils.ExitEventType,
		Pid:       event.PID,
		Ppid:      event.PPID,
		Comm:      "exit",
		// The pid is gone from procfs, so the whole thread group has exited.
		GroupDead: true,
	}

	exitEvent.Timestamp = event.Timestamp.UnixNano()

	pt.exitEventCallback(exitEvent, event.ContainerID, event.PID)
}

// handleProcfsEvent handles a single procfs event
func (pt *ProcfsTracer) handleProcfsEvent(event conversion.ProcessEvent) {
	// Create a procfs event that can be processed by the ordered event queue
	// Use current time as event timestamp, not the process timestamp
	procfsEvent := &events.ProcfsEvent{
		Type:           types.NORMAL,
		Timestamp:      types.Time(time.Now().UnixNano()),
		PID:            event.PID,
		PPID:           event.PPID,
		Comm:           event.Comm,
		Pcomm:          event.Pcomm,
		Cmdline:        event.Cmdline,
		Argv:           event.Argv,
		Uid:            event.Uid,
		Gid:            event.Gid,
		Cwd:            event.Cwd,
		Path:           event.Path,
		StartTimeNs:    event.StartTimeNs,
		StartTimeWall:  event.StartTimeWall,
		ContainerID:    event.ContainerID,
		ContainerMntNs: event.ContainerMntNs,
		ContainerNetNs: event.ContainerNetNs,
		HostPID:        event.HostPID,
		HostPPID:       event.HostPPID,
	}

	// Try to find container by mount namespace first
	container := pt.containerCollection.LookupContainerByMntns(event.ContainerMntNs)

	// A process of a nested container belongs to the container it was started
	// in. Nil unless the tracker of nested containers runs.
	if container == nil {
		container = pt.containerCollection.LookupContainerByNestedMntns(event.ContainerMntNs)
	}

	// Fallback to network namespace if mount namespace lookup failed
	if container == nil {
		containersByNetns := pt.containerCollection.LookupContainersByNetns(event.ContainerNetNs)
		if len(containersByNetns) > 0 {
			// We don't care which container it is, we just need to find one
			container = containersByNetns[0]
			procfsEvent.AmbiguousContainer = true
		}
	}

	// Set container ID: use container's ID if found, otherwise "host"
	if container != nil {
		procfsEvent.ContainerID = container.Runtime.ContainerID
	} else {
		procfsEvent.ContainerID = armotypes.HostContainerID
	}
	processID := event.PID
	containerID := procfsEvent.ContainerID

	// Send to the ordered event queue
	if pt.procfsEventCallback != nil {
		pt.procfsEventCallback(procfsEvent, containerID, processID)
	}
}
