//go:build linux

package hostfimsensor

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	"github.com/kubescape/node-agent/pkg/exporters"
	fimtypes "github.com/kubescape/node-agent/pkg/hostfimsensor"
	"github.com/opcoder0/fanotify"
	"golang.org/x/sys/unix"
)

// HostFimSensorFanotify implements HostFimSensor using fanotify for subdirectory monitoring
type HostFimSensorFanotify struct {
	hostPath       string
	running        bool
	listeners      []fanotifyWatch
	readers        sync.WaitGroup
	stopWatches    chan struct{}
	pathConfigs    []HostFimPathConfig
	batchConfig    HostFimBatchConfig
	dedupConfig    HostFimDedupConfig
	exporter       exporters.Exporter
	batchCollector *batchCollector
	dedupCache     *dedupCache
}

// fanotifyWatch keeps the configured path even while it is missing.
type fanotifyWatch struct {
	path       string
	eventTypes fanotify.EventType
	listener   *fanotifyListener
}

// watchCheckInterval bounds the delay before noticing a replacement. Files can
// change in the interval before the successor is marked.
const watchCheckInterval = time.Second

// NewHostFimSensorFanotify creates a new fanotify-based FIM sensor
func NewHostFimSensorFanotify(hostPath string, pathConfigs []HostFimPathConfig, exporter exporters.Exporter) HostFimSensor {
	return NewHostFimSensorFanotifyWithBatching(hostPath, pathConfigs, exporter, HostFimBatchConfig{
		MaxBatchSize: 1000,
		BatchTimeout: time.Minute,
	})
}

// NewHostFimSensorFanotifyWithBatching creates a new fanotify-based FIM sensor with batching
func NewHostFimSensorFanotifyWithBatching(hostPath string, pathConfigs []HostFimPathConfig, exporter exporters.Exporter, batchConfig HostFimBatchConfig) HostFimSensor {
	return NewHostFimSensorFanotifyWithConfig(hostPath, pathConfigs, exporter, batchConfig, HostFimDedupConfig{
		DedupEnabled:    true,
		DedupTimeWindow: 5 * time.Minute,
		MaxCacheSize:    1000,
	})
}

// NewHostFimSensorFanotifyWithConfig creates a new fanotify-based FIM sensor with full configuration
func NewHostFimSensorFanotifyWithConfig(hostPath string, pathConfigs []HostFimPathConfig, exporter exporters.Exporter, batchConfig HostFimBatchConfig, dedupConfig HostFimDedupConfig) HostFimSensor {
	return &HostFimSensorFanotify{
		hostPath:    hostPath,
		running:     false,
		pathConfigs: pathConfigs,
		batchConfig: batchConfig,
		dedupConfig: dedupConfig,
		exporter:    exporter,
	}
}

func (h *HostFimSensorFanotify) Start() (err error) {
	if h.running {
		return fmt.Errorf("host FIM sensor is already running")
	}
	defer func() {
		if err != nil && h.batchCollector != nil {
			h.batchCollector.stop()
		}
	}()

	// Create listeners before starting readers, so a failed initialization
	// closes every mark and lets the caller select the periodic fallback.
	for _, pathConfig := range h.pathConfigs {
		fullPath := filepath.Join(h.hostPath, pathConfig.Path)
		eventTypes := h.getFanotifyEventTypes(pathConfig)
		if eventTypes == 0 {
			logger.L().Warning("FIM path has no event type enabled, skipping", helpers.String("path", fullPath))
			continue
		}

		watch := fanotifyWatch{path: fullPath, eventTypes: eventTypes}
		listener, err := newFanotifyListener(fullPath, eventTypes)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			h.closeListeners()
			return fmt.Errorf("failed to create fanotify listener for path %s: %w", fullPath, err)
		}
		if err != nil {
			logger.L().Warning("FIM path is missing; monitoring will start when it appears", helpers.String("path", fullPath))
		} else {
			watch.listener = listener
			logger.L().Debug("FIM path marked for monitoring", helpers.String("path", fullPath))
		}
		h.listeners = append(h.listeners, watch)
	}

	// Initialize batch collector
	h.batchCollector = newBatchCollector(h.exporter, h.batchConfig.MaxBatchSize, h.batchConfig.BatchTimeout)
	h.batchCollector.start()

	// Initialize de-duplication cache if enabled
	if h.dedupConfig.DedupEnabled {
		h.dedupCache = newDedupCache(h.dedupConfig.DedupTimeWindow, h.dedupConfig.MaxCacheSize)
		h.dedupCache.start()
	}

	h.stopWatches = make(chan struct{})
	for _, watch := range h.listeners {
		h.readers.Go(func() { h.watchPath(watch) })
	}

	h.running = true
	return nil
}

// getFanotifyEventTypes converts HostFimPathConfig to fanotify event types
func (h *HostFimSensorFanotify) getFanotifyEventTypes(config HostFimPathConfig) fanotify.EventType {
	var eventTypes fanotify.EventType

	if config.OnCreate {
		eventTypes = eventTypes.Or(fanotify.FileCreated)
	}
	if config.OnChange {
		eventTypes = eventTypes.Or(fanotify.FileModified)
	}
	if config.OnRemove {
		eventTypes = eventTypes.Or(fanotify.FileDeleted)
	}
	if config.OnRename {
		eventTypes = eventTypes.Or(fanotify.FileMovedFrom)
		eventTypes = eventTypes.Or(fanotify.FileMovedTo)
	}
	if config.OnChmod {
		eventTypes = eventTypes.Or(fanotify.FileAttribChanged)
	}
	if config.OnMove {
		eventTypes = eventTypes.Or(fanotify.FileMovedFrom)
		eventTypes = eventTypes.Or(fanotify.FileMovedTo)
	}

	return eventTypes
}

// stripHostPath removes the host path prefix from a file path
func (h *HostFimSensorFanotify) stripHostPath(fullPath string) string {
	// Remove the host path prefix to get the actual host path
	if after, ok := strings.CutPrefix(fullPath, h.hostPath); ok {
		relativePath := after
		// Ensure the path starts with "/" for absolute paths
		if !strings.HasPrefix(relativePath, "/") {
			relativePath = "/" + relativePath
		}
		return relativePath
	}
	return fullPath
}

// getFileMetadata retrieves detailed file metadata. The file is looked up in the watched directory
// and not by its path, because another directory can be at that path now.
func (h *HostFimSensorFanotify) getFileMetadata(event fanotify.Event) (size int64, inode uint64, device uint64, mtime, ctime time.Time, uid, gid uint32, mode uint32) {
	var stat unix.Stat_t
	if event.Fd <= 0 || unix.Fstatat(event.Fd, event.FileName, &stat, unix.AT_EMPTY_PATH|unix.AT_SYMLINK_NOFOLLOW) != nil {
		return
	}
	return stat.Size, stat.Ino, uint64(stat.Dev), time.Unix(stat.Mtim.Unix()), time.Unix(stat.Ctim.Unix()), stat.Uid, stat.Gid, stat.Mode
}

// getProcessInfo returns the pid, name and arguments of the process that caused
// an event. node-agent runs in the host pid namespace, so the pid that fanotify
// reports is the one in /proc. The name and the arguments stay empty when the
// process has already exited.
func (h *HostFimSensorFanotify) getProcessInfo(eventPid int) (pid uint32, name string, args []string) {
	if eventPid <= 0 {
		return 0, "", nil
	}

	procDir := filepath.Join("/proc", strconv.Itoa(eventPid))
	if comm, err := os.ReadFile(filepath.Join(procDir, "comm")); err == nil {
		name = strings.TrimSpace(string(comm))
	}
	if cmdline, err := os.ReadFile(filepath.Join(procDir, "cmdline")); err == nil {
		if trimmed := strings.Trim(string(cmdline), "\x00"); trimmed != "" {
			args = strings.Split(trimmed, "\x00")
		}
	}

	return uint32(eventPid), name, args
}

// getHostInfo retrieves basic host information
func (h *HostFimSensorFanotify) getHostInfo() (hostname string) {
	if name, err := os.Hostname(); err == nil {
		hostname = name
	} else {
		hostname = "unknown"
	}
	return
}

// convertFanotifyEventToFimEvent converts a fanotify event to a FIM event
func (h *HostFimSensorFanotify) convertFanotifyEventToFimEvent(event fanotify.Event) *fimtypes.FimEventImpl {
	fimEvent := &fimtypes.FimEventImpl{
		Timestamp: time.Now(),
	}

	// Build the full path
	var fullPath string
	if event.FileName != "" {
		fullPath = filepath.Join(event.Path, event.FileName)
	} else {
		fullPath = event.Path
	}

	// Strip the host path prefix to get the actual host path
	hostPath := h.stripHostPath(fullPath)
	fimEvent.Path = hostPath

	// Get enhanced file metadata
	fileSize, fileInode, fileDevice, fileMtime, fileCtime, uid, gid, mode := h.getFileMetadata(event)
	fimEvent.FileSize = fileSize
	fimEvent.FileInode = fileInode
	fimEvent.FileDevice = fileDevice
	fimEvent.FileMtime = fileMtime
	fimEvent.FileCtime = fileCtime
	fimEvent.Uid = uid
	fimEvent.Gid = gid
	fimEvent.Mode = mode

	// Get information about the process that caused the event
	processPid, processName, processArgs := h.getProcessInfo(event.Pid)
	fimEvent.ProcessPid = processPid
	fimEvent.ProcessName = processName
	fimEvent.ProcessArgs = processArgs

	// Get host information
	fimEvent.HostName = h.getHostInfo()
	fimEvent.AgentId = "kubescape-node-agent" // TODO: Make this configurable

	// Convert fanotify event types to FIM event type
	switch {
	case event.EventTypes.Has(fanotify.FileCreated):
		fimEvent.EventType = fimtypes.FimEventTypeCreate
	case event.EventTypes.Has(fanotify.FileModified):
		fimEvent.EventType = fimtypes.FimEventTypeChange
	case event.EventTypes.Has(fanotify.FileDeleted):
		fimEvent.EventType = fimtypes.FimEventTypeRemove
	case event.EventTypes.Has(fanotify.FileMovedFrom), event.EventTypes.Has(fanotify.FileMovedTo):
		fimEvent.EventType = fimtypes.FimEventTypeMove
	case event.EventTypes.Has(fanotify.FileAttribChanged):
		fimEvent.EventType = fimtypes.FimEventTypeChmod
	case event.EventTypes.Has(fanotify.FileAccessed):
		// For access events, we might want to track as a change or create depending on context
		// For now, we'll skip access events as they're too noisy
		return nil
	default:
		// Unknown event type, skip
		return nil
	}

	return fimEvent
}

// handleEvent adds an event to the batch, unless it is a duplicate
func (h *HostFimSensorFanotify) handleEvent(event fanotify.Event) {
	fimEvent := h.convertFanotifyEventToFimEvent(event)
	if fimEvent == nil {
		return
	}

	// Check for duplicates before adding to batch
	if h.dedupCache.isDuplicate(fimEvent.GetPath(), fimEvent.GetEventType()) {
		logger.L().Debug("FIM event duplicate detected, skipping",
			helpers.String("path", fimEvent.GetPath()),
			helpers.String("operation", string(fimEvent.GetEventType())))
		return
	}

	h.batchCollector.addEvent(fimEvent)
}

// watchPath owns each mark and its reader. Reopen the configured path after
// a replacement even when the old object generates no further events.
func (h *HostFimSensorFanotify) watchPath(watch fanotifyWatch) {
	current := watch.listener
	var done chan struct{}
	start := func(listener *fanotifyListener) chan struct{} {
		finished := make(chan struct{})
		go func() {
			defer close(finished)
			listener.run(h.handleEvent)
		}()
		return finished
	}
	if current != nil {
		done = start(current)
	}
	updates := make(chan *fanotifyListener)
	go watch.replacements(h.stopWatches, updates)
	for {
		select {
		case <-h.stopWatches:
			if current != nil {
				current.close()
				<-done
				current.release()
			}
			return
		case next := <-updates:
			nextDone := start(next)
			if current != nil {
				current.retire()
				<-done
				current.close()
				current.release()
			}
			current, done = next, nextDone
			logger.L().Info("FIM monitoring restored for configured path", helpers.String("path", watch.path))
		}
	}
}

// A stat or open on an unavailable mount can block in the kernel. Keep
// those probes independent of the readers that Stop must join. The probe
// owns each new listener until the supervisor accepts it.
func (watch fanotifyWatch) replacements(stop <-chan struct{}, updates chan<- *fanotifyListener) {
	var current os.FileInfo
	if watch.listener != nil {
		current = watch.listener.info
	}
	ticker := time.NewTicker(watchCheckInterval)
	defer ticker.Stop()
	warned := current == nil
	for {
		select {
		case <-stop:
			return
		case <-ticker.C:
			info, err := os.Stat(watch.path)
			// Stop may have returned while the filesystem was unavailable.
			select {
			case <-stop:
				return
			default:
			}
			if err == nil && current != nil && os.SameFile(info, current) {
				warned = false
				continue
			}
			if !warned {
				logger.L().Warning("FIM path changed or became unavailable; retrying the configured path", helpers.String("path", watch.path))
				warned = true
			}
			next, err := newFanotifyListener(watch.path, watch.eventTypes)
			if err != nil {
				continue
			}
			select {
			case <-stop:
				next.close()
				next.release()
				return
			default:
			}
			// The path may have changed again while the new mark was made.
			info, err = os.Stat(watch.path)
			if err != nil || !os.SameFile(info, next.info) {
				next.close()
				next.release()
				continue
			}
			select {
			case updates <- next:
				current = next.info
				warned = false
			case <-stop:
				next.close()
				next.release()
				return
			}
		}
	}
}

// closeListeners ends all watch supervisors and joins their readers.
func (h *HostFimSensorFanotify) closeListeners() {
	if h.stopWatches != nil {
		close(h.stopWatches)
		h.readers.Wait()
		h.stopWatches = nil
	} else {
		// Start failed before the reader goroutines were launched.
		for _, watch := range h.listeners {
			if watch.listener != nil {
				watch.listener.close()
				watch.listener.release()
			}
		}
	}
	h.listeners = nil
}

func (h *HostFimSensorFanotify) Stop() {
	if !h.running {
		return
	}

	h.running = false

	h.closeListeners()

	if h.batchCollector != nil {
		h.batchCollector.stop()
	}

	if h.dedupCache != nil {
		h.dedupCache.stop()
	}
}

func (h *HostFimSensorFanotify) IsRunning() bool {
	return h.running
}
