package sandboxpolicy

import (
	"context"
	"fmt"
	"path"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	mapset "github.com/deckarep/golang-set/v2"
	"github.com/goradd/maps"
	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	"github.com/kubescape/node-agent/pkg/containerwatcher"
	"github.com/kubescape/node-agent/pkg/ebpf/events"
	"github.com/kubescape/node-agent/pkg/utils"
)

// FileWriteActivityAnnotation switches on file-write activity for the
// containers a policy selects. Only the value "true" switches it on.
const FileWriteActivityAnnotation = "kubescape.io/file-write-activity"

// File-write activity operations. The open tracer sees opens only: a
// successful O_CREAT|O_EXCL open always made a new file; every other write
// open is "write" (a plain O_CREAT may or may not create one).
const (
	FileWriteOperationWrite  = "write"
	FileWriteOperationCreate = "create"
	// FileWriteOverflow is the operation and the path of the overflow row.
	FileWriteOverflow = "*"
)

// fileWriteActivityGrace is how long a closed hour stays open for events that
// arrive late through the event queue, before it is delivered.
const fileWriteActivityGrace = time.Minute

// maxFileWritePathBytes bounds a kept path. A longer path goes to the
// overflow row, so a row costs at most about this many bytes.
const maxFileWritePathBytes = 512

// FileWriteActivityLimits bounds the counts kept per node.
type FileWriteActivityLimits struct {
	// MaxPathsPerContainer is the most rows of one container in one hour
	// (a folded directory is one row). Paths over it go to the overflow row.
	MaxPathsPerContainer int
	// MaxFilesPerDirectory is the most distinct files of one directory kept
	// by name; one more folds the directory to "dir/**".
	MaxFilesPerDirectory int
	// MaxContainers is the most containers counted in one hour on the node.
	MaxContainers int
}

// Default file-write activity limits.
const (
	FileWriteActivityMaxPathsDefault      = 200
	FileWriteActivityMaxFilesDirDefault   = 20
	FileWriteActivityMaxContainersDefault = 250
)

func DefaultFileWriteActivityLimits() FileWriteActivityLimits {
	return FileWriteActivityLimits{MaxPathsPerContainer: FileWriteActivityMaxPathsDefault, MaxFilesPerDirectory: FileWriteActivityMaxFilesDirDefault, MaxContainers: FileWriteActivityMaxContainersDefault}
}

// Validate refuses limits that are not positive or over their maximum. A row
// costs up to about 900 bytes (a 512-byte path, and, when each row is in its
// own directory, the directory entry and its files map), and two hours are
// live at a time (the open hour and the closed one in its grace minute), as
// long as each receiver returns quickly (see FileWriteActivityReceiver). So
// the worst case is rows × containers × 2 × 900 B: about 90 MB at the defaults
// (200 × 250) and about 1.8 GB at the maximums (2000 × 500). A delivery adds
// the row slice it builds for a short time.
func (l FileWriteActivityLimits) Validate() error {
	for name, v := range map[string]struct{ value, max int }{
		"maxPathsPerContainerHour": {l.MaxPathsPerContainer, 2000},
		"maxFilesPerDirectory":     {l.MaxFilesPerDirectory, 1000},
		"maxContainersPerHour":     {l.MaxContainers, 500},
	} {
		if v.value < 1 || v.value > v.max {
			return fmt.Errorf("file write activity %s must be between 1 and %d, got %d", name, v.max, v.value)
		}
	}
	return nil
}

// FileWriteActivityRow is the count of one operation on one path (or on a
// folded directory, or the overflow) of one container in one hour.
type FileWriteActivityRow struct {
	// BucketStart is the start of the hour, UTC.
	BucketStart time.Time
	// Binding is the container's identity with its pod labels (no namespace
	// labels). Receivers must not change the labels map.
	Binding Binding
	// Operation is "write" or "create"; "*" on the overflow row.
	Operation string
	// Path is the file, "dir/**" for a folded directory, or "*" on the
	// overflow row.
	Path  string
	Count uint64
	// FoldedFiles, on a "dir/**" row, is the number of distinct files seen
	// before the directory folded (the files after it are not tracked by
	// name, so the real number is at least this).
	FoldedFiles int
	// Overflow marks the row of the writes over MaxPathsPerContainer.
	Overflow bool
}

// FileWriteActivityReceiver is a file verdict receiver that also takes the
// hourly file-write activity rows. Receivers without it get none. It is
// called from the counter's goroutine and must not block: hand the rows off
// (for example to a buffered channel) and return. A blocked receiver stops
// the 30-second flush, so the closed hours are not freed and the two-live-hour
// memory bound in Validate no longer holds.
type FileWriteActivityReceiver interface {
	ReportFileWriteActivity([]FileWriteActivityRow)
}

// FileWriteActivityStats are the counter's totals since start, in writes
// (Rows and ReceiverErrors excepted). ContainerCapDrops are the writes of
// containers over MaxContainers.
type FileWriteActivityStats struct {
	Counted, Overflow, ContainerCapDrops, Late, Rows, ReceiverErrors uint64
}

// FileWriteActivity counts the write opens of the containers selected by a
// policy with FileWriteActivityAnnotation, in hourly buckets, and delivers
// the rows to the file receivers after each hour closes. It never changes
// enforcement. Register it as an open event receiver.
type FileWriteActivity struct {
	limits FileWriteActivityLimits
	// selected returns the container's binding when a policy with the
	// annotation selects it. Nonblocking.
	selected  func(containerID string) (Binding, bool)
	receivers *maps.SafeMap[utils.EventType, mapset.Set[containerwatcher.GenericEventReceiver]]
	now       func() time.Time

	mu      sync.Mutex
	buckets map[int64]*writeBucket
	// flushed is the start (unix seconds) of the newest hour delivered; an
	// event of that hour or older is late.
	flushed int64

	counted, overflow, containerCapDrops, late, rows, receiverErrors atomic.Uint64
	// logged is the stats of the last log line (Flush goroutine only).
	logged FileWriteActivityStats
	done   chan struct{}
}

type writeBucket struct {
	containers map[string]*containerWrites
}

type containerWrites struct {
	binding  Binding
	dirs     map[dirKey]*dirWrites
	rows     int
	overflow uint64
}

type dirKey struct{ operation, dir string }

type dirWrites struct {
	files       map[string]uint64
	folded      bool
	count       uint64
	foldedFiles int
}

func NewFileWriteActivity(limits FileWriteActivityLimits, selected func(string) (Binding, bool), receivers *maps.SafeMap[utils.EventType, mapset.Set[containerwatcher.GenericEventReceiver]]) (*FileWriteActivity, error) {
	if err := limits.Validate(); err != nil {
		return nil, err
	}
	if selected == nil {
		return nil, fmt.Errorf("file write activity needs a selection")
	}
	return &FileWriteActivity{limits: limits, selected: selected, receivers: receivers, now: time.Now, buckets: make(map[int64]*writeBucket), done: make(chan struct{})}, nil
}

// ReportEnrichedEvent counts one open event when it is a write of a selected
// container on a real file.
func (a *FileWriteActivity) ReportEnrichedEvent(e *events.EnrichedEvent) {
	if e == nil || e.Event == nil {
		return
	}
	open, ok := e.Event.(utils.OpenEvent)
	if !ok {
		return
	}
	containerID := e.ContainerID
	if containerID == "" {
		containerID = open.GetContainerID()
	}
	binding, ok := a.selected(containerID)
	if !ok {
		return
	}
	operation, ok := writeOperation(open.GetFlagsRaw())
	if !ok || open.IsDir() {
		return
	}
	p := open.GetPath()
	if !countedPath(p) {
		return
	}
	at := e.Timestamp
	if at.Unix() <= 0 { // no gadget time (the queue makes time.Unix(0, 0))
		at = a.now()
	}
	a.add(at, binding, operation, p)
}

// ReportEvent takes events from callers without enrichment.
func (a *FileWriteActivity) ReportEvent(_ utils.EventType, event utils.K8sEvent) {
	a.ReportEnrichedEvent(&events.EnrichedEvent{Event: event})
}

// writeOperation classifies the raw open flags.
func writeOperation(flags uint32) (string, bool) {
	accmode := flags & utils.O_ACCMODE
	if accmode != utils.O_WRONLY && accmode != utils.O_RDWR && flags&(utils.O_CREAT|utils.O_TRUNC) == 0 {
		return "", false
	}
	if flags&(utils.O_CREAT|utils.O_EXCL) == utils.O_CREAT|utils.O_EXCL {
		return FileWriteOperationCreate, true
	}
	return FileWriteOperationWrite, true
}

// pseudoRoots are the pseudo-filesystem mounts whose writes are not
// activity (process, kernel and device state).
var pseudoRoots = []string{"/proc", "/sys", "/dev"}

// countedPath keeps absolute, clean paths outside the pseudo-filesystems.
func countedPath(p string) bool {
	if !strings.HasPrefix(p, "/") || p == "/" || strings.HasPrefix(p, "/memfd:") {
		return false
	}
	for _, root := range pseudoRoots {
		if p == root || strings.HasPrefix(p, root+"/") {
			return false
		}
	}
	return true
}

func (a *FileWriteActivity) add(at time.Time, binding Binding, operation, p string) {
	hour := at.UTC().Truncate(time.Hour).Unix()
	a.mu.Lock()
	defer a.mu.Unlock()
	if hour <= a.flushed {
		a.late.Add(1)
		return
	}
	bucket := a.buckets[hour]
	if bucket == nil {
		bucket = &writeBucket{containers: make(map[string]*containerWrites)}
		a.buckets[hour] = bucket
	}
	c := bucket.containers[binding.ContainerID]
	if c == nil {
		if len(bucket.containers) >= a.limits.MaxContainers {
			a.containerCapDrops.Add(1)
			return
		}
		binding.NamespaceLabels = nil
		c = &containerWrites{binding: binding, dirs: make(map[dirKey]*dirWrites)}
		bucket.containers[binding.ContainerID] = c
	}
	a.counted.Add(1)
	if len(p) > maxFileWritePathBytes {
		c.overflow++
		a.overflow.Add(1)
		return
	}
	dir, file := path.Split(p)
	dir = strings.TrimSuffix(dir, "/")
	if dir == "" {
		dir = "/"
	}
	key := dirKey{operation, dir}
	d := c.dirs[key]
	if d == nil {
		if c.rows >= a.limits.MaxPathsPerContainer {
			c.overflow++
			a.overflow.Add(1)
			return
		}
		d = &dirWrites{files: make(map[string]uint64)}
		c.dirs[key] = d
	}
	if d.folded {
		d.count++
		return
	}
	if n, ok := d.files[file]; ok {
		d.files[file] = n + 1
		return
	}
	if len(d.files) >= a.limits.MaxFilesPerDirectory {
		// One more distinct file: fold the directory into one row.
		d.count = 1
		for _, n := range d.files {
			d.count += n
		}
		d.foldedFiles = len(d.files) + 1
		c.rows -= len(d.files) - 1
		d.files, d.folded = nil, true
		return
	}
	if c.rows >= a.limits.MaxPathsPerContainer {
		c.overflow++
		a.overflow.Add(1)
		return
	}
	d.files[file] = 1
	c.rows++
}

// Run delivers each hour once it closed (plus a grace for late events), and
// every open hour when ctx ends (a partial hour: the backend sums counts).
func (a *FileWriteActivity) Run(ctx context.Context) {
	defer close(a.done)
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			a.Flush(true)
			a.logStats()
			return
		case <-ticker.C:
			if a.Flush(false) > 0 {
				a.logStats()
			}
		}
	}
}

// Flush delivers the closed hours, or every hour when all is true, and
// returns how many rows it delivered.
func (a *FileWriteActivity) Flush(all bool) int {
	cutoff := a.now().Add(-time.Hour - fileWriteActivityGrace).Unix()
	a.mu.Lock()
	var hours []int64
	for hour := range a.buckets {
		if all || hour <= cutoff {
			hours = append(hours, hour)
		}
	}
	sort.Slice(hours, func(i, j int) bool { return hours[i] < hours[j] })
	ready := make([]*writeBucket, 0, len(hours))
	for _, hour := range hours {
		ready = append(ready, a.buckets[hour])
		delete(a.buckets, hour)
		if hour > a.flushed {
			a.flushed = hour
		}
	}
	a.mu.Unlock()
	total := 0
	for i, bucket := range ready {
		rows := bucket.rows(time.Unix(hours[i], 0).UTC())
		if len(rows) == 0 {
			continue
		}
		total += len(rows)
		a.rows.Add(uint64(len(rows)))
		a.deliver(rows)
	}
	return total
}

func (b *writeBucket) rows(start time.Time) []FileWriteActivityRow {
	var out []FileWriteActivityRow
	ids := make([]string, 0, len(b.containers))
	for id := range b.containers {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		c := b.containers[id]
		first := len(out)
		for key, d := range c.dirs {
			if d.folded {
				out = append(out, FileWriteActivityRow{BucketStart: start, Binding: c.binding, Operation: key.operation, Path: path.Join(key.dir, "**"), Count: d.count, FoldedFiles: d.foldedFiles})
				continue
			}
			for file, n := range d.files {
				out = append(out, FileWriteActivityRow{BucketStart: start, Binding: c.binding, Operation: key.operation, Path: path.Join(key.dir, file), Count: n})
			}
		}
		rows := out[first:]
		sort.Slice(rows, func(i, j int) bool {
			if rows[i].Path != rows[j].Path {
				return rows[i].Path < rows[j].Path
			}
			return rows[i].Operation < rows[j].Operation
		})
		if c.overflow > 0 {
			out = append(out, FileWriteActivityRow{BucketStart: start, Binding: c.binding, Operation: FileWriteOverflow, Path: FileWriteOverflow, Count: c.overflow, Overflow: true})
		}
	}
	return out
}

func (a *FileWriteActivity) deliver(rows []FileWriteActivityRow) {
	if a.receivers == nil {
		return
	}
	receivers, ok := a.receivers.Load(utils.FileAuthorizationEventType)
	if !ok || receivers == nil {
		return
	}
	for _, receiver := range receivers.ToSlice() {
		r, ok := receiver.(FileWriteActivityReceiver)
		if !ok {
			continue
		}
		copied := append([]FileWriteActivityRow(nil), rows...)
		if err := guardReceiver(func() error { r.ReportFileWriteActivity(copied); return nil }); err != nil {
			a.receiverErrors.Add(1)
		}
	}
}

// Done is closed when Run has returned (after its last delivery).
func (a *FileWriteActivity) Done() <-chan struct{} { return a.done }

// logStats logs the totals when they changed since the last line.
func (a *FileWriteActivity) logStats() {
	s := a.Stats()
	if s == a.logged {
		return
	}
	a.logged = s
	logger.L().Info("sandbox file write activity", helpers.Int("rows", int(s.Rows)), helpers.Int("counted", int(s.Counted)),
		helpers.Int("overflow", int(s.Overflow)), helpers.Int("containerCapDrops", int(s.ContainerCapDrops)),
		helpers.Int("late", int(s.Late)), helpers.Int("receiverErrors", int(s.ReceiverErrors)))
}

func (a *FileWriteActivity) Stats() FileWriteActivityStats {
	return FileWriteActivityStats{Counted: a.counted.Load(), Overflow: a.overflow.Load(), ContainerCapDrops: a.containerCapDrops.Load(), Late: a.late.Load(), Rows: a.rows.Load(), ReceiverErrors: a.receiverErrors.Load()}
}

// Register adds the counter under the open event key, next to the receivers
// already registered.
func (a *FileWriteActivity) Register() {
	if a.receivers == nil {
		return
	}
	set, ok := a.receivers.Load(utils.OpenEventType)
	if !ok {
		set = mapset.NewSet[containerwatcher.GenericEventReceiver]()
		a.receivers.Set(utils.OpenEventType, set)
	}
	set.Add(a)
}
