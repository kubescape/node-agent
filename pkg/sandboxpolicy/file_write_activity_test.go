//go:build linux

package sandboxpolicy

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	mapset "github.com/deckarep/golang-set/v2"
	"github.com/goradd/maps"
	"github.com/kubescape/node-agent/pkg/containerwatcher"
	"github.com/kubescape/node-agent/pkg/ebpf/events"
	"github.com/kubescape/node-agent/pkg/utils"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type activitySink struct{ batches [][]FileWriteActivityRow }

func (s *activitySink) ReportEvent(utils.EventType, utils.K8sEvent) {}
func (s *activitySink) ReportFileWriteActivity(rows []FileWriteActivityRow) {
	s.batches = append(s.batches, rows)
}

var activityHour = time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC)

func newTestActivity(t *testing.T, limits FileWriteActivityLimits, selected map[string]Binding) (*FileWriteActivity, *activitySink, *time.Time) {
	t.Helper()
	receivers := maps.NewSafeMap[utils.EventType, mapset.Set[containerwatcher.GenericEventReceiver]]()
	sink := &activitySink{}
	receivers.Set(utils.FileAuthorizationEventType, mapset.NewSet[containerwatcher.GenericEventReceiver](sink))
	a, err := NewFileWriteActivity(limits, func(id string) (Binding, bool) { b, ok := selected[id]; return b, ok }, receivers)
	require.NoError(t, err)
	now := activityHour.Add(10 * time.Minute)
	a.now = func() time.Time { return now }
	return a, sink, &now
}

func openAt(a *FileWriteActivity, at time.Time, containerID, path string, flags uint32) {
	a.ReportEnrichedEvent(&events.EnrichedEvent{
		ContainerID: containerID,
		Timestamp:   at,
		Event:       &utils.StructEvent{EventType: utils.OpenEventType, ContainerID: containerID, FullPath: path, FullPathTracing: true, FlagsRaw: flags},
	})
}

func TestWriteOperation(t *testing.T) {
	for _, tc := range []struct {
		flags uint32
		op    string
		write bool
	}{
		{utils.O_RDONLY, "", false},
		{utils.O_RDONLY | utils.O_CLOEXEC, "", false},
		{utils.O_WRONLY, FileWriteOperationWrite, true},
		{utils.O_RDWR, FileWriteOperationWrite, true},
		{utils.O_RDONLY | utils.O_TRUNC, FileWriteOperationWrite, true},
		{utils.O_WRONLY | utils.O_CREAT, FileWriteOperationWrite, true},
		{utils.O_WRONLY | utils.O_CREAT | utils.O_EXCL, FileWriteOperationCreate, true},
		{utils.O_RDONLY | utils.O_EXCL, "", false},
	} {
		op, ok := writeOperation(tc.flags)
		assert.Equal(t, tc.write, ok, "flags %o", tc.flags)
		assert.Equal(t, tc.op, op, "flags %o", tc.flags)
	}
}

func TestCountedPath(t *testing.T) {
	for p, want := range map[string]bool{
		"/app/data.db": true, "/tmp/x": true, "/devices/x": true, "/process": true,
		"/proc/self/attr/current": false, "/proc": false, "/sys/fs/cgroup/x": false, "/dev/null": false,
		"/dev/shm/a": false, "relative/x": false, "": false, "/": false, "/memfd:jit (deleted)": false,
	} {
		assert.Equal(t, want, countedPath(p), p)
	}
}

func TestFileWriteActivityCountsSelectedWrites(t *testing.T) {
	b := Binding{ContainerID: "c1", PodName: "p", Namespace: "ns", ContainerName: "app", PodLabels: map[string]string{"a": "b"}}
	a, sink, now := newTestActivity(t, DefaultFileWriteActivityLimits(), map[string]Binding{"c1": b})
	at := activityHour.Add(5 * time.Minute)
	openAt(a, at, "c1", "/app/out.log", utils.O_WRONLY|utils.O_APPEND)
	openAt(a, at, "c1", "/app/out.log", utils.O_WRONLY|utils.O_APPEND)
	openAt(a, at, "c1", "/app/new", utils.O_WRONLY|utils.O_CREAT|utils.O_EXCL)
	openAt(a, at, "c1", "/app/read", utils.O_RDONLY)       // not a write
	openAt(a, at, "c1", "/proc/self/fd/1", utils.O_WRONLY) // pseudo-fs
	openAt(a, at, "other", "/app/out.log", utils.O_WRONLY) // not selected
	a.ReportEnrichedEvent(&events.EnrichedEvent{ContainerID: "c1", Timestamp: at, Event: &utils.StructEvent{EventType: utils.OpenEventType, FullPath: "/app", FullPathTracing: true, FlagsRaw: utils.O_WRONLY, Dir: true}})

	// The hour is still open.
	assert.Zero(t, a.Flush(false))
	*now = activityHour.Add(time.Hour + fileWriteActivityGrace)
	assert.Equal(t, 2, a.Flush(false))
	require.Len(t, sink.batches, 1)
	rows := sink.batches[0]
	want := Binding{ContainerID: "c1", PodName: "p", Namespace: "ns", ContainerName: "app", PodLabels: map[string]string{"a": "b"}}
	assert.Equal(t, []FileWriteActivityRow{
		{BucketStart: activityHour, Binding: want, Operation: FileWriteOperationCreate, Path: "/app/new", Count: 1},
		{BucketStart: activityHour, Binding: want, Operation: FileWriteOperationWrite, Path: "/app/out.log", Count: 2},
	}, rows)
	assert.Equal(t, uint64(3), a.Stats().Counted)

	// A late event of a delivered hour is not counted again.
	openAt(a, at, "c1", "/app/out.log", utils.O_WRONLY)
	assert.Equal(t, uint64(1), a.Stats().Late)
	assert.Zero(t, a.Flush(true))
}

func TestFileWriteActivityFoldsBusyDirectory(t *testing.T) {
	limits := FileWriteActivityLimits{MaxPathsPerContainer: 200, MaxFilesPerDirectory: 3, MaxContainers: 10}
	a, sink, _ := newTestActivity(t, limits, map[string]Binding{"c1": {ContainerID: "c1"}})
	at := activityHour.Add(time.Minute)
	for i := 0; i < 3; i++ {
		openAt(a, at, "c1", fmt.Sprintf("/cache/f%d", i), utils.O_WRONLY)
	}
	openAt(a, at, "c1", "/cache/f0", utils.O_WRONLY)
	openAt(a, at, "c1", "/cache/f3", utils.O_WRONLY) // fourth distinct file: folds
	openAt(a, at, "c1", "/cache/f9", utils.O_WRONLY)
	openAt(a, at, "c1", "/cache/sub/x", utils.O_WRONLY) // another directory
	a.Flush(true)
	require.Len(t, sink.batches, 1)
	assert.Equal(t, []FileWriteActivityRow{
		{BucketStart: activityHour, Binding: Binding{ContainerID: "c1"}, Operation: FileWriteOperationWrite, Path: "/cache/**", Count: 6, FoldedFiles: 4},
		{BucketStart: activityHour, Binding: Binding{ContainerID: "c1"}, Operation: FileWriteOperationWrite, Path: "/cache/sub/x", Count: 1},
	}, sink.batches[0])
}

func TestFileWriteActivityOverflowRow(t *testing.T) {
	limits := FileWriteActivityLimits{MaxPathsPerContainer: 3, MaxFilesPerDirectory: 20, MaxContainers: 10}
	a, sink, _ := newTestActivity(t, limits, map[string]Binding{"c1": {ContainerID: "c1"}})
	at := activityHour.Add(time.Minute)
	for i := 0; i < 5; i++ {
		openAt(a, at, "c1", fmt.Sprintf("/d%d/f", i), utils.O_WRONLY)
	}
	openAt(a, at, "c1", "/d0/f", utils.O_WRONLY) // a kept path still counts
	a.Flush(true)
	require.Len(t, sink.batches, 1)
	rows := sink.batches[0]
	require.Len(t, rows, 4)
	assert.Equal(t, "/d0/f", rows[0].Path)
	assert.Equal(t, uint64(2), rows[0].Count)
	assert.Equal(t, FileWriteActivityRow{BucketStart: activityHour, Binding: Binding{ContainerID: "c1"}, Operation: FileWriteOverflow, Path: FileWriteOverflow, Count: 2, Overflow: true}, rows[3])
	assert.Equal(t, uint64(2), a.Stats().Overflow)
}

func TestFileWriteActivityFoldingFreesRows(t *testing.T) {
	// At the path cap, a fold turns three rows into one, so new paths fit.
	limits := FileWriteActivityLimits{MaxPathsPerContainer: 3, MaxFilesPerDirectory: 3, MaxContainers: 10}
	a, sink, _ := newTestActivity(t, limits, map[string]Binding{"c1": {ContainerID: "c1"}})
	at := activityHour.Add(time.Minute)
	for _, p := range []string{"/a/1", "/a/2", "/a/3", "/a/4", "/b/1", "/c/1", "/d/1"} {
		openAt(a, at, "c1", p, utils.O_WRONLY)
	}
	a.Flush(true)
	require.Len(t, sink.batches, 1)
	var paths []string
	for _, r := range sink.batches[0] {
		paths = append(paths, r.Path)
	}
	assert.Equal(t, []string{"/a/**", "/b/1", "/c/1", "*"}, paths)
}

func TestFileWriteActivityContainerCapAndBuckets(t *testing.T) {
	limits := FileWriteActivityLimits{MaxPathsPerContainer: 10, MaxFilesPerDirectory: 10, MaxContainers: 1}
	a, sink, now := newTestActivity(t, limits, map[string]Binding{"c1": {ContainerID: "c1"}, "c2": {ContainerID: "c2"}})
	openAt(a, activityHour.Add(time.Minute), "c1", "/x", utils.O_WRONLY)
	openAt(a, activityHour.Add(time.Minute), "c2", "/x", utils.O_WRONLY)
	next := activityHour.Add(time.Hour + time.Minute)
	openAt(a, next, "c2", "/y", utils.O_WRONLY)
	assert.Equal(t, uint64(1), a.Stats().ContainerCapDrops)

	*now = activityHour.Add(time.Hour + fileWriteActivityGrace)
	assert.Equal(t, 1, a.Flush(false)) // only the first hour closed
	assert.Equal(t, 1, a.Flush(true))  // the open hour at stop
	require.Len(t, sink.batches, 2)
	assert.Equal(t, "c1", sink.batches[0][0].Binding.ContainerID)
	assert.Equal(t, activityHour.Add(time.Hour), sink.batches[1][0].BucketStart)
	assert.Equal(t, "c2", sink.batches[1][0].Binding.ContainerID)
}

func TestFileWriteActivityReceiverPanicIsContained(t *testing.T) {
	receivers := maps.NewSafeMap[utils.EventType, mapset.Set[containerwatcher.GenericEventReceiver]]()
	receivers.Set(utils.FileAuthorizationEventType, mapset.NewSet[containerwatcher.GenericEventReceiver](panicActivity{}))
	a, err := NewFileWriteActivity(DefaultFileWriteActivityLimits(), func(string) (Binding, bool) { return Binding{ContainerID: "c1"}, true }, receivers)
	require.NoError(t, err)
	openAt(a, time.Now(), "c1", "/x", utils.O_WRONLY)
	assert.Equal(t, 1, a.Flush(true))
	assert.Equal(t, uint64(1), a.Stats().ReceiverErrors)
}

type panicActivity struct{}

func (panicActivity) ReportFileWriteActivity([]FileWriteActivityRow) { panic("boom") }

func TestFileWriteActivityRegisterAndLimits(t *testing.T) {
	receivers := maps.NewSafeMap[utils.EventType, mapset.Set[containerwatcher.GenericEventReceiver]]()
	a, err := NewFileWriteActivity(DefaultFileWriteActivityLimits(), func(string) (Binding, bool) { return Binding{}, false }, receivers)
	require.NoError(t, err)
	a.Register()
	set, ok := receivers.Load(utils.OpenEventType)
	require.True(t, ok)
	assert.True(t, set.Contains(a))

	_, err = NewFileWriteActivity(FileWriteActivityLimits{MaxPathsPerContainer: 0, MaxFilesPerDirectory: 1, MaxContainers: 1}, func(string) (Binding, bool) { return Binding{}, false }, nil)
	assert.ErrorContains(t, err, "maxPathsPerContainerHour")
	_, err = NewFileWriteActivity(DefaultFileWriteActivityLimits(), nil, nil)
	assert.Error(t, err)
}

// The debug receiver (sandboxPolicyDebugExport) logs the hourly rows.
var _ FileWriteActivityReceiver = DebugReceiver{}

func TestDebugReceiverLogsFileWriteActivity(t *testing.T) {
	DebugReceiver{}.ReportFileWriteActivity([]FileWriteActivityRow{{BucketStart: activityHour, Binding: Binding{ContainerID: "c1"}, Operation: FileWriteOperationWrite, Path: "/x", Count: 1}})
}

func TestFileWriteActivityLongPathAndZeroTime(t *testing.T) {
	a, sink, now := newTestActivity(t, DefaultFileWriteActivityLimits(), map[string]Binding{"c1": {ContainerID: "c1"}})
	long := "/data/" + strings.Repeat("x", maxFileWritePathBytes)
	openAt(a, activityHour.Add(time.Minute), "c1", long, utils.O_WRONLY)
	// The event queue gives time.Unix(0, 0) when the gadget has no time:
	// the counter uses its own clock, not a 1970 hour.
	openAt(a, time.Unix(0, 0), "c1", "/data/a", utils.O_WRONLY)
	*now = activityHour.Add(time.Hour + fileWriteActivityGrace)
	a.Flush(false)
	require.Len(t, sink.batches, 1)
	assert.Equal(t, []FileWriteActivityRow{
		{BucketStart: activityHour, Binding: Binding{ContainerID: "c1"}, Operation: FileWriteOperationWrite, Path: "/data/a", Count: 1},
		{BucketStart: activityHour, Binding: Binding{ContainerID: "c1"}, Operation: FileWriteOverflow, Path: FileWriteOverflow, Count: 1, Overflow: true},
	}, sink.batches[0])
}

func TestFileWriteActivityRunDeliversOpenHourAtStop(t *testing.T) {
	a, sink, _ := newTestActivity(t, DefaultFileWriteActivityLimits(), map[string]Binding{"c1": {ContainerID: "c1"}})
	openAt(a, activityHour.Add(time.Minute), "c1", "/x", utils.O_WRONLY)
	ctx, cancel := context.WithCancel(context.Background())
	go a.Run(ctx)
	cancel()
	select {
	case <-a.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return")
	}
	require.Len(t, sink.batches, 1, "the open hour is delivered before Done closes")
}
