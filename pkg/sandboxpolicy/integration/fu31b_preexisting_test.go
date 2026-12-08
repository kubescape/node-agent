package integration

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	containercollection "github.com/inspektor-gadget/inspektor-gadget/pkg/container-collection"
	igtypes "github.com/inspektor-gadget/inspektor-gadget/pkg/types"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
	k8stypes "k8s.io/apimachinery/pkg/types"
)

// FU-N3-1b, through a refresh: a binding is PreExisting when its container
// was in the collection when the service subscribed (atStart), or was added
// later but its process started before the service (a namespace filter
// re-admitting a running container), read from procfs, not from the
// collection's start time (the /proc entry's mtime, which can be later). A
// failed read, or a container missing from the collection, keeps the
// conservative PreExisting.
func TestFU31bRefreshMarksPreExisting(t *testing.T) {
	s, backend := testService(t)
	s.serviceStart = time.Now()
	before, after := s.serviceStart.Add(-time.Hour), s.serviceStart.Add(time.Second)
	containers := &containercollection.ContainerCollection{}
	starts := map[uint32]time.Time{}
	pids := map[string]uint32{}
	add := func(id string, mtime, start time.Time) {
		c := &containercollection.Container{}
		c.Runtime.ContainerID = id
		c.Runtime.ContainerPID = uint32(1000 + len(pids))
		pids[id] = c.Runtime.ContainerPID
		if !mtime.IsZero() {
			c.Runtime.ContainerStartedAt = igtypes.Time(mtime.UnixNano())
		}
		if !start.IsZero() {
			starts[c.Runtime.ContainerPID] = start
		}
		containers.AddContainer(c)
	}
	add("old", before, before)             // atStart
	add("stepped", after, after)           // atStart, clock stepped back
	add("readmitted", after, before)       // added later: fresh /proc mtime, real start before
	add("unreadable", before, time.Time{}) // added later, stat read fails
	add("new", after, after)               // added later, started later
	s.atStart = map[string]bool{"old": true, "stepped": true}
	s.processStart = func(pid uint32) (time.Time, error) {
		if at, ok := starts[pid]; ok {
			return at, nil
		}
		return time.Time{}, errors.New("no such process")
	}
	s.options.Containers = containers
	var bindings []sandboxpolicy.Binding
	for i, id := range []string{"old", "stepped", "readmitted", "unreadable", "new", "gone"} {
		b := serviceBinding()
		b.ContainerID, b.CgroupID, b.PodUID, b.PodName = id, uint64(100+i), k8stypes.UID("uid-"+id), "pod-"+id
		bindings = append(bindings, b)
	}
	s.snapshot = func(context.Context) ([]sandboxpolicy.Binding, error) { return bindings, nil }
	s.refresh(t.Context())
	got := map[string]bool{}
	for _, b := range backend.replaced {
		got[b.ContainerID] = b.PreExisting
	}
	want := map[string]bool{"old": true, "stepped": true, "readmitted": true, "unreadable": true, "new": false, "gone": true}
	for id, pre := range want {
		if v, ok := got[id]; !ok || v != pre {
			t.Errorf("container %s: PreExisting %v (replaced %v), want %v", id, v, ok, pre)
		}
	}
}

// processStart reads field 22 after the last ')' (comm may hold spaces and
// ')') plus btime; a missing pid, file or field is an error.
func TestFU31bProcessStart(t *testing.T) {
	root := t.TempDir()
	write := func(path, content string) {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(root, path)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, path), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("stat", "cpu  1 2 3\nbtime 1700000000\nprocesses 5\n")
	// comm "a) b (c" with spaces and ')'; starttime (field 22) = 12345 ticks.
	write("42/stat", "42 (a) b (c) S 1 42 42 0 -1 4194560 100 0 0 0 1 2 0 0 20 0 1 0 12345 1000 10\n")
	write("43/stat", "43 (short) S 1 43\n")
	got, err := processStart(root, 42)
	want := time.Unix(1700000000, 0).Add(123450 * time.Millisecond)
	if err != nil || !got.Equal(want) {
		t.Fatalf("processStart(42) = %v, %v; want %v", got, err, want)
	}
	for _, pid := range []uint32{0, 43, 44} {
		if _, err := processStart(root, pid); err == nil {
			t.Errorf("processStart(%d): no error", pid)
		}
	}
}
