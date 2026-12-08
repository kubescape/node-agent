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
	s.serviceStart = 2 * time.Hour // since boot
	before, after := s.serviceStart-time.Hour, s.serviceStart+time.Second
	containers := &containercollection.ContainerCollection{}
	starts := map[uint32]time.Duration{}
	pids := map[string]uint32{}
	// mtime is IG's ContainerStartedAt (the /proc entry's mtime, wall
	// clock), start the process start since boot (0: unreadable).
	add := func(id string, mtime time.Time, start time.Duration) {
		c := &containercollection.Container{}
		c.Runtime.ContainerID = id
		c.Runtime.ContainerPID = uint32(1000 + len(pids))
		pids[id] = c.Runtime.ContainerPID
		if !mtime.IsZero() {
			c.Runtime.ContainerStartedAt = igtypes.Time(mtime.UnixNano())
		}
		if start != 0 {
			starts[c.Runtime.ContainerPID] = start
		}
		containers.AddContainer(c)
	}
	wall := time.Now()
	add("old", wall.Add(-time.Hour), before)       // atStart
	add("stepped", wall.Add(time.Hour), after)     // atStart, clock stepped back
	add("readmitted", wall.Add(time.Hour), before) // added later: fresh /proc mtime, real start before
	add("unreadable", wall.Add(-time.Hour), 0)     // added later, stat read fails
	add("new", wall.Add(time.Hour), after)         // added later, started later
	s.atStart = map[string]bool{"old": true, "stepped": true}
	s.processStart = func(pid uint32) (time.Duration, error) {
		if at, ok := starts[pid]; ok {
			return at, nil
		}
		return 0, errors.New("no such process")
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
// ')') as time since boot; it needs no /proc/stat (no btime, no wall
// clock). A missing pid, file or field is an error.
func TestFU31bProcessStart(t *testing.T) {
	root := t.TempDir() // no <root>/stat: btime is not read
	write := func(path, content string) {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(root, path)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, path), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// comm "a) b (c" with spaces and ')'; starttime (field 22) = 12345 ticks.
	write("42/stat", "42 (a) b (c) S 1 42 42 0 -1 4194560 100 0 0 0 1 2 0 0 20 0 1 0 12345 1000 10\n")
	write("43/stat", "43 (short) S 1 43\n")
	got, err := processStart(root, 42)
	if want := 123450 * time.Millisecond; err != nil || got != want {
		t.Fatalf("processStart(42) = %v, %v; want %v", got, err, want)
	}
	// About 3.2 years of uptime: ticks * time.Second would overflow int64.
	write("45/stat", "45 (long) S 1 45 45 0 -1 4194560 100 0 0 0 1 2 0 0 20 0 1 0 10000000000 1000 10\n")
	if got, err := processStart(root, 45); err != nil || got != 100000000*time.Second {
		t.Fatalf("processStart(45) = %v, %v; want %v", got, err, 100000000*time.Second)
	}
	// Past the Duration range: an error, never a wrapped value.
	write("46/stat", "46 (huge) S 1 46 46 0 -1 4194560 100 0 0 0 1 2 0 0 20 0 1 0 18446744073709551615 1000 10\n")
	for _, pid := range []uint32{0, 43, 44, 46} {
		if _, err := processStart(root, pid); err == nil {
			t.Errorf("processStart(%d): no error", pid)
		}
	}
}

// The test process started before now on the boot clock, and after boot:
// starttime and CLOCK_BOOTTIME share a clock and a unit.
func TestFU31bProcessStartOnBootClock(t *testing.T) {
	now, err := bootClock()
	if err != nil {
		t.Fatal(err)
	}
	self, err := processStart("/proc", uint32(os.Getpid()))
	if err != nil {
		t.Fatal(err)
	}
	if self <= 0 || self > now+time.Second/userHZ {
		t.Fatalf("own process start %v since boot, boot clock now %v", self, now)
	}
}
