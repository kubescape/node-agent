package integration

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// TestCgroupGoneChecker: the check decides from the cgroup ID alone, and
// only ESTALE, twice and goneConfirmAfter apart, proves a cgroup gone.
func TestCgroupGoneChecker(t *testing.T) {
	clock := time.Date(2026, 11, 24, 0, 0, 0, 0, time.UTC)
	var opened []uint64
	var closed []int
	result := map[uint64]error{7: unix.ESTALE, 8: nil, 9: unix.EPERM, 10: unix.ENOENT}
	sys := handleSyscalls{
		openRoot: func(path string) (int, error) {
			if path != "/host/sys/fs/cgroup" {
				t.Fatalf("root %q", path)
			}
			return 3, nil
		},
		fstatfsType: func(fd int) (int64, error) {
			if fd != 3 {
				t.Fatalf("fstatfs fd %d", fd)
			}
			return unix.CGROUP2_SUPER_MAGIC, nil
		},
		openByHandle: func(mountFD int, h unix.FileHandle, flags int) (int, error) {
			if mountFD != 3 || h.Type() != fileIDKernfs || len(h.Bytes()) != 8 || flags&unix.O_PATH == 0 || flags&unix.O_CLOEXEC == 0 {
				t.Fatalf("open_by_handle_at(%d, type %#x len %d, %#x)", mountFD, h.Type(), len(h.Bytes()), flags)
			}
			id := handleID(h)
			opened = append(opened, id)
			if err := result[id]; err != nil {
				return -1, err
			}
			return 40 + int(id), nil
		},
		close: func(fd int) error { closed = append(closed, fd); return nil },
		now:   func() time.Time { return clock },
	}
	c, err := newCgroupGoneChecker("/host/sys/fs/cgroup", sys)
	if err != nil {
		t.Fatal(err)
	}
	// The first check of each ID: nothing is proven gone yet.
	for _, id := range []uint64{7, 8, 9, 10, 0} {
		if c.gone(id) {
			t.Errorf("first check: gone(%d)", id)
		}
	}
	// A second ESTALE too soon proves nothing.
	clock = clock.Add(goneConfirmAfter / 2)
	if c.gone(7) {
		t.Fatal("two ESTALE answers less than goneConfirmAfter apart proved a cgroup gone")
	}
	clock = clock.Add(goneConfirmAfter)
	for id, want := range map[uint64]bool{7: true, 8: false, 9: false, 10: false, 0: false} {
		if got := c.gone(id); got != want {
			t.Errorf("second check: gone(%d) = %v, want %v", id, got, want)
		}
	}
	// 9 checks, plus the re-probe before 7's verdict (review b M2).
	if len(opened) != 10 || slices.Contains(opened, 0) {
		t.Fatalf("cgroup ID 0 must not be looked up: %v", opened)
	}
	if len(closed) != 2 || closed[0] != 48 || closed[1] != 48 {
		t.Fatalf("the fd of a present cgroup must be closed, and only it: %v", closed)
	}
	if c.failures.Load() != 4 {
		t.Fatalf("undecided checks: %d", c.failures.Load())
	}
	// An answer other than ESTALE between two ESTALE answers starts over
	// (a transient failure, then a live cgroup, then a transient failure).
	result[8] = unix.ESTALE
	c.gone(8)
	result[8] = nil
	clock = clock.Add(2 * goneConfirmAfter)
	c.gone(8)
	result[8] = unix.ESTALE
	clock = clock.Add(2 * goneConfirmAfter)
	if c.gone(8) {
		t.Fatal("ESTALE answers with a live answer between them proved a cgroup gone")
	}
	clock = clock.Add(2 * goneConfirmAfter)
	if !c.gone(8) {
		t.Fatal("two ESTALE answers in a row, far enough apart, must prove it gone")
	}
	// A first ESTALE that no check repeats is forgotten.
	clock = clock.Add(staleForget)
	c.gone(10)
	c.mu.Lock()
	_, kept7 := c.stale[7]
	c.mu.Unlock()
	if kept7 {
		t.Fatal("an ESTALE record no check repeated for staleForget was kept")
	}
	// The handle is the ID in native byte order.
	h := cgroupHandle(0x0102030405060708)
	if handleID(h) != 0x0102030405060708 || len(h.Bytes()) != 8 || h.Type() != 0xfe {
		t.Fatalf("handle type %#x bytes %x", h.Type(), h.Bytes())
	}
}

// TestCgroupGoneCheckerRefusesARoot: a root that cannot be opened, stat'ed,
// or is not cgroup v2 gives no checker, and its fd is closed.
func TestCgroupGoneCheckerRefusesARoot(t *testing.T) {
	for name, tc := range map[string]struct {
		open   error
		statfs error
		magic  int64
	}{
		"open fails":    {open: unix.ENOENT},
		"fstatfs fails": {statfs: unix.EIO, magic: unix.CGROUP2_SUPER_MAGIC},
		"cgroup v1":     {magic: unix.CGROUP_SUPER_MAGIC},
		"tmpfs":         {magic: unix.TMPFS_MAGIC},
	} {
		t.Run(name, func(t *testing.T) {
			closed := 0
			sys := handleSyscalls{
				openRoot: func(string) (int, error) {
					if tc.open != nil {
						return -1, tc.open
					}
					return 3, nil
				},
				fstatfsType:  func(int) (int64, error) { return tc.magic, tc.statfs },
				openByHandle: func(int, unix.FileHandle, int) (int, error) { t.Fatal("no check without a root"); return -1, nil },
				close:        func(int) error { closed++; return nil },
			}
			c, err := newCgroupGoneChecker("/root", sys)
			if err == nil || c != nil {
				t.Fatalf("checker %v, err %v", c, err)
			}
			wantClosed := 1
			if tc.open != nil {
				wantClosed = 0
			}
			if closed != wantClosed {
				t.Fatalf("closed %d, want %d", closed, wantClosed)
			}
		})
	}
}

// TestCgroupGoneSelfTest: the gate's check must answer on this node
// before the gate uses it (S3 review v1 #3).
func TestCgroupGoneSelfTest(t *testing.T) {
	base := func() handleSyscalls {
		sys := startGateSyscalls()
		sys.openByHandle = func(_ int, h unix.FileHandle, flags int) (int, error) {
			if h.Type() != fileIDKernfs || flags != unix.O_PATH|unix.O_CLOEXEC {
				t.Fatalf("self-test opened %d type %#x flags %#x", handleID(h), h.Type(), flags)
			}
			switch handleID(h) {
			case 1:
				return 101, nil
			case 1 | 1<<63:
				return -1, unix.ESTALE
			}
			t.Fatalf("self-test opened %#x", handleID(h))
			return -1, nil
		}
		return sys
	}
	c, err := newCgroupGoneChecker("/r", base())
	if err != nil || c.selfTest() != nil {
		t.Fatalf("a working check failed its self-test: %v %v", err, c.selfTest())
	}
	for name, change := range map[string]func(*handleSyscalls){
		"no CAP_DAC_READ_SEARCH": func(s *handleSyscalls) { s.dacReadSearch = func() (bool, error) { return false, nil } },
		"capget fails":           func(s *handleSyscalls) { s.dacReadSearch = func() (bool, error) { return false, unix.EINVAL } },
		"name_to_handle_at fails": func(s *handleSyscalls) {
			s.handleOf = func(int) (unix.FileHandle, error) { return unix.FileHandle{}, unix.EOPNOTSUPP }
		},
		"not a kernfs handle": func(s *handleSyscalls) {
			s.handleOf = func(int) (unix.FileHandle, error) { return unix.NewFileHandle(1, make([]byte, 8)), nil }
		},
		"open_by_handle_at EPERM": func(s *handleSyscalls) {
			s.openByHandle = func(int, unix.FileHandle, int) (int, error) { return -1, unix.EPERM }
		},
		"open_by_handle_at ESTALE on a live root": func(s *handleSyscalls) {
			s.openByHandle = func(int, unix.FileHandle, int) (int, error) { return -1, unix.ESTALE }
		},
		"the negative probe opens": func(s *handleSyscalls) {
			s.openByHandle = func(int, unix.FileHandle, int) (int, error) { return 101, nil }
		},
		"the negative probe answers ENOENT": func(s *handleSyscalls) {
			s.openByHandle = func(_ int, h unix.FileHandle, _ int) (int, error) {
				if handleID(h) == 1 {
					return 101, nil
				}
				return -1, unix.ENOENT
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			sys := base()
			change(&sys)
			c, err := newCgroupGoneChecker("/r", sys)
			if err != nil {
				t.Fatal(err)
			}
			if err := c.selfTest(); err == nil {
				t.Fatal("the self-test passed")
			}
		})
	}
}

// TestCgroupHandleMatchesTheKernel: rootless, on this host's cgroup v2
// mount. name_to_handle_at (no privilege needed) on this process's own
// cgroup returns the very handle cgroupHandle builds from the cgroup's ID
// (its inode), and the real check never calls that existing cgroup gone,
// with or without CAP_DAC_READ_SEARCH. The ESTALE answer for a removed
// cgroup needs that capability: it is proven in the VM gate.
func TestCgroupHandleMatchesTheKernel(t *testing.T) {
	const root = "/sys/fs/cgroup"
	var fs unix.Statfs_t
	if err := unix.Statfs(root, &fs); err != nil || fs.Type != unix.CGROUP2_SUPER_MAGIC {
		// A cgroup v1 host cannot run this probe (CodeRabbit #1165
		// 4806793253): skipped outside CI only; CI must have cgroup v2.
		if os.Getenv("CI") != "" {
			t.Fatalf("%s is not a cgroup v2 mount (%v, %#x): this test needs one", root, err, fs.Type)
		}
		t.Skipf("%s is not a cgroup v2 mount (%v, %#x): skipping outside CI", root, err, fs.Type)
	}
	data, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		t.Fatal(err)
	}
	var rel string
	for line := range strings.SplitSeq(strings.TrimSpace(string(data)), "\n") {
		if after, ok := strings.CutPrefix(line, "0::"); ok {
			rel = after
		}
	}
	if rel == "" {
		t.Fatalf("no cgroup v2 entry in /proc/self/cgroup: %q", data)
	}
	// In a private cgroup namespace the path is relative to the
	// namespace's root ("/", or "/.." above it), not to the mount (Copilot
	// #1165 4790513752): the mount's own root, a live cgroup, is probed.
	if local := strings.TrimPrefix(rel, "/"); local == "" || !filepath.IsLocal(local) {
		rel = "."
	} else if _, err := os.Stat(filepath.Join(root, local)); err != nil {
		t.Logf("%s is not under %s (%v): probing the mount's root", rel, root, err)
		rel = "."
	}
	dir := filepath.Join(root, rel)
	id, err := cgroupID(root, rel)
	if err != nil {
		t.Fatalf("cgroupID(%s): %v", dir, err)
	}
	h, _, err := unix.NameToHandleAt(unix.AT_FDCWD, dir, 0)
	if err != nil {
		t.Fatalf("name_to_handle_at(%s): %v", dir, err)
	}
	want := cgroupHandle(id)
	if h.Type() != want.Type() || !bytes.Equal(h.Bytes(), want.Bytes()) {
		t.Fatalf("kernel handle type %#x %x, built %#x %x", h.Type(), h.Bytes(), want.Type(), want.Bytes())
	}
	c, err := newCgroupGoneChecker(root, linuxHandleSyscalls)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := unix.Close(c.rootFD); err != nil {
			t.Error(err)
		}
	}()
	// The self-test's handle of the root (name_to_handle_at with
	// AT_EMPTY_PATH needs no privilege) is a kernfs handle.
	rootHandle, err := linuxHandleSyscalls.handleOf(c.rootFD)
	if err != nil {
		// A failed lookup returns a zero handle: report the error, never
		// read the handle (CodeRabbit #1165 4806793277).
		t.Fatalf("handle of the cgroup v2 root: %v", err)
	}
	if rootHandle.Type() != fileIDKernfs || len(rootHandle.Bytes()) != 8 {
		t.Fatalf("handle of the cgroup v2 root: type %#x %x", rootHandle.Type(), rootHandle.Bytes())
	}
	// The live veto on the real file system (rootless): this test's own
	// cgroup's path names its ID.
	c.notePath(id, rel)
	if !c.liveByPath(id) {
		t.Fatalf("the live veto does not recognise %s as cgroup %d", dir, id)
	}
	for range 2 {
		if c.gone(id) {
			t.Fatalf("the existing cgroup %d (%s) was called gone", id, dir)
		}
	}
	capable, err := linuxHandleSyscalls.dacReadSearch()
	if err != nil {
		t.Fatal(err)
	}
	if selfErr := c.selfTest(); !capable {
		if selfErr == nil {
			t.Fatal("the self-test passed without CAP_DAC_READ_SEARCH")
		}
		t.Logf("rootless self-test refuses, as it must: %v", selfErr)
	} else if selfErr != nil {
		t.Fatalf("the self-test failed with CAP_DAC_READ_SEARCH: %v", selfErr)
	}
	// Without the capability the kernel refuses every lookup (EPERM):
	// undecided, never gone.
	fd, err := linuxHandleSyscalls.openByHandle(c.rootFD, cgroupHandle(id), unix.O_PATH|unix.O_CLOEXEC)
	switch {
	case err == nil:
		if err := unix.Close(fd); err != nil {
			t.Error(err)
		}
		// Privileged: a never-used ID is reported gone (ESTALE, twice).
		c.gone(1 << 62)
		time.Sleep(goneConfirmAfter)
		if !c.gone(1 << 62) {
			t.Fatal("a cgroup ID that never existed was not reported gone")
		}
	case errors.Is(err, unix.EPERM):
		if c.failures.Load() == 0 {
			t.Fatal("an EPERM lookup was not counted as undecided")
		}
		t.Logf("rootless: open_by_handle_at answers %v (no CAP_DAC_READ_SEARCH); ESTALE is left to the VM gate", err)
	default:
		t.Fatalf("open_by_handle_at of an existing cgroup: %v", err)
	}
}

// S3 review v2 N2: a noted path that still names the ID vetoes "gone",
// whatever the ESTALE answers; a path never proves gone.
func TestCgroupGoneLiveVeto(t *testing.T) {
	clock := time.Date(2026, 11, 24, 0, 0, 0, 0, time.UTC)
	live := map[string]uint64{"/kubepods/pod-a": 7}
	var looked []string
	sys := handleSyscalls{
		openRoot:     func(string) (int, error) { return 3, nil },
		fstatfsType:  func(int) (int64, error) { return unix.CGROUP2_SUPER_MAGIC, nil },
		openByHandle: func(int, unix.FileHandle, int) (int, error) { return -1, unix.ESTALE },
		close:        func(int) error { return nil },
		pathID: func(root, rel string) (uint64, error) {
			if root != "/cg" {
				t.Fatalf("root %q", root)
			}
			looked = append(looked, rel)
			if id, ok := live[rel]; ok {
				return id, nil
			}
			return 0, unix.ENOENT
		},
		now: func() time.Time { return clock },
	}
	c, err := newCgroupGoneChecker("/cg", sys)
	if err != nil {
		t.Fatal(err)
	}
	c.notePath(7, "/kubepods/pod-a")
	c.notePath(8, "/kubepods/pod-b")
	c.notePath(9, "/kubepods/pod-a") // a path that names another ID
	check := func(id uint64) bool {
		c.gone(id)
		clock = clock.Add(2 * goneConfirmAfter)
		return c.gone(id)
	}
	if check(7) {
		t.Fatal("a live path with the same ID did not veto gone")
	}
	if !check(8) {
		t.Fatal("a missing path must not veto: the ESTALE answers prove it gone")
	}
	if !check(9) {
		t.Fatal("a path that names another cgroup must not veto")
	}
	if !check(10) {
		t.Fatal("an ID with no noted path is proven gone by the ESTALE answers")
	}
	if !slices.Contains(looked, "/kubepods/pod-a") || slices.Contains(looked, "") {
		t.Fatalf("paths looked up: %v", looked)
	}
	c.mu.Lock()
	_, kept8 := c.paths[8]
	c.mu.Unlock()
	if kept8 {
		t.Fatal("the path of a cgroup proven gone was kept")
	}
}

// Copilot #1165 4790513329: a live cgroup's noted path keeps its veto after
// staleForget even when nothing notes it again (an NRI-only pod the refresh
// leaves out); a path that no longer names its ID is dropped then.
func TestCgroupGoneLiveVetoOutlivesStaleForget(t *testing.T) {
	clock := time.Date(2026, 11, 24, 0, 0, 0, 0, time.UTC)
	live := map[string]uint64{"/kubepods/pod-a": 7}
	sys := handleSyscalls{
		openRoot:     func(string) (int, error) { return 3, nil },
		fstatfsType:  func(int) (int64, error) { return unix.CGROUP2_SUPER_MAGIC, nil },
		openByHandle: func(int, unix.FileHandle, int) (int, error) { return -1, unix.ESTALE },
		close:        func(int) error { return nil },
		pathID: func(_, rel string) (uint64, error) {
			if id, ok := live[rel]; ok {
				return id, nil
			}
			return 0, unix.ENOENT
		},
		now: func() time.Time { return clock },
	}
	c, err := newCgroupGoneChecker("/cg", sys)
	if err != nil {
		t.Fatal(err)
	}
	c.notePath(7, "/kubepods/pod-a")
	c.notePath(8, "/kubepods/pod-b") // removed: its path is gone
	clock = clock.Add(staleForget + time.Second)
	c.gone(99) // any check runs the forget sweep
	c.mu.Lock()
	_, kept7 := c.paths[7]
	_, kept8 := c.paths[8]
	c.mu.Unlock()
	if !kept7 || kept8 {
		t.Fatalf("after staleForget: live path kept %v, dead path kept %v", kept7, kept8)
	}
	c.gone(7)
	clock = clock.Add(2 * goneConfirmAfter)
	if c.gone(7) {
		t.Fatal("two ESTALE answers proved a live cgroup gone after its path was no longer noted")
	}
}

// Copilot #1165 4790513401: a check's evidence and verdict are one step; no
// other check of the same ID answers while one is between them.
func TestCgroupGoneChecksAreSerialized(t *testing.T) {
	var mu sync.Mutex
	clock := time.Date(2026, 11, 24, 0, 0, 0, 0, time.UTC)
	stale := true
	inPath, release := make(chan struct{}), make(chan struct{})
	secondOpened := make(chan struct{}, 2)
	sys := handleSyscalls{
		openRoot:    func(string) (int, error) { return 3, nil },
		fstatfsType: func(int) (int64, error) { return unix.CGROUP2_SUPER_MAGIC, nil },
		openByHandle: func(int, unix.FileHandle, int) (int, error) {
			mu.Lock()
			defer mu.Unlock()
			if stale {
				return -1, unix.ESTALE
			}
			secondOpened <- struct{}{}
			return 4, nil
		},
		close: func(int) error { return nil },
		pathID: func(string, string) (uint64, error) {
			inPath <- struct{}{}
			<-release
			return 0, unix.ENOENT
		},
		now: func() time.Time {
			mu.Lock()
			defer mu.Unlock()
			return clock
		},
	}
	c, err := newCgroupGoneChecker("/cg", sys)
	if err != nil {
		t.Fatal(err)
	}
	c.notePath(7, "/kubepods/pod-a")
	c.gone(7)
	mu.Lock()
	clock = clock.Add(2 * goneConfirmAfter)
	mu.Unlock()
	var once sync.Once
	unpause := func() { once.Do(func() { close(release) }) }
	t.Cleanup(unpause) // a failed test never leaves the check paused
	first := make(chan bool, 1)
	go func() { first <- c.gone(7) }()
	// The first check has its two ESTALE answers and checks the path; a
	// regression that returns before the veto is reported, not waited for
	// (CodeRabbit #1165 4806793285).
	select {
	case <-inPath:
	case v := <-first:
		t.Fatalf("the check returned %v before its veto", v)
	case <-time.After(5 * time.Second):
		t.Fatal("the check never reached its veto")
	}
	mu.Lock()
	stale = false // the cgroup answers now: the ESTALE answers were transient
	mu.Unlock()
	// While the check is paused between its evidence and its verdict, no
	// other check can run: it holds probe (CodeRabbit #1165 4806793296).
	if c.probe.TryLock() {
		c.probe.Unlock()
		t.Error("a check paused in its veto does not hold probe")
	}
	unpause()
	if <-first {
		t.Fatal("the paused check called gone a cgroup that answers live before its verdict")
	}
	if c.gone(7) {
		t.Fatal("a live answer was called gone")
	}
	if len(secondOpened) == 0 {
		t.Fatal("the checks never saw the live answer")
	}
}

// Review b M1: at the staleForget sweep, a path check that fails with
// anything but ENOENT/ENOTDIR (here EMFILE) proves nothing: the live veto
// is kept, and two ESTALE answers do not prove the cgroup gone.
func TestCgroupGoneLiveVetoKeptOnUndecidedPathCheck(t *testing.T) {
	clock := time.Date(2026, 11, 24, 0, 0, 0, 0, time.UTC)
	pathErr := map[string]error{"/kubepods/pod-a": unix.EMFILE, "/kubepods/pod-b": unix.ENOENT, "/kubepods/pod-c": unix.ENOTDIR}
	sys := handleSyscalls{
		openRoot:     func(string) (int, error) { return 3, nil },
		fstatfsType:  func(int) (int64, error) { return unix.CGROUP2_SUPER_MAGIC, nil },
		openByHandle: func(int, unix.FileHandle, int) (int, error) { return -1, unix.ESTALE },
		close:        func(int) error { return nil },
		pathID:       func(_, rel string) (uint64, error) { return 0, pathErr[rel] },
		now:          func() time.Time { return clock },
	}
	c, err := newCgroupGoneChecker("/cg", sys)
	if err != nil {
		t.Fatal(err)
	}
	c.notePath(7, "/kubepods/pod-a")
	c.notePath(8, "/kubepods/pod-b")
	c.notePath(9, "/kubepods/pod-c")
	clock = clock.Add(staleForget + time.Second)
	c.gone(99) // the forget sweep: pod-a's check fails with EMFILE
	c.mu.Lock()
	_, kept7 := c.paths[7]
	_, kept8 := c.paths[8]
	_, kept9 := c.paths[9]
	c.mu.Unlock()
	if !kept7 || kept8 || kept9 {
		t.Fatalf("after staleForget: EMFILE path kept %v, ENOENT kept %v, ENOTDIR kept %v", kept7, kept8, kept9)
	}
	// The path check answers now: it names the ID.
	pathErr["/kubepods/pod-a"] = nil
	sys.pathID = func(_, rel string) (uint64, error) {
		if rel == "/kubepods/pod-a" {
			return 7, nil
		}
		return 0, unix.ENOENT
	}
	c.sys = sys
	c.gone(7)
	clock = clock.Add(2 * goneConfirmAfter)
	if c.gone(7) {
		t.Fatal("two ESTALE answers proved a live cgroup gone after an undecided path check dropped its veto")
	}
}

// Copilot #1165 4792384738: at the verdict, a path check that cannot decide
// (ENOMEM) keeps the live veto; only ENOENT, ENOTDIR or another ID dismiss
// it.
func TestCgroupGoneVetoKeptOnUndecidedVerdictCheck(t *testing.T) {
	clock := time.Date(2026, 11, 24, 0, 0, 0, 0, time.UTC)
	pathErr := map[string]error{"/a": unix.ENOMEM, "/b": unix.ENOENT, "/c": unix.ENOTDIR}
	sys := handleSyscalls{
		openRoot:     func(string) (int, error) { return 3, nil },
		fstatfsType:  func(int) (int64, error) { return unix.CGROUP2_SUPER_MAGIC, nil },
		openByHandle: func(int, unix.FileHandle, int) (int, error) { return -1, unix.ESTALE },
		close:        func(int) error { return nil },
		pathID: func(_, rel string) (uint64, error) {
			if rel == "/d" {
				return 99, nil // another cgroup
			}
			return 0, pathErr[rel]
		},
		now: func() time.Time { return clock },
	}
	c, err := newCgroupGoneChecker("/cg", sys)
	if err != nil {
		t.Fatal(err)
	}
	for id, path := range map[uint64]string{7: "/a", 8: "/b", 9: "/c", 10: "/d"} {
		c.notePath(id, path)
		c.gone(id)
	}
	clock = clock.Add(2 * goneConfirmAfter)
	for id, want := range map[uint64]bool{7: false, 8: true, 9: true, 10: true} {
		if got := c.gone(id); got != want {
			t.Errorf("gone(%d) = %v, want %v", id, got, want)
		}
	}
}

// Copilot #1165 4796605526: a path noted while the veto check is paused
// (notePath is not serialized by probe) is never erased by that check's
// verdict, and the check does not call the cgroup gone.
func TestCgroupGoneNotePathDuringVeto(t *testing.T) {
	var mu sync.Mutex
	clock := time.Date(2026, 11, 24, 0, 0, 0, 0, time.UTC)
	inPath, release := make(chan struct{}), make(chan struct{})
	sys := handleSyscalls{
		openRoot:     func(string) (int, error) { return 3, nil },
		fstatfsType:  func(int) (int64, error) { return unix.CGROUP2_SUPER_MAGIC, nil },
		openByHandle: func(int, unix.FileHandle, int) (int, error) { return -1, unix.ESTALE },
		close:        func(int) error { return nil },
		pathID: func(_, rel string) (uint64, error) {
			if rel == "/old" {
				inPath <- struct{}{}
				<-release
				return 0, unix.ENOENT
			}
			return 7, nil // the newly noted path names the live cgroup
		},
		now: func() time.Time {
			mu.Lock()
			defer mu.Unlock()
			return clock
		},
	}
	c, err := newCgroupGoneChecker("/cg", sys)
	if err != nil {
		t.Fatal(err)
	}
	c.notePath(7, "/old")
	c.gone(7)
	mu.Lock()
	clock = clock.Add(2 * goneConfirmAfter)
	mu.Unlock()
	var once sync.Once
	unpause := func() { once.Do(func() { close(release) }) }
	t.Cleanup(unpause)
	verdict := make(chan bool, 1)
	go func() { verdict <- c.gone(7) }()
	select { // the veto check read "/old" and is paused (CodeRabbit #1165 4806793285)
	case <-inPath:
	case v := <-verdict:
		t.Fatalf("the check returned %v before its veto", v)
	case <-time.After(5 * time.Second):
		t.Fatal("the check never reached its veto")
	}
	c.notePath(7, "/new")
	unpause()
	if <-verdict {
		t.Fatal("a live cgroup whose path was noted during the veto check was called gone")
	}
	c.mu.Lock()
	got, kept := c.paths[7]
	c.mu.Unlock()
	if !kept || got.path != "/new" {
		t.Fatalf("the newly noted path was erased: %+v %v", got, kept)
	}
	if c.gone(7) {
		t.Fatal("the next check ignored the new path's veto")
	}
}

// Copilot #1165 4799124503: an ID no path ever named is called gone only
// when a search of the hierarchy finds no directory with it; a search that
// cannot finish decides nothing, and a directory found vetoes (noted).
func TestCgroupGonePathlessNeedsAbsence(t *testing.T) {
	for name, tc := range map[string]struct {
		rel   string
		found bool
		err   error
		gone  bool
	}{
		"absent":     {gone: true},
		"found":      {rel: "/kubepods/adopted", found: true},
		"search err": {err: unix.ENOMEM},
	} {
		t.Run(name, func(t *testing.T) {
			clock := time.Date(2026, 11, 24, 0, 0, 0, 0, time.UTC)
			sys := handleSyscalls{
				openRoot:     func(string) (int, error) { return 3, nil },
				fstatfsType:  func(int) (int64, error) { return unix.CGROUP2_SUPER_MAGIC, nil },
				openByHandle: func(int, unix.FileHandle, int) (int, error) { return -1, unix.ESTALE },
				close:        func(int) error { return nil },
				pathID:       func(string, string) (uint64, error) { return 0, unix.ENOENT },
				walkIDs: func(root string) (map[uint64]string, error) {
					if root != "/cg" {
						t.Fatalf("walkIDs(%q)", root)
					}
					if tc.found {
						return map[uint64]string{1: "/", 7: tc.rel}, tc.err
					}
					return map[uint64]string{1: "/"}, tc.err
				},
				now: func() time.Time { return clock },
			}
			c, err := newCgroupGoneChecker("/cg", sys)
			if err != nil {
				t.Fatal(err)
			}
			c.gone(7)
			clock = clock.Add(2 * goneConfirmAfter)
			if got := c.gone(7); got != tc.gone {
				t.Fatalf("gone = %v, want %v", got, tc.gone)
			}
			c.mu.Lock()
			noted, ok := c.paths[7]
			c.mu.Unlock()
			if tc.found && (!ok || noted.path != tc.rel) {
				t.Fatalf("the found directory was not noted: %+v %v", noted, ok)
			}
		})
	}
}

// walkCgroupIDs finds every directory by its inode under root.
func TestWalkCgroupIDs(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "kubepods", "pod-a")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	var st unix.Stat_t
	if err := unix.Stat(dir, &st); err != nil {
		t.Fatal(err)
	}
	ids, err := walkCgroupIDs(root)
	if err != nil || ids[st.Ino] != "/kubepods/pod-a" || len(ids) != 3 {
		t.Fatalf("walkCgroupIDs: %v %v", ids, err)
	}
	if _, found := ids[st.Ino+1000000]; found {
		t.Fatal("an absent ID was found")
	}
}

// CodeRabbit #1165 4806793317: a root that cannot be searched decides
// nothing (an error, never "absent"); a descendant that vanishes is skipped.
func TestWalkCgroupIDsRootUnsearchable(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "file")
	if err := os.WriteFile(file, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(dir, link); err != nil {
		t.Fatal(err)
	}
	for name, root := range map[string]string{"missing": filepath.Join(dir, "missing"), "a file": file, "a symlink": link} {
		if ids, err := walkCgroupIDs(root); err == nil || ids != nil {
			t.Errorf("%s root: ids %v, err %v; want an error", name, ids, err)
		}
	}
}

// S3 follow-up (copilot-1165-missed-review-s3.md LOW): the pathless
// verdicts of one refresh share one successful search of the hierarchy; a
// search older than walkReuse is not reused. A failed search decides
// nothing and is never reused (rev-a LOW 2): the next check searches again.
func TestCgroupGonePathlessSearchIsBatched(t *testing.T) {
	clock := time.Date(2026, 11, 24, 0, 0, 0, 0, time.UTC)
	walks := 0
	var walkErr error
	present := map[uint64]string{1: "/"}
	sys := handleSyscalls{
		openRoot:     func(string) (int, error) { return 3, nil },
		fstatfsType:  func(int) (int64, error) { return unix.CGROUP2_SUPER_MAGIC, nil },
		openByHandle: func(int, unix.FileHandle, int) (int, error) { return -1, unix.ESTALE },
		close:        func(int) error { return nil },
		pathID:       func(string, string) (uint64, error) { return 0, unix.ENOENT },
		walkIDs: func(string) (map[uint64]string, error) {
			walks++
			if walkErr != nil {
				return nil, walkErr
			}
			return present, nil
		},
		now: func() time.Time { return clock },
	}
	c, err := newCgroupGoneChecker("/cg", sys)
	if err != nil {
		t.Fatal(err)
	}
	ids := []uint64{7, 8, 9, 10}
	for _, id := range ids {
		c.gone(id)
	}
	// One refresh whose searches fail: nothing is gone, and each check
	// searches again (a failure is not reused).
	walkErr = unix.ENOMEM
	clock = clock.Add(2 * goneConfirmAfter)
	for _, id := range ids[:2] {
		if c.gone(id) {
			t.Fatalf("gone(%d) from a search that failed", id)
		}
	}
	if walks != 2 {
		t.Fatalf("two checks after a failed search walked %d times, want 2 (a failure must not be reused)", walks)
	}
	// The search works again at the same instant: the next check searches
	// (no failure kept), and its result serves the rest of the refresh.
	walkErr = nil
	present[9] = "/kubepods/nine"
	for _, id := range ids {
		if got, want := c.gone(id), id != 9; got != want {
			t.Fatalf("gone(%d) = %v, want %v", id, got, want)
		}
	}
	if walks != 3 {
		t.Fatalf("one refresh's pathless verdicts walked %d times in all, want 3 (one successful search shared)", walks)
	}
	c.mu.Lock()
	noted := c.paths[9].path
	c.mu.Unlock()
	if noted != "/kubepods/nine" {
		t.Fatalf("the found directory was not noted: %q", noted)
	}
	// A successful search older than walkReuse is not reused.
	clock = clock.Add(walkReuse)
	c.gone(11)
	clock = clock.Add(2 * goneConfirmAfter)
	if !c.gone(11) || walks != 4 {
		t.Fatalf("a search older than walkReuse: walks %d, want 4", walks)
	}
}

// CodeRabbit #1165 4806793333: a path noted while the search runs is kept;
// the search's own result does not overwrite it.
func TestCgroupGoneSearchKeepsANotedPath(t *testing.T) {
	clock := time.Date(2026, 11, 24, 0, 0, 0, 0, time.UTC)
	var c *cgroupGoneChecker
	sys := handleSyscalls{
		openRoot:     func(string) (int, error) { return 3, nil },
		fstatfsType:  func(int) (int64, error) { return unix.CGROUP2_SUPER_MAGIC, nil },
		openByHandle: func(int, unix.FileHandle, int) (int, error) { return -1, unix.ESTALE },
		close:        func(int) error { return nil },
		pathID:       func(string, string) (uint64, error) { return 0, unix.ENOENT },
		walkIDs: func(string) (map[uint64]string, error) {
			c.notePath(7, "/noted") // a join notes the cgroup during the search
			return map[uint64]string{7: "/scanned"}, nil
		},
		now: func() time.Time { return clock },
	}
	var err error
	if c, err = newCgroupGoneChecker("/cg", sys); err != nil {
		t.Fatal(err)
	}
	c.gone(7)
	clock = clock.Add(2 * goneConfirmAfter)
	if c.gone(7) {
		t.Fatal("a cgroup the search found was called gone")
	}
	c.mu.Lock()
	got := c.paths[7].path
	c.mu.Unlock()
	if got != "/noted" {
		t.Fatalf("the search overwrote the noted path: %q", got)
	}
}
