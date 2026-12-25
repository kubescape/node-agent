// Copyright 2026 The Kubescape Authors
// SPDX-License-Identifier: Apache-2.0

package netnsconnector

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// hostCgroupPath returns pid's cgroup v2 path as the host's cgroup namespace (pid 1's) sees it.
func hostCgroupPath(procRoot string, pid int) (string, error) {
	file := filepath.Join(procRoot, strconv.Itoa(pid), "cgroup")
	same, err := sameNamespace(filepath.Join(procRoot, "self/ns/cgroup"), filepath.Join(procRoot, "1/ns/cgroup"))
	if err != nil {
		return "", err
	}
	if same {
		return readCgroupV2(file)
	}
	var out string
	err = inNamespace(filepath.Join(procRoot, "1/ns/cgroup"), unix.CLONE_NEWCGROUP, func() error {
		var err error
		out, err = readCgroupV2(file)
		return err
	})
	return out, err
}

func sameNamespace(a, b string) (bool, error) {
	var sa, sb unix.Stat_t
	if err := unix.Stat(a, &sa); err != nil {
		return false, err
	}
	if err := unix.Stat(b, &sb); err != nil {
		return false, err
	}
	return sa.Dev == sb.Dev && sa.Ino == sb.Ino, nil
}

// readCgroupV2 returns the "0::<path>" entry of a /proc/<pid>/cgroup file.
func readCgroupV2(file string) (string, error) {
	f, err := os.Open(file)
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	s := bufio.NewScanner(f)
	for s.Scan() {
		if p, ok := strings.CutPrefix(s.Text(), "0::"); ok {
			if !path.IsAbs(p) || strings.Contains(p, "/..") {
				return "", fmt.Errorf("%s: cgroup path %q is outside this cgroup namespace", file, p)
			}
			return path.Clean(p), nil
		}
	}
	if err := s.Err(); err != nil {
		return "", err
	}
	return "", fmt.Errorf("%s: no cgroup v2 entry", file)
}

// openCgroup opens a cgroup directory below root without following symlinks, and returns its id.
func openCgroup(root, rel string) (*os.File, uint64, error) {
	fd, err := unix.Openat2(unix.AT_FDCWD, filepath.Join(root, rel), &unix.OpenHow{Flags: unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC, Resolve: unix.RESOLVE_NO_SYMLINKS})
	if err != nil {
		return nil, 0, fmt.Errorf("open cgroup %s: %w", rel, err)
	}
	var fs unix.Statfs_t
	var st unix.Stat_t
	if err := unix.Fstatfs(fd, &fs); err != nil || fs.Type != unix.CGROUP2_SUPER_MAGIC {
		_ = unix.Close(fd)
		return nil, 0, fmt.Errorf("%s is not a cgroup v2 directory", rel)
	}
	if err := unix.Fstat(fd, &st); err != nil {
		_ = unix.Close(fd)
		return nil, 0, err
	}
	return os.NewFile(uintptr(fd), filepath.Join(root, rel)), st.Ino, nil
}

// cgroupID returns the id of a cgroup below root.
func cgroupID(root, rel string) (uint64, error) {
	f, id, err := openCgroup(root, rel)
	if err != nil {
		return 0, err
	}
	_ = f.Close()
	return id, nil
}

// errThreadLost: a namespace could not be restored; the thread was discarded with its goroutine.
var errThreadLost = errors.New("could not return to the original namespace")

// inNamespace runs f on a thread that entered the namespace file ns (of nstype). The thread goes
// back before it is unlocked; if it cannot, it exits with its goroutine and never runs other code.
func inNamespace(ns string, nstype int, f func() error) error {
	target, err := unix.Open(ns, unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(target) }()
	return onThreadIn(target, nstype, f)
}

// onThreadIn runs f on a locked thread inside the namespace fd target.
func onThreadIn(target, nstype int, f func() error) error {
	kind := map[int]string{unix.CLONE_NEWNET: "net", unix.CLONE_NEWCGROUP: "cgroup"}[nstype]
	done := make(chan error, 1)
	go func() {
		runtime.LockOSThread()
		self, err := unix.Open("/proc/thread-self/ns/"+kind, unix.O_RDONLY|unix.O_CLOEXEC, 0)
		if err != nil {
			runtime.UnlockOSThread()
			done <- err
			return
		}
		defer func() { _ = unix.Close(self) }()
		if err := unix.Setns(target, nstype); err != nil {
			runtime.UnlockOSThread()
			done <- err
			return
		}
		ferr := f()
		if err := unix.Setns(self, nstype); err != nil {
			done <- errors.Join(ferr, errThreadLost)
			return // still locked: the runtime ends this thread
		}
		if !errors.Is(ferr, errThreadLost) {
			runtime.UnlockOSThread()
		}
		done <- ferr
	}()
	return <-done
}

// netnsOf returns the device and inode of a network namespace file, checking it is one.
func netnsOf(f *os.File) (unix.Stat_t, error) {
	var st unix.Stat_t
	t, err := unix.IoctlRetInt(int(f.Fd()), unix.NS_GET_NSTYPE)
	if err != nil {
		return st, fmt.Errorf("%s is not a namespace: %w", f.Name(), err)
	}
	if t != unix.CLONE_NEWNET {
		return st, fmt.Errorf("%s is not a network namespace", f.Name())
	}
	err = unix.Fstat(int(f.Fd()), &st)
	return st, err
}

// socketIn creates a TCP socket of family in the network namespace ns, owned by uid (its sk_uid),
// and checks the owner before returning it.
func socketIn(ns *os.File, family, uid int) (int, error) {
	fd := -1
	err := onThreadIn(int(ns.Fd()), unix.CLONE_NEWNET, func() error {
		if _, err := unix.SetfsuidRetUid(uid); err != nil {
			return err
		}
		var err error
		fd, err = unix.Socket(family, unix.SOCK_STREAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, unix.IPPROTO_TCP)
		_, _ = unix.SetfsuidRetUid(0)
		// An invalid id changes nothing and returns the current one.
		if cur, _ := unix.SetfsuidRetUid(-1); cur != 0 {
			return errors.Join(err, errThreadLost)
		}
		return err
	})
	if err != nil {
		if fd >= 0 {
			_ = unix.Close(fd)
		}
		return -1, err
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil || int(st.Uid) != uid {
		_ = unix.Close(fd)
		return -1, fmt.Errorf("the socket is owned by uid %d, not %d (no CAP_SETUID?): %w", st.Uid, uid, err)
	}
	return fd, nil
}
