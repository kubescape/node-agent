package filetree

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// openSnapshotPath opens the configured path or reopens a path for hashing.
// In no-follow mode check each component relative to the previous descriptor.
// O_NOFOLLOW on a single open of the full path only checks the last component.
// Openat also works on Linux kernels that predate openat2.
func openSnapshotPath(path string, flags int, follow bool) (*os.File, error) {
	if follow {
		handle, err := os.OpenFile(path, flags, 0)
		if errors.Is(err, unix.ENOTDIR) {
			return nil, &os.PathError{Op: "open", Path: path, Err: os.ErrNotExist}
		}
		return handle, err
	}
	path = filepath.Clean(path)
	dir, name := filepath.Split(path)
	if dir == "" || dir == "/" {
		return os.OpenFile(path, flags|unix.O_NOFOLLOW, 0)
	}
	start := "."
	if filepath.IsAbs(dir) {
		start = "/"
	}
	parent, err := os.OpenFile(start, unix.O_PATH|unix.O_DIRECTORY, 0)
	if err != nil {
		return nil, err
	}
	for part := range strings.SplitSeq(dir, "/") {
		if part == "" {
			continue
		}
		next, err := openSnapshotAt(int(parent.Fd()), part, unix.O_DIRECTORY|unix.O_PATH, false)
		if errors.Is(err, unix.ENOTDIR) {
			// O_NOFOLLOW also returns ENOTDIR for a symlink. Only an
			// observed non-directory, non-symlink makes the subtree absent.
			var stat unix.Stat_t
			statErr := unix.Fstatat(int(parent.Fd()), part, &stat, unix.AT_SYMLINK_NOFOLLOW)
			fileType := stat.Mode & unix.S_IFMT
			if errors.Is(statErr, unix.ENOENT) || (statErr == nil && fileType != unix.S_IFDIR && fileType != unix.S_IFLNK) {
				err = &os.PathError{Op: "openat", Path: part, Err: os.ErrNotExist}
			}
		}
		_ = parent.Close()
		if err != nil {
			return nil, err
		}
		parent = next
	}
	defer func() { _ = parent.Close() }()
	return openSnapshotAt(int(parent.Fd()), name, flags, false)
}

func openSnapshotAt(parent int, name string, flags int, follow bool) (*os.File, error) {
	if !follow {
		flags |= unix.O_NOFOLLOW
	}
	fd, err := unix.Openat(parent, name, flags|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, &os.PathError{Op: "openat", Path: name, Err: err}
	}
	return os.NewFile(uintptr(fd), name), nil
}

// openSnapshotHash reopens the sampled file through the sampled directories.
// Check each opened descriptor so changing a path prefix cannot redirect a
// hash lookup, including when following a configured symlink is enabled.
func openSnapshotHash(node *FileNode) (*os.File, error) {
	var ancestors []*FileNode
	for current := node; current != nil; current = current.Parent {
		ancestors = append(ancestors, current)
	}
	slices.Reverse(ancestors)

	var opened *os.File
	for i, expected := range ancestors {
		flags := unix.O_PATH | unix.O_DIRECTORY
		if i == len(ancestors)-1 {
			flags = unix.O_RDONLY | unix.O_NONBLOCK
		}
		var next *os.File
		var err error
		if opened == nil {
			next, err = openSnapshotPath(expected.Path, flags, expected.followSymlinks)
		} else {
			next, err = openSnapshotAt(int(opened.Fd()), expected.Name, flags, expected.followSymlinks)
			_ = opened.Close()
		}
		if err != nil {
			return nil, err
		}
		info, err := next.Stat()
		if err != nil {
			_ = next.Close()
			return nil, err
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok || stat.Ino != expected.Inode || uint64(stat.Dev) != expected.Device ||
			(i == len(ancestors)-1 && (!info.Mode().IsRegular() || info.Size() != expected.Size ||
				!info.ModTime().Equal(expected.Mtime) || !time.Unix(stat.Ctim.Unix()).Equal(expected.hashCtime))) {
			_ = next.Close()
			return nil, fmt.Errorf("snapshot changed at %s", expected.Path)
		}
		opened = next
	}
	return opened, nil
}
