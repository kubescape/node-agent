// Copyright 2026 The Kubescape Authors
// SPDX-License-Identifier: Apache-2.0

package httpgateway

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"

	"golang.org/x/sys/unix"
)

// ProcessorMaps are the pins the gateway's processor opens read-only. Every other pin stays 0600.
var ProcessorMaps = []string{"conns", "bindings"}

// grantProcessor lets group gid search dir and read the ProcessorMaps pins in it; gid 0 leaves them root's alone.
// The directory is never group-writable, so the group cannot add, remove or replace a pin.
func grantProcessor(dir string, gid int) error {
	dirMode, mapMode := uint32(0o700), uint32(0o600)
	if gid != 0 {
		dirMode, mapMode = 0o710, 0o640
	}
	if err := setGroupMode(dir, gid, dirMode, unix.S_IFDIR); err != nil {
		return err
	}
	for _, name := range ProcessorMaps {
		if err := setGroupMode(filepath.Join(dir, name), gid, mapMode, unix.S_IFREG); err != nil {
			return err
		}
	}
	return nil
}

// setGroupMode sets the group and mode of path, which must have file type typ, be node-agent's and, unless a
// directory, have one link. A symlink is never followed, and the change goes through the descriptor, so a path
// replaced after the check is not touched: in a directory the gateway owns, it cannot hand over another file.
func setGroupMode(path string, gid int, mode, typ uint32) error {
	fd, err := unix.Open(path, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("httpgateway: open %s: %w", path, err)
	}
	defer func() { _ = unix.Close(fd) }()
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return fmt.Errorf("httpgateway: stat %s: %w", path, err)
	}
	if st.Mode&unix.S_IFMT != typ {
		return fmt.Errorf("httpgateway: %s has file type %#o, want %#o", path, st.Mode&unix.S_IFMT, typ)
	}
	if int(st.Uid) != os.Geteuid() || (typ != unix.S_IFDIR && st.Nlink != 1) {
		return fmt.Errorf("httpgateway: %s is owned by uid %d with %d links, not node-agent's alone", path, st.Uid, st.Nlink)
	}
	if err := unix.Fchownat(fd, "", -1, gid, unix.AT_EMPTY_PATH); err != nil {
		return fmt.Errorf("httpgateway: set the group of %s: %w", path, err)
	}
	if err := unix.Chmod("/proc/self/fd/"+strconv.Itoa(fd), mode); err != nil {
		return fmt.Errorf("httpgateway: set the mode of %s: %w", path, err)
	}
	return nil
}

// socketAccess makes the lookup socket at path mode 0660, group gid (0: node-agent's own, set explicitly so that
// a setgid directory's group is not kept).
func socketAccess(path string, gid int) error {
	if gid == 0 {
		gid = os.Getegid()
	}
	return setGroupMode(path, gid, 0o660, unix.S_IFSOCK)
}

// lookupDirAccess lets group gid search a lookup socket directory node-agent created (0: node-agent's alone).
func lookupDirAccess(dir string, gid int) error {
	mode := uint32(0o710)
	if gid == 0 {
		gid, mode = os.Getegid(), 0o700
	}
	return setGroupMode(dir, gid, mode, unix.S_IFDIR)
}

// SetNetNSSysctl writes value to the sysctl file at path from inside the network namespace at netns. A net sysctl
// file belongs to the namespace of the thread that opens it, whichever proc mount path is on.
func SetNetNSSysctl(netns, path, value string) error {
	_, err := inNetNS(netns, func() (struct{}, error) {
		f, err := os.OpenFile(path, os.O_WRONLY, 0)
		if err != nil {
			return struct{}{}, err
		}
		_, err = f.WriteString(value)
		return struct{}{}, errors.Join(err, f.Close())
	})
	return err
}
