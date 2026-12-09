// Copyright 2026 The Kubescape Authors
// SPDX-License-Identifier: Apache-2.0

package httpgateway

import (
	"fmt"
	"net"
	"net/netip"
	"os"

	"golang.org/x/sys/unix"
)

// SystemNetNS is NetNSOps on Linux.
type SystemNetNS struct{}

var _ NetNSOps = SystemNetNS{}

// Inode stats the file at path, following links, through one open file so both answers are about the same file.
func (SystemNetNS) Inode(path string) (uint64, bool, error) {
	fd, err := unix.Open(path, unix.O_PATH|unix.O_CLOEXEC, 0)
	if err != nil {
		return 0, false, &os.PathError{Op: "open", Path: path, Err: err}
	}
	f := os.NewFile(uintptr(fd), path)
	defer func() { _ = f.Close() }()
	return fileNetNS(f)
}

func fileNetNS(f *os.File) (uint64, bool, error) {
	var st unix.Stat_t
	if err := unix.Fstat(int(f.Fd()), &st); err != nil {
		return 0, false, err
	}
	var sfs unix.Statfs_t
	if err := unix.Fstatfs(int(f.Fd()), &sfs); err != nil {
		return 0, false, err
	}
	return st.Ino, sfs.Type == unix.NSFS_MAGIC, nil
}

// openNetNS opens path and checks, on the open file, that it is the network namespace ino.
func openNetNS(path string, ino uint64) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	got, isNetNS, err := fileNetNS(f)
	if err == nil && (!isNetNS || got != ino) {
		err = fmt.Errorf("%s is not network namespace %d", path, ino)
	}
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}

// Addrs lists the interface addresses inside the namespace, entered through the checked file.
func (SystemNetNS) Addrs(path string, ino uint64) ([]netip.Addr, error) {
	f, err := openNetNS(path, ino)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return inNetNSFile(f, func() ([]netip.Addr, error) {
		ifAddrs, err := net.InterfaceAddrs()
		if err != nil {
			return nil, err
		}
		out := make([]netip.Addr, 0, len(ifAddrs))
		for _, a := range ifAddrs {
			if p, ok := a.(*net.IPNet); ok {
				if addr, ok := netip.AddrFromSlice(p.IP); ok {
					out = append(out, addr.Unmap())
				}
			}
		}
		return out, nil
	})
}

// Mount binds the checked open file, not the path, so a reused pid cannot swap the namespace in between.
func (s SystemNetNS) Mount(src string, ino uint64, dst string) error {
	f, err := openNetNS(src, ino)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	if err := unix.Mount(fmt.Sprintf("/proc/self/fd/%d", f.Fd()), dst, "", unix.MS_BIND, ""); err != nil {
		return err
	}
	if got, isNetNS, err := s.Inode(dst); err != nil || !isNetNS || got != ino {
		_ = unix.Unmount(dst, unix.MNT_DETACH)
		return fmt.Errorf("%s does not name network namespace %d after the mount", dst, ino)
	}
	return nil
}

// Unmount detaches the mount on path.
func (SystemNetNS) Unmount(path string) error {
	return unix.Unmount(path, unix.MNT_DETACH)
}
