//go:build linux

// Copyright 2026 The Kubescape authors
// SPDX-License-Identifier: Apache-2.0

package integration

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"golang.org/x/sys/unix"
)

// agentLockName is the lifetime lock's file under the host /run.
const agentLockName = "kubescape/sandbox-agent.lock"

// agentLock is the node-agent lifetime lock (L2, owner OD-1(a)): an
// exclusive flock on a file under the host /run, held from the first
// successful hold until the process exits (the kernel drops it then; the
// descriptor is never closed). Two node-agents on one node (an overlapping
// pod, a second release) cannot both hold it, so at most one registers the
// start gate. It lives on the host /run (agentLockHostRun: the same
// directory, device and inode): a /run private to the container, or bound
// from a subdirectory, would lock a file another container does not see. It is never on
// bpffs (flock on bpffs is unverified).
type agentLock struct {
	mu sync.Mutex
	// f is the held lock's file. Keeping it referenced (the Service lives
	// as long as the process) also keeps its finalizer from closing it.
	f *os.File
}

// errAgentLockHeld: another process holds the lifetime lock.
var errAgentLockHeld = errors.New("held by another process (another node-agent on this node)")

// agentLockHostRun checks that runView is the host /run itself: the same
// directory (device and inode) as hostRoot/run. The device alone is not
// enough: a /run bound from a subdirectory of the host /run, or from any
// directory on that tmpfs, has the same device, and two node-agents would
// then lock different files (rev-b S6 MEDIUM-1).
func agentLockHostRun(hostRoot, runView string) error {
	hostRun := filepath.Join(hostRoot, "run")
	host, err := fenceStatID(hostRun)
	if err != nil {
		return fmt.Errorf("cannot verify the host /run at %s: %w", hostRun, err)
	}
	view, err := fenceStatID(runView)
	if err != nil {
		return fmt.Errorf("cannot verify the container /run at %s: %w", runView, err)
	}
	if host != view {
		return fmt.Errorf("container %s is not the host /run (%s): the lifetime lock would not exclude another node-agent", runView, hostRun)
	}
	return nil
}

// hold takes the lock once (non-blocking): nil while this process holds it.
// runView is the container's /run, hostRoot the host root mount.
func (l *agentLock) hold(hostRoot, runView string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f != nil {
		return nil
	}
	if err := agentLockHostRun(hostRoot, runView); err != nil {
		return err
	}
	path := filepath.Join(runView, agentLockName)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("lock directory: %w", err)
	}
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return fmt.Errorf("lock file %s: %w", path, err)
	}
	for {
		err = unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB)
		if !errors.Is(err, unix.EINTR) {
			break
		}
	}
	if err != nil {
		_ = f.Close()
		if errors.Is(err, unix.EWOULDBLOCK) {
			return fmt.Errorf("lock file %s: %w", path, errAgentLockHeld)
		}
		return fmt.Errorf("lock file %s: flock: %w", path, err)
	}
	l.f = f
	return nil
}
