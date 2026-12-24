// Copyright 2026 The Kubescape Authors
// SPDX-License-Identifier: Apache-2.0

package httpgateway

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"path/filepath"
	"time"

	"golang.org/x/sys/unix"
)

// tcpListeners lists the TCP sockets listening in the calling thread's network namespace, each with the cgroup of
// the task that made it. ctx's deadline bounds the dumps.
func tcpListeners(ctx context.Context) ([]listener, error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_SOCK_DIAG)
	if err != nil {
		return nil, fmt.Errorf("httpgateway: socket diagnostics: %w", err)
	}
	defer func() { _ = unix.Close(fd) }()
	recv := func(buf []byte, timeout time.Duration) (int, error) {
		tv := unix.NsecToTimeval(max(timeout, time.Microsecond).Nanoseconds()) // a zero timeout would block forever
		if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv); err != nil {
			return 0, err
		}
		n, _, err := unix.Recvfrom(fd, buf, 0)
		return n, err
	}
	var out []listener
	for i, family := range []uint8{unix.AF_INET, unix.AF_INET6} {
		seq := uint32(i + 1)
		req := make([]byte, unix.NLMSG_HDRLEN+sizeofInetDiagReqV2)
		binary.NativeEndian.PutUint32(req[0:], uint32(len(req)))
		binary.NativeEndian.PutUint16(req[4:], unix.SOCK_DIAG_BY_FAMILY)
		binary.NativeEndian.PutUint16(req[6:], unix.NLM_F_REQUEST|unix.NLM_F_DUMP)
		binary.NativeEndian.PutUint32(req[8:], seq)
		body := req[unix.NLMSG_HDRLEN:]
		body[0], body[1] = family, unix.IPPROTO_TCP
		binary.NativeEndian.PutUint32(body[4:], 1<<tcpListenState)
		if err := unix.Sendto(fd, req, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
			return nil, fmt.Errorf("httpgateway: socket diagnostics: %w", err)
		}
		got, err := readDiagDump(ctx, recv, seq)
		if err != nil {
			return nil, err
		}
		out = append(out, got...)
	}
	return out, nil
}

// cgroupTree returns the id of the cgroup at rel (under the cgroup root) and of every cgroup below it.
func (r *Redirect) cgroupTree(rel string) (map[uint64]bool, error) {
	f, id, err := r.openProxyCgroup(rel)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	tree := map[uint64]bool{id: true}
	err = filepath.WalkDir(f.Name(), func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				return nil // a container cgroup removed during the walk
			}
			return err
		}
		if !d.IsDir() || p == f.Name() {
			return nil
		}
		var st unix.Stat_t
		if err := unix.Lstat(p, &st); err != nil {
			if errors.Is(err, unix.ENOENT) {
				return fs.SkipDir
			}
			return err
		}
		tree[st.Ino] = true
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("httpgateway: list the cgroups of %s: %w", rel, err)
	}
	return tree, nil
}

// podOwnsPair checks that the pair's sockets were made in the cgroup of gateway pod uid, as the last refresh listed
// it: a host-network process that took the free pair cannot claim a pod's UID. Another listed gateway pod may share a
// port (the shared-port upgrade), and so may a terminating one still limited. ctx bounds the check.
func (m *Manager) podOwnsPair(ctx context.Context, p PortPair, uid string) error {
	state := m.proxyState.Load()
	if state == nil {
		return errors.New("no refresh has listed the gateway pods yet")
	}
	if !state.ready {
		return errors.New("the last refresh did not attach every gateway pod's limit") // a refresh between the checks
	}
	path, ok := state.pods[uid]
	if uid == "" || !ok {
		return errors.New("no refresh lists that pod")
	}
	pod, err := m.redirect.cgroupTree(path)
	if err != nil {
		return err
	}
	gateways := map[uint64]bool{}
	for _, other := range gatewayPeers(state.pods, state.terminating, path) {
		if err := ctx.Err(); err != nil {
			return err
		}
		tree, err := m.redirect.cgroupTree(other)
		if err != nil {
			continue // a pod gone since the refresh: its sockets count as outside
		}
		maps.Copy(gateways, tree)
	}
	var all []listener
	if m.opts.HostNetNS != "" {
		all, err = inNetNS(m.opts.HostNetNS, func() ([]listener, error) { return tcpListeners(ctx) })
	} else {
		all, err = tcpListeners(ctx)
	}
	if err != nil {
		return err
	}
	return checkListeners(all, []uint16{p.Listener, p.Health}, pod, gateways)
}
