// Copyright 2026 The Kubescape Authors
// SPDX-License-Identifier: Apache-2.0

package httpgateway

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"path/filepath"
	"syscall"

	"golang.org/x/sys/unix"
)

// Socket diagnostics (linux/inet_diag.h).
const (
	sizeofInetDiagReqV2 = 56
	sizeofInetDiagMsg   = 72
	inetDiagCgroupID    = 21 // INET_DIAG_CGROUP_ID, Linux 5.7
	nlaTypeMask         = 0x3fff
	tcpListenState      = 10
)

// tcpListeners lists the TCP sockets listening in the calling thread's network namespace, each with the cgroup of
// the task that made it.
func tcpListeners() ([]listener, error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_SOCK_DIAG)
	if err != nil {
		return nil, fmt.Errorf("httpgateway: socket diagnostics: %w", err)
	}
	defer func() { _ = unix.Close(fd) }()
	if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Sec: 2}); err != nil {
		return nil, fmt.Errorf("httpgateway: socket diagnostics: %w", err)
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
		got, err := readDiagDump(fd, seq)
		if err != nil {
			return nil, err
		}
		out = append(out, got...)
	}
	return out, nil
}

func readDiagDump(fd int, seq uint32) ([]listener, error) {
	buf := make([]byte, 1<<16)
	var out []listener
	for {
		n, _, err := unix.Recvfrom(fd, buf, 0)
		if err != nil {
			return nil, fmt.Errorf("httpgateway: socket diagnostics: %w", err)
		}
		msgs, err := syscall.ParseNetlinkMessage(buf[:n])
		if err != nil {
			return nil, fmt.Errorf("httpgateway: socket diagnostics: %w", err)
		}
		for _, m := range msgs {
			if m.Header.Seq != seq {
				continue
			}
			switch m.Header.Type {
			case unix.NLMSG_DONE:
				return out, nil
			case unix.NLMSG_ERROR:
				if len(m.Data) >= 4 {
					if e := int32(binary.NativeEndian.Uint32(m.Data)); e != 0 {
						return nil, fmt.Errorf("httpgateway: socket diagnostics: %w", unix.Errno(-e))
					}
				}
				return out, nil
			case unix.SOCK_DIAG_BY_FAMILY:
				l, err := parseDiagMsg(m.Data)
				if err != nil {
					return nil, err
				}
				out = append(out, l)
			}
		}
	}
}

// parseDiagMsg reads the local port and the cgroup attribute of one inet_diag_msg.
func parseDiagMsg(b []byte) (listener, error) {
	if len(b) < sizeofInetDiagMsg {
		return listener{}, fmt.Errorf("httpgateway: socket diagnostics: a %d-byte message", len(b))
	}
	l := listener{port: binary.BigEndian.Uint16(b[4:])}
	for attrs := b[sizeofInetDiagMsg:]; len(attrs) >= unix.SizeofNlAttr; {
		n := int(binary.NativeEndian.Uint16(attrs[0:]))
		if n < unix.SizeofNlAttr || n > len(attrs) {
			break
		}
		if binary.NativeEndian.Uint16(attrs[2:])&nlaTypeMask == inetDiagCgroupID && n >= unix.SizeofNlAttr+8 {
			l.cgroup = binary.NativeEndian.Uint64(attrs[unix.SizeofNlAttr:])
			return l, nil
		}
		attrs = attrs[min((n+unix.NLA_ALIGNTO-1)&^(unix.NLA_ALIGNTO-1), len(attrs)):]
	}
	return listener{}, errors.New("httpgateway: the kernel does not report a socket's cgroup (Linux 5.7 or later)")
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
// port (the shared-port upgrade).
func (m *Manager) podOwnsPair(p PortPair, uid string) error {
	state := m.proxyState.Load()
	if state == nil {
		return errors.New("no refresh has listed the gateway pods yet")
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
	for _, other := range state.pods {
		if other == path {
			continue
		}
		tree, err := m.redirect.cgroupTree(other)
		if err != nil {
			continue // a pod gone since the refresh: its sockets count as outside
		}
		maps.Copy(gateways, tree)
	}
	var all []listener
	if m.opts.HostNetNS != "" {
		all, err = inNetNS(m.opts.HostNetNS, tcpListeners)
	} else {
		all, err = tcpListeners()
	}
	if err != nil {
		return err
	}
	return checkListeners(all, []uint16{p.Listener, p.Health}, pod, gateways)
}
