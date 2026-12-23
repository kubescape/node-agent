// Copyright 2026 The Kubescape Authors
// SPDX-License-Identifier: Apache-2.0

package httpgateway

import (
	"encoding/binary"
	"errors"
	"slices"
	"strings"
	"syscall"
	"testing"
)

// nlmsg is one netlink message: header then data, padded to 4 bytes.
func nlmsg(typ uint16, seq uint32, data []byte) []byte {
	b := make([]byte, nlmsgHdrLen, nlmsgHdrLen+len(data)+3)
	binary.NativeEndian.PutUint32(b[0:], uint32(nlmsgHdrLen+len(data)))
	binary.NativeEndian.PutUint16(b[4:], typ)
	binary.NativeEndian.PutUint32(b[8:], seq)
	b = append(b, data...)
	for len(b)%4 != 0 {
		b = append(b, 0)
	}
	return b
}

// diagMsg is an inet_diag_msg for a listener on port, with a padding attribute and the cgroup attribute (0: none).
func diagMsg(port uint16, cgroup uint64) []byte {
	b := make([]byte, sizeofInetDiagMsg, sizeofInetDiagMsg+16)
	binary.BigEndian.PutUint16(b[4:], port)
	b = binary.NativeEndian.AppendUint16(b, nlAttrLen) // an empty attribute before it
	b = binary.NativeEndian.AppendUint16(b, 1)
	if cgroup != 0 {
		b = binary.NativeEndian.AppendUint16(b, nlAttrLen+8)
		b = binary.NativeEndian.AppendUint16(b, inetDiagCgroupID)
		b = binary.NativeEndian.AppendUint64(b, cgroup)
	}
	return b
}

func errno(e syscall.Errno) []byte { return binary.NativeEndian.AppendUint32(nil, uint32(-int32(e))) }

func TestParseDiagBatch(t *testing.T) {
	listeners := slices.Concat(nlmsg(sockDiagByFamily, 7, diagMsg(18445, 41)), nlmsg(sockDiagByFamily, 9, diagMsg(80, 1)),
		nlmsg(sockDiagByFamily, 7, diagMsg(18446, 42)))
	for _, c := range []struct {
		name  string
		b     []byte
		want  []listener
		done  bool
		errno syscall.Errno
		err   string
	}{
		{"a full dump", slices.Concat(listeners, nlmsg(nlmsgDone, 7, errno(0))), []listener{{18445, 41}, {18446, 42}}, true, 0, ""},
		{"a dump that goes on", listeners, []listener{{18445, 41}, {18446, 42}}, false, 0, ""},
		// No tcp_diag: the dump fails and the kernel puts the error in NLMSG_DONE.
		{"an error in NLMSG_DONE", nlmsg(nlmsgDone, 7, errno(syscall.ENOENT)), nil, false, syscall.ENOENT, "unavailable (tcp_diag?)"},
		{"an error after listeners", slices.Concat(listeners, nlmsg(nlmsgDone, 7, errno(syscall.EINTR))), nil, false, syscall.EINTR, "unavailable"},
		{"NLMSG_ERROR", nlmsg(nlmsgError, 7, errno(syscall.EPERM)), nil, false, syscall.EPERM, "unavailable"},
		{"no cgroup attribute", nlmsg(sockDiagByFamily, 7, diagMsg(18445, 0)), nil, false, 0, "does not report a socket's cgroup"},
		{"a truncated message", nlmsg(sockDiagByFamily, 7, diagMsg(18445, 41))[:40], nil, false, 0, "byte message"},
	} {
		t.Run(c.name, func(t *testing.T) {
			got, done, err := parseDiagBatch(c.b, 7, nil)
			if c.err != "" {
				if err == nil || !strings.Contains(err.Error(), c.err) || (c.errno != 0 && !errors.Is(err, c.errno)) {
					t.Fatalf("err %v, want %q (%v)", err, c.err, c.errno)
				}
				return
			}
			if err != nil || done != c.done || !slices.Equal(got, c.want) {
				t.Fatalf("got %v done %v err %v, want %v done %v", got, done, err, c.want, c.done)
			}
		})
	}
}
