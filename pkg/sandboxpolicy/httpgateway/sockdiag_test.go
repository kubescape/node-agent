// Copyright 2026 The Kubescape Authors
// SPDX-License-Identifier: Apache-2.0

package httpgateway

import (
	"context"
	"encoding/binary"
	"errors"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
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

// intr sets NLM_F_DUMP_INTR on msg.
func intr(msg []byte) []byte {
	binary.NativeEndian.PutUint16(msg[6:], nlmFDumpIntr)
	return msg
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
		// The table changed during the dump: the listeners may be partial, even with a zero-status NLMSG_DONE.
		{"an interrupted dump", slices.Concat(listeners, intr(nlmsg(nlmsgDone, 7, errno(0)))), nil, false, 0, "interrupted"},
		{"an interrupted listener", slices.Concat(intr(nlmsg(sockDiagByFamily, 7, diagMsg(18445, 41))), nlmsg(nlmsgDone, 7, errno(0))), nil, false, 0, "interrupted"},
		{"a short trailing fragment", slices.Concat(listeners, make([]byte, 8)), nil, false, 0, "8 trailing bytes"},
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

// The round's deadline bounds the whole dump, not one receive: a dump that keeps going stops at the deadline, and no
// receive waits past it.
func TestReadDiagDumpDeadline(t *testing.T) {
	batch := nlmsg(sockDiagByFamily, 1, diagMsg(18445, 41))
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	deadline, _ := ctx.Deadline()
	calls := 0
	_, err := readDiagDump(ctx, func(buf []byte, timeout time.Duration) (int, error) {
		if calls++; calls > 100 {
			return 0, errors.New("the dump ran past the deadline")
		}
		if time.Now().Add(timeout).After(deadline.Add(time.Millisecond)) {
			t.Errorf("a receive may wait %v, past the deadline", timeout)
		}
		time.Sleep(10 * time.Millisecond)
		return copy(buf, batch), nil
	}, 1)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err %v, want the deadline", err)
	}
	ctx, cancel = context.WithCancel(context.Background())
	cancel()
	if _, err := readDiagDump(ctx, func([]byte, time.Duration) (int, error) { return 0, errors.New("received") }, 1); !errors.Is(err, context.Canceled) {
		t.Fatalf("a cancelled round: %v", err)
	}
	// The round ends during the last receive: a complete dump is still refused.
	ctx, cancel = context.WithCancel(context.Background())
	done := nlmsg(nlmsgDone, 1, errno(0))
	if _, err := readDiagDump(ctx, func(buf []byte, _ time.Duration) (int, error) {
		cancel()
		return copy(buf, done), nil
	}, 1); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled during the final receive: %v", err)
	}
}

// Without a deadline a receive waits at most maxDiagRecv.
func TestReadDiagDumpNoDeadline(t *testing.T) {
	done := nlmsg(nlmsgDone, 1, errno(0))
	var got time.Duration
	if _, err := readDiagDump(context.Background(), func(buf []byte, timeout time.Duration) (int, error) {
		got = timeout
		return copy(buf, done), nil
	}, 1); err != nil || got != maxDiagRecv {
		t.Fatalf("err %v, timeout %v", err, got)
	}
}
