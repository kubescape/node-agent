// Copyright 2026 The Kubescape Authors
// SPDX-License-Identifier: Apache-2.0

package httpgateway

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"syscall"
	"time"
)

// Socket diagnostics wire format (linux/netlink.h, linux/inet_diag.h).
const (
	nlmsgHdrLen         = 16
	nlmsgError          = 2
	nlmsgDone           = 3
	nlmFDumpIntr        = 0x10 // NLM_F_DUMP_INTR: the dump saw the table change
	sockDiagByFamily    = 20
	nlAttrLen           = 4
	nlaAlignTo          = 4
	nlaTypeMask         = 0x3fff
	sizeofInetDiagReqV2 = 56
	sizeofInetDiagMsg   = 72
	inetDiagCgroupID    = 21 // INET_DIAG_CGROUP_ID, Linux 5.7
	tcpListenState      = 10
)

// parseDiagBatch appends the listeners in one netlink read of a dump with sequence seq to out. done: the dump ended.
// An error the kernel put in NLMSG_ERROR or in NLMSG_DONE (a dump that failed, such as no tcp_diag) is returned.
func parseDiagBatch(b []byte, seq uint32, out []listener) ([]listener, bool, error) {
	for len(b) >= nlmsgHdrLen {
		n := int(binary.NativeEndian.Uint32(b[0:]))
		if n < nlmsgHdrLen || n > len(b) {
			return nil, false, fmt.Errorf("httpgateway: socket diagnostics: a %d-byte message in %d bytes", n, len(b))
		}
		typ, flags, mseq, data := binary.NativeEndian.Uint16(b[4:]), binary.NativeEndian.Uint16(b[6:]), binary.NativeEndian.Uint32(b[8:]), b[nlmsgHdrLen:n]
		b = b[min((n+nlaAlignTo-1)&^(nlaAlignTo-1), len(b)):]
		if mseq != seq {
			continue
		}
		if flags&nlmFDumpIntr != 0 {
			return nil, false, errors.New("httpgateway: socket diagnostics: the dump was interrupted")
		}
		switch typ {
		case nlmsgDone, nlmsgError:
			if len(data) >= 4 {
				if e := int32(binary.NativeEndian.Uint32(data)); e < 0 {
					return nil, false, fmt.Errorf("httpgateway: socket diagnostics unavailable (tcp_diag?): %w", syscall.Errno(-e))
				}
			}
			return out, true, nil
		case sockDiagByFamily:
			l, err := parseDiagMsg(data)
			if err != nil {
				return nil, false, err
			}
			out = append(out, l)
		}
	}
	if len(b) != 0 {
		return nil, false, fmt.Errorf("httpgateway: socket diagnostics: %d trailing bytes", len(b))
	}
	return out, false, nil
}

// maxDiagRecv bounds one receive of a dump.
const maxDiagRecv = 2 * time.Second

// readDiagDump reads the dump with sequence seq; recv reads one batch, waiting at most timeout. ctx's deadline bounds
// the whole dump.
func readDiagDump(ctx context.Context, recv func(buf []byte, timeout time.Duration) (int, error), seq uint32) ([]listener, error) {
	buf := make([]byte, 1<<16)
	var out []listener
	for {
		timeout := maxDiagRecv
		if d, ok := ctx.Deadline(); ok {
			timeout = min(timeout, time.Until(d))
		}
		if timeout <= 0 {
			return nil, fmt.Errorf("httpgateway: socket diagnostics: %w", context.DeadlineExceeded)
		}
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("httpgateway: socket diagnostics: %w", err)
		}
		n, err := recv(buf, timeout)
		if err != nil {
			return nil, fmt.Errorf("httpgateway: socket diagnostics: %w", err)
		}
		var done bool
		if out, done, err = parseDiagBatch(buf[:n], seq, out); err != nil {
			return out, err
		}
		if done {
			if err := ctx.Err(); err != nil { // the round ended during the last receive
				return nil, fmt.Errorf("httpgateway: socket diagnostics: %w", err)
			}
			return out, nil
		}
	}
}

// parseDiagMsg reads the local port and the cgroup attribute of one inet_diag_msg.
func parseDiagMsg(b []byte) (listener, error) {
	if len(b) < sizeofInetDiagMsg {
		return listener{}, fmt.Errorf("httpgateway: socket diagnostics: a %d-byte message", len(b))
	}
	l := listener{port: binary.BigEndian.Uint16(b[4:])}
	for attrs := b[sizeofInetDiagMsg:]; len(attrs) >= nlAttrLen; {
		n := int(binary.NativeEndian.Uint16(attrs[0:]))
		if n < nlAttrLen || n > len(attrs) {
			break
		}
		if binary.NativeEndian.Uint16(attrs[2:])&nlaTypeMask == inetDiagCgroupID && n >= nlAttrLen+8 {
			l.cgroup = binary.NativeEndian.Uint64(attrs[nlAttrLen:])
			return l, nil
		}
		attrs = attrs[min((n+nlaAlignTo-1)&^(nlaAlignTo-1), len(attrs)):]
	}
	return listener{}, errors.New("httpgateway: the kernel does not report a socket's cgroup (Linux 5.7 or later)")
}
