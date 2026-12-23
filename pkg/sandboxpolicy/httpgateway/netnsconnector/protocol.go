// Copyright 2026 The Kubescape Authors
// SPDX-License-Identifier: Apache-2.0

// Package netnsconnector opens the sandbox gateway's upstream connections inside the source pod's
// network namespace, so the destination sees the pod's address while the gateway holds no
// capability. It runs as root in its own container of node-agent's pod, and answers one request per
// connection on a unix socket only the gateway's Envoy may use:
//
//	socket <pod ip:port>\n   ->  ok <original destination>\n + the socket (SCM_RIGHTS), or err <errno>\n
//	check\n                  ->  ok\n once node-agent's guard is attached and pinned, or err <errno>\n
//
// A gateway pod runs check before its Envoy starts, so it takes connections only once the connector serves.
//
// The pod address and port must be a live redirected connection in node-agent's conns map. The
// socket is created in that pod's namespace and already connecting to the connection's original
// destination; node-agent's guard on this container's cgroup keeps the gateway from connecting,
// binding or listening with it anywhere else.
package netnsconnector

import (
	"bytes"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"syscall"
)

// MaxRequest is the longest request line, newline included.
const MaxRequest = 128

var errBadRequest = errors.New("not a socket request")

// ParseRequest returns the pod address and port of a request line.
func ParseRequest(line []byte) (netip.AddrPort, error) {
	rest, ok := bytes.CutPrefix(line, []byte("socket "))
	if !ok || len(line) > MaxRequest {
		return netip.AddrPort{}, errBadRequest
	}
	rest, ok = bytes.CutSuffix(rest, []byte("\n"))
	if !ok || bytes.ContainsAny(rest, " \n\x00%") {
		return netip.AddrPort{}, errBadRequest
	}
	ap, err := netip.ParseAddrPort(string(rest))
	if err != nil || ap.Port() == 0 || ap.Addr().Zone() != "" {
		return netip.AddrPort{}, errBadRequest
	}
	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()), nil
}

// IsCheck reports a check request.
func IsCheck(line []byte) bool { return bytes.Equal(line, []byte("check\n")) }

// FormatCheckOK is the reply to a check request when the connector serves.
func FormatCheckOK() []byte { return []byte("ok\n") }

// FormatOK is the success reply naming the destination the socket connects to.
func FormatOK(dst netip.AddrPort) []byte {
	return []byte("ok " + dst.String() + "\n")
}

// FormatErr is the failure reply.
func FormatErr(errno syscall.Errno) []byte {
	return fmt.Appendf(nil, "err %d\n", int(errno))
}

// ParseReply returns the destination of an ok reply or the errno of an err one.
func ParseReply(line string) (netip.AddrPort, error) {
	line = strings.TrimSuffix(line, "\n")
	if dst, ok := strings.CutPrefix(line, "ok "); ok {
		return netip.ParseAddrPort(dst)
	}
	var n int
	if _, err := fmt.Sscanf(line, "err %d", &n); err != nil || n <= 0 {
		return netip.AddrPort{}, fmt.Errorf("bad reply %q", line)
	}
	return netip.AddrPort{}, syscall.Errno(n)
}
