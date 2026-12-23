// Copyright 2026 The Kubescape Authors
// SPDX-License-Identifier: Apache-2.0

package netnsconnector

import (
	"errors"
	"fmt"

	"github.com/kubescape/node-agent/pkg/sandboxpolicy/httpgateway"
)

var errNoConn = errors.New("no live redirected connection")

// connValue is a conns value.
type connValue = [httpgateway.ConnValueSize]byte

// pickConn returns the one listener of ports with a conns entry and its value. lookup reports a missing key as
// (false, nil); any other lookup error fails the pick, since a unique match can then not be established.
func pickConn(ports []uint16, lookup func(listener uint16, value *connValue) (bool, error)) (connValue, uint16, error) {
	var value connValue
	var listener uint16
	found := 0
	for _, p := range ports {
		var v connValue
		ok, err := lookup(p, &v)
		if err != nil {
			return connValue{}, 0, fmt.Errorf("lookup on listener %d: %w", p, err)
		}
		if ok {
			value, listener, found = v, p, found+1
		}
	}
	switch {
	case found == 0:
		return connValue{}, 0, errNoConn
	case found > 1:
		// The same pod socket on two listeners: two connections, and the request names neither.
		return connValue{}, 0, errors.New("a live connection on more than one gateway listener")
	}
	return value, listener, nil
}
