// Copyright 2026 The Kubescape Authors
// SPDX-License-Identifier: Apache-2.0

package httpgateway

import (
	"errors"
	"fmt"
	"io"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
)

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -go-package httpgateway -cc clang -cflags "-O2 -g -Wall -Werror" -target bpfel -no-global-types sockkill bpf/sockkill.bpf.c -- -I$BPF_ASM_INCLUDE

// KillDirect destroys, in the network namespace of the calling thread, the
// outbound TCP connections the redirect would now send to the gateway for this
// binding: sockets whose cgroup the binding covers, to destinations that are
// not loopback or link-local, not the gateway and not bypassed, not from a
// skipped cgroup, and not accepted. The caller enters the pod's network namespace first,
// on a locked OS thread.
func (r *Redirect) KillDirect(binding uint32) (KillResult, error) {
	spec, err := loadSockkill()
	if err != nil {
		return KillResult{}, fmt.Errorf("httpgateway: load kill spec: %w", err)
	}
	if err := spec.Variables["binding_id"].Set(binding); err != nil {
		return KillResult{}, err
	}
	coll, err := ebpf.NewCollectionWithOptions(spec, ebpf.CollectionOptions{MapReplacements: map[string]*ebpf.Map{
		MapBindings: r.coll.Maps[MapBindings],
		MapBypass:   r.coll.Maps[MapBypass],
		MapSkip:     r.coll.Maps[MapSkip],
		"cfg":       r.coll.Maps["cfg"],
		"passive":   r.coll.Maps["passive"],
	}})
	if err != nil {
		if errors.Is(err, ebpf.ErrNotSupported) {
			return KillResult{}, fmt.Errorf("%w: %v", ErrKillUnsupported, err)
		}
		return KillResult{}, fmt.Errorf("httpgateway: load kill: %w", err)
	}
	defer coll.Close()
	it, err := link.AttachIter(link.IterOptions{Program: coll.Programs["gw_kill"]})
	if err != nil {
		if errors.Is(err, ebpf.ErrNotSupported) {
			return KillResult{}, fmt.Errorf("%w: %v", ErrKillUnsupported, err)
		}
		return KillResult{}, fmt.Errorf("httpgateway: attach kill: %w", err)
	}
	defer it.Close()
	// Two passes over every socket: the listening ports, then the kill.
	for phase := uint32(0); phase < 2; phase++ {
		if err := coll.Variables["phase"].Set(phase); err != nil {
			return KillResult{}, err
		}
		if err := drainIter(it); err != nil {
			return KillResult{}, err
		}
	}
	var out KillResult
	if err := coll.Variables["seen"].Get(&out.Seen); err != nil {
		return KillResult{}, err
	}
	if err := coll.Variables["destroyed"].Get(&out.Destroyed); err != nil {
		return KillResult{}, err
	}
	return out, nil
}

// drainIter runs the iterator's program on every socket.
func drainIter(it *link.Iter) error {
	reader, err := it.Open()
	if err != nil {
		return fmt.Errorf("httpgateway: open kill: %w", err)
	}
	defer func() { _ = reader.Close() }()
	if _, err := io.Copy(io.Discard, reader); err != nil {
		return fmt.Errorf("httpgateway: run kill: %w", err)
	}
	return nil
}
