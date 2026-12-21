// Copyright 2026 The Kubescape Authors
// SPDX-License-Identifier: Apache-2.0

package httpgateway

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
)

// connectorAttachments are attached to the netns connector's cgroup: the outbound limit, the guard
// on the sockets it hands to the gateway, and the listener drop.
var connectorAttachments = []cgroupAttachment{
	{"guard_connect4", ebpf.AttachCGroupInet4Connect},
	{"guard_connect6", ebpf.AttachCGroupInet6Connect},
	{"proxy_sendmsg4", ebpf.AttachCGroupUDP4Sendmsg},
	{"proxy_sendmsg6", ebpf.AttachCGroupUDP6Sendmsg},
	{"guard_bind4", ebpf.AttachCGroupInet4Bind},
	{"guard_bind6", ebpf.AttachCGroupInet6Bind},
	{"guard_sockopt", ebpf.AttachCGroupSetsockopt},
	{"guard_ingress", ebpf.AttachCGroupInetIngress},
}

const connectorPinPrefix = "link_connector_"

// ConnectorProgram is a program the connector's cgroup must have, and its attach type.
type ConnectorProgram struct {
	Name   string
	Attach ebpf.AttachType
}

// ConnectorPrograms are the programs node-agent attaches to the connector's cgroup.
func ConnectorPrograms() []ConnectorProgram {
	out := make([]ConnectorProgram, 0, len(connectorAttachments))
	for _, a := range connectorAttachments {
		out = append(out, ConnectorProgram{Name: a.program, Attach: a.attach})
	}
	return out
}

func (r *Redirect) connectorSet() linkSet {
	if r.connectorLinks == nil {
		r.connectorLinks = map[uint64][]link.Link{}
	}
	if r.connectorUnpinned == nil {
		r.connectorUnpinned = map[uint64]map[string]link.Link{}
	}
	return linkSet{connectorPinPrefix, connectorAttachments, r.connectorLinks, r.connectorUnpinned}
}

// ReplaceConnectorCgroups attaches the guard to each path (below the cgroup root). The guard of a
// cgroup no longer listed is released only once the kernel has released that cgroup: the sockets the
// connector handed out keep its cgroup, and so need its guard, for as long as they live.
func (r *Redirect) ReplaceConnectorCgroups(paths []string) error {
	r.proxyMu.Lock()
	defer r.proxyMu.Unlock()
	set := r.connectorSet()
	owners := r.coll.Maps["connector_cgroups"]
	var errs []error
	want := map[uint64]bool{}
	for _, p := range paths {
		f, id, err := r.openProxyCgroup(p)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		_ = f.Close()
		// Owner first: a guard without it refuses the connector's own connect.
		if err := owners.Put(id, uint8(1)); err != nil {
			errs = append(errs, fmt.Errorf("httpgateway: write connector cgroup %d: %w", id, err))
			continue
		}
		if _, err := r.attachSet(p, set); err != nil {
			errs = append(errs, err)
			// No link holds the cgroup: drop its owner entry, the map is small.
			if len(set.links[id]) == 0 {
				_ = owners.Delete(id)
			}
			continue
		}
		want[id] = true
	}
	for id, links := range set.links {
		if want[id] || !cgroupsReleased(links) {
			continue
		}
		var left []link.Link
		for _, l := range links {
			if err := l.Unpin(); err != nil {
				errs = append(errs, err)
				left = append(left, l)
				continue
			}
			_ = l.Close()
		}
		delete(set.unpinned, id)
		if len(left) > 0 {
			set.links[id] = left
			continue
		}
		delete(set.links, id)
		if err := owners.Delete(id); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// cgroupsReleased reports whether the kernel has released the cgroup of every link: its programs ran
// until its last socket was freed, and nothing is left to guard.
func cgroupsReleased(links []link.Link) bool {
	for _, l := range links {
		info, err := l.Info()
		if err != nil {
			return false
		}
		cg := info.Cgroup()
		if cg == nil || cg.CgroupId != 0 {
			return false
		}
	}
	return true
}

// ConnectorCgroups returns the ids of the cgroups the guard is attached to, released ones not yet included.
func (r *Redirect) ConnectorCgroups() []uint64 {
	r.proxyMu.Lock()
	defer r.proxyMu.Unlock()
	out := make([]uint64, 0, len(r.connectorLinks))
	for id := range r.connectorLinks {
		out = append(out, id)
	}
	return out
}

// ConnectorAttached reports whether every path has the full guard, and there is at least one.
func (r *Redirect) ConnectorAttached(paths []string) bool {
	if len(paths) == 0 {
		return false
	}
	r.proxyMu.Lock()
	defer r.proxyMu.Unlock()
	for _, p := range paths {
		f, id, err := r.openProxyCgroup(p)
		if err != nil {
			return false
		}
		_ = f.Close()
		if len(r.connectorLinks[id]) != len(connectorAttachments) {
			return false
		}
	}
	return true
}

// adoptConnectorLinks swaps this process's programs into the pinned guard links. A pin that cannot
// be opened, or whose program cannot be replaced, is left as it is: it keeps guarding its cgroup.
func (r *Redirect) adoptConnectorLinks() error {
	entries, err := os.ReadDir(r.pinDir)
	if err != nil {
		return err
	}
	set := r.connectorSet()
	for _, e := range entries {
		cgroup, program, ok := parseCgroupLinkPin(e.Name(), connectorPinPrefix)
		if !ok {
			continue
		}
		l, err := link.LoadPinnedLink(filepath.Join(r.pinDir, e.Name()), nil)
		if err != nil {
			continue
		}
		if prog := r.coll.Programs[program]; prog != nil {
			_ = l.Update(prog)
		}
		set.links[cgroup] = append(set.links[cgroup], l)
	}
	return nil
}
