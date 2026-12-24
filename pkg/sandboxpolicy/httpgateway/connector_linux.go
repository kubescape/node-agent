// Copyright 2026 The Kubescape Authors
// SPDX-License-Identifier: Apache-2.0

package httpgateway

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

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

// Values of connector_cgroups. The guard lets a listed cgroup's own tasks connect either way; the
// connector serves only once node-agent marks every link of its guard pinned, so the guard outlives
// node-agent for as long as a socket it hands out does.
const (
	connectorOwner       uint8 = 1
	connectorOwnerPinned uint8 = 2
)

// MapConnectorCgroups is the pinned map of the connector cgroups and whether their guard is pinned.
const MapConnectorCgroups = "connector_cgroups"

// ConnectorGuardPinned reports whether node-agent has pinned every link of the guard on cgroup id.
func ConnectorGuardPinned(pinDir string, id uint64) (bool, error) {
	m, err := ebpf.LoadPinnedMap(filepath.Join(pinDir, MapConnectorCgroups), &ebpf.LoadPinOptions{ReadOnly: true})
	if err != nil {
		return false, err
	}
	defer func() { _ = m.Close() }()
	var v uint8
	if err := m.Lookup(id, &v); err != nil {
		if errors.Is(err, ebpf.ErrKeyNotExist) {
			return false, nil
		}
		return false, err
	}
	return v == connectorOwnerPinned, nil
}

// ReplaceConnectorCgroups attaches the guard to each path (below the cgroup root). The guard of a
// cgroup no longer listed is released only once the kernel has released that cgroup: the sockets the
// connector handed out keep its cgroup, and so need its guard, for as long as they live.
func (r *Redirect) ReplaceConnectorCgroups(paths []string) error {
	r.proxyMu.Lock()
	defer r.proxyMu.Unlock()
	set := r.connectorSet()
	owners := r.coll.Maps[MapConnectorCgroups]
	var errs []error
	want := map[uint64]bool{}
	for _, p := range paths {
		f, id, err := r.openProxyCgroup(p)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		_ = f.Close()
		// Owner first: a guard without it refuses the connector's own connect. An entry keeps its value.
		if err := owners.Update(id, connectorOwner, ebpf.UpdateNoExist); err != nil && !errors.Is(err, ebpf.ErrKeyExist) {
			errs = append(errs, fmt.Errorf("httpgateway: write connector cgroup %d: %w", id, err))
			continue
		}
		_, attachErr := r.attachSet(p, set)
		value := connectorOwnerPinned
		if attachErr != nil || len(set.unpinned[id]) > 0 || len(set.links[id]) != len(set.attachments) {
			value = connectorOwner // attached at most, not pinned: the connector does not serve
		}
		if len(set.links[id]) == 0 {
			// No link holds the cgroup: drop its owner entry, the map is small.
			_ = owners.Delete(id)
		} else if err := owners.Put(id, value); err != nil {
			errs = append(errs, fmt.Errorf("httpgateway: write connector cgroup %d: %w", id, err))
		}
		if attachErr != nil {
			errs = append(errs, attachErr)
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
	return errors.Join(append(errs, dropOrphanOwners(owners, set.links))...)
}

// dropOrphanOwners deletes the owner entries of cgroups no link of this process holds: left by a
// node-agent that stopped between writing an entry and pinning, or between unpinning and deleting.
// Such a cgroup has no guard program left to read its entry.
func dropOrphanOwners(owners *ebpf.Map, links map[uint64][]link.Link) error {
	var orphans []uint64
	var id uint64
	var v uint8
	it := owners.Iterate()
	for it.Next(&id, &v) {
		if _, ok := links[id]; !ok {
			orphans = append(orphans, id)
		}
	}
	errs := []error{it.Err()}
	for _, id := range orphans {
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

// ConnectorAttached reports whether every path has the full guard, all pinned and marked so (what the
// connector needs to serve), and there is at least one.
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
		if len(r.connectorLinks[id]) != len(connectorAttachments) || len(r.connectorUnpinned[id]) > 0 {
			return false
		}
		// What the connector checks: only then can it serve, and only then does the grace renew.
		var v uint8
		if err := r.coll.Maps[MapConnectorCgroups].Lookup(id, &v); err != nil || v != connectorOwnerPinned {
			return false
		}
	}
	r.connectorSeen()
	return true
}

// ConnectorGrace is how long the gateway still counts as up while the netns connector is missing
// or unguarded, as when node-agent's pod is replaced: the connector refuses meanwhile, so new netns
// connections fail closed (node-agent's 30 s lease still governs allow bindings while it is away). It starts when the connector was last seen
// guarded, also by the node-agent before a restart; never for a connector not yet guarded.
var ConnectorGrace = 2 * time.Minute

// connectorSeenPrefix names an empty directory in the pin directory whose suffix is when the
// connector was last seen guarded (CLOCK_MONOTONIC ns): a restart keeps the grace's original end.
const connectorSeenPrefix = "connector_seen_"

// connectorSeenEvery bounds how often the mark is rewritten; it may lag the last sighting by this much.
const connectorSeenEvery = 10 * time.Second

// connectorSeen records that the connector is guarded now, in memory and, at most every
// connectorSeenEvery, in the pin directory.
func (r *Redirect) connectorSeen() {
	now, err := monoNow()
	if err != nil {
		return
	}
	prev := r.connectorGuardedAt.Swap(int64(now))
	if prev != 0 && now-uint64(prev) < uint64(connectorSeenEvery) && r.connectorSeenPinned.Load() {
		r.connectorGuardedAt.Store(prev)
		return
	}
	r.connectorSeenPinned.Store(writeConnectorSeen(r.pinDir, now) == nil)
}

// writeConnectorSeen replaces the mark with one for at.
func writeConnectorSeen(dir string, at uint64) error {
	name := filepath.Join(dir, connectorSeenPrefix+strconv.FormatUint(at, 10))
	if err := os.Mkdir(name, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		return err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), connectorSeenPrefix) && filepath.Join(dir, e.Name()) != name {
			_ = os.Remove(filepath.Join(dir, e.Name()))
		}
	}
	return nil
}

// readConnectorSeen returns the latest mark in dir (0: none).
func readConnectorSeen(dir string) int64 {
	entries, _ := os.ReadDir(dir)
	var last int64
	for _, e := range entries {
		if v, err := strconv.ParseInt(strings.TrimPrefix(e.Name(), connectorSeenPrefix), 10, 64); err == nil && strings.HasPrefix(e.Name(), connectorSeenPrefix) && v > last {
			last = v
		}
	}
	return last
}

// connectorInGrace reports whether the connector was last seen guarded within ConnectorGrace.
func (r *Redirect) connectorInGrace() bool {
	at := r.connectorGuardedAt.Load()
	now, err := monoNow()
	return at != 0 && err == nil && now-uint64(at) < uint64(ConnectorGrace)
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

// GatewayListeners returns the gateway listener addresses in the pinned cfg map (none: no gateway).
func GatewayListeners(pinDir string) ([]netip.AddrPort, error) {
	value, err := pinnedCfg(pinDir)
	if err != nil {
		return nil, err
	}
	port := binary.BigEndian.Uint16(value[4:])
	ip4 := netip.AddrFrom4([4]byte(value[0:4]))
	if ip4.IsUnspecified() {
		return nil, nil
	}
	out := []netip.AddrPort{netip.AddrPortFrom(ip4, port)}
	if ip6 := netip.AddrFrom16([16]byte(value[8:24])); !ip6.IsUnspecified() {
		out = append(out, netip.AddrPortFrom(ip6, port))
	}
	return out, nil
}

// GatewayListenerPorts returns the ports whose accepted connections have conns entries: the gateway's and the
// draining one's (none: no gateway).
func GatewayListenerPorts(pinDir string) ([]uint16, error) {
	value, err := pinnedCfg(pinDir)
	if err != nil {
		return nil, err
	}
	if netip.AddrFrom4([4]byte(value[0:4])).IsUnspecified() {
		return nil, nil
	}
	out := []uint16{binary.BigEndian.Uint16(value[4:])}
	if drain := binary.BigEndian.Uint16(value[drainOffset:]); drain != 0 && drain != out[0] {
		out = append(out, drain)
	}
	return out, nil
}

// pinnedCfg returns the pinned cfg value, at least 24 bytes.
func pinnedCfg(pinDir string) ([]byte, error) {
	m, err := ebpf.LoadPinnedMap(filepath.Join(pinDir, "cfg"), &ebpf.LoadPinOptions{ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer func() { _ = m.Close() }()
	if m.ValueSize() < 24 {
		return nil, fmt.Errorf("httpgateway: cfg value is %d bytes", m.ValueSize())
	}
	value := make([]byte, m.ValueSize())
	if err := m.Lookup(uint32(0), value); err != nil {
		return nil, err
	}
	return value, nil
}
