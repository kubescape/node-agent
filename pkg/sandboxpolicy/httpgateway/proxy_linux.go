// Copyright 2026 The Kubescape Authors
// SPDX-License-Identifier: Apache-2.0

package httpgateway

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"
)

// proxyAttachments are attached to each gateway pod cgroup, after the limit maps are written.
var proxyAttachments = []struct {
	program string
	attach  ebpf.AttachType
}{
	{"proxy_getsockopt", ebpf.AttachCGroupGetsockopt},
	{"proxy_connect4", ebpf.AttachCGroupInet4Connect},
	{"proxy_connect6", ebpf.AttachCGroupInet6Connect},
	{"proxy_sendmsg4", ebpf.AttachCGroupUDP4Sendmsg},
	{"proxy_sendmsg6", ebpf.AttachCGroupUDP6Sendmsg},
}

const proxyPinPrefix = "link_proxy_"

func proxyLinkPin(dir string, cgroup uint64, program string) string {
	return filepath.Join(dir, proxyPinPrefix+strconv.FormatUint(cgroup, 10)+"_"+program)
}

// parseProxyLinkPin returns the cgroup id and program of a proxy link pin name.
func parseProxyLinkPin(name string) (uint64, string, bool) {
	rest, ok := strings.CutPrefix(name, proxyPinPrefix)
	if !ok {
		return 0, "", false
	}
	id, program, ok := strings.Cut(rest, "_")
	if !ok {
		return 0, "", false
	}
	cgroup, err := strconv.ParseUint(id, 10, 64)
	if err != nil || cgroup == 0 {
		return 0, "", false
	}
	return cgroup, program, true
}

// adoptProxyLinks swaps this process's programs into pinned proxy links, so a restart keeps every limit.
func (r *Redirect) adoptProxyLinks() error {
	entries, err := os.ReadDir(r.pinDir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		cgroup, program, ok := parseProxyLinkPin(e.Name())
		if !ok {
			continue
		}
		pin := filepath.Join(r.pinDir, e.Name())
		prog := r.coll.Programs[program]
		if prog == nil {
			// A program an earlier version had: drop the leftover; wanted cgroups are attached again.
			_ = os.Remove(pin)
			continue
		}
		l, err := link.LoadPinnedLink(pin, nil)
		if err != nil {
			_ = os.Remove(pin)
			continue
		}
		if err := l.Update(prog); err != nil {
			// The cgroup is gone; a wanted one is attached again on the next refresh.
			_ = l.Unpin()
			_ = l.Close()
			continue
		}
		r.proxyLinks[cgroup] = append(r.proxyLinks[cgroup], l)
	}
	return nil
}

// ReplaceProxyLimit makes the limit equal to spec, adding before removing; a kept range keeps its old entries.
func (r *Redirect) ReplaceProxyLimit(spec ProxySpec) error {
	deny := map[[ProxyDenyKeySize]byte]uint8{}
	for kind, list := range map[DenyKind][]netip.Prefix{DenyOther: spec.Deny, DenyPods: spec.PodRanges, DenyServices: spec.ServiceRanges} {
		for _, p := range list {
			deny[encodeExemptKey(p)] = max(deny[encodeExemptKey(p)], uint8(kind))
		}
	}
	allow := map[[ProxyAllowKeySize]byte]uint8{}
	for _, a := range spec.Allow {
		allow[encodeProxyAllowKey(a)] = 1
	}
	kept := func(v uint8) bool {
		return (DenyKind(v) == DenyPods && spec.KeepPods) || (DenyKind(v) == DenyServices && spec.KeepServices)
	}
	// A failed deny write may reclaim room from stale entries of fixed, node and configured ranges.
	stale := func(v uint8) bool { return DenyKind(v) == DenyOther }
	err := errors.Join(
		replaceKeys(r.coll.Maps["proxy_deny"], deny, kept, true, stale),
		replaceKeys(r.coll.Maps["proxy_allow"], allow, func(uint8) bool { return false }, false, nil),
	)
	r.limitFailed.Store(err != nil)
	return err
}

// LimitFailed reports whether the last ReplaceProxyLimit left the limit not as asked.
func (r *Redirect) LimitFailed() bool { return r.limitFailed.Load() }

// replaceKeys writes want and removes every other entry kept refuses;
// holdOnFailure keeps them all after a failed write, except that the stale
// entries reclaim accepts are removed first and the failed writes retried once
// (a full map then recovers to a set that fits).
func replaceKeys[K comparable](m *ebpf.Map, want map[K]uint8, kept func(uint8) bool, holdOnFailure bool, reclaim func(uint8) bool) error {
	var errs []error
	have := map[K]uint8{}
	var k K
	var v uint8
	it := m.Iterate()
	for it.Next(&k, &v) {
		have[k] = v
	}
	if err := it.Err(); err != nil {
		return fmt.Errorf("httpgateway: read %s: %w", m.String(), err)
	}
	failed := map[K]uint8{}
	for k, v := range want {
		// Unchanged entries are not rewritten: a full LPM trie refuses even an update in place.
		if old, ok := have[k]; ok && old == v {
			continue
		}
		if err := m.Put(k, v); err != nil {
			failed[k] = v
			errs = append(errs, fmt.Errorf("httpgateway: write %s: %w", m.String(), err))
		}
	}
	if holdOnFailure && len(failed) > 0 && reclaim != nil {
		for k, v := range have {
			if _, ok := want[k]; ok || kept(v) || !reclaim(v) {
				continue
			}
			if err := m.Delete(k); err == nil || errors.Is(err, ebpf.ErrKeyNotExist) {
				delete(have, k)
			}
		}
		errs = nil
		for k, v := range failed {
			if err := m.Put(k, v); err != nil {
				errs = append(errs, fmt.Errorf("httpgateway: write %s: %w", m.String(), err))
			}
		}
	}
	if holdOnFailure && len(errs) > 0 {
		return errors.Join(errs...) // a stale deny entry fails closed
	}
	for k, v := range have {
		if _, ok := want[k]; ok || kept(v) {
			continue
		}
		if err := m.Delete(k); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			errs = append(errs, fmt.Errorf("httpgateway: remove from %s: %w", m.String(), err))
		}
	}
	return errors.Join(errs...)
}

// ReplaceProxyCgroups attaches to each path (below the cgroup root) and detaches the rest, unless a path failed.
func (r *Redirect) ReplaceProxyCgroups(paths []string) error {
	return r.ReplaceProxyCgroupsTerminating(paths, nil)
}

// ReplaceProxyCgroupsTerminating is ReplaceProxyCgroups with the cgroups of
// terminating gateway pods too: one that is already gone is skipped, so it
// does not hold back the release of stale links.
func (r *Redirect) ReplaceProxyCgroupsTerminating(paths, terminating []string) error {
	r.proxyMu.Lock()
	defer r.proxyMu.Unlock()
	var errs []error
	want := map[uint64]bool{}
	for i, p := range append(slices.Clone(paths), terminating...) {
		id, err := r.attachProxy(p)
		if err != nil {
			if i >= len(paths) && errors.Is(err, fs.ErrNotExist) {
				continue
			}
			errs = append(errs, err)
			continue
		}
		want[id] = true
	}
	if len(errs) > 0 {
		// A wanted cgroup that failed to open may still hold its links.
		return errors.Join(errs...)
	}
	for id, links := range r.proxyLinks {
		if want[id] {
			continue
		}
		for _, l := range links {
			errs = append(errs, l.Unpin(), l.Close())
		}
		delete(r.proxyLinks, id)
	}
	return errors.Join(errs...)
}

// ProxyCgroups returns the ids of the cgroups the gateway pod programs are attached to.
func (r *Redirect) ProxyCgroups() []uint64 {
	r.proxyMu.Lock()
	defer r.proxyMu.Unlock()
	out := make([]uint64, 0, len(r.proxyLinks))
	for id := range r.proxyLinks {
		out = append(out, id)
	}
	return out
}

// openProxyCgroup opens a cgroup strictly below the root, without following symlinks.
func (r *Redirect) openProxyCgroup(rel string) (*os.File, uint64, error) {
	clean := path.Clean("/" + rel)
	if rel == "" || clean == "/" {
		return nil, 0, fmt.Errorf("httpgateway: refusing to attach the gateway pod limit at the cgroup root (%q)", rel)
	}
	root, err := os.Open(r.cgroupRoot)
	if err != nil {
		return nil, 0, fmt.Errorf("httpgateway: open cgroup root: %w", err)
	}
	defer func() { _ = root.Close() }()
	var rootStat unix.Stat_t
	if err := unix.Fstat(int(root.Fd()), &rootStat); err != nil {
		return nil, 0, fmt.Errorf("httpgateway: stat cgroup root: %w", err)
	}
	fd, err := unix.Openat2(int(root.Fd()), strings.TrimPrefix(rel, "/"), &unix.OpenHow{Flags: unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC, Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS})
	if err != nil {
		return nil, 0, fmt.Errorf("httpgateway: open gateway pod cgroup %s: %w", rel, err)
	}
	f := os.NewFile(uintptr(fd), filepath.Join(r.cgroupRoot, clean))
	var fs unix.Statfs_t
	var st unix.Stat_t
	if err := unix.Fstatfs(fd, &fs); err != nil || fs.Type != unix.CGROUP2_SUPER_MAGIC {
		_ = f.Close()
		return nil, 0, fmt.Errorf("httpgateway: %s is not a cgroup v2 directory", rel)
	}
	if err := unix.Fstat(fd, &st); err != nil {
		_ = f.Close()
		return nil, 0, fmt.Errorf("httpgateway: stat %s: %w", rel, err)
	}
	if st.Ino == rootStat.Ino && st.Dev == rootStat.Dev {
		_ = f.Close()
		return nil, 0, fmt.Errorf("httpgateway: refusing to attach the gateway pod limit at the cgroup root (%q)", rel)
	}
	return f, st.Ino, nil
}

// attachProxy attaches every gateway pod program to one cgroup unless already attached, and returns its id.
func (r *Redirect) attachProxy(rel string) (uint64, error) {
	f, id, err := r.openProxyCgroup(rel)
	if err != nil {
		return 0, err
	}
	defer func() { _ = f.Close() }()
	if r.proxyLinks == nil {
		r.proxyLinks = map[uint64][]link.Link{}
	}
	if len(r.proxyLinks[id]) == len(proxyAttachments) {
		return id, nil
	}
	// A partial set from a failed attempt is replaced as a whole, the new set
	// attached before the old one goes, so the pod is never unlimited.
	var links []link.Link
	undo := func() {
		for _, l := range links {
			_ = l.Close()
		}
	}
	for _, a := range proxyAttachments {
		prog := r.coll.Programs[a.program]
		if prog == nil {
			undo()
			return 0, fmt.Errorf("httpgateway: program %s is missing from the object", a.program)
		}
		l, err := link.AttachRawLink(link.RawLinkOptions{Target: int(f.Fd()), Program: prog, Attach: a.attach})
		if err != nil {
			undo()
			return 0, fmt.Errorf("httpgateway: attach %s to %s: %w", a.program, rel, err)
		}
		links = append(links, l)
	}
	for _, l := range r.proxyLinks[id] {
		_ = l.Unpin()
		_ = l.Close()
	}
	delete(r.proxyLinks, id)
	var errs []error
	for i, a := range proxyAttachments {
		if err := links[i].Pin(proxyLinkPin(r.pinDir, id, a.program)); err != nil {
			// Still attached through this process's handle; the next refresh pins it again.
			errs = append(errs, fmt.Errorf("httpgateway: pin link of %s on %s: %w", a.program, rel, err))
		}
	}
	r.proxyLinks[id] = links
	return id, errors.Join(errs...)
}

// ProxyStats are the gateway pod programs' counters since the maps were created.
type ProxyStats struct {
	OrigDstAnswered, OrigDstRefused, ConnectRefused uint64
}

// ProxyStats reads the counters.
func (r *Redirect) ProxyStats() (ProxyStats, error) {
	var out ProxyStats
	for i, f := range []*uint64{&out.OrigDstAnswered, &out.OrigDstRefused, &out.ConnectRefused} {
		var perCPU []uint64
		if err := r.coll.Maps["proxy_stats"].Lookup(uint32(i), &perCPU); err != nil {
			return ProxyStats{}, fmt.Errorf("httpgateway: read proxy counter %d: %w", i, err)
		}
		for _, v := range perCPU {
			*f += v
		}
	}
	return out, nil
}

// ProxyAttached reports whether every path has the full set of programs, and there is at least one.
func (r *Redirect) ProxyAttached(paths []string) bool {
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
		if len(r.proxyLinks[id]) != len(proxyAttachments) {
			return false
		}
	}
	return true
}

// proxyState is what the last refreshProxy found: the gateway pods' cgroups,
// and whether the limit was written and attached with nothing not ready.
type proxyState struct {
	cgroups []string
	ready   bool
}

// refreshProxy writes the limit, then attaches it; an error from Proxy keeps everything as it is.
func (m *Manager) refreshProxy(ctx context.Context) error {
	state := &proxyState{}
	defer m.proxyState.Store(state)
	spec, err := m.opts.Proxy(ctx)
	if err != nil {
		return fmt.Errorf("httpgateway: gateway pods (their limit stays as it is): %w", err)
	}
	state.cgroups = spec.Cgroups
	if err := m.redirect.ReplaceProxyLimit(spec); err != nil {
		return err // a limit not fully written is not attached to new cgroups
	}
	if err := m.redirect.ReplaceProxyCgroupsTerminating(spec.Cgroups, spec.Terminating); err != nil {
		return err
	}
	if len(spec.NotReady) > 0 {
		return fmt.Errorf("httpgateway: the gateway counts as down: %s", strings.Join(spec.NotReady, "; "))
	}
	state.ready = true
	return nil
}

// proxyReady reports whether the last refresh found every gateway pod limited,
// and the limit is still attached. It lists nothing: it runs on every probe.
func (m *Manager) proxyReady(context.Context) bool {
	state := m.proxyState.Load()
	return state != nil && state.ready && !m.redirect.LimitFailed() && m.redirect.ProxyAttached(state.cgroups)
}

// kickForProxy asks for a refresh at most once per RefreshInterval.
func (m *Manager) kickForProxy() {
	now := time.Now()
	if m.opts.Now != nil {
		now = m.opts.Now()
	}
	interval := m.opts.RefreshInterval
	if interval <= 0 {
		interval = 5 * time.Second
	}
	last := m.proxyKick.Load()
	if last != 0 && now.Sub(time.Unix(0, last)) < interval {
		return
	}
	if m.proxyKick.CompareAndSwap(last, now.UnixNano()) {
		m.Kick()
	}
}

// limitedProber reports the gateway unhealthy while a gateway pod has no limit attached.
type limitedProber struct {
	Prober
	m *Manager
}

func (p limitedProber) Probe(ctx context.Context) Health {
	h := p.Prober.Probe(ctx)
	if !p.m.proxyReady(ctx) {
		h.ProxyUnlimited = true
		p.m.kickForProxy()
	}
	return h
}
