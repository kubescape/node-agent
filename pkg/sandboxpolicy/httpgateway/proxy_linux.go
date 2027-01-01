// Copyright 2026 The Kubescape Authors
// SPDX-License-Identifier: Apache-2.0

package httpgateway

import (
	"context"
	"errors"
	"fmt"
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

// cgroupAttachment is a program and where it attaches on a cgroup.
type cgroupAttachment struct {
	program string
	attach  ebpf.AttachType
}

// proxyAttachments are attached to each gateway pod cgroup, after the limit maps are written.
var proxyAttachments = []cgroupAttachment{
	{"proxy_getsockopt", ebpf.AttachCGroupGetsockopt},
	{"proxy_connect4", ebpf.AttachCGroupInet4Connect},
	{"proxy_connect6", ebpf.AttachCGroupInet6Connect},
	{"proxy_sendmsg4", ebpf.AttachCGroupUDP4Sendmsg},
	{"proxy_sendmsg6", ebpf.AttachCGroupUDP6Sendmsg},
	{"proxy_sockopt", ebpf.AttachCGroupSetsockopt},
}

const proxyPinPrefix = "link_proxy_"

func proxyLinkPin(dir string, cgroup uint64, program string) string {
	return cgroupLinkPin(dir, proxyPinPrefix, cgroup, program)
}

func cgroupLinkPin(dir, prefix string, cgroup uint64, program string) string {
	return filepath.Join(dir, prefix+strconv.FormatUint(cgroup, 10)+"_"+program)
}

// parseProxyLinkPin returns the cgroup id and program of a proxy link pin name.
func parseProxyLinkPin(name string) (uint64, string, bool) {
	return parseCgroupLinkPin(name, proxyPinPrefix)
}

// GatewayCgroups returns the ids of the cgroups the gateway pod limit is pinned on in pinDir.
func GatewayCgroups(pinDir string) (map[uint64]bool, error) {
	entries, err := os.ReadDir(pinDir)
	if err != nil {
		return nil, err
	}
	out := map[uint64]bool{}
	for _, e := range entries {
		if id, _, ok := parseProxyLinkPin(e.Name()); ok {
			out[id] = true
		}
	}
	return out, nil
}

// parseCgroupLinkPin returns the cgroup id and program of a link pin name with prefix.
func parseCgroupLinkPin(name, prefix string) (uint64, string, bool) {
	rest, ok := strings.CutPrefix(name, prefix)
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

// ReplaceProxyLimit makes the limit equal to spec, adding before removing.
func (r *Redirect) ReplaceProxyLimit(spec ProxySpec) error {
	deny := map[[ProxyDenyKeySize]byte]uint8{}
	for _, p := range spec.Deny {
		deny[encodePrefixKey(p)] = 1
	}
	allow := map[[ProxyAllowKeySize]byte]uint8{}
	for _, a := range spec.Allow {
		allow[encodeProxyAllowKey(a)] = 1
	}
	err := errors.Join(
		replaceKeys(r.coll.Maps["proxy_deny"], deny, true, denyRelation),
		replaceKeys(r.coll.Maps["proxy_allow"], allow, false, nil),
	)
	r.limitFailed.Store(err != nil)
	return err
}

// denyRelation reports whether deny keys a and b share an address, and whether a lies inside b.
func denyRelation(a, b [ProxyDenyKeySize]byte) (overlap, inside bool) {
	pa, errA := decodePrefixKey(a[:])
	pb, errB := decodePrefixKey(b[:])
	if errA != nil || errB != nil {
		return true, false
	}
	ka, kb := kernelPrefix(pa), kernelPrefix(pb)
	return ka.Overlaps(kb), ka.Overlaps(kb) && ka.Bits() >= kb.Bits()
}

// LimitFailed reports whether the last ReplaceProxyLimit left the limit not as asked.
func (r *Redirect) LimitFailed() bool { return r.limitFailed.Load() }

// keyStore is what replaceKeys writes to: an *ebpf.Map.
type keyStore interface {
	Put(key, value any) error
	Delete(key any) error
	MaxEntries() uint32
	String() string
}

// replaceKeys writes want into m and then removes every other entry.
func replaceKeys[K comparable](m *ebpf.Map, want map[K]uint8, holdOnFailure bool, relation func(a, b K) (overlap, inside bool)) error {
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
	return replaceKeysIn(m, have, want, holdOnFailure, relation)
}

// replaceKeysIn makes m, which holds have, equal to want. With holdOnFailure,
// a failed write keeps every old entry (a stale deny entry fails closed),
// except that when want fits in the map, room is made for it: first the old
// entries that overlap no failed key are removed; then, while the map is
// still full, old entries are swapped for failed keys, each key written right
// after the delete. A swap is the only time a wanted range goes uncovered.
func replaceKeysIn[K comparable](m keyStore, have, want map[K]uint8, holdOnFailure bool, relation func(a, b K) (overlap, inside bool)) error {
	failed := map[K]error{}
	written := map[K]bool{}
	full := false
	write := func(k K) bool {
		err := m.Put(k, want[k])
		if err == nil {
			delete(failed, k)
			written[k] = true
			return true
		}
		failed[k] = fmt.Errorf("httpgateway: write %s: %w", m.String(), err)
		full = full || errors.Is(err, unix.ENOSPC)
		return false
	}
	for k, v := range want {
		// Unchanged entries are not rewritten: a full LPM trie refuses even an update in place.
		if old, ok := have[k]; ok && old == v {
			continue
		}
		write(k)
	}
	obsolete := func(k K) bool { _, ok := want[k]; return !ok }
	// wide are the old entries a narrower key replaced, put back if any write still fails.
	wide := map[K]uint8{}
	// swap deletes old and writes key in its slot; on a failed write old goes back.
	swap := func(old, key K) bool {
		if err := m.Delete(old); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			return false
		}
		if write(key) {
			delete(have, old)
			return true
		}
		if m.Put(old, have[old]) != nil {
			delete(have, old)
		}
		return false
	}
	for holdOnFailure && relation != nil && len(failed) > 0 && len(want) <= int(m.MaxEntries()) {
		for k := range have {
			if obsolete(k) && !overlapsAny(k, failed, relation) {
				if err := m.Delete(k); err == nil || errors.Is(err, ebpf.ErrKeyNotExist) {
					delete(have, k)
				}
			}
		}
		full = false
		for k := range failed {
			write(k)
		}
		if len(failed) == 0 || !full {
			break
		}
		// Still full: first old entries inside a failed key (the gap is the entry, until the write).
		swapped := false
		for o := range have {
			if !obsolete(o) {
				continue
			}
			if f, ok := keyAround(o, failed, relation); ok {
				if !swap(o, f) {
					break
				}
				swapped = true
			}
		}
		if !swapped {
			// Only old entries wider than the failed keys: the gap is the failed keys inside the entry.
			o, f, ok := wideSwap(have, failed, obsolete, relation)
			v := have[o]
			if !ok || !swap(o, f) {
				break
			}
			wide[o] = v
		}
	}
	var errs []error
	for _, err := range failed {
		errs = append(errs, err)
	}
	if holdOnFailure && len(errs) > 0 {
		return errors.Join(append(errs, restoreWide(m, wide, written, want, relation)...)...)
	}
	for k := range have {
		if !obsolete(k) {
			continue
		}
		if err := m.Delete(k); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			errs = append(errs, fmt.Errorf("httpgateway: remove from %s: %w", m.String(), err))
		}
	}
	return errors.Join(errs...)
}

// restoreWide puts each wide entry back before removing the keys written inside it, so no range the call found denied
// is left undenied; on a full map one inside key makes room, and goes back if the wide entry still cannot be written.
func restoreWide[K comparable](m keyStore, wide map[K]uint8, written map[K]bool, want map[K]uint8, relation func(a, b K) (overlap, inside bool)) []error {
	var errs []error
	for o, v := range wide {
		var inside []K
		for k := range written {
			if _, in := relation(k, o); in {
				inside = append(inside, k)
			}
		}
		err := m.Put(o, v)
		if errors.Is(err, unix.ENOSPC) && len(inside) > 0 {
			k := inside[0]
			if derr := m.Delete(k); derr == nil || errors.Is(derr, ebpf.ErrKeyNotExist) {
				if err = m.Put(o, v); err != nil {
					if perr := m.Put(k, want[k]); perr != nil {
						errs = append(errs, fmt.Errorf("httpgateway: put back %s entry: %w", m.String(), perr))
					}
				} else {
					delete(written, k)
					inside = inside[1:]
				}
			}
		}
		if err != nil {
			// The keys written inside it stay: part of the range is still denied.
			errs = append(errs, fmt.Errorf("httpgateway: put back %s entry: %w", m.String(), err))
			continue
		}
		for _, k := range inside {
			if derr := m.Delete(k); derr == nil || errors.Is(derr, ebpf.ErrKeyNotExist) {
				delete(written, k)
			}
		}
	}
	return errs
}

// overlapsAny reports whether k shares an address with any key of keys.
func overlapsAny[K comparable](k K, keys map[K]error, relation func(a, b K) (overlap, inside bool)) bool {
	for f := range keys {
		if overlap, _ := relation(k, f); overlap {
			return true
		}
	}
	return false
}

// keyAround returns a key of keys that k lies inside.
func keyAround[K comparable](k K, keys map[K]error, relation func(a, b K) (overlap, inside bool)) (K, bool) {
	for f := range keys {
		if _, inside := relation(k, f); inside {
			return f, true
		}
	}
	var zero K
	return zero, false
}

// wideSwap returns an obsolete entry of have that overlaps a failed key, and that key.
func wideSwap[K comparable](have map[K]uint8, failed map[K]error, obsolete func(K) bool, relation func(a, b K) (overlap, inside bool)) (old, key K, ok bool) {
	for o := range have {
		if !obsolete(o) {
			continue
		}
		for f := range failed {
			if overlap, _ := relation(o, f); overlap {
				return o, f, true
			}
		}
	}
	return old, key, false
}

// ReplaceProxyCgroups attaches to each path (below the cgroup root) and detaches the rest, unless a path failed.
func (r *Redirect) ReplaceProxyCgroups(paths []string) error {
	return r.ReplaceProxyCgroupsTerminating(paths, nil)
}

// ReplaceProxyCgroupsTerminating is ReplaceProxyCgroups with the cgroups of
// terminating gateway pods too: one that is already gone is skipped, so it
// does not hold back the release of stale links.
func (r *Redirect) ReplaceProxyCgroupsTerminating(paths, terminating []string) error {
	_, _, err := r.replaceProxyCgroups(paths, nil, terminating)
	return err
}

// replaceProxyCgroups is ReplaceProxyCgroupsTerminating with the paths of starting gateway pods (a subset of paths):
// one whose cgroup does not exist yet is skipped and returned in waiting. gen names this replacement for
// attachAppeared.
func (r *Redirect) replaceProxyCgroups(paths, starting, terminating []string) (waiting []string, gen uint64, _ error) {
	r.proxyMu.Lock()
	defer r.proxyMu.Unlock()
	r.proxyGen++
	gen = r.proxyGen
	var errs []error
	want := map[uint64]bool{}
	for i, p := range append(slices.Clone(paths), terminating...) {
		id, err := r.attachProxy(p)
		if err != nil {
			if errors.Is(err, errCgroupMissing) && (i >= len(paths) || slices.Contains(starting, p)) {
				if i < len(paths) {
					waiting = append(waiting, p)
				}
				continue
			}
			errs = append(errs, err)
			continue
		}
		want[id] = true
	}
	if len(errs) > 0 {
		// A wanted cgroup that failed to open may still hold its links.
		return nil, gen, errors.Join(errs...)
	}
	for id, links := range r.proxyLinks {
		if want[id] {
			continue
		}
		// A link whose pin cannot be removed stays listed, so the next refresh retries it.
		var left []link.Link
		for _, l := range links {
			if err := l.Unpin(); err != nil {
				errs = append(errs, err)
				left = append(left, l)
				continue
			}
			errs = append(errs, l.Close())
		}
		delete(r.proxyUnpinned, id)
		if len(left) == 0 {
			delete(r.proxyLinks, id)
		} else {
			r.proxyLinks[id] = left
		}
	}
	return waiting, gen, errors.Join(errs...)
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

// errCgroupMissing is openProxyCgroup's error for a cgroup that does not exist (not a failed attach or pin).
var errCgroupMissing = errors.New("no such cgroup")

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
	if errors.Is(err, unix.ENOENT) {
		return nil, 0, fmt.Errorf("httpgateway: open gateway pod cgroup %s: %w: %w", rel, errCgroupMissing, err)
	}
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
	if r.proxyLinks == nil {
		r.proxyLinks = map[uint64][]link.Link{}
	}
	if r.proxyUnpinned == nil {
		r.proxyUnpinned = map[uint64]map[string]link.Link{}
	}
	return r.attachSet(rel, linkSet{proxyPinPrefix, proxyAttachments, r.proxyLinks, r.proxyUnpinned})
}

// linkSet is a set of programs attached to cgroups, pinned as <prefix><cgroup id>_<program>.
type linkSet struct {
	prefix      string
	attachments []cgroupAttachment
	links       map[uint64][]link.Link
	unpinned    map[uint64]map[string]link.Link
}

// attachSet attaches every program of set to one cgroup unless already attached, and returns its id.
func (r *Redirect) attachSet(rel string, set linkSet) (uint64, error) {
	f, id, err := r.openProxyCgroup(rel)
	if err != nil {
		return 0, err
	}
	defer func() { _ = f.Close() }()
	if len(set.links[id]) == len(set.attachments) {
		// Attached; a pin that failed earlier is tried again, so the programs outlive the process.
		var errs []error
		for program, l := range set.unpinned[id] {
			if err := l.Pin(cgroupLinkPin(r.pinDir, set.prefix, id, program)); err != nil {
				errs = append(errs, fmt.Errorf("httpgateway: pin link of %s on %s: %w", program, rel, err))
				continue
			}
			delete(set.unpinned[id], program)
		}
		return id, errors.Join(errs...)
	}
	// A partial set from a failed attempt is replaced as a whole, the new set
	// attached before the old one goes, so the cgroup is never without it.
	var links []link.Link
	undo := func() {
		for _, l := range links {
			_ = l.Close()
		}
	}
	for _, a := range set.attachments {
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
	for _, l := range set.links[id] {
		_ = l.Unpin()
		_ = l.Close()
	}
	delete(set.links, id)
	delete(set.unpinned, id)
	var errs []error
	for i, a := range set.attachments {
		if err := links[i].Pin(cgroupLinkPin(r.pinDir, set.prefix, id, a.program)); err != nil {
			// Still attached through this process's handle; the next refresh pins it again.
			errs = append(errs, fmt.Errorf("httpgateway: pin link of %s on %s: %w", a.program, rel, err))
			if set.unpinned[id] == nil {
				set.unpinned[id] = map[string]link.Link{}
			}
			set.unpinned[id][a.program] = links[i]
		}
	}
	set.links[id] = links
	return id, errors.Join(errs...)
}

// ProxyStats are the gateway pod and connector programs' counters since the maps were created.
type ProxyStats struct {
	OrigDstAnswered, OrigDstRefused, ConnectRefused, GuardRefused, SockoptRefused uint64
}

// ProxyStats reads the counters.
func (r *Redirect) ProxyStats() (ProxyStats, error) {
	var out ProxyStats
	for i, f := range []*uint64{&out.OrigDstAnswered, &out.OrigDstRefused, &out.ConnectRefused, &out.GuardRefused, &out.SockoptRefused} {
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

// attachAppeared attaches the gateway pod programs to each path that exists now, and returns those paths. When gen
// is not the latest replacement it attaches nothing (a later refresh may have dropped a path, a pod that no longer
// matches the selector, and its programs must not come back) and returns only the paths that still have them all.
func (r *Redirect) attachAppeared(paths []string, gen uint64) ([]string, error) {
	r.proxyMu.Lock()
	defer r.proxyMu.Unlock()
	var out []string
	if gen != r.proxyGen {
		for _, p := range paths {
			f, id, err := r.openProxyCgroup(p)
			if err != nil {
				continue
			}
			_ = f.Close()
			if len(r.proxyLinks[id]) == len(proxyAttachments) {
				out = append(out, p)
			}
		}
		return out, nil
	}
	for _, p := range paths {
		if _, err := r.attachProxy(p); errors.Is(err, errCgroupMissing) {
			continue
		} else if err != nil {
			return nil, err
		}
		out = append(out, p)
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
	cgroups     []string
	pods        map[string]string
	terminating []string
	// waiting are the cgroups of starting gateway pods that did not exist yet: each probe limits one that appeared.
	waiting []string
	// gen is the replacement that found waiting.
	gen   uint64
	ready bool
	// connector are the connector cgroups that must stay guarded (nil: none wanted), past ConnectorGrace.
	connector []string
}

// refreshProxy writes the limit, then attaches it; an error from Proxy keeps everything as it is.
func (m *Manager) refreshProxy(ctx context.Context) error {
	state := &proxyState{}
	defer m.proxyState.Store(state)
	spec, err := m.opts.Proxy(ctx)
	if err != nil {
		return fmt.Errorf("httpgateway: gateway pods (their limit stays as it is): %w", err)
	}
	state.cgroups, state.pods, state.terminating = spec.Cgroups, spec.Pods, spec.Terminating
	if err := m.redirect.ReplaceProxyLimit(spec); err != nil {
		return err // a limit not fully written is not attached to new cgroups
	}
	waiting, gen, err := m.redirect.replaceProxyCgroups(spec.Cgroups, spec.Starting, spec.Terminating)
	if err != nil {
		return err
	}
	state.cgroups = slices.DeleteFunc(slices.Clone(spec.Cgroups), func(p string) bool { return slices.Contains(waiting, p) })
	state.waiting, state.gen = waiting, gen
	connErr := m.redirect.ReplaceConnectorCgroups(spec.Connector)
	if spec.ConnectorWanted {
		// Checked on every probe; within the grace a missing guard only fails netns connections closed.
		state.connector = append([]string{}, spec.Connector...)
		if connErr == nil && len(spec.Connector) == 0 {
			connErr = errors.New("httpgateway: the netns connector is not running")
		}
		if connErr != nil && !m.redirect.connectorInGrace() {
			return fmt.Errorf("httpgateway: the gateway counts as down: %w", connErr)
		}
	} else if connErr != nil {
		return connErr
	}
	if len(spec.NotReady) > 0 {
		return fmt.Errorf("httpgateway: the gateway counts as down: %s", strings.Join(spec.NotReady, "; "))
	}
	state.ready = true
	return connErr
}

// proxyReady reports whether the last refresh found every gateway pod limited,
// and the limit is still attached. It lists nothing: it runs on every probe.
// A starting pod's cgroup that the refresh did not find yet is limited here as
// soon as it appears, so a new gateway pod never counts the gateway as down.
func (m *Manager) proxyReady(context.Context) bool {
	state := m.proxyState.Load()
	return m.proxyAttached(state) &&
		(state.connector == nil || m.redirect.ConnectorAttached(state.connector) || m.redirect.connectorInGrace())
}

// proxyAttached reports whether state is a ready refresh whose gateway pods, and the starting ones whose cgroup
// appeared since (attached now), all have the limit.
func (m *Manager) proxyAttached(state *proxyState) bool {
	if state == nil || !state.ready || m.redirect.LimitFailed() {
		return false
	}
	appeared, err := m.redirect.attachAppeared(state.waiting, state.gen)
	if err != nil {
		return false
	}
	return m.redirect.ProxyAttached(append(slices.Clone(state.cgroups), appeared...))
}

// proxyLimitsPod is proxyReady for a gateway pod that must be among those the last refresh limited, by its UID; one
// that is not asks for a refresh.
func (m *Manager) proxyLimitsPod(_ context.Context, uid string) bool {
	// One snapshot for readiness and the standby: a refresh between two loads could mix them.
	state := m.proxyState.Load()
	if !m.proxyAttached(state) {
		return false
	}
	if path, ok := state.pods[uid]; uid == "" || !ok || !m.redirect.ProxyAttached([]string{path}) {
		m.kickForProxy()
		return false
	}
	return true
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
