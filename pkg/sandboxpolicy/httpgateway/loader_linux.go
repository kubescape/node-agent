// Copyright 2026 The Kubescape Authors
// SPDX-License-Identifier: Apache-2.0

package httpgateway

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"
)

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -go-package httpgateway -cc clang -cflags "-O2 -g -Wall -Werror" -target bpfel -no-global-types redirect bpf/redirect.bpf.c -- -I$BPF_ASM_INCLUDE
//go:generate clang -O2 -g -Wall -Werror -target bpfel -I$BPF_ASM_INCLUDE -c testdata/lsmprobe.bpf.c -o testdata/lsmprobe.bpfel.o

// Options configure the redirect.
type Options struct {
	// PinDir is the bpffs directory of the maps and links. It is created.
	PinDir string
	// CgroupRoot is the cgroup v2 mount.
	CgroupRoot string
	// AttachCgroup is the cgroup the programs attach to, relative to
	// CgroupRoot: the kubelet's pods cgroup ("": CgroupRoot itself).
	AttachCgroup string
	// Gateway is the IPv4 listener that connections are rewritten to. The
	// zero value redirects nothing.
	Gateway netip.AddrPort
	// Gateway6 is the IPv6 listener's address, on Gateway's port. The zero
	// value refuses real IPv6 so that clients fall back to IPv4.
	Gateway6 netip.Addr
	// DrainPort is a second listener port on Gateway's address whose accepted connections still get their original
	// destination: the gateway pod the redirect moved away from, while it drains (0: none).
	DrainPort uint16
	// HealthPort is the health port of Gateway's gateway pod, kept in cfg for node-agent alone: a run with the handoff
	// off reads it to probe the pod an earlier run redirected to (0: none).
	HealthPort uint16
	// ProcessorGID may search PinDir and read the ProcessorMaps pins (0: root only).
	ProcessorGID int
	// OnPinDropped is told the name of each pinned map Load replaced by an empty one because its definition changed
	// (nil: not told).
	OnPinDropped func(name string)
}

// staleMaps are pins an earlier version left that nothing reads any more.
var staleMaps = []string{"ai_dsts", "exempt"}

// carriedMaps keep their entries when their definition changes: an empty bindings map would let every bound pod go
// direct until the first reconcile.
var carriedMaps = []string{MapBindings}

// carriedTmp are the pins replacePin renames from; a crash can leave one.
var carriedTmp = []string{MapBindings + "_new"}

// redirectSpec is the object Load loads; tests swap it for an earlier version's.
var redirectSpec = loadRedirect

// openPinnedMap opens a pin for carryOver; tests make it fail.
var openPinnedMap = ebpf.LoadPinnedMap

// attachments are the programs and where they attach, in attach order.
var attachments = []struct {
	program string
	attach  ebpf.AttachType
}{
	{"gw_sockops", ebpf.AttachCGroupSockOps},
	{"gw_connect4", ebpf.AttachCGroupInet4Connect},
	{"gw_connect6", ebpf.AttachCGroupInet6Connect},
	{"gw_sendmsg4", ebpf.AttachCGroupUDP4Sendmsg},
	{"gw_sendmsg6", ebpf.AttachCGroupUDP6Sendmsg},
}

// Redirect is the loaded redirect: its maps and its links at the cgroup root.
type Redirect struct {
	coll  *ebpf.Collection
	links []link.Link
	// proxyLinks are the links on the gateway pod cgroups, by cgroup id, and
	// proxyUnpinned those whose pin failed, by program, under proxyMu.
	proxyMu       sync.Mutex
	proxyLinks    map[uint64][]link.Link
	proxyUnpinned map[uint64]map[string]link.Link
	// connectorLinks and connectorUnpinned are the same for the netns connector's guard.
	connectorLinks    map[uint64][]link.Link
	connectorUnpinned map[uint64]map[string]link.Link
	// connectorGuardedAt is when the connector was last seen guarded (CLOCK_MONOTONIC ns, 0: never),
	// also by an earlier process (the pinned mark); connectorSeenPinned: the mark is current.
	connectorGuardedAt  atomic.Int64
	connectorSeenPinned atomic.Bool
	pinDir, cgroupRoot  string
	// limitFailed: the last ReplaceProxyLimit did not write everything.
	limitFailed atomic.Bool
	// cfgMu orders the read-modify-writes of cfg.
	cfgMu sync.Mutex
	// Adopted reports whether Load found the links of an earlier process and
	// kept them attached.
	Adopted bool
}

func linkPin(dir, program string) string { return filepath.Join(dir, "link_"+program) }

// Load loads the programs, creates or reopens the pinned maps, and attaches the
// programs at AttachCgroup. Maps and links are pinned under PinDir, so they
// outlive the process: Close leaves the redirect running, and the next Load
// reopens the same maps and swaps its own programs into the links that are
// already attached, without a moment in which nothing is attached. A pinned
// map whose definition changed is replaced by an empty one, except the
// carriedMaps, whose entries are copied over before any link changes: if
// that fails, Load fails and the old programs and map stay. A pinned link on
// another cgroup (the cgroup root, before the attach moved) is replaced by one
// at AttachCgroup, attached before the old one is detached. The lease in cfg
// is kept as pinned (fresh when there is none), so the gate sees a lapse that
// happened while no process ran.
func Load(opts Options) (*Redirect, error) {
	if opts.PinDir == "" || opts.CgroupRoot == "" {
		return nil, errors.New("httpgateway: PinDir and CgroupRoot are required")
	}
	if err := checkGateway(opts.Gateway, opts.Gateway6); err != nil {
		return nil, err
	}
	target, err := resolveUnder(opts.CgroupRoot, opts.AttachCgroup)
	if err != nil {
		return nil, err
	}
	var st unix.Stat_t
	if err := unix.Stat(target, &st); err != nil {
		return nil, fmt.Errorf("httpgateway: attach cgroup %s: %w", target, err)
	}
	if err := os.MkdirAll(opts.PinDir, 0o700); err != nil {
		return nil, fmt.Errorf("httpgateway: pin directory: %w", err)
	}
	spec, err := redirectSpec()
	if err != nil {
		return nil, fmt.Errorf("httpgateway: load spec: %w", err)
	}
	for _, m := range spec.Maps {
		m.Pinning = ebpf.PinByName
	}
	carried, err := carryOver(opts.PinDir, spec)
	if err != nil {
		return nil, err
	}
	defer func() {
		for _, m := range carried {
			_ = m.Close()
		}
	}()
	lease, err := pinnedLease(opts.PinDir)
	if err != nil {
		return nil, err
	}
	if err := dropIncompatiblePins(opts.PinDir, spec, opts.OnPinDropped); err != nil {
		return nil, err
	}
	coll, err := ebpf.NewCollectionWithOptions(spec, ebpf.CollectionOptions{Maps: ebpf.MapOptions{PinPath: opts.PinDir}, MapReplacements: carried})
	if err != nil {
		return nil, fmt.Errorf("httpgateway: load collection: %w", err)
	}
	r := &Redirect{coll: coll, proxyLinks: map[uint64][]link.Link{}, pinDir: opts.PinDir, cgroupRoot: opts.CgroupRoot}
	// The grace ends when it would have ended had this process not restarted.
	r.connectorGuardedAt.Store(readConnectorSeen(opts.PinDir))
	for name := range carried {
		if err := replacePin(opts.PinDir, name, coll.Maps[name]); err != nil {
			r.Close()
			return nil, err
		}
	}
	// Pins are created 0600, so this runs after every load.
	if err := grantProcessor(opts.PinDir, opts.ProcessorGID); err != nil {
		r.Close()
		return nil, err
	}
	// Not ready until this process has written the limit once: a pinned map may hold a partial write.
	r.limitFailed.Store(true)
	if err := r.writeConfig(opts.Gateway, opts.Gateway6, &cfgPorts{drain: opts.DrainPort, health: opts.HealthPort}, &lease); err != nil {
		r.Close()
		return nil, err
	}
	for _, a := range attachments {
		prog := coll.Programs[a.program]
		if prog == nil {
			r.Close()
			return nil, fmt.Errorf("httpgateway: program %s is missing from the object", a.program)
		}
		l, adopted, err := attachOne(opts.PinDir, target, st.Ino, a.program, a.attach, prog)
		if err != nil {
			r.Close()
			return nil, err
		}
		r.Adopted = r.Adopted || adopted
		r.links = append(r.links, l)
	}
	if err := r.adoptProxyLinks(); err != nil {
		r.Close()
		return nil, fmt.Errorf("httpgateway: adopt gateway pod links: %w", err)
	}
	if err := r.adoptConnectorLinks(); err != nil {
		r.Close()
		return nil, fmt.Errorf("httpgateway: adopt connector guard links: %w", err)
	}
	return r, nil
}

// Close releases the process's handles. The pinned maps and links stay, so the
// redirect keeps running.
func (r *Redirect) Close() {
	for _, l := range r.links {
		l.Close()
	}
	r.links = nil
	r.proxyMu.Lock()
	for _, set := range []map[uint64][]link.Link{r.proxyLinks, r.connectorLinks} {
		for _, links := range set {
			for _, l := range links {
				_ = l.Close()
			}
		}
	}
	r.proxyLinks, r.proxyUnpinned, r.connectorLinks, r.connectorUnpinned = nil, nil, nil, nil
	r.proxyMu.Unlock()
	if r.coll != nil {
		r.coll.Close()
		r.coll = nil
	}
}

// Remove detaches the redirect and removes every pin under dir. A directory
// that does not exist is not an error. The netns connector's guard links of a
// cgroup the kernel has not released stay pinned, with connector_cgroups: a
// socket the connector handed out may still live, and needs its guard.
func Remove(dir string) error {
	var errs []error
	for _, a := range attachments {
		pin := linkPin(dir, a.program)
		l, err := link.LoadPinnedLink(pin, nil)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			// Not a link this kernel can open: removing the pin still
			// drops the reference that keeps it attached.
			errs = append(errs, os.Remove(pin))
			continue
		}
		errs = append(errs, l.Unpin())
		l.Close()
	}
	entries, err := os.ReadDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return errors.Join(errs...)
	}
	if err != nil {
		return errors.Join(append(errs, err)...)
	}
	live := map[string]bool{}
	for _, e := range entries {
		if _, _, ok := parseCgroupLinkPin(e.Name(), connectorPinPrefix); ok && liveConnectorPin(filepath.Join(dir, e.Name())) {
			live[e.Name()] = true
		}
	}
	kept := len(live) > 0
	for _, e := range entries {
		if live[e.Name()] || kept && e.Name() == MapConnectorCgroups {
			continue
		}
		errs = append(errs, os.Remove(filepath.Join(dir, e.Name())))
	}
	if !kept {
		errs = append(errs, os.Remove(dir))
	}
	return errors.Join(errs...)
}

// liveConnectorPin reports whether a connector guard link pin may still guard a socket: its cgroup is
// not released, or the link cannot be read (kept, to be safe).
func liveConnectorPin(pin string) bool {
	l, err := link.LoadPinnedLink(pin, nil)
	if err != nil {
		return true
	}
	defer func() { _ = l.Close() }()
	return !cgroupsReleased([]link.Link{l})
}

// attachOne returns the program's link at the target cgroup (inode ino). A
// pinned link there gets the new program; a pinned link elsewhere is replaced.
func attachOne(pinDir, target string, ino uint64, program string, attach ebpf.AttachType, prog *ebpf.Program) (link.Link, bool, error) {
	pin := linkPin(pinDir, program)
	old, err := link.LoadPinnedLink(pin, nil)
	switch {
	case err == nil:
		if linkCgroup(old) == 0 || linkCgroup(old) == ino {
			if err := old.Update(prog); err != nil {
				_ = old.Close()
				return nil, false, fmt.Errorf("httpgateway: replace program of %s: %w", program, err)
			}
			return old, true, nil
		}
	case errors.Is(err, fs.ErrNotExist):
		old = nil
	default:
		return nil, false, fmt.Errorf("httpgateway: open pinned link of %s: %w", program, err)
	}
	l, err := link.AttachCgroup(link.CgroupOptions{Path: target, Attach: attach, Program: prog})
	if err != nil {
		if old != nil {
			_ = old.Close()
		}
		return nil, false, fmt.Errorf("httpgateway: attach %s: %w", program, err)
	}
	if old != nil {
		// The new link runs first; the old one goes only once it does.
		if err := old.Unpin(); err != nil {
			_ = old.Close()
			_ = l.Close()
			return nil, false, fmt.Errorf("httpgateway: unpin the old link of %s: %w", program, err)
		}
		_ = old.Close()
	}
	if err := l.Pin(pin); err != nil {
		_ = l.Close()
		return nil, false, fmt.Errorf("httpgateway: pin link of %s: %w", program, err)
	}
	return l, old != nil, nil
}

// linkCgroup returns the cgroup id a cgroup link is attached to (0: unknown).
func linkCgroup(l link.Link) uint64 {
	info, err := l.Info()
	if err != nil {
		return 0
	}
	if cg := info.Cgroup(); cg != nil {
		return cg.CgroupId
	}
	return 0
}

// resolveUnder joins rel below root and refuses a path that leaves it.
func resolveUnder(root, rel string) (string, error) {
	if slices.Contains(strings.Split(rel, "/"), "..") {
		return "", fmt.Errorf("httpgateway: attach cgroup %q leaves the cgroup root", rel)
	}
	return filepath.Join(root, rel), nil
}

// dropIncompatiblePins removes pinned maps whose definition the object
// changed, except the carriedMaps, and pins nothing reads any more. Programs
// still attached keep their own reference until their links get the new
// programs. dropped (nil: none) is told each incompatible map removed.
func dropIncompatiblePins(dir string, spec *ebpf.CollectionSpec, dropped func(name string)) error {
	var errs []error
	for name, ms := range spec.Maps {
		if slices.Contains(carriedMaps, name) {
			continue // carryOver replaces it, or the load fails on it
		}
		path := filepath.Join(dir, name)
		m, err := ebpf.LoadPinnedMap(path, nil)
		if err != nil {
			continue // absent, or not a map this process can open: the load reports it
		}
		if ms.Compatible(m) != nil {
			if err := os.Remove(path); err != nil {
				errs = append(errs, fmt.Errorf("httpgateway: remove the old %s map: %w", name, err))
			} else if dropped != nil {
				dropped(name)
			}
		}
		_ = m.Close()
	}
	for _, name := range append(slices.Clone(staleMaps), carriedTmp...) {
		if err := os.Remove(filepath.Join(dir, name)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			errs = append(errs, fmt.Errorf("httpgateway: remove the old %s map: %w", name, err))
		}
	}
	return errors.Join(errs...)
}

// carryOver returns, for each carried map whose pinned definition changed, a new unpinned map holding the old
// one's entries. Nothing pinned or attached changes, so on an error the old map stays in use.
func carryOver(dir string, spec *ebpf.CollectionSpec) (map[string]*ebpf.Map, error) {
	out := map[string]*ebpf.Map{}
	for _, name := range carriedMaps {
		ms := spec.Maps[name]
		old, err := openPinnedMap(filepath.Join(dir, name), nil)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			for _, c := range out {
				_ = c.Close()
			}
			return nil, fmt.Errorf("httpgateway: open the pinned %s map, the old one stays in use: %w", name, err)
		}
		if ms.Compatible(old) == nil {
			_ = old.Close()
			continue
		}
		m, err := copyMap(old, ms)
		_ = old.Close()
		if err != nil {
			for _, c := range out {
				_ = c.Close()
			}
			return nil, fmt.Errorf("httpgateway: carry the %s map over, the old one stays in use: %w", name, err)
		}
		out[name] = m
	}
	return out, nil
}

// copyMap creates an unpinned map from ms, copies old's entries into it, and checks every one against old.
func copyMap(old *ebpf.Map, ms *ebpf.MapSpec) (*ebpf.Map, error) {
	if old.Type() != ms.Type || old.KeySize() != ms.KeySize || old.ValueSize() != ms.ValueSize {
		return nil, fmt.Errorf("layout changed from %s %d/%d to %s %d/%d", old.Type(), old.KeySize(), old.ValueSize(), ms.Type, ms.KeySize, ms.ValueSize)
	}
	spec := ms.Copy()
	spec.Pinning = ebpf.PinNone
	m, err := ebpf.NewMap(spec)
	if err != nil {
		return nil, err
	}
	key, value, got := make([]byte, ms.KeySize), make([]byte, ms.ValueSize), make([]byte, ms.ValueSize)
	it := old.Iterate()
	for it.Next(key, value) {
		if err := m.Put(key, value); err != nil {
			_ = m.Close()
			return nil, fmt.Errorf("copy an entry: %w", err)
		}
	}
	if err := it.Err(); err != nil {
		_ = m.Close()
		return nil, err
	}
	if err := verifyCopy(old, m, key, value, got); err != nil {
		_ = m.Close()
		return nil, err
	}
	return m, nil
}

// verifyCopy checks that every entry of old has the same value in m, and that m holds no other.
func verifyCopy(old, m *ebpf.Map, key, value, got []byte) error {
	n := 0
	it := old.Iterate()
	for it.Next(key, value) {
		if err := m.Lookup(key, got); err != nil || !bytes.Equal(got, value) {
			return fmt.Errorf("entry %x not copied: %v", key, err)
		}
		n++
	}
	if err := it.Err(); err != nil {
		return err
	}
	copied := 0
	for it = m.Iterate(); it.Next(key, value); {
		copied++
	}
	if err := it.Err(); err != nil {
		return err
	}
	if copied != n {
		return fmt.Errorf("%d entries copied, the old map holds %d", copied, n)
	}
	return nil
}

// replacePin pins m at dir/name in one rename, so the path never lacks a map.
func replacePin(dir, name string, m *ebpf.Map) error {
	path := filepath.Join(dir, name)
	tmp := path + "_new" // bpffs refuses a dot in a name
	if err := m.Pin(tmp); err != nil {
		return fmt.Errorf("httpgateway: pin the new %s map: %w", name, err)
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("httpgateway: replace the %s pin: %w", name, err)
	}
	return nil
}

// checkGateway refuses a gateway the programs cannot rewrite to. The zero values are valid.
func checkGateway(gw netip.AddrPort, gw6 netip.Addr) error {
	if gw.IsValid() && !gw.Addr().Unmap().Is4() {
		return fmt.Errorf("httpgateway: gateway address %s is not IPv4", gw.Addr())
	}
	if gw6.IsValid() && (!gw6.Is6() || gw6.Is4In6() || gw6.IsUnspecified()) {
		return fmt.Errorf("httpgateway: gateway address %s is not IPv6", gw6)
	}
	if gw6.IsValid() && !gw.IsValid() {
		return errors.New("httpgateway: an IPv6 gateway needs the IPv4 one")
	}
	return nil
}

// SetGateway sets the listeners connections are rewritten to. The zero gw
// stops the rewrite for every binding; the zero gw6 refuses real IPv6. The lease is kept.
func (r *Redirect) SetGateway(gw netip.AddrPort, gw6 netip.Addr) error {
	if err := checkGateway(gw, gw6); err != nil {
		return err
	}
	return r.writeConfig(gw, gw6, nil, nil)
}

// SetGatewayDraining is SetGateway that also names drain, the listener port the redirect leaves: the connections
// it accepted still get their original destination while that gateway pod drains (0: none). health is gw's pod's
// health port.
func (r *Redirect) SetGatewayDraining(gw netip.AddrPort, gw6 netip.Addr, health, drain uint16) error {
	if err := checkGateway(gw, gw6); err != nil {
		return err
	}
	return r.writeConfig(gw, gw6, &cfgPorts{drain: drain, health: health}, nil)
}

// cfgPorts are the ports of cfg besides the gateway's: the draining listener and, for node-agent, the health port.
type cfgPorts struct {
	drain, health uint16
}

// leaseState is the lease part of cfg: its end, and whether a lapse still waits for its recovery.
type leaseState struct {
	until   uint64
	pending bool
}

func decodeLease(value []byte) leaseState {
	return leaseState{until: binary.NativeEndian.Uint64(value[leaseOffset:]), pending: binary.NativeEndian.Uint32(value[pendingOffset:]) != 0}
}

func encodeLease(value []byte, st leaseState) {
	binary.NativeEndian.PutUint64(value[leaseOffset:], st.until)
	var pending uint32
	if st.pending {
		pending = 1
	}
	binary.NativeEndian.PutUint32(value[pendingOffset:], pending)
}

// writeConfig writes cfg with st and ports, or with the lease state and ports it holds when they are nil.
func (r *Redirect) writeConfig(gw netip.AddrPort, gw6 netip.Addr, ports *cfgPorts, st *leaseState) error {
	r.cfgMu.Lock()
	defer r.cfgMu.Unlock()
	var value [configSize]byte
	if st == nil || ports == nil {
		if err := r.coll.Maps["cfg"].Lookup(uint32(0), &value); err != nil {
			return fmt.Errorf("httpgateway: read the lease: %w", err)
		}
		if st == nil {
			held := decodeLease(value[:])
			st = &held
		}
		if ports == nil {
			ports = &cfgPorts{drain: binary.BigEndian.Uint16(value[drainOffset:]), health: binary.BigEndian.Uint16(value[healthOffset:])}
		}
		value = [configSize]byte{}
	}
	if gw.IsValid() {
		a := gw.Addr().Unmap().As4()
		copy(value[0:4], a[:])
		binary.BigEndian.PutUint16(value[4:], gw.Port())
		binary.BigEndian.PutUint16(value[drainOffset:], ports.drain)
		binary.BigEndian.PutUint16(value[healthOffset:], ports.health)
		if gw6.IsValid() {
			a6 := gw6.As16()
			copy(value[8:24], a6[:])
		}
	}
	encodeLease(value[:], *st)
	if err := r.coll.Maps["cfg"].Put(uint32(0), value); err != nil {
		return fmt.Errorf("httpgateway: set gateway: %w", err)
	}
	return nil
}

// configSize is the cfg value: gateway_ip4, gateway_port, drain_port, gateway_ip6, lease_until, recovery_pending, pad.
// node-agent alone keeps the gateway pod's health port in the pad (no program reads it).
const (
	configSize    = 40
	drainOffset   = 6
	healthOffset  = 36
	leaseOffset   = 24
	pendingOffset = 32
)

// LeaseLifetime is how long allow bindings keep redirecting after node-agent last renewed its lease.
// Long enough that a CPU-starved node-agent does not flap.
const LeaseLifetime = 30 * time.Second

// monoNow reads CLOCK_MONOTONIC, the clock of bpf_ktime_get_ns.
func monoNow() (uint64, error) {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts); err != nil {
		return 0, fmt.Errorf("httpgateway: read the monotonic clock: %w", err)
	}
	return uint64(ts.Nano()), nil
}

// PinnedGatewayPort returns the redirect listener port an earlier run left in the pinned cfg (0: none).
func PinnedGatewayPort(dir string) (uint16, error) {
	p, _, _, err := PinnedGatewayPorts(dir)
	return p, err
}

// PinnedGatewayPorts returns the listener port, its pod's health port and the draining listener an earlier run left
// in the pinned cfg (0: none; the health port is 0 from a run that did not keep it).
func PinnedGatewayPorts(dir string) (listener, health, drain uint16, err error) {
	m, err := ebpf.LoadPinnedMap(filepath.Join(dir, "cfg"), nil)
	if errors.Is(err, fs.ErrNotExist) {
		return 0, 0, 0, nil
	}
	if err != nil {
		return 0, 0, 0, fmt.Errorf("httpgateway: open the pinned cfg map: %w", err)
	}
	defer func() { _ = m.Close() }()
	if m.Type() != ebpf.Array || m.KeySize() != 4 || m.ValueSize() < 6 {
		return 0, 0, 0, nil
	}
	value := make([]byte, m.ValueSize())
	if err := m.Lookup(uint32(0), value); err != nil {
		return 0, 0, 0, fmt.Errorf("httpgateway: read the pinned cfg: %w", err)
	}
	if len(value) >= healthOffset+2 {
		health = binary.BigEndian.Uint16(value[healthOffset:])
	}
	if len(value) >= drainOffset+2 {
		drain = binary.BigEndian.Uint16(value[drainOffset:])
	}
	return binary.BigEndian.Uint16(value[4:6]), health, drain, nil
}

// pinnedLease returns the lease state Load starts with: the pinned cfg's, also from an older layout that has it.
// With no pin, or a layout before the lease (whose gate never failed open for a missing node-agent), it is fresh.
func pinnedLease(dir string) (leaseState, error) {
	fresh := func() (leaseState, error) {
		now, err := monoNow()
		return leaseState{until: now + uint64(LeaseLifetime)}, err
	}
	m, err := ebpf.LoadPinnedMap(filepath.Join(dir, "cfg"), nil)
	if errors.Is(err, fs.ErrNotExist) {
		return fresh()
	}
	if err != nil {
		return leaseState{}, fmt.Errorf("httpgateway: open the pinned cfg map: %w", err)
	}
	defer func() { _ = m.Close() }()
	if m.Type() != ebpf.Array || m.KeySize() != 4 || m.ValueSize() < leaseOffset+8 {
		return fresh()
	}
	value := make([]byte, max(m.ValueSize(), configSize))
	if err := m.Lookup(uint32(0), value[:m.ValueSize()]); err != nil {
		return leaseState{}, fmt.Errorf("httpgateway: read the pinned lease: %w", err)
	}
	// A layout with the lease and without the flag reads it as 0 (the bytes past its value).
	return decodeLease(value), nil
}

// RenewLease moves the lease to LeaseLifetime from now. lapsed reports that the old one had run out by
// then: allow bindings went direct meanwhile. A lapse sets the recovery flag in the same write, so a
// process that stops before the recovery leaves it to the next one; pending reports the flag.
func (r *Redirect) RenewLease() (lapsed, pending bool, err error) {
	r.cfgMu.Lock()
	defer r.cfgMu.Unlock()
	var value [configSize]byte
	m := r.coll.Maps["cfg"]
	if err := m.Lookup(uint32(0), &value); err != nil {
		return false, false, fmt.Errorf("httpgateway: read the lease: %w", err)
	}
	st := decodeLease(value[:])
	now, err := monoNow()
	if err != nil {
		return false, false, err
	}
	old, wasPending := st.until, st.pending
	lapsed = now >= old
	// The flag is set provisionally: the old lease may run out before this write lands.
	st.until, st.pending = now+uint64(LeaseLifetime), true
	encodeLease(value[:], st)
	if err := m.Put(uint32(0), value); err != nil {
		return false, false, fmt.Errorf("httpgateway: renew the lease: %w", err)
	}
	betweenLeaseWrites()
	// Measured after the write: a connect up to it saw the old lease.
	after, err := monoNow()
	if lapsed || err != nil || after >= old {
		return true, true, nil
	}
	if wasPending {
		return false, true, nil
	}
	st.pending = false
	encodeLease(value[:], st)
	if err := m.Put(uint32(0), value); err != nil {
		// The flag stays set: at worst one needless recovery.
		return false, true, fmt.Errorf("httpgateway: clear the provisional recovery flag: %w", err)
	}
	return false, false, nil
}

// betweenLeaseWrites runs after RenewLease's first write (tests).
var betweenLeaseWrites = func() {}

// ClearRecoveryPending clears the recovery flag once a window's direct connections are closed.
func (r *Redirect) ClearRecoveryPending() error {
	r.cfgMu.Lock()
	defer r.cfgMu.Unlock()
	var value [configSize]byte
	m := r.coll.Maps["cfg"]
	if err := m.Lookup(uint32(0), &value); err != nil {
		return fmt.Errorf("httpgateway: read the lease: %w", err)
	}
	st := decodeLease(value[:])
	if !st.pending {
		return nil
	}
	st.pending = false
	encodeLease(value[:], st)
	if err := m.Put(uint32(0), value); err != nil {
		return fmt.Errorf("httpgateway: clear the recovery flag: %w", err)
	}
	return nil
}

// leaseNow returns the lease state.
func (r *Redirect) leaseNow() (leaseState, error) {
	var value [configSize]byte
	if err := r.coll.Maps["cfg"].Lookup(uint32(0), &value); err != nil {
		return leaseState{}, err
	}
	return decodeLease(value[:]), nil
}

// SetBinding binds a cgroup, or changes its binding.
func (r *Redirect) SetBinding(cgroup uint64, b Binding) error {
	return r.coll.Maps[MapBindings].Put(cgroup, encodeBinding(b))
}

// Binding returns the entry of a cgroup.
func (r *Redirect) Binding(cgroup uint64) (Binding, bool, error) {
	var value [BindingValueSize]byte
	if err := r.coll.Maps[MapBindings].Lookup(cgroup, &value); err != nil {
		if errors.Is(err, ebpf.ErrKeyNotExist) {
			return Binding{}, false, nil
		}
		return Binding{}, false, err
	}
	b, err := DecodeBinding(value[:])
	return b, err == nil, err
}

// DeleteBinding unbinds a cgroup. An unbound cgroup is not an error.
func (r *Redirect) DeleteBinding(cgroup uint64) error {
	err := r.coll.Maps[MapBindings].Delete(cgroup)
	if errors.Is(err, ebpf.ErrKeyNotExist) {
		return nil
	}
	return err
}

// SetSkip marks a container cgroup whose own connections are never touched.
func (r *Redirect) SetSkip(cgroup uint64) error {
	return r.coll.Maps[MapSkip].Put(cgroup, uint8(1))
}

// DeleteSkip removes a skip entry; a missing one is not an error.
func (r *Redirect) DeleteSkip(cgroup uint64) error {
	err := r.coll.Maps[MapSkip].Delete(cgroup)
	if errors.Is(err, ebpf.ErrKeyNotExist) {
		return nil
	}
	return err
}

// Skips returns the skipped cgroups.
func (r *Redirect) Skips() (map[uint64]bool, error) {
	out := map[uint64]bool{}
	var cgroup uint64
	var value uint8
	it := r.coll.Maps[MapSkip].Iterate()
	for it.Next(&cgroup, &value) {
		out[cgroup] = true
	}
	return out, it.Err()
}

// Bindings returns every bound cgroup.
func (r *Redirect) Bindings() (map[uint64]Binding, error) {
	out := map[uint64]Binding{}
	var cgroup uint64
	var value [BindingValueSize]byte
	it := r.coll.Maps[MapBindings].Iterate()
	for it.Next(&cgroup, &value) {
		b, err := DecodeBinding(value[:])
		if err != nil {
			return nil, err
		}
		out[cgroup] = b
	}
	return out, it.Err()
}

// Conns returns the live connections.
func (r *Redirect) Conns() (map[ConnKey]Conn, error) {
	out := map[ConnKey]Conn{}
	var key [ConnKeySize]byte
	var value [ConnValueSize]byte
	it := r.coll.Maps[MapConns].Iterate()
	for it.Next(&key, &value) {
		k, err := decodeConnKey(key[:])
		if err != nil {
			return nil, err
		}
		c, err := DecodeConn(value[:])
		if err != nil {
			return nil, err
		}
		out[k] = c
	}
	return out, it.Err()
}

// Stats are the programs' counters since the maps were created.
type Stats struct {
	Redirected, RecordedDirect, Established, Closed uint64
	// QUICRefused counts sendmsg refusals; UDPConnectRefused connect ones,
	// which getaddrinfo also makes to sort addresses.
	QUICRefused, IPv6Refused, GateOpen   uint64
	Bypassed, Skipped, UDPConnectRefused uint64
	Redirected6                          uint64
	// LeaseOpen counts allow connections left alone because node-agent's lease ran out.
	LeaseOpen uint64
}

// Stats reads the counters.
func (r *Redirect) Stats() (Stats, error) {
	var out Stats
	fields := []*uint64{&out.Redirected, &out.RecordedDirect, &out.Established, &out.Closed, &out.QUICRefused, &out.IPv6Refused, &out.GateOpen,
		&out.Bypassed, &out.Skipped, &out.UDPConnectRefused, &out.Redirected6, &out.LeaseOpen}
	for i, f := range fields {
		var perCPU []uint64
		if err := r.coll.Maps["stats"].Lookup(uint32(i), &perCPU); err != nil {
			return Stats{}, fmt.Errorf("httpgateway: read counter %d: %w", i, err)
		}
		for _, v := range perCPU {
			*f += v
		}
	}
	return out, nil
}
