// Copyright 2026 The Kubescape Authors
// SPDX-License-Identifier: Apache-2.0

package httpgateway

import (
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
)

// NetNSOps is what NetNSLinks needs from the system; SystemNetNS is the Linux one.
type NetNSOps interface {
	// Inode stats path, following links: the inode, and whether it is a network namespace (nsfs).
	Inode(path string) (ino uint64, isNetNS bool, err error)
	// Addrs returns the addresses configured in the network namespace opened from path, which must be ino.
	Addrs(path string, ino uint64) ([]netip.Addr, error)
	// Mount bind-mounts the network namespace opened from src, which must be ino, onto the file dst and checks dst is ino.
	Mount(src string, ino uint64, dst string) error
	// Unmount detaches the mount on path.
	Unmount(path string) error
}

// NetNSLinks keeps one entry per pod IP of the bound pods in Dir, naming the pod's network
// namespace: the gateway opens each upstream connection inside the namespace named by the
// downstream address. An entry is a symlink to the pod's named namespace in TargetDir, or a
// bind mount of the namespace when it has no name. A wrong entry gives one pod another's
// identity, so an entry is written only after the IP is seen configured inside that namespace.
type NetNSLinks struct {
	// Dir is the link directory; only node-agent writes it.
	Dir string
	// NamedDir is the named network namespaces as node-agent reads them, TargetDir the same
	// directory as the gateway reads it (the symlink targets), for example /var/run/netns.
	NamedDir, TargetDir string
	// HostNetNS is the node's own network namespace inode (0: not known); never linked.
	HostNetNS uint64
	Ops       NetNSOps

	mu sync.Mutex
}

// netnsSource is where a pod's network namespace is found.
type netnsSource struct {
	pod Pod
	// target is the symlink target ("": a bind mount of open).
	target string
	// open is the local path the namespace is opened from.
	open string
}

// Add writes the entries the pods need before they are bound. Entries already right are kept
// without a check of the namespace's addresses; nothing is removed but entries it replaces or
// cannot vouch for. The IPs of departing pods, still bound, get no entry.
func (l *NetNSLinks) Add(pods, departing []Pod) error {
	return l.apply(pods, departing, false)
}

// Sync makes the directory hold exactly the entries the bound pods need, checking every one.
// It runs after the bindings are written, so an entry is removed only once its pod is unbound.
// lingering are pods whose unbind failed: their IPs get no entry.
func (l *NetNSLinks) Sync(pods, lingering []Pod) error {
	return l.apply(pods, lingering, true)
}

// netnsClaim is a pod claiming an IP; ok is false when its namespace cannot be found, or when the pod
// is still bound but leaving (blocks): no other pod gets the IP, and its own entry is left as it is.
type netnsClaim struct {
	src    netnsSource
	ok     bool
	blocks bool
}

func (l *NetNSLinks) apply(pods, blockers []Pod, full bool) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if err := ensureLinkDir(l.Dir); err != nil {
		return err
	}
	// Every IP a pod claims is recorded, even when its namespace cannot be found, so a stale entry is removed.
	byIP := map[string][]netnsClaim{}
	claim := func(pod Pod, blocks bool) {
		for _, ip := range pod.IPs {
			if name := netnsLinkName(ip); name != "" && !slices.ContainsFunc(byIP[name], func(c netnsClaim) bool { return c.src.pod.UID == pod.UID }) {
				byIP[name] = append(byIP[name], netnsClaim{src: netnsSource{pod: pod}, blocks: blocks})
			}
		}
	}
	for _, pod := range blockers {
		claim(pod, true)
	}
	for _, pod := range pods {
		claim(pod, false)
	}
	named, err := l.named()
	if err != nil {
		// Nothing can be checked: the claimed entries, or every entry on a full pass, go.
		return errors.Join(append([]error{err}, l.invalidate(byIP, full)...)...)
	}
	for name, claims := range byIP {
		for i := range claims {
			if !claims[i].blocks {
				claims[i].src, claims[i].ok = l.source(claims[i].src.pod, named)
			}
		}
		byIP[name] = claims
	}
	var errs []error
	type nsKey struct {
		open string
		ino  uint64
	}
	type nsAddrs struct {
		set map[netip.Addr]bool
		ok  bool
	}
	addrs := map[nsKey]nsAddrs{}
	// holds reports whether src's namespace holds the IP, and whether that could be checked at all.
	holds := func(src netnsSource, name string) (held, checked bool) {
		key := nsKey{src.open, src.pod.NetNSID}
		got, ok := addrs[key]
		if !ok {
			list, err := l.Ops.Addrs(src.open, src.pod.NetNSID)
			got = nsAddrs{set: map[netip.Addr]bool{}, ok: err == nil}
			if err != nil {
				errs = append(errs, fmt.Errorf("httpgateway: addresses of pod %s/%s's network namespace: %w", src.pod.Namespace, src.pod.Name, err))
			}
			for _, a := range list {
				got.set[a.Unmap().WithZone("")] = true
			}
			addrs[key] = got
		}
		return got.set[netip.MustParseAddr(name)], got.ok
	}
	keep := map[string]bool{}
	for name, claims := range byIP {
		path := filepath.Join(l.Dir, name)
		if !slices.ContainsFunc(claims, func(c netnsClaim) bool { return !c.blocks }) {
			// Only pods still bound but leaving claim it: their entry stays until they are unbound.
			keep[name] = true
			continue
		}
		if !full && len(claims) == 1 && claims[0].ok && l.entryIs(path, claims[0].src) {
			keep[name] = true
			continue
		}
		var owners []netnsSource
		unknown := false
		for _, c := range claims {
			if !c.ok {
				unknown = true
				continue
			}
			held, checked := holds(c.src, name)
			unknown = unknown || !checked
			if held {
				owners = append(owners, c.src)
			}
		}
		if unknown || len(owners) != 1 {
			// A claimant that cannot be checked, nobody, or more than one namespace: no entry, so the gateway fails closed.
			if !unknown && len(owners) > 1 {
				errs = append(errs, fmt.Errorf("httpgateway: %s is configured in more than one bound pod's network namespace; no netns link", name))
			}
			errs = append(errs, l.remove(path))
			continue
		}
		if !l.entryIs(path, owners[0]) {
			if err := l.write(name, owners[0]); err != nil {
				errs = append(errs, err)
				continue
			}
		}
		keep[name] = true
	}
	if full {
		errs = append(errs, l.prune(keep)...)
	}
	return errors.Join(errs...)
}

// invalidate removes the entries of the claimed IPs, or every entry when all is set.
func (l *NetNSLinks) invalidate(byIP map[string][]netnsClaim, all bool) []error {
	if all {
		return l.prune(nil)
	}
	var errs []error
	for name := range byIP {
		errs = append(errs, l.remove(filepath.Join(l.Dir, name)))
	}
	return errs
}

// prune removes every entry NetNSLinks wrote whose name is not kept.
func (l *NetNSLinks) prune(keep map[string]bool) []error {
	entries, err := os.ReadDir(l.Dir)
	if err != nil {
		return []error{fmt.Errorf("httpgateway: read %s: %w", l.Dir, err)}
	}
	var errs []error
	for _, e := range entries {
		if !keep[e.Name()] && isNetNSEntryName(e.Name()) {
			errs = append(errs, l.remove(filepath.Join(l.Dir, e.Name())))
		}
	}
	return errs
}

// Replaced by tests to force failures.
var (
	netnsSymlink = os.Symlink
	netnsRename  = os.Rename
)

// linkedPods are the pods whose cgroups carry a binding id, including those whose writes are being retried.
func linkedPods(states []PodState) []Pod {
	out := make([]Pod, 0, len(states))
	for _, st := range states {
		if st.BindingID != 0 {
			out = append(out, st.Pod)
		}
	}
	return out
}

// named returns the named network namespaces by inode, each with its sorted names.
func (l *NetNSLinks) named() (map[uint64][]string, error) {
	entries, err := os.ReadDir(l.NamedDir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("httpgateway: read %s: %w", l.NamedDir, err)
	}
	out := map[uint64][]string{}
	for _, e := range entries {
		// A named namespace is a mount on a regular file; a symlink could point anywhere.
		if !e.Type().IsRegular() {
			continue
		}
		ino, isNetNS, err := l.Ops.Inode(filepath.Join(l.NamedDir, e.Name()))
		if err == nil && isNetNS && ino != 0 {
			out[ino] = append(out[ino], e.Name()) // ReadDir sorts by name
		}
	}
	return out, nil
}

// source finds a pod's network namespace: its name, or else its /proc path for a bind mount.
func (l *NetNSLinks) source(pod Pod, named map[uint64][]string) (netnsSource, bool) {
	if pod.HostNetwork || pod.NetNSID == 0 || pod.NetNSID == l.HostNetNS {
		return netnsSource{}, false
	}
	if names := named[pod.NetNSID]; len(names) > 0 {
		return netnsSource{pod: pod, target: filepath.Join(l.TargetDir, names[0]), open: filepath.Join(l.NamedDir, names[0])}, true
	}
	if pod.NetNS == "" {
		return netnsSource{}, false
	}
	return netnsSource{pod: pod, open: pod.NetNS}, true
}

// entryIs reports whether the entry at path already names src's namespace.
func (l *NetNSLinks) entryIs(path string, src netnsSource) bool {
	fi, err := os.Lstat(path)
	if err != nil {
		return false
	}
	if src.target != "" {
		got, err := os.Readlink(path)
		return err == nil && fi.Mode()&fs.ModeSymlink != 0 && got == src.target && l.isNetNS(src.open, src.pod.NetNSID)
	}
	return fi.Mode().IsRegular() && l.isNetNS(path, src.pod.NetNSID)
}

func (l *NetNSLinks) isNetNS(path string, ino uint64) bool {
	got, isNetNS, err := l.Ops.Inode(path)
	return err == nil && isNetNS && got == ino
}

// write makes the entry name for src: a symlink by temp link and rename, or a bind mount.
func (l *NetNSLinks) write(name string, src netnsSource) error {
	path := filepath.Join(l.Dir, name)
	if src.target == "" {
		return l.mount(path, src)
	}
	if base := filepath.Base(src.target); filepath.Join(l.TargetDir, base) != src.target || base == "." || base == ".." || strings.HasPrefix(src.target, "/proc/") {
		return errors.Join(fmt.Errorf("httpgateway: refusing netns link %s -> %s", name, src.target), l.remove(path))
	}
	if fi, err := os.Lstat(path); err == nil && fi.Mode()&fs.ModeSymlink == 0 {
		// A mount point or a directory cannot be renamed over.
		if err := l.remove(path); err != nil {
			return err
		}
	}
	tmp := filepath.Join(l.Dir, "."+name+".tmp")
	_ = os.Remove(tmp)
	// On a failure the old entry goes too: it may name the namespace of the IP's previous pod.
	if err := netnsSymlink(src.target, tmp); err != nil {
		return errors.Join(fmt.Errorf("httpgateway: netns link %s: %w", name, err), l.remove(path))
	}
	if err := netnsRename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return errors.Join(fmt.Errorf("httpgateway: netns link %s: %w", name, err), l.remove(path))
	}
	// The name may have gone away or been reused in between.
	if !l.entryIs(path, src) {
		return errors.Join(fmt.Errorf("httpgateway: netns link %s: %s changed while linking", name, src.target), l.remove(path))
	}
	return nil
}

// mount bind-mounts src's namespace onto path. In between, the entry is missing or an empty file: both fail closed.
func (l *NetNSLinks) mount(path string, src netnsSource) error {
	if err := l.remove(path); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_RDONLY, 0o444)
	if err != nil {
		return fmt.Errorf("httpgateway: netns mount point %s: %w", path, err)
	}
	_ = f.Close()
	if err := l.Ops.Mount(src.open, src.pod.NetNSID, path); err != nil {
		_ = os.Remove(path)
		return fmt.Errorf("httpgateway: netns mount %s: %w", path, err)
	}
	if !l.isNetNS(path, src.pod.NetNSID) {
		return errors.Join(fmt.Errorf("httpgateway: netns mount %s does not name pod %s/%s's namespace", path, src.pod.Namespace, src.pod.Name), l.remove(path))
	}
	return nil
}

// remove deletes an entry, unmounting it first when it is a mount.
func (l *NetNSLinks) remove(path string) error {
	return removeNetNSEntry(l.Ops, path)
}

func removeNetNSEntry(ops NetNSOps, path string) error {
	fi, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("httpgateway: netns entry %s: %w", path, err)
	}
	if fi.Mode().IsRegular() {
		if _, isNetNS, err := ops.Inode(path); err == nil && isNetNS {
			// A failed unmount is an error only if the namespace is still mounted there.
			if err := ops.Unmount(path); err != nil {
				if _, still, serr := ops.Inode(path); serr != nil || still {
					return fmt.Errorf("httpgateway: unmount netns entry %s: %w", path, err)
				}
			}
		}
	}
	if err := os.Remove(path); err != nil {
		return fmt.Errorf("httpgateway: remove netns entry %s: %w", path, err)
	}
	return nil
}

// isNetNSEntryName reports whether name is one NetNSLinks writes: a link name or its temp link.
func isNetNSEntryName(name string) bool {
	if n, ok := strings.CutPrefix(name, "."); ok {
		name, ok = strings.CutSuffix(n, ".tmp")
		if !ok {
			return false
		}
	}
	a, err := netip.ParseAddr(name)
	return err == nil && netnsLinkName(a) == name
}

// RemoveNetNSLinks removes the entries NetNSLinks wrote in dir, if it exists: the netns links are off.
func RemoveNetNSLinks(ops NetNSOps, dir string) error {
	entries, err := os.ReadDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("httpgateway: read %s: %w", dir, err)
	}
	var errs []error
	for _, e := range entries {
		if isNetNSEntryName(e.Name()) {
			errs = append(errs, removeNetNSEntry(ops, filepath.Join(dir, e.Name())))
		}
	}
	return errors.Join(errs...)
}

// ensureLinkDir creates the link directory 0755, and refuses one that is not a directory node-agent owns.
func ensureLinkDir(dir string) error {
	if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir || dir == "/" {
		return fmt.Errorf("httpgateway: netns link directory must be a clean absolute path other than /, got %q", dir)
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("httpgateway: netns link directory: %w", err)
	}
	fi, err := os.Lstat(dir)
	if err != nil {
		return fmt.Errorf("httpgateway: netns link directory: %w", err)
	}
	if !fi.IsDir() {
		return fmt.Errorf("httpgateway: netns link directory %s is not a directory", dir)
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && int(st.Uid) != os.Geteuid() {
		return fmt.Errorf("httpgateway: netns link directory %s is owned by uid %d, not node-agent's %d", dir, st.Uid, os.Geteuid())
	}
	if fi.Mode().Perm() != 0o755 {
		if err := os.Chmod(dir, 0o755); err != nil {
			return fmt.Errorf("httpgateway: netns link directory: %w", err)
		}
	}
	return nil
}

// netnsLinkName is a pod IP as Envoy prints it in %DOWNSTREAM_REMOTE_ADDRESS_WITHOUT_PORT% ("": not linked).
// Envoy turns an IPv4-mapped peer into IPv4 on a dual-stack listener, and prints IPv6 with inet_ntop.
func netnsLinkName(a netip.Addr) string {
	a = a.Unmap()
	if !a.IsValid() || a.Zone() != "" || a.IsUnspecified() || a.IsLoopback() || a.IsMulticast() || a.IsLinkLocalUnicast() {
		return ""
	}
	// inet_ntop prints the deprecated IPv4-compatible ::a.b.c.d form, Go does not.
	if b := a.As16(); a.Is6() && [12]byte(b[:12]) == [12]byte{} {
		return ""
	}
	return a.String()
}
