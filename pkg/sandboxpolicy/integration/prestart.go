package integration

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	containercollection "github.com/inspektor-gadget/inspektor-gadget/pkg/container-collection"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
	"golang.org/x/sys/unix"
	"k8s.io/client-go/kubernetes"
)

// prestartRegistry holds the exec bindings the NRI start gate made at
// StartContainer, before their task started (S8a). The API reports such a
// container Running only later, so until then the refresh's snapshot takes
// its binding from here (prestartView): a reconcile never withdraws it as
// pending. An entry is dropped when the API reports its container Running
// or exited, when the runtime removes it (NRI RemoveContainer, or its
// sandbox's RemovePodSandbox), or when its cgroup is gone.
type prestartRegistry struct {
	mu      sync.Mutex
	entries map[string]prestartEntry
}

type prestartEntry struct {
	binding   sandboxpolicy.Binding
	sandboxID string
}

// prestartKey is the runtime identity the snapshot keys a container by.
func prestartKey(b sandboxpolicy.Binding) string { return b.Runtime + "://" + b.ContainerID }

// sameStartIdentity compares everything a prestart binding is verified on.
func sameStartIdentity(a, b sandboxpolicy.Binding) bool {
	return a.Runtime == b.Runtime && a.ContainerID == b.ContainerID && a.PID == b.PID && a.CgroupID == b.CgroupID && a.CgroupPath == b.CgroupPath && a.MountNamespace == b.MountNamespace &&
		a.PodUID == b.PodUID && a.KubeletPodUID == b.KubeletPodUID && a.Namespace == b.Namespace && a.PodName == b.PodName && a.ContainerName == b.ContainerName && a.Kind == b.Kind
}

// add records b. An entry of the same container with another identity is an
// error (fail-closed): it is not replaced.
func (r *prestartRegistry) add(b sandboxpolicy.Binding, sandboxID string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	key := prestartKey(b)
	if old, ok := r.entries[key]; ok && !sameStartIdentity(old.binding, b) {
		return fmt.Errorf("container %s is already bound before start with another identity", key)
	}
	if r.entries == nil {
		r.entries = map[string]prestartEntry{}
	}
	r.entries[key] = prestartEntry{binding: b, sandboxID: sandboxID}
	return nil
}

func (r *prestartRegistry) remove(keys ...string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, key := range keys {
		delete(r.entries, key)
	}
}

func (r *prestartRegistry) removeSandbox(sandboxID string) {
	if sandboxID == "" {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for key, e := range r.entries {
		if e.sandboxID == sandboxID {
			delete(r.entries, key)
		}
	}
}

// matches reports whether b is a registered prestart binding, with exactly
// its verified identity. It is the full source's prestart predicate: only
// such a binding may be prepared while its task is Created.
func (r *prestartRegistry) matches(b sandboxpolicy.Binding) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	e, ok := r.entries[prestartKey(b)]
	return ok && sameStartIdentity(e.binding, b)
}

// view returns the entries for a snapshot, after dropping those whose
// cgroup is gone (gone: the cgroup no longer exists, or the path now names
// another cgroup). An error that does not prove it gone keeps the entry.
func (r *prestartRegistry) view(gone func(sandboxpolicy.Binding) bool) *prestartView {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.entries) == 0 {
		return nil
	}
	v := &prestartView{entries: make(map[string]sandboxpolicy.Binding, len(r.entries))}
	for key, e := range r.entries {
		if gone != nil && gone(e.binding) {
			delete(r.entries, key)
			continue
		}
		b := e.binding
		b.PodLabels, b.NamespaceLabels = copyLabels(b.PodLabels), copyLabels(b.NamespaceLabels)
		v.entries[key] = b
	}
	return v
}

// lookup returns a copy of the entry of key.
func (r *prestartRegistry) lookup(key string) (sandboxpolicy.Binding, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	e, ok := r.entries[key]
	b := e.binding
	b.PodLabels, b.NamespaceLabels = copyLabels(b.PodLabels), copyLabels(b.NamespaceLabels)
	return b, ok
}

// byCgroup returns a copy of the entry bound to cgroup id (0: none).
func (r *prestartRegistry) byCgroup(id uint64) (sandboxpolicy.Binding, bool) {
	if id == 0 {
		return sandboxpolicy.Binding{}, false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, e := range r.entries {
		if e.binding.CgroupID == id {
			b := e.binding
			b.PodLabels, b.NamespaceLabels = copyLabels(b.PodLabels), copyLabels(b.NamespaceLabels)
			return b, true
		}
	}
	return sandboxpolicy.Binding{}, false
}

func (r *prestartRegistry) len() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.entries)
}

// prestartView is the registry as one snapshot reads it. settled receives
// the keys the API reports Running or exited: the caller drops them.
type prestartView struct {
	entries map[string]sandboxpolicy.Binding
	settled []string
}

// cgroupGoneFor reports a binding's cgroup gone when its path no longer
// exists or names another cgroup ID.
func cgroupGoneFor(id func(string) (uint64, error)) func(sandboxpolicy.Binding) bool {
	return func(b sandboxpolicy.Binding) bool {
		if id == nil {
			return false
		}
		got, err := id(b.CgroupPath)
		if err != nil {
			return errors.Is(err, fs.ErrNotExist)
		}
		return got != b.CgroupID
	}
}

// snapshotSelectedBindingsPrestart and snapshotSelectedFenceBindingsPrestart
// are the refresh's snapshots with the prestart registry's view.
func snapshotSelectedBindingsPrestart(ctx context.Context, client kubernetes.Interface, collection *containercollection.ContainerCollection, nodeName string, selector func(sandboxpolicy.Binding) bool, prestart *prestartView) ([]sandboxpolicy.Binding, error) {
	if collection == nil {
		return nil, fmt.Errorf("container collection is unavailable")
	}
	if selector == nil {
		return nil, fmt.Errorf("selected snapshot requires a policy selector")
	}
	var containers []*containercollection.Container
	collection.ContainerRange(func(container *containercollection.Container) { containers = append(containers, container) })
	return snapshotBindings(ctx, client, containers, nodeName, selector, nil, prestart)
}

func snapshotSelectedFenceBindingsPrestart(ctx context.Context, client kubernetes.Interface, collection *containercollection.ContainerCollection, nodeName string, selector func(sandboxpolicy.Binding) bool, prestart *prestartView) (FenceBindingCensus, error) {
	if collection == nil {
		return FenceBindingCensus{}, fmt.Errorf("container collection is unavailable")
	}
	if selector == nil {
		return FenceBindingCensus{}, fmt.Errorf("selected fence snapshot requires a policy selector")
	}
	var containers []*containercollection.Container
	collection.ContainerRange(func(c *containercollection.Container) { containers = append(containers, c) })
	return snapshotFenceBindingsWith(ctx, client, containers, nodeName, selector, prestart)
}

// procStartTicks is field 22 (starttime) of <procRoot>/<pid>/stat: with the
// PID it names one process for the boot.
func procStartTicks(procRoot string, pid uint32) (string, error) {
	data, err := os.ReadFile(filepath.Join(procRoot, strconv.FormatUint(uint64(pid), 10), "stat"))
	if err != nil {
		return "", err
	}
	end := strings.LastIndexByte(string(data), ')')
	if end < 0 {
		return "", fmt.Errorf("malformed stat of process %d", pid)
	}
	fields := strings.Fields(string(data[end+1:]))
	if len(fields) <= 19 || fields[19] == "" {
		return "", fmt.Errorf("incomplete stat of process %d", pid)
	}
	return fields[19], nil
}

// procMountNamespace is the inode of <procRoot>/<pid>/ns/mnt.
func procMountNamespace(procRoot string, pid uint32) (uint64, error) {
	var st unix.Stat_t
	if err := unix.Stat(filepath.Join(procRoot, strconv.FormatUint(uint64(pid), 10), "ns/mnt"), &st); err != nil {
		return 0, err
	}
	if st.Ino == 0 {
		return 0, fmt.Errorf("process %d has no mount namespace", pid)
	}
	return st.Ino, nil
}
