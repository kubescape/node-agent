// Copyright 2026 The Kubescape Authors
// SPDX-License-Identifier: Apache-2.0

package httpgateway

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"sync"
	"time"
)

// Maps is what the reconciler needs from the pinned maps. *Redirect
// implements it.
type Maps interface {
	Bindings() (map[uint64]Binding, error)
	SetBinding(cgroup uint64, b Binding) error
	DeleteBinding(cgroup uint64) error
	Conns() (map[ConnKey]Conn, error)
}

// Workload is who owns a bound cgroup: the answer of the lookup socket.
type Workload struct {
	Namespace  string `json:"namespace"`
	Pod        string `json:"pod"`
	Container  string `json:"container"`
	Controller struct {
		Kind string `json:"kind"`
		Name string `json:"name"`
	} `json:"controller"`
	BindingID uint32      `json:"bindingId"`
	Policies  []PolicyRef `json:"policies"`
}

// PodState is the outcome of one Apply for one pod that a policy covers.
type PodState struct {
	Pod      Pod
	Decision Decision
	// BindingID is 0 when the pod is not bound.
	BindingID uint32
	// New: this Apply bound the pod; its entries were not in the map before.
	New bool
}

// Reconciler keeps the bindings map equal to the binding decisions. It is the
// only writer of binding ids and postures. The gate value of an entry belongs
// to the health gate: the reconciler keeps it when it rewrites an entry, and
// asks InitialGate for the value of a new one.
type Reconciler struct {
	maps Maps
	// UsedIDs returns the highest binding id other maps carry (nil: none),
	// so a new binding never inherits an earlier process's entries.
	UsedIDs func() (uint32, error)
	// InitialGate returns the gate value of a new binding (nil: redirecting).
	// It is called under Rows.
	InitialGate func(Posture) Gate
	// Rows is the row lock shared with the health gate (HealthGate.SetRowLock):
	// every read-modify-write of the bindings map runs under it.
	Rows *sync.Mutex
	// BeforeBind receives, before the binding writes, the pods to be bound and the pods
	// still bound that are about to be unbound (nil: none). It runs without the lock Owner takes.
	BeforeBind func(bound, departing []Pod)

	// apply serializes Apply; mu guards what Owner, States and Lingering read.
	apply   sync.Mutex
	mu      sync.RWMutex
	nextID  uint32
	started bool
	// byPod is the binding id of each bound pod, by pod UID.
	byPod map[string]uint32
	// unsettled holds the pods whose binding writes did not all succeed. Such
	// a pod is reported New until they do, so the caller's bind-time work
	// (the socket kill) runs again.
	unsettled map[string]bool
	// owners is who owns each bound cgroup.
	owners map[uint64]Workload
	// applied: an Apply has set owners.
	applied bool
	states  []PodState
	// lingering are pods no longer bound by decision whose unbind failed: their bindings remain.
	lingering []Pod
}

// NewReconciler returns a reconciler over maps.
func NewReconciler(maps Maps) *Reconciler {
	return &Reconciler{maps: maps, Rows: &sync.Mutex{}, byPod: map[string]uint32{}, unsettled: map[string]bool{}, owners: map[uint64]Workload{}}
}

// start reads the ids already in the kernel, so a new binding never gets an
// id that a live connection, a bypass entry or an adopted binding carries.
func (r *Reconciler) start(existing map[uint64]Binding) error {
	if r.started {
		return nil
	}
	highest := uint32(0)
	for _, b := range existing {
		highest = max(highest, b.ID)
	}
	if r.UsedIDs != nil {
		used, err := r.UsedIDs()
		if err != nil {
			return fmt.Errorf("httpgateway: read the ids in use: %w", err)
		}
		highest = max(highest, used)
	}
	conns, err := r.maps.Conns()
	if err != nil {
		return fmt.Errorf("httpgateway: read conns: %w", err)
	}
	for _, c := range conns {
		highest = max(highest, c.BindingID)
	}
	r.nextID = highest + 1
	r.started = true
	return nil
}

// Apply decides every pod and makes the maps match. pods are all the pods of
// the node that a policy with an http section selects. It returns the state of
// each of them; the same states are served by States until the next Apply.
//
// A binding found in the map from an earlier process is adopted: a pod whose
// cgroup is already bound keeps that binding id, and is not reported as New.
// While nodeRoot is "" no pod is newly bound, and a bound pod stays bound
// unless the rotation rule unbinds it.
//
// A pod is reported bound only once every binding entry is written. When a
// write fails, the pod keeps its binding id, is reported not bound (the
// entries it already had stay), and the next Apply tries again; until all
// writes succeed it is reported New.
//
// New also means a binding got a first entry on a cgroup that no bound pod
// cgroup of its own already covered (a container that started after the pod
// was bound, when the pod cgroup is not bound): connections made from it
// before were direct, so the caller's bind-time kill runs again.
func (r *Reconciler) Apply(pods []Pod, nodeRoot string, rotation Rotation, now time.Time) ([]PodState, error) {
	existing, err := r.maps.Bindings()
	if err != nil {
		return nil, fmt.Errorf("httpgateway: read bindings: %w", err)
	}
	r.apply.Lock()
	defer r.apply.Unlock()
	if err := r.start(existing); err != nil {
		return nil, err
	}
	var errs []error
	want := map[uint64]Binding{}
	owners := map[uint64]Workload{}
	byPod := map[string]uint32{}
	// podCgroupOf is the pod cgroup of each binding (0: none known).
	podCgroupOf := map[uint32]uint64{}
	states := make([]PodState, 0, len(pods))
	for _, pod := range pods {
		state := PodState{Pod: pod, Decision: Decide(pod, nodeRoot, rotation, now)}
		cgroups := podCgroups(pod)
		if state.Decision.Reason == ReasonRootUnknown && slices.ContainsFunc(cgroups, func(c podCgroup) bool { _, ok := existing[c.id]; return ok }) {
			// The gateway has not said which root it chains to (it is down,
			// or node-agent just started). A pod that is already bound was
			// bound under a root it trusts: it stays bound.
			state.Decision.Bound, state.Decision.Reason = true, ""
		}
		if state.Decision.Bound && len(cgroups) == 0 {
			// Nothing to bind yet: the pod has no cgroup the node knows.
			state.Decision.Bound = false
		}
		if !state.Decision.Bound {
			if len(state.Decision.Policies) > 0 {
				states = append(states, state)
			}
			continue
		}
		id, known := r.byPod[pod.UID]
		if !known {
			for _, c := range cgroups {
				if b, ok := existing[c.id]; ok {
					id, known = b.ID, true
					break
				}
			}
		}
		if !known {
			id = r.nextID
			r.nextID++
		}
		state.New = !known || r.unsettled[pod.UID]
		state.BindingID = id
		byPod[pod.UID] = id
		podCgroupOf[id] = pod.PodCgroup
		for _, c := range cgroups {
			// The gate value is filled in under the row lock, from the row
			// as it is then.
			want[c.id] = Binding{ID: id, Posture: state.Decision.Posture}
			owners[c.id] = workloadOf(pod, c.container, id, state.Decision.Policies)
		}
		states = append(states, state)
	}

	// Pods bound before and not now keep their bindings until the deletes below.
	var departing []Pod
	for _, pod := range append(linkedPods(r.states), r.lingering...) {
		if _, still := byPod[pod.UID]; !still && !slices.ContainsFunc(departing, func(p Pod) bool { return p.UID == pod.UID }) {
			departing = append(departing, pod)
		}
	}
	if r.BeforeBind != nil {
		var bound []Pod
		for _, st := range states {
			if st.Decision.Bound {
				bound = append(bound, st.Pod)
			}
		}
		r.BeforeBind(bound, departing)
	}

	// The lookup socket answers for a cgroup before its row is written: the kernel redirects a connection as soon
	// as the row is live, and a lookup with no owner gives a record with lookup_error and no pod name (the posture
	// decides; only a deny pod is blocked). The final owners replace these below.
	r.mu.Lock()
	early := maps.Clone(r.owners)
	if early == nil {
		early = map[uint64]Workload{}
	}
	maps.Copy(early, owners)
	r.owners = early
	r.mu.Unlock()

	failed := map[uint32]bool{}
	deleteFailed := map[uint64]bool{}
	// The binding writes, under the row lock, against the rows as they are
	// under it: the gate may have changed a gate value since existing was
	// read, and it must not change one between this read and the write.
	if r.Rows != nil {
		r.Rows.Lock()
	}
	current, err := r.maps.Bindings()
	if err != nil {
		current = existing
		errs = append(errs, fmt.Errorf("httpgateway: read bindings: %w", err))
	}
	// inKernel: the cgroup's entry carries its binding id after this pass.
	// fresh: a binding got a first entry on a cgroup that no bound pod
	// cgroup of its own covers; connections made there before were direct.
	// exact: the entry also has the posture asked for (a deny that could not
	// be written leaves an allow row behind).
	inKernel, exact := map[uint64]bool{}, map[uint64]bool{}
	fresh := map[uint32]bool{}
	for cgroup, b := range want {
		old, had := current[cgroup]
		same := had && old.ID == b.ID
		switch {
		case b.Posture == PostureDeny:
			// A deny pod never fails open, whatever the entry held.
			b.Gate = GateRedirecting
		case same:
			b.Gate = old.Gate
		case r.InitialGate != nil:
			b.Gate = r.InitialGate(b.Posture)
		}
		if same && old == b {
			inKernel[cgroup], exact[cgroup] = true, true
			continue
		}
		if failed[b.ID] {
			inKernel[cgroup], exact[cgroup] = same, same && old.Posture == b.Posture
			continue
		}
		if err := r.maps.SetBinding(cgroup, b); err != nil {
			failed[b.ID] = true
			inKernel[cgroup], exact[cgroup] = same, same && old.Posture == b.Posture
			errs = append(errs, fmt.Errorf("httpgateway: bind cgroup %d: %w", cgroup, err))
			continue
		}
		inKernel[cgroup], exact[cgroup] = true, true
		if !same {
			pc := podCgroupOf[b.ID]
			covering, ok := current[pc]
			if cgroup == pc || pc == 0 || !ok || covering.ID != b.ID {
				fresh[b.ID] = true
			}
		}
	}
	for cgroup := range current {
		if _, ok := want[cgroup]; ok {
			continue
		}
		if err := r.maps.DeleteBinding(cgroup); err != nil {
			deleteFailed[cgroup] = true
			errs = append(errs, fmt.Errorf("httpgateway: unbind cgroup %d: %w", cgroup, err))
		}
	}
	if r.Rows != nil {
		r.Rows.Unlock()
	}
	// A pod whose writes failed is reported bound only if every one of its
	// cgroups carries its binding id with the posture decided. The lookup socket answers for each cgroup that
	// carries the binding id, since the kernel redirects it whatever the
	// report says.
	unsettled := map[string]bool{}
	for i := range states {
		st := &states[i]
		if !st.Decision.Bound {
			continue
		}
		if fresh[st.BindingID] && !failed[st.BindingID] {
			st.New = true
		}
		if !failed[st.BindingID] {
			continue
		}
		unsettled[st.Pod.UID] = true
		for _, c := range podCgroups(st.Pod) {
			if !exact[c.id] {
				// Not applied as decided: reported not bound until the
				// retry succeeds.
				st.Decision.Bound = false
			}
			if !inKernel[c.id] {
				delete(owners, c.id)
			}
		}
		if !st.Decision.Bound {
			st.Decision.Reason = "the binding could not be written; retrying"
		}
	}
	var lingering []Pod
	for _, pod := range departing {
		if slices.ContainsFunc(podCgroups(pod), func(c podCgroup) bool { return deleteFailed[c.id] }) {
			lingering = append(lingering, pod)
		}
	}
	r.mu.Lock()
	r.unsettled = unsettled
	r.byPod, r.owners, r.states, r.lingering = byPod, owners, states, lingering
	r.applied = true
	r.mu.Unlock()
	return slices.Clone(states), errors.Join(errs...)
}

// Lingering returns the pods no longer bound by decision whose bindings could not be removed.
func (r *Reconciler) Lingering() []Pod {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return slices.Clone(r.lingering)
}

// States returns the pod states of the last Apply.
func (r *Reconciler) States() []PodState {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return slices.Clone(r.states)
}

// Ready reports whether an Apply has set the owners Owner answers from.
func (r *Reconciler) Ready() bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.applied
}

// Owner returns who owns a bound cgroup, as of the last Apply.
func (r *Reconciler) Owner(cgroup uint64) (Workload, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	w, ok := r.owners[cgroup]
	return w, ok
}

type podCgroup struct {
	id        uint64
	container string // "" for the pod cgroup
}

// podCgroups returns the cgroups to bind for a pod, in a fixed order.
func podCgroups(pod Pod) []podCgroup {
	var out []podCgroup
	if pod.PodCgroup != 0 {
		out = append(out, podCgroup{id: pod.PodCgroup})
	}
	names := make([]string, 0, len(pod.Containers))
	for name := range pod.Containers {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		if id := pod.Containers[name]; id != 0 && id != pod.PodCgroup {
			out = append(out, podCgroup{id: id, container: name})
		}
	}
	return out
}

func workloadOf(pod Pod, container string, binding uint32, policies []PolicyRef) Workload {
	w := Workload{Namespace: pod.Namespace, Pod: pod.Name, Container: container, BindingID: binding, Policies: slices.Clone(policies)}
	w.Controller.Kind, w.Controller.Name = pod.ControllerKind, pod.ControllerName
	return w
}
