package integration

import (
	"context"
	"errors"
	"fmt"
	"path"
	"strconv"
	"time"

	"github.com/containerd/nri/pkg/api"
	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy/igbackend"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy/startgate"
	"k8s.io/apimachinery/pkg/types"
)

// execStartRuntime is the only runtime the exec bind before start supports
// (the runtime name NRI reports at Configure, and the binding's Runtime).
const execStartRuntime = "containerd"

// execStarter is the start gate's exec bind at StartContainer (S8a): the
// /proc reads that identify the created task's init, and the controller's
// single-key bind. Every field is replaced in tests.
type execStarter struct {
	// readCgroup reads <procRoot>/<pid>/cgroup in the host cgroup namespace.
	readCgroup func(pid uint32) ([]byte, error)
	// cgroupID is the ID of a host cgroup v2 path.
	cgroupID func(path string) (uint64, error)
	// startTicks is the process start time (field 22 of its stat).
	startTicks func(pid uint32) (string, error)
	// mountNamespace is the inode of the process's mount namespace.
	mountNamespace func(pid uint32) (uint64, error)
	// bind is sandboxpolicy.Controller.BindStarting.
	bind func(ctx context.Context, b sandboxpolicy.Binding, class sandboxpolicy.PodClassification, deadline time.Time) (sandboxpolicy.StartingResult, error)
	// census is sandboxpolicy.Controller.PrepareStartingUnbound.
	census func(ctx context.Context, b sandboxpolicy.Binding, deadline time.Time) error
	// fenceConfigured is sandboxpolicy.Controller.ExecFenceConfigured (nil:
	// assumed configured; the census decides).
	fenceConfigured func() bool
	// fenceActive: the exec restart fence is active and adopted.
	fenceActive func() bool
}

// newExecStarter wires the exec bind for procRoot (checked by
// HostPIDNamespace before) and the service's controller and fence.
func (s *Service) newExecStarter(procRoot string) *execStarter {
	return &execStarter{
		readCgroup:      func(pid uint32) ([]byte, error) { return igbackend.ReadHostProcessCgroup(procRoot, pid) },
		cgroupID:        s.podCgroupID,
		startTicks:      func(pid uint32) (string, error) { return procStartTicks(procRoot, pid) },
		mountNamespace:  func(pid uint32) (uint64, error) { return procMountNamespace(procRoot, pid) },
		bind:            s.Controller.BindStarting,
		census:          s.Controller.PrepareStartingUnbound,
		fenceConfigured: s.Controller.ExecFenceConfigured,
		fenceActive: func() bool {
			return execFenceGate().Active && s.execFence != nil && s.execFence.Adopted()
		},
	}
}

// ExecFenceActive is startgate.Gate.ExecFenceActive.
func (n *nriGate) ExecFenceActive() bool {
	x := n.s.execStart
	return x != nil && x.fenceActive != nil && x.fenceActive()
}

// RemoveContainer is startgate.Gate.RemoveContainer.
func (n *nriGate) RemoveContainer(ctr *api.Container) {
	n.s.prestart.remove(prestartKey(sandboxpolicy.Binding{Runtime: execStartRuntime, ContainerID: ctr.GetId()}))
}

// PrepareUnbound is startgate.Gate.PrepareUnbound: the binding
// (startBinding) of a container admitted without its exec bind gets its
// exact exec fence census row (Controller.PrepareStartingUnbound), so the
// pod's fence fallback never applies to it. Nothing goes into the prestart
// registry, and nothing is published. Without a configured exec fence it
// returns nil at once, before any identity check. It returns by deadline.
func (n *nriGate) PrepareUnbound(ctx context.Context, sb startgate.Sandbox, ctr *api.Container, runtime string, deadline time.Time) error {
	x := n.s.execStart
	if x == nil || x.census == nil {
		return errors.New("exec binding before start is not wired")
	}
	if x.fenceConfigured != nil && !x.fenceConfigured() {
		// No fence, no census and no fallback: nothing to write, and no
		// identity to check for it (CodeRabbit #1237 4818645952), so no
		// "fallback may deny" note for an unsupported runtime either.
		return nil
	}
	b, _, err := n.startBinding(x, sb, ctr, runtime)
	if err != nil {
		return err
	}
	done := make(chan error, 1)
	go func() { done <- x.census(ctx, b, deadline) }()
	timer := time.NewTimer(time.Until(deadline))
	defer timer.Stop()
	select {
	case err = <-done:
		return err
	case <-timer.C:
		return errors.New("the exec fence census did not answer by the work deadline")
	}
}

// fullContainerIDHex reports a 64-character lowercase hex container ID (the
// form containerd's full exec source requires).
func fullContainerIDHex(id string) bool {
	if len(id) != 64 {
		return false
	}
	for _, r := range id {
		if (r < '0' || r > '9') && (r < 'a' || r > 'f') {
			return false
		}
	}
	return true
}

// startBinding builds the binding of a created, not started container from
// the NRI payload and the informer, and verifies its runtime identity from
// /proc: the init's cgroup (a child of the pod cgroup the gate resolved),
// its cgroup ID and mount namespace, with the init's start time read before
// and after, so a reused PID is refused.
func (n *nriGate) startBinding(x *execStarter, sb startgate.Sandbox, ctr *api.Container, runtime string) (sandboxpolicy.Binding, string, error) {
	var none sandboxpolicy.Binding
	id, pid, name := ctr.GetId(), ctr.GetPid(), ctr.GetName()
	switch {
	case runtime != execStartRuntime:
		return none, "", fmt.Errorf("exec binding before start supports containerd only (runtime %q)", runtime)
	case !fullContainerIDHex(id):
		return none, "", fmt.Errorf("container ID %q is not a full containerd ID", id)
	case pid == 0:
		return none, "", errors.New("the runtime reports no init PID")
	case name == "":
		return none, "", errors.New("the container has no name")
	case sb.CgroupID == 0 || sb.CgroupPath == "":
		return none, "", errors.New("the pod cgroup is not resolved")
	case n.s.pods == nil || n.s.namespaces == nil:
		return none, "", errors.New("no pod informers")
	}
	pod, err := n.s.pods.Core().V1().Pods().Lister().Pods(sb.Namespace).Get(sb.Name)
	if err != nil {
		return none, "", fmt.Errorf("pod %s/%s: %w", sb.Namespace, sb.Name, err)
	}
	var kubeletUID types.UID
	switch {
	case pod.UID == sb.UID:
	case mirrorPodKubeletUID(pod) != "" && types.UID(mirrorPodKubeletUID(pod)) == sb.UID:
		kubeletUID = sb.UID
	default:
		return none, "", fmt.Errorf("the runtime's pod UID %s is not pod %s/%s's (%s)", sb.UID, sb.Namespace, sb.Name, pod.UID)
	}
	ns, err := n.s.namespaces.Core().V1().Namespaces().Lister().Get(sb.Namespace)
	if err != nil {
		return none, "", fmt.Errorf("namespace %s: %w", sb.Namespace, err)
	}
	kind := ""
	for _, k := range []string{"regular", "init", "ephemeral"} {
		if containerDeclared(*pod, k, name) {
			if kind != "" {
				return none, "", fmt.Errorf("container %s is declared as %s and %s", name, kind, k)
			}
			kind = k
		}
	}
	if kind == "" {
		return none, "", fmt.Errorf("container %s is not in the pod spec", name)
	}
	before, err := x.startTicks(pid)
	if err != nil {
		return none, "", fmt.Errorf("init %d start time: %w", pid, err)
	}
	cgroupPath, err := processCgroup(x.readCgroup, pid)
	if err != nil {
		return none, "", fmt.Errorf("init %d cgroup: %w", pid, err)
	}
	if path.Dir(cgroupPath) != sb.CgroupPath || cgroupPath == sb.CgroupPath {
		return none, "", fmt.Errorf("init %d cgroup %s is not a child of the pod cgroup %s", pid, cgroupPath, sb.CgroupPath)
	}
	cgroupID, err := x.cgroupID(cgroupPath)
	if err != nil {
		return none, "", fmt.Errorf("cgroup %s: %w", cgroupPath, err)
	}
	if cgroupID == 0 {
		return none, "", fmt.Errorf("cgroup %s has no ID", cgroupPath)
	}
	mnt, err := x.mountNamespace(pid)
	if err != nil {
		return none, "", fmt.Errorf("init %d mount namespace: %w", pid, err)
	}
	after, err := x.startTicks(pid)
	if err != nil || after != before {
		return none, "", fmt.Errorf("init %d changed while it was read (PID reused): %v", pid, err)
	}
	return sandboxpolicy.Binding{Runtime: execStartRuntime, ContainerID: id, CgroupPath: cgroupPath, CgroupID: cgroupID, PID: pid, MountNamespace: mnt,
		PodUID: pod.UID, KubeletPodUID: kubeletUID, Namespace: pod.Namespace, PodName: pod.Name, ContainerName: name, Kind: kind,
		PodLabels: copyLabels(pod.Labels), NamespaceLabels: copyLabels(ns.Labels)}, before, nil
}

// logExecBindTiming logs BindExec's timing evidence (replaced in tests).
var logExecBindTiming = func(details ...helpers.IDetails) {
	logger.L().Debug("sandbox start gate: exec bind before start", details...)
}

// BindExec is startgate.Gate.BindExec: the binding (startBinding) goes into
// the prestart registry, then the controller binds it (BindStarting); the
// init's start time is checked again after the bind. It returns by
// deadline whatever the bind does: a bind that has not answered then is
// unconfirmed (it may still commit; the registry keeps the binding until
// the container is removed or its cgroup is gone, and the refresh
// reconciles it).
func (n *nriGate) BindExec(ctx context.Context, sb startgate.Sandbox, ctr *api.Container, runtime string, c sandboxpolicy.PodClassification, deadline time.Time) (startgate.ExecBindResult, error) {
	x := n.s.execStart
	if x == nil {
		return startgate.ExecBindResult{}, errors.New("exec binding before start is not wired")
	}
	b, ticks, err := n.startBinding(x, sb, ctr, runtime)
	if err != nil {
		return startgate.ExecBindResult{}, err
	}
	if err := n.s.prestart.add(b, sb.ID); err != nil {
		return startgate.ExecBindResult{}, err
	}
	type outcome struct {
		res sandboxpolicy.StartingResult
		err error
	}
	done := make(chan outcome, 1)
	start := time.Now()
	go func() {
		// The admission's classification: a newer configuration, other
		// labels or a Strict selection it did not count are refused as
		// stale (sandboxpolicy.ErrStaleSequence); the plugin admits again.
		res, err := x.bind(ctx, b, c, deadline)
		done <- outcome{res, err}
	}()
	// Timing evidence (S9 measures the bind against the NRI timeout), for
	// every outcome: an error, and a bind that did not answer by the
	// deadline (S8b LOW-P3), logged when it times out and again when it
	// answers late.
	logf := logExecBindTiming // read once: the late log runs after BindExec returns
	logTiming := func(o outcome, timedOut, late bool) {
		logf(helpers.String("container", b.ContainerID), helpers.String("elapsed", time.Since(start).String()), helpers.String("timedOut", strconv.FormatBool(timedOut)), helpers.String("late", strconv.FormatBool(late)), helpers.String("fencePrepare", o.res.Prepare.String()), helpers.String("publish", o.res.Publish.String()), helpers.String("attest", o.res.Attest.String()), helpers.Error(o.err))
	}
	timer := time.NewTimer(time.Until(deadline))
	defer timer.Stop()
	var o outcome
	select {
	case o = <-done:
	case <-timer.C:
		err := errors.New("the exec bind did not answer by the work deadline")
		logTiming(outcome{err: err}, true, false)
		// Ends when the bind answers: it adds no wait of its own.
		go func() { logTiming(<-done, true, true) }()
		return startgate.ExecBindResult{}, err
	}
	logTiming(o, false, false)
	if o.err != nil {
		return startgate.ExecBindResult{Reason: o.res.Reason}, o.err
	}
	if o.res.NotSelected {
		// Nothing to bind: the container keeps main's path (no prestart
		// binding of its own).
		n.s.prestart.remove(prestartKey(b))
		return startgate.ExecBindResult{NotSelected: true}, nil
	}
	if !o.res.Confirmed {
		return startgate.ExecBindResult{}, errors.New("the exec bind returned without a confirmed commit")
	}
	if after, err := x.startTicks(b.PID); err != nil || after != ticks {
		return startgate.ExecBindResult{}, fmt.Errorf("init %d changed during the bind (PID reused): %v", b.PID, err)
	}
	return startgate.ExecBindResult{Confirmed: true, ExecAudit: o.res.ExecAudit}, nil
}
