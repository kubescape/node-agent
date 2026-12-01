//go:build linux

// Copyright 2026 The Kubescape authors
// SPDX-License-Identifier: Apache-2.0

package integration

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"time"

	rf "github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/restartfence"
	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy/retirement"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// The designated build runs IG's node-local provisioner (cmd/fence-provision,
// built with fence_retirement_helper,fence_retirement_provisioner from the
// same IG module as this binary) as a child process before it opens the
// fence, so the graph-creation code is never linked into the serving binary.
// The command creates a pristine graph and its per-boot record under
// /run/kubescape/fence-enrollment-v1/ (or finds them: no-op), or refuses. It
// never changes an armed or registered graph. Whatever it does, the agent
// goes on to OpenDesignated: a refusal, a crash, a non-zero exit or a timeout
// never blocks or restarts the agent; the open and the fallback
// classification (classifyExecFenceRefusal) decide, and statuses only
// append the outcome's summary (ExecFenceManager.ProvisionNote).
const (
	// execFenceProvisionTimeout bounds the child. The command bounds its own
	// run to 60 s and then prints a refused "canceled" outcome; the margin
	// lets it do so before it is killed.
	execFenceProvisionTimeout = 70 * time.Second
	// execFenceProvisionWaitDelay bounds the wait for the child's output
	// after it was killed.
	execFenceProvisionWaitDelay = 5 * time.Second
	// execFenceProvisionOutputLimit caps what is kept of the child's stdout
	// and stderr (the outcome is one short JSON line).
	execFenceProvisionOutputLimit = 64 << 10
	// execFenceReclaimAPITimeout bounds the API reads of the reclaim gate.
	execFenceReclaimAPITimeout = 10 * time.Second
	// execFenceProvisionPath is where the designated image ships the command
	// (build/Dockerfile, FENCE_DESIGNATED). Fixed, not configurable: it must
	// be built from the same IG module as this binary.
	execFenceProvisionPath = "/usr/bin/fence-provision"
)

// The outcomes and the unsupported-node reasons of IG's
// restartfence.NodeProvisionOutcome. The serving binary does not link that
// type (it builds only with fence_retirement_provisioner), so it decodes the
// command's wire format.
const (
	fenceProvisionCreated = "created"
	fenceProvisionNoOp    = "no-op"
	fenceProvisionRefused = "refused"

	fenceProvisionUnsupportedArch = "unsupported-arch"
	fenceProvisionBPFLSMInactive  = "bpf-lsm-inactive"
	fenceProvisionCgroupV1        = "cgroup-v1"
)

// fenceProvisionOutcome is the JSON line fence-provision prints (the fields
// node-agent uses; unknown fields are ignored).
type fenceProvisionOutcome struct {
	Format       int    `json:"format"`
	Outcome      string `json:"outcome"`
	Reason       string `json:"reason,omitempty"`
	Detail       string `json:"detail,omitempty"`
	BootID       string `json:"bootID,omitempty"`
	Birth        string `json:"birth,omitempty"`
	ObjectSHA256 string `json:"objectSHA256,omitempty"`
	Reclaimed    *struct {
		Kind string `json:"kind"`
		Set  string `json:"set"`
	} `json:"reclaimed,omitempty"`
	Recorded    bool   `json:"recorded"`
	RecordError string `json:"recordError,omitempty"`
}

// execFenceProvision is what one provisioning run left for the fallback
// classification and the log. It never decides the fallback class.
type execFenceProvision struct {
	// outcome is the decoded outcome; valid only when err is nil.
	outcome fenceProvisionOutcome
	// err: the command could not start, timed out, exited non-zero, or
	// printed no valid outcome.
	err error
	// reclaimRetired: -reclaim-retired was passed; reclaimSkipped says why
	// it was not.
	reclaimRetired bool
	reclaimSkipped string
	// objectSkew: the command's embedded fence object differs from this
	// binary's (a mismatched image); the open then refuses the graph.
	objectSkew bool
}

// unsupported is the command's positive evidence of an unsupported node, or
// "". Only a cause: the fallback still requires proven absence first.
func (p *execFenceProvision) unsupported() string {
	if p == nil || p.err != nil || p.outcome.Outcome != fenceProvisionRefused {
		return ""
	}
	switch p.outcome.Reason {
	case fenceProvisionUnsupportedArch, fenceProvisionBPFLSMInactive, fenceProvisionCgroupV1:
		if p.outcome.Detail != "" {
			return p.outcome.Detail
		}
		return p.outcome.Reason
	}
	return ""
}

// String summarizes the run for status causes and logs ("" without a run).
func (p *execFenceProvision) String() string {
	if p == nil {
		return ""
	}
	if p.err != nil {
		return "fence-provision failed: " + p.err.Error()
	}
	s := "fence-provision " + p.outcome.Outcome
	if p.outcome.Reason != "" {
		s += " " + p.outcome.Reason
	}
	if p.outcome.Detail != "" {
		s += ": " + p.outcome.Detail
	}
	if p.objectSkew {
		s += " (its fence object differs from node-agent's)"
	}
	return s
}

// execFenceProvisionNoteLimit caps the provisioning summary in statuses (in
// runes), so it never crowds out the status message's own text.
const execFenceProvisionNoteLimit = 200

// note is String capped to execFenceProvisionNoteLimit runes ("..." marks a
// cut), for status messages.
func (p *execFenceProvision) note() string {
	s := p.String()
	if r := []rune(s); len(r) > execFenceProvisionNoteLimit {
		return string(r[:execFenceProvisionNoteLimit-3]) + "..."
	}
	return s
}

// fenceProvisionCommand runs the command and returns its capped stdout and
// stderr (replaced in tests).
var fenceProvisionCommand = func(ctx context.Context, path string, args []string) ([]byte, []byte, error) {
	cmd := exec.CommandContext(ctx, path, args...)
	stdout, stderr := &cappedBuffer{limit: execFenceProvisionOutputLimit}, &cappedBuffer{limit: execFenceProvisionOutputLimit}
	cmd.Stdout, cmd.Stderr = stdout, stderr
	cmd.WaitDelay = execFenceProvisionWaitDelay
	err := cmd.Run()
	return stdout.Bytes(), stderr.Bytes(), err
}

// cappedBuffer keeps the first limit bytes and discards the rest, so a
// runaway child cannot grow the agent's memory.
type cappedBuffer struct {
	bytes.Buffer
	limit int
}

func (b *cappedBuffer) Write(p []byte) (int, error) {
	if room := b.limit - b.Len(); room > 0 {
		b.Buffer.Write(p[:min(len(p), room)])
	}
	return len(p), nil
}

// runExecFenceProvision runs the command once within timeout and decodes its
// outcome. It never returns an error: every failure is recorded in the
// result for the classification cause and the log.
func runExecFenceProvision(ctx context.Context, path string, args []string, timeout time.Duration) execFenceProvision {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	stdout, stderr, err := fenceProvisionCommand(ctx, path, args)
	var p execFenceProvision
	switch {
	case err != nil && ctx.Err() != nil:
		p.err = fmt.Errorf("no outcome within %s: %w%s", timeout, err, stderrNote(stderr))
	case err != nil:
		// IG exits 0 for every printed outcome (a refusal included): any
		// other exit is a usage error, an unprinted outcome or a crash.
		p.err = fmt.Errorf("%w%s", err, stderrNote(stderr))
	default:
		p.outcome, p.err = decodeFenceProvisionOutcome(stdout)
		if p.err != nil {
			p.err = fmt.Errorf("%w%s", p.err, stderrNote(stderr))
		}
	}
	return p
}

// decodeFenceProvisionOutcome reads the last non-empty stdout line.
func decodeFenceProvisionOutcome(stdout []byte) (fenceProvisionOutcome, error) {
	lines := strings.Split(strings.TrimSpace(string(stdout)), "\n")
	line := strings.TrimSpace(lines[len(lines)-1])
	if line == "" {
		return fenceProvisionOutcome{}, errors.New("printed no outcome")
	}
	var out fenceProvisionOutcome
	if err := json.Unmarshal([]byte(line), &out); err != nil {
		return fenceProvisionOutcome{}, fmt.Errorf("unreadable outcome: %w", err)
	}
	switch out.Outcome {
	case fenceProvisionCreated, fenceProvisionNoOp:
	case fenceProvisionRefused:
		if out.Reason == "" {
			return fenceProvisionOutcome{}, errors.New("refused outcome without a reason")
		}
	default:
		return fenceProvisionOutcome{}, fmt.Errorf("unknown outcome %q", out.Outcome)
	}
	return out, nil
}

func stderrNote(stderr []byte) string {
	s := strings.TrimSpace(string(stderr))
	if s == "" {
		return ""
	}
	if len(s) > 512 {
		s = "..." + s[len(s)-512:]
	}
	return " (stderr: " + s + ")"
}

// execFenceReclaimGate holds what decides -reclaim-retired (replaced in
// tests).
type execFenceReclaimGate struct {
	options ServiceOptions
	getenv  func(string) string
	// consumer reports whether this build starts the retirement consumer
	// (ownerRetire is built in).
	consumer bool
}

// reclaimRetired decides whether to pass -reclaim-retired, which lets the
// provisioner remove a retired tombstone of this boot and create a fresh
// graph. The tombstone exists so that a start racing an uninstall cannot
// install a replacement: an agent that adopts a fresh graph and is then
// deleted leaves it armed with no owner. So every condition must hold, and
// any doubt (an API error, a missing identity) means "do not pass it":
//
//	(c) this agent runs the retirement consumer for its release: the chart
//	    names the request R and the release, R is RequestName(namespace,
//	    release), and the build carries the owner retirement. The consumer
//	    retires any graph this agent adopts whenever R exists and passes its
//	    binding checks, whatever R's status already lists for this node
//	    (retirement.Consumer.Step never reads the status), so an R created
//	    after (a) still retires the fresh graph;
//	(b) node-agent's own DaemonSet (the controller of its pod, same UID) has
//	    no deletionTimestamp;
//	(a) no FenceRetirement request R exists for this namespace and release
//	    (a GET of R: NotFound passes; any other error, including an
//	    unreachable API server, does not).
//
// The conditions are checked in that order, (a) last, closest to the run.
func (g execFenceReclaimGate) reclaimRetired(ctx context.Context) (bool, string) {
	o := g.options
	name, release := g.getenv(retirement.EnvName), g.getenv(retirement.EnvReleaseName)
	switch {
	case name == "" || release == "":
		return false, "no fence retirement request is configured for this release"
	case !g.consumer:
		return false, "this build has no fence retirement consumer"
	case o.AgentNamespace == "" || name != retirement.RequestName(o.AgentNamespace, release):
		return false, fmt.Sprintf("%s=%q does not name this release's request", retirement.EnvName, name)
	case o.Kubernetes == nil || o.Dynamic == nil || o.PodName == "":
		return false, "no API clients or pod identity"
	}
	ctx, cancel := context.WithTimeout(ctx, execFenceReclaimAPITimeout)
	defer cancel()
	pod, err := o.Kubernetes.CoreV1().Pods(o.AgentNamespace).Get(ctx, o.PodName, metav1.GetOptions{})
	if err != nil {
		return false, fmt.Sprintf("cannot read the agent's pod: %v", err)
	}
	owner := metav1.GetControllerOf(pod)
	if owner == nil || owner.Kind != "DaemonSet" || owner.APIVersion != "apps/v1" || owner.UID == "" {
		return false, "the agent's pod has no DaemonSet controller"
	}
	ds, err := o.Kubernetes.AppsV1().DaemonSets(o.AgentNamespace).Get(ctx, owner.Name, metav1.GetOptions{})
	if err != nil {
		return false, fmt.Sprintf("cannot read the agent's DaemonSet: %v", err)
	}
	if ds.UID != owner.UID {
		return false, "the agent's DaemonSet was replaced"
	}
	if ds.DeletionTimestamp != nil {
		return false, "the agent's DaemonSet is being deleted"
	}
	// IsNotFound also matches a missing FenceRetirement CRD (a 404 for the
	// resource type), so (a) passes without the CRD. That is safe: without
	// the CRD no request R can exist, and Helm deletes the CRD only after the
	// DaemonSet (whose deletion (b) checks) in its uninstall order; an R
	// created later is still honoured by the consumer (c).
	_, err = o.Dynamic.Resource(retirement.GVR).Get(ctx, name, metav1.GetOptions{})
	switch {
	case err == nil:
		return false, "a FenceRetirement request exists for this release"
	case !apierrors.IsNotFound(err):
		return false, fmt.Sprintf("cannot read the FenceRetirement request: %v", err)
	}
	return true, ""
}

// provisionExecFence runs the provisioner once, before the designated open.
// Never fatal. Flags are passed as -name=value, so a value can never be read
// as a flag.
func provisionExecFence(ctx context.Context, o ServiceOptions, gate execFenceReclaimGate) *execFenceProvision {
	args := []string{"-node=" + o.NodeName, "-namespace=" + o.AgentNamespace}
	if release := gate.getenv(retirement.EnvReleaseName); release != "" {
		args = append(args, "-release="+release)
	}
	reclaim, skipped := gate.reclaimRetired(ctx)
	if reclaim {
		args = append(args, "-reclaim-retired")
	}
	p := runExecFenceProvision(ctx, execFenceProvisionPath, args, execFenceProvisionTimeout)
	p.reclaimRetired, p.reclaimSkipped = reclaim, skipped
	if p.err == nil && p.outcome.ObjectSHA256 != "" {
		if object, err := rf.Object(); err == nil {
			digest := sha256.Sum256(object)
			p.objectSkew = p.outcome.ObjectSHA256 != hex.EncodeToString(digest[:])
		}
	}
	logExecFenceProvision(&p)
	return &p
}

func logExecFenceProvision(p *execFenceProvision) {
	details := []helpers.IDetails{helpers.String("reclaimRetired", fmt.Sprint(p.reclaimRetired))}
	if p.reclaimSkipped != "" {
		details = append(details, helpers.String("reclaimSkipped", p.reclaimSkipped))
	}
	if p.err != nil {
		logger.L().Warning("exec fence provisioning failed; opening the fence anyway", append(details, helpers.Error(p.err))...)
		return
	}
	o := p.outcome
	details = append(details, helpers.String("outcome", o.Outcome), helpers.String("bootID", o.BootID),
		helpers.String("recorded", fmt.Sprint(o.Recorded)))
	for _, kv := range [][2]string{{"reason", o.Reason}, {"detail", o.Detail}, {"birth", o.Birth}, {"objectSHA256", o.ObjectSHA256}, {"recordError", o.RecordError}} {
		if kv[1] != "" {
			details = append(details, helpers.String(kv[0], kv[1]))
		}
	}
	if o.Reclaimed != nil {
		details = append(details, helpers.String("reclaimed", o.Reclaimed.Kind+" "+o.Reclaimed.Set))
	}
	if o.Outcome == fenceProvisionRefused || p.objectSkew {
		logger.L().Warning("exec fence provisioning refused; opening the fence anyway", append(details, helpers.String("objectSkew", fmt.Sprint(p.objectSkew)))...)
		return
	}
	logger.L().Info("exec fence provisioned", details...)
}
