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
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	rf "github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/restartfence"
	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy/retirement"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// The active fence runs IG's node-local provisioner (cmd/fence-provision,
// built with fence_retirement_helper,fence_retirement_provisioner from the
// same IG module as this binary) as a child process before it opens the
// fence, so the graph-creation code is never linked into the serving binary.
// The command creates a pristine graph and its per-boot record under
// /run/kubescape/fence-enrollment-v1/ (or finds them: no-op), or refuses. It
// never changes an armed or registered graph. A transient result (the
// command failed or timed out, or refused "canceled") is retried, at most
// execFenceProvisionAttempts runs within execFenceProvisionBudget; any other
// outcome is final. Whatever the last run did, the agent goes on to
// OpenDesignated: a refusal, a crash, a non-zero exit or a timeout never
// blocks or restarts the agent; the open and the fallback classification
// (classifyExecFenceRefusal) decide, once per process, and statuses only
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
	// execFenceProvisionAttempts caps the runs of the command per start.
	execFenceProvisionAttempts = 3
	// execFenceProvisionBudget bounds provisioning as a whole, from before
	// the reclaim gate to the end of the last run: the gate's API reads plus
	// one run's worst case (85 s). A run after the first starts only if its
	// own worst case (execFenceProvisionTimeout + execFenceProvisionWaitDelay)
	// still ends within the budget, so a run's bound is never shortened (the
	// command is never killed before its own 60 s bound) and retries never
	// lengthen the worst case.
	execFenceProvisionBudget = execFenceReclaimAPITimeout + execFenceProvisionTimeout + execFenceProvisionWaitDelay
	// execFenceProvisionPath is where the image ships the command
	// (build/Dockerfile). Fixed, not configurable: it must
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

	// fenceProvisionCanceled: the command's own bound (or a signal) ended
	// its run before it decided; the only refusal that is retried.
	fenceProvisionCanceled = "canceled"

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
	// attempts is the number of runs this result is the last of (0 or 1:
	// one run).
	attempts int
}

// transient reports a result worth another run: the command failed (could
// not start, crashed, exited non-zero, timed out, printed no valid outcome)
// or refused "canceled". Every other refusal (unsupported-*, retired,
// stale-record, unadoptable-graph, pending-set, graph-without-record,
// foreign-entry, record-mismatch, graph-parent, ...) and every success is
// final.
func (p *execFenceProvision) transient() bool {
	return p.err != nil || (p.outcome.Outcome == fenceProvisionRefused && p.outcome.Reason == fenceProvisionCanceled)
}

// attemptsNote is " after N attempts" for a result of more than one run.
func (p *execFenceProvision) attemptsNote() string {
	if p.attempts > 1 {
		return fmt.Sprintf(" after %d attempts", p.attempts)
	}
	return ""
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
		return "fence-provision failed" + p.attemptsNote() + ": " + p.err.Error()
	}
	s := "fence-provision " + p.outcome.Outcome
	if p.outcome.Reason != "" {
		s += " " + p.outcome.Reason
	}
	s += p.attemptsNote()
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

// execFenceProvisionBackoff[i] is the pause before run i+2.
var execFenceProvisionBackoff = [execFenceProvisionAttempts - 1]time.Duration{1 * time.Second, 2 * time.Second}

// provisionClock is the retry's clock (replaced in tests).
var provisionClock = struct {
	now   func() time.Time
	sleep func(context.Context, time.Duration) error
}{time.Now, sleepContext}

// provisionExecFence runs the provisioner before the fence open,
// retrying a transient result (see transient) at most
// execFenceProvisionAttempts runs in all, within execFenceProvisionBudget.
// The reclaim gate is decided once, before the first run, and every run gets
// the same flags: a retry never re-reads the API, so the uninstall-race
// reasoning of reclaimRetired holds unchanged. Never fatal. Flags are passed
// as -name=value, so a value can never be read as a flag.
func provisionExecFence(ctx context.Context, o ServiceOptions, gate execFenceReclaimGate) *execFenceProvision {
	deadline := provisionClock.now().Add(execFenceProvisionBudget)
	args := []string{"-node=" + o.NodeName, "-namespace=" + o.AgentNamespace}
	if release := gate.getenv(retirement.EnvReleaseName); release != "" {
		args = append(args, "-release="+release)
	}
	reclaim, skipped := gate.reclaimRetired(ctx)
	if reclaim {
		args = append(args, "-reclaim-retired")
	}
	for attempt := 1; ; attempt++ {
		p := runExecFenceProvision(ctx, execFenceProvisionPath, args, execFenceProvisionTimeout)
		p.attempts = attempt
		p.reclaimRetired, p.reclaimSkipped = reclaim, skipped
		if p.err == nil && p.outcome.ObjectSHA256 != "" {
			if object, err := rf.Object(); err == nil {
				digest := sha256.Sum256(object)
				p.objectSkew = p.outcome.ObjectSHA256 != hex.EncodeToString(digest[:])
			}
		}
		backoff, final := time.Duration(0), ""
		switch {
		case !p.transient():
		case attempt == execFenceProvisionAttempts:
			final = fmt.Sprintf("%d attempts made", attempt)
		case ctx.Err() != nil:
			final = "the start was canceled"
		default:
			backoff = execFenceProvisionBackoff[attempt-1]
			if provisionClock.now().Add(backoff + execFenceProvisionTimeout + execFenceProvisionWaitDelay).After(deadline) {
				backoff, final = 0, fmt.Sprintf("another attempt would not end within the %s provisioning budget", execFenceProvisionBudget)
			}
		}
		logExecFenceProvision(&p, backoff, final)
		if backoff == 0 || provisionClock.sleep(ctx, backoff) != nil {
			return &p
		}
	}
}

// logExecFenceProvision logs one run. retryIn > 0: it is retried after that
// pause; otherwise the fence is opened next, and final (for a transient
// result) says why it was not retried.
func logExecFenceProvision(p *execFenceProvision, retryIn time.Duration, final string) {
	next := "opening the fence anyway"
	if retryIn > 0 {
		next = "retrying in " + retryIn.String()
	}
	details := []helpers.IDetails{helpers.Int("attempt", p.attempts), helpers.String("reclaimRetired", fmt.Sprint(p.reclaimRetired))}
	if p.reclaimSkipped != "" {
		details = append(details, helpers.String("reclaimSkipped", p.reclaimSkipped))
	}
	if final != "" {
		details = append(details, helpers.String("notRetried", final))
	}
	if p.err != nil {
		logger.L().Warning("exec fence provisioning failed; "+next, append(details, helpers.Error(p.err))...)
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
		logger.L().Warning("exec fence provisioning refused; "+next, append(details, helpers.String("objectSkew", fmt.Sprint(p.objectSkew)))...)
		return
	}
	logger.L().Info("exec fence provisioned", details...)
}

// execFenceObjectEnvPrefix names the chart's declared fence object digests,
// one per architecture (nodeAgent.sandboxPolicy.fenceRetirement
// .fenceObjectSHA256.<arch>): FENCE_OBJECT_SHA256_AMD64 and
// FENCE_OBJECT_SHA256_ARM64, rendered for each entry when fenceRetirement is
// enabled. A node compares only its own architecture's entry.
const execFenceObjectEnvPrefix = "FENCE_OBJECT_SHA256_"

// execFenceObjectLegacyEnv is the single digest (the amd64 entry) older
// charts rendered. It is ignored: one digest cannot describe a fleet of two
// architectures, and the chart's version guard requires a node-agent that
// reads the per-architecture entries. A chart that renders it alone (an older
// chart) gets a Warning; beside the per-architecture entries it stays silent.
const execFenceObjectLegacyEnv = "FENCE_OBJECT_SHA256"

// execFenceObjectArches are the architectures the chart can declare a fence
// object for (IG embeds one per architecture).
var execFenceObjectArches = []string{"amd64", "arm64"}

// execFenceObjectArchCheck is execFenceObjectCheck for this node's
// architecture arch. The chart declares nothing when it renders no
// per-architecture entry (the check does not run); when it declares other
// architectures but not arch, this node's fence object is not covered by the
// chart's upgrade guard, and the mismatch names the missing entry and the
// image's digest to set (reported as a mismatch, reporting only).
func execFenceObjectArchCheck(getenv func(string) string, arch string, imageDigest func() (string, error), provision *execFenceProvision) string {
	var declaredArches []string
	for _, a := range execFenceObjectArches {
		if getenv(execFenceObjectEnvPrefix+strings.ToUpper(a)) != "" {
			declaredArches = append(declaredArches, a)
		}
	}
	if len(declaredArches) == 0 {
		if legacy := getenv(execFenceObjectLegacyEnv); legacy != "" {
			logger.L().Warning("exec fence object digest "+execFenceObjectLegacyEnv+" is ignored: this node-agent reads "+execFenceObjectEnvPrefix+"<ARCH> (fenceObjectSHA256 per architecture)", helpers.String("arch", arch))
		}
		return ""
	}
	declared := getenv(execFenceObjectEnvPrefix + strings.ToUpper(arch))
	if declared != "" {
		return execFenceObjectCheck("fenceObjectSHA256."+arch, declared, imageDigest, provision)
	}
	image, err := imageDigest()
	set := "the digest documented for this node-agent release"
	if err == nil && image != "" {
		set = image
	}
	var provisioned string
	if provision != nil && provision.err == nil {
		provisioned = provision.outcome.ObjectSHA256
	}
	logger.L().Warning("exec fence object digest: the chart declares none for this architecture", helpers.String("arch", arch), helpers.String("declared", strings.Join(declaredArches, ",")), helpers.String("image", image), helpers.String("provisioned", provisioned))
	if set == image && provisioned != "" && provisioned != image {
		// The image is skewed too: a chart entry alone cannot fix adoption.
		return fmt.Sprintf("chart fenceObjectSHA256 has no %s entry (it declares %s); node-agent's fence object %s is not fence-provision's %s: %s, then set fenceObjectSHA256.%s to its digest", arch, strings.Join(declaredArches, ", "), shortDigest(image), shortDigest(provisioned), execFenceSkewedAdvice, arch)
	}
	return fmt.Sprintf("chart fenceObjectSHA256 has no %s entry (it declares %s): the chart's upgrade guard does not protect this node's fence object, and a graph from another object cannot be adopted (%s until a reboot); set fenceObjectSHA256.%s to %s", arch, strings.Join(declaredArches, ", "), ExecFenceOrphanedReason, arch, set)
}

// execFenceObjectDigest is the hex sha256 of the fence object this binary
// embeds (replaced in tests).
var execFenceObjectDigest = func() (string, error) {
	object, err := rf.Object()
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(object)
	return hex.EncodeToString(digest[:]), nil
}

var execFenceDigestPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

// execFenceSkewedAdvice is the remedy when the image is skewed (its two
// binaries embed different fence objects): no chart value helps, the image
// must be replaced.
const execFenceSkewedAdvice = "the image's two binaries embed different fence objects, so graphs fence-provision creates cannot be adopted (" + ExecFenceOrphanedReason + " until a reboot); deploy an image whose binaries share one inspektor-gadget version"

// execFenceObjectCheck is the active fence's start-time check of the chart's
// declared fence object digest (declared, read once, from the chart value
// key, such as fenceObjectSHA256.arm64, which the message names) against
// this image's embedded object and, when present, fence-provision's reported
// one. It
// returns the ExecFenceObjectMismatch message, "" when nothing is declared
// or everything matches (or no object is embedded and fence-provision
// reported none), and logs a problem once at Warning. Reporting only: the
// provisioner's own object skew (execFenceProvision.objectSkew) is unchanged.
func execFenceObjectCheck(key, declared string, imageDigest func() (string, error), provision *execFenceProvision) string {
	if declared == "" {
		return ""
	}
	image, err := imageDigest()
	if err != nil {
		// Only the provisioner's reported object can still be compared;
		// say why the image side of the check did not run.
		logger.L().Warning("exec fence object digest check cannot read this image's fence object; comparing the chart's digest with fence-provision's only", helpers.String("declared", declared), helpers.Error(err))
		image = ""
	}
	const consequence = "the chart's upgrade guard did not protect this upgrade, and a graph from another object cannot be adopted (" + ExecFenceOrphanedReason + " until a reboot); "
	guard := consequence + "set " + key + " to the image's digest"
	imageSide := "this node-agent image's fence object (sha256 " + image + ")"
	if image == "" {
		// No digest to recommend: point at the release's documented one.
		guard = consequence + "set " + key + " to the digest documented for this node-agent release"
		imageSide = "the documented digest (this image's own fence object digest is unavailable)"
	}
	var provisioned string
	if provision != nil && provision.err == nil {
		provisioned = provision.outcome.ObjectSHA256
	}
	skewed := execFenceSkewedAdvice
	skew := image != "" && provisioned != "" && provisioned != image
	if !execFenceDigestPattern.MatchString(declared) {
		logger.L().Warning("exec fence object digest declared by the chart is malformed", helpers.String("declared", declared), helpers.String("image", image), helpers.String("provisioned", provisioned))
		if skew {
			// A malformed value never hides the image's own skew.
			return fmt.Sprintf("chart %s %s is malformed; node-agent's fence object %s is not fence-provision's %s: %s, then set %s to its digest", key, quotePreview(declared, execFenceDeclaredPreview), shortDigest(image), shortDigest(provisioned), skewed, key)
		}
		return fmt.Sprintf("chart %s %s is malformed (not 64 lowercase hex) and cannot match %s: %s", key, quotePreview(declared, execFenceDeclaredPreview), imageSide, guard)
	}
	var mismatched []string
	if image != "" && image != declared {
		mismatched = append(mismatched, "this node-agent image's fence object (sha256 "+image+")")
	}
	if provisioned != "" && provisioned != declared && provisioned != image {
		mismatched = append(mismatched, "fence-provision's object (sha256 "+shortDigest(provisioned)+")")
	}
	if len(mismatched) == 0 {
		return ""
	}
	logger.L().Warning("exec fence object digest declared by the chart does not match the fence object", helpers.String("declared", declared), helpers.String("image", image), helpers.String("provisioned", provisioned))
	if skew && image == declared {
		// Only fence-provision differs: the chart is right.
		return fmt.Sprintf("chart %s %s matches this node-agent's fence object but not fence-provision's (sha256 %s): %s", key, shortDigest(declared), shortDigest(provisioned), skewed)
	}
	if skew {
		// The chart differs from node-agent's object too (it may match
		// fence-provision's): the image and the chart both need fixing.
		return fmt.Sprintf("chart %s %s does not match node-agent's fence object (sha256 %s); fence-provision's is %s: %s, then set %s to its digest", key, shortDigest(declared), shortDigest(image), shortDigest(provisioned), skewed, key)
	}
	// Only the image's digest, the value to set, is given in full; the
	// others are prefixes (the Warning above has them in full), so the
	// message fits after the ExecFenceRetired one in the 512-character
	// condition message.
	against := strings.Join(mismatched, " or ")
	if image == "" {
		against += " (this image's own fence object digest is unavailable)"
	}
	return fmt.Sprintf("chart %s %s does not match %s: %s", key, shortDigest(declared), against, guard)
}

// execFenceDeclaredPreview bounds a malformed declared value in the
// condition message (quoted, escapes included).
const execFenceDeclaredPreview = 40

// shortDigest is a digest's first 12 hex characters and an ellipsis.
func shortDigest(d string) string {
	if len(d) <= 12 {
		return d
	}
	return d[:12] + "..."
}

// quotePreview quotes s like %q, but cuts the quoted text (escapes
// included, never inside one) at max bytes and marks the cut with "...".
// %.Nq bounds the input's runes, not the escaped output: N backslashes
// quote to 2N characters.
func quotePreview(s string, max int) string {
	var b strings.Builder
	for i := 0; i < len(s); {
		_, size := utf8.DecodeRuneInString(s[i:])
		q := strconv.Quote(s[i : i+size])
		piece := q[1 : len(q)-1]
		if b.Len()+len(piece) > max {
			return `"` + b.String() + `..."`
		}
		b.WriteString(piece)
		i += size
	}
	return `"` + b.String() + `"`
}
