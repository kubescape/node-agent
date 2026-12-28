package sandboxpolicy

import (
	"cmp"
	"context"
	"crypto/sha256"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"

	filepolicy "github.com/kubescape/node-agent/pkg/ebpf/gadgets/enforce_file/policy"
	netpolicy "github.com/kubescape/node-agent/pkg/ebpf/gadgets/enforce_network/policy"
	api "github.com/kubescape/storage/pkg/apis/sandbox/v1alpha1"
	"k8s.io/apimachinery/pkg/types"
)

// classifySnap is an immutable view of the configuration, for the readers
// that must not take c.mu (ClassifyPod, PodPlans): Refresh holds c.mu across
// the API listings, so a reader under c.mu would wait on the API server.
// reconcile publishes one on every path (publishClassifySnap). Nothing in it
// is modified after publication.
type classifySnap struct {
	// configSeq is the controller's configSeq when the snapshot was built.
	configSeq uint64
	// configDigest is effectiveConfigDigest of the inputs it was built from.
	configDigest [32]byte
	configError  error
	// policies are sorted by object key. A network or file section that did
	// not translate is an error of its policy.
	policies     []desiredPolicy
	classes      api.PolicyClasses
	classErrors  map[string]error
	networkPlans map[types.UID]*NetworkPlan
	filePlans    map[types.UID]*FilePlan
	clusterCIDRs ClusterCIDRs
	// pod is what PodPlansAt reads, which can lag the fields above.
	pod podInputs
}

// podInputs are the inputs of PodPlansAt: the current policies, with the
// classes and translations of the last reconcile that got past its
// configError and bindingError early returns, as main's PodPlans read
// c.classes, c.classErrors, c.networkPlans and c.filePlans. An early return
// builds the configuration for ClassifyPod only (publishClassifySnap); its
// translations must not change the PodPlans result (CodeRabbit 4803846295).
type podInputs struct {
	policies     []desiredPolicy
	classes      api.PolicyClasses
	classErrors  map[string]error
	networkPlans map[types.UID]*NetworkPlan
	filePlans    map[types.UID]*FilePlan
}

// translated returns policies with a network or file section that did not
// translate (no plan in networkPlans or filePlans) marked as an error of its
// policy: such a section fails the container binding too (see reconcile).
func translated(policies []desiredPolicy, networkPlans map[types.UID]*NetworkPlan, filePlans map[types.UID]*FilePlan) []desiredPolicy {
	out := make([]desiredPolicy, len(policies))
	for i, p := range policies {
		if p.err == nil && p.spec.Network != nil && p.spec.Mode != api.ModeOff && networkPlans[p.identity.UID] == nil {
			p.err = fmt.Errorf("network section is not translated")
		}
		if p.err == nil && p.spec.File != nil && p.spec.Mode != api.ModeOff && filePlans[p.identity.UID] == nil {
			p.err = fmt.Errorf("file section is not translated")
		}
		out[i] = p
	}
	return out
}

// publishClassifySnap builds and swaps in the classification snapshot from
// c.objects, c.clusterCIDRs and c.configError. Called with c.mu held, from
// the defer at the top of reconcile. built is the configuration reconcile
// derived, or nil when it returned early; then the snapshot is built here,
// unless the published one is already at this configSeq.
func (c *Controller) publishClassifySnap(built *configBuild) {
	prev := c.classify.Load()
	if built == nil && prev != nil && prev.configSeq == c.configSeq {
		return
	}
	// reconciled: reconcile built the configuration past its early returns.
	reconciled := built != nil
	snap := &classifySnap{configSeq: c.configSeq, configDigest: c.effectiveConfigDigest(), configError: c.configError, clusterCIDRs: c.clusterCIDRs}
	if prev != nil {
		// A copy by value: the new snapshot shares prev's maps and policy
		// slice. That is safe only because no snapshot is modified after
		// publication (translated builds a new slice); keep it so.
		snap.pod = prev.pod
	}
	if c.configError == nil {
		if built == nil {
			b := buildConfig(c.objects, c.clusterCIDRs, c.options.File)
			built = &b
		}
		snap.policies = translated(built.policies, built.networkPlans, built.filePlans)
		snap.classes, snap.classErrors = built.classes, built.classErrors
		snap.networkPlans, snap.filePlans = built.networkPlans, built.filePlans
		if reconciled {
			snap.pod = podInputs{classes: built.classes, classErrors: built.classErrors, networkPlans: built.networkPlans, filePlans: built.filePlans}
		}
		snap.pod.policies = translated(built.policies, snap.pod.networkPlans, snap.pod.filePlans)
	}
	c.classify.Store(snap)
}

// PodClass is the start-gate class of a pod. The zero value is PodUnknown.
type PodClass int

const (
	// PodUnknown: the pod cannot be classified (Reason says why).
	PodUnknown PodClass = iota
	// PodUnselected: authoritatively, no active policy selects the pod, or
	// the pod is exempt.
	PodUnselected
	// PodSelected: at least one active policy selects a container of the pod.
	PodSelected
)

func (k PodClass) String() string {
	switch k {
	case PodUnselected:
		return "Unselected"
	case PodSelected:
		return "Selected"
	}
	return "Unknown"
}

// PodShape flags the shapes of a selected pod that a pod binding cannot
// express.
type PodShape uint8

const (
	// ShapeSources: a selecting policy has ContainerProfile sources, which
	// only a container binding resolves.
	ShapeSources PodShape = 1 << iota
	// ShapeDifferentSets: the containers of the pod (init containers
	// included) get different sets of a section's policies.
	ShapeDifferentSets
	// ShapeContainerInPodCgroup: the container runs in the pod cgroup itself
	// (detected at CreateContainer by the caller).
	ShapeContainerInPodCgroup
)

// SectionPlan is the pod plan of one section (privilege, network or file):
// the policies every container of the pod gets in that section, holding only
// that section. Digest is SectionDigest(Plan, section), a memo key only:
// it lets a caller tell whether two classifications of a pod gave the same
// section plan. The backend never sees it: ConfirmPod and MarkPod take the
// Plan and compare the backend's own combination keys, so Digest must never
// be compared with a backend string.
type SectionPlan struct {
	Plan   Plan
	Digest string
	// Strict: a policy of the section is in enforce mode, or a rule or
	// default of the section overrides its mode to enforce.
	Strict bool
}

// PodClassification is the result of ClassifyPod.
type PodClassification struct {
	Class PodClass
	// Reason says why the pod is Unknown, or Unselected ("exempt").
	Reason string
	// Exempt: the exemption annotation exempts the pod (Unselected).
	//
	// A container form (<key>/container.<name>) exempts only that container
	// at CreateContainer, while RunPodSandbox may have put a pending mark on
	// the pod cgroup, which then judges the exempt container too (Strict:
	// EPERM, fail-closed). S5 must decide this case.
	Exempt bool
	// ExemptButSelected: the pod is exempt and an active policy selects it
	// (Reason names the policy). The class stays Unselected (exempt); the
	// flag is for logs, counters and alerts. Admission (N1 §3) remains the
	// place that refuses the conflict. It is evaluated only from the
	// snapshot and a cache Lookup, never a Fetch, so it is false when either
	// is unavailable.
	ExemptButSelected bool
	// The rest is set for a Selected pod only.
	// Sections holds the plan of each section whose policies are the same
	// nonempty set in every container. It is empty when Shape has
	// ShapeSources.
	Sections map[string]SectionPlan
	// Exec: a selecting policy has exec rules (an exec section or sources).
	Exec bool
	// ContainerExecStrict: a policy with exec rules that selects the
	// request's container (ClassifyRequest.Container) is Strict for exec
	// (enforce mode, or an exec rule or default overridden to enforce), as
	// ExecPlanAuditOnly classes the exec plan. Unlike Strict it ignores the
	// other sections and the pod's other containers: the start gate's
	// Audit to Strict check reads it. False with no request container.
	ContainerExecStrict bool
	// StartRetried: kubelet retries a refused start of the request's
	// container: it is not ephemeral, and its restartPolicy is not Never
	// (the container's own policy when set, else the pod's; a
	// container-level Never counts even with restartPolicyRules). False
	// with no request container.
	StartRetried bool
	// Strict: a selecting policy is gate-Strict (gateStrict): an enforce
	// policy other than an http-only one, or an Audit policy that overrides
	// a rule or default of a section other than http to enforce.
	Strict bool
	// StrictNotExec: a selecting gate-Strict policy is not Strict for exec
	// (execStrict false), so its strictness is in a section other than exec
	// and http. With no section a pod mark holds, the gate refuses such a
	// pod (D1); a pod whose gate-Strict policies are all Strict for exec is
	// admitted under the exec restart fence (owner decision 2026-12-27).
	StrictNotExec bool
	Shape         PodShape
	// Policies are the identities of the policies that select a container
	// of the pod, sorted by UID (Selected only). The start gate's status
	// attributes a pod's state to them.
	Policies []PolicyIdentity
	// Seq is the sequence of the inputs the classification read: the
	// snapshot's configSeq and the input epoch.
	Seq Seq
	// ConfigDigest identifies the effective configuration the
	// classification read (effectiveConfigDigest of its snapshot): it moves
	// only when the configuration does, unlike Seq.Config, which every
	// refresh bumps. Zero without a snapshot.
	ConfigDigest [32]byte
	// LabelsDigest identifies the pod and namespace labels the
	// classification selected with (LabelsDigest; Selected only).
	LabelsDigest [32]byte
}

// LabelsDigest identifies a pod's and its namespace's labels (nil and empty
// alike), as a classification or a binding selects with them.
func LabelsDigest(pod, namespace map[string]string) [32]byte {
	h := sha256.New()
	for _, m := range []map[string]string{pod, namespace} {
		_, _ = fmt.Fprintf(h, "%d;", len(m))
		for _, k := range slices.Sorted(maps.Keys(m)) {
			_, _ = fmt.Fprintf(h, "%d:%s=%d:%s;", len(k), k, len(m[k]), m[k])
		}
	}
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

// NRIPod is what the NRI payload says about a pod sandbox.
type NRIPod struct {
	UID         types.UID
	Namespace   string
	Name        string
	Annotations map[string]string
}

// PodContainer is a container declared in the pod spec. Kind is regular,
// init or ephemeral.
type PodContainer struct {
	Name string
	Kind string
	// RestartPolicy: the container's own restartPolicy (Always, OnFailure
	// or Never; empty when unset), which overrides the pod's. Always on an
	// init container makes it a sidecar.
	RestartPolicy string
}

// PodFacts is the API view of a pod and its namespace.
type PodFacts struct {
	UID             types.UID
	Labels          map[string]string
	Annotations     map[string]string
	Containers      []PodContainer
	NamespaceLabels map[string]string
	// RestartNever: the pod's restartPolicy is Never (kubelet does not
	// retry a failed container start).
	RestartNever bool
}

// PodSource gives ClassifyPod its inputs besides the snapshot.
type PodSource struct {
	// ExemptionKey is the configured exemption annotation key; empty: no
	// exemption. Its effective forms are those of the NRI validator:
	// <key>/container.<name>, <key>/pod and <key>, in that order.
	ExemptionKey string
	// InputEpoch reads the input epoch of the informer data. Required.
	InputEpoch func() uint64
	// Lookup reads the pod and its namespace from the informer caches; ok
	// is false when either is not cached. It must not block. Required.
	Lookup func(namespace, name string) (PodFacts, bool)
	// Fetch, when set, reads a pod the informer misses (and its namespace)
	// from the API server, bounded by ctx (the caller's deadline). S5 sets
	// it; without it a miss is Unknown.
	Fetch func(ctx context.Context, namespace, name string) (PodFacts, bool)
}

// ClassifyRequest is one classification.
type ClassifyRequest struct {
	Pod NRIPod
	// Container is the container being created (CreateContainer); empty at
	// RunPodSandbox and Synchronize.
	Container string
	// ContainerInPodCgroup: the container runs in the pod cgroup itself.
	// Set at CreateContainer only.
	ContainerInPodCgroup bool
}

const (
	// ConfigSourceAnnotation is the kubelet's pod source annotation
	// (StaticPod).
	ConfigSourceAnnotation = "kubernetes.io/config.source"
	configMirrorAnnotation = "kubernetes.io/config.mirror"
)

// StaticPod is the start gate's static-pod rule, on the runtime's pod
// annotations: kubernetes.io/config.source is set and is not "api". A static
// pod is looked up through its mirror pod, whose kubernetes.io/config.mirror
// names its kubelet UID (ClassifyPod); a missing or "api" source never is.
func StaticPod(annotations map[string]string) bool {
	src := annotations[ConfigSourceAnnotation]
	return src != "" && src != "api"
}

// ClassifyPod classifies a pod for the start gate. It reads only the
// classification snapshot and the PodSource, never c.mu, so it does not wait
// on a reconcile or the API server (except through src.Fetch, bounded by
// ctx). Callers must not hold the backend lock (b.mu) while classifying.
// The rules, in order:
//  1. the exemption annotation, from the NRI payload: Unselected (Exempt),
//     flagged ExemptButSelected when a policy selects the pod;
//  2. a static pod is classified from its mirror pod (the mirror annotation
//     names the static pod's UID), otherwise Unknown;
//  3. a pod the informer misses (or whose UID differs): src.Fetch, otherwise
//     Unknown;
//  4. no snapshot, or a configuration error: Unknown; a policy in scope for
//     the pod with an error (a SandboxPolicy of its namespace, any
//     ClusterSandboxPolicy) is Unknown, as selectorFor; a selecting policy
//     with a class or compile error: Unknown; more than
//     MaxPoliciesPerBinding policies selecting one container: Unknown;
//  5. otherwise Selected, with the shapes a pod binding cannot express, or
//     Unselected when no active policy selects a container of the pod.
func (c *Controller) ClassifyPod(ctx context.Context, req ClassifyRequest, src PodSource) PodClassification {
	// One snapshot for the classification and the digest it carries.
	snap := c.classify.Load()
	out := c.classifyPodAt(ctx, req, src, snap)
	if snap != nil {
		out.ConfigDigest = snap.configDigest
	}
	return out
}

func (c *Controller) classifyPodAt(ctx context.Context, req ClassifyRequest, src PodSource, snap *classifySnap) PodClassification {
	var configSeq uint64
	if snap != nil {
		configSeq = snap.configSeq
	}
	unknown := func(seq Seq, format string, args ...any) PodClassification {
		return PodClassification{Class: PodUnknown, Reason: fmt.Sprintf(format, args...), Seq: seq}
	}
	if src.InputEpoch == nil || src.Lookup == nil {
		return unknown(Seq{Config: configSeq}, "no pod source")
	}
	// 1. The exemption needs no other input: an exempt pod starts while the
	// API or the policies are unavailable.
	exempt, containerScoped, err := exempted(req.Pod.Annotations, src.ExemptionKey, req.Container)
	if err != nil {
		return unknown(Seq{Config: configSeq, Input: src.InputEpoch()}, "%v", err)
	}
	static := StaticPod(req.Pod.Annotations)
	matches := func(f PodFacts) bool {
		if static {
			return f.Annotations[configMirrorAnnotation] == string(req.Pod.UID) && req.Pod.UID != ""
		}
		return f.UID == req.Pod.UID && req.Pod.UID != ""
	}
	if exempt {
		out := PodClassification{Class: PodUnselected, Reason: "exempt", Exempt: true, Seq: Seq{Config: configSeq, Input: src.InputEpoch()}}
		if snap != nil && snap.configError == nil {
			if f, ok := src.Lookup(req.Pod.Namespace, req.Pod.Name); ok && matches(f) {
				// A container-form exemption exempts that container only:
				// only its selection matters.
				only := ""
				if containerScoped {
					only = req.Container
				}
				if name := selectedBy(snap, req.Pod, f, only); name != "" {
					out.ExemptButSelected = true
					out.Reason = "exempt, but selected by " + name
				}
			}
		}
		return out
	}
	// 4, first part, before any lookup: it needs no pod input, and an
	// Unknown here must not wait for a GET.
	if snap == nil {
		return unknown(Seq{Input: src.InputEpoch()}, "no classification snapshot yet")
	}
	if snap.configError != nil {
		return unknown(Seq{Config: configSeq, Input: src.InputEpoch()}, "configuration unavailable: %v", snap.configError)
	}
	// 2 and 3.
	type found struct {
		facts PodFacts
		ok    bool
	}
	got, epoch := CaptureInputs(src.InputEpoch, func() found {
		f, ok := src.Lookup(req.Pod.Namespace, req.Pod.Name)
		return found{f, ok && matches(f)}
	})
	seq := Seq{Config: configSeq, Input: epoch}
	if !got.ok && src.Fetch != nil {
		// Data read after epoch is at least as new as epoch.
		f, ok := src.Fetch(ctx, req.Pod.Namespace, req.Pod.Name)
		got = found{f, ok && matches(f)}
	}
	if !got.ok {
		if static {
			return unknown(seq, "static pod %s/%s has no mirror pod with its UID", req.Pod.Namespace, req.Pod.Name)
		}
		return unknown(seq, "pod %s/%s (%s) is not known", req.Pod.Namespace, req.Pod.Name, req.Pod.UID)
	}
	return classify(snap, req, got.facts, seq)
}

// exempted reports whether the effective exemption annotation is true, and
// whether that annotation is the container form. As the NRI default
// validator, the container form is read first, then the pod forms; a value
// that is not a boolean is an error.
//
// With no container (a pod-level classification: the sandbox, a
// reclassification), a true pod form exempts the pod only when no container
// form overrides it with anything but true: such a container is not exempt,
// and its pod's mark must stay (CodeRabbit #1241 PRRT_kwDOI35E5M7AfV3O). The
// pod is then classified as any other (fail-closed).
func exempted(annotations map[string]string, key, container string) (exempt, containerScoped bool, err error) {
	if key == "" {
		return false, false, nil
	}
	keys := []string{key + "/pod", key}
	if container != "" {
		keys = append([]string{key + "/container." + container}, keys...)
	}
	for i, k := range keys {
		if v, ok := annotations[k]; ok {
			exempt, err := strconv.ParseBool(v)
			if err != nil {
				return false, false, fmt.Errorf("invalid exemption annotation %s=%q: %w", k, v, err)
			}
			if exempt && container == "" {
				prefix := key + "/container."
				for ck, cv := range annotations {
					if strings.HasPrefix(ck, prefix) {
						if b, err := strconv.ParseBool(cv); err != nil || !b {
							return false, false, nil
						}
					}
				}
			}
			return exempt, container != "" && i == 0, nil
		}
	}
	return false, false, nil
}

// selectedBy returns "Kind namespace/name" of the first valid active policy
// that selects a container of the pod (only the container named only, when
// set), or "".
func selectedBy(snap *classifySnap, pod NRIPod, facts PodFacts, only string) string {
	for _, pc := range facts.Containers {
		if only != "" && pc.Name != only {
			continue
		}
		b := Binding{PodUID: pod.UID, Namespace: pod.Namespace, PodName: pod.Name, ContainerName: pc.Name, Kind: pc.Kind, PodLabels: facts.Labels, NamespaceLabels: facts.NamespaceLabels}
		for _, p := range snap.policies {
			if p.err == nil && p.spec.Mode != api.ModeOff && p.matches(b) {
				return p.identity.Kind + " " + p.identity.Namespace + "/" + p.identity.Name
			}
		}
	}
	return ""
}

// SectionDigest is the digest of one section (privilege, network or file)
// of a plan: the section revision of SectionBackend.split (sectionRevision).
// "" for a plan with no policy of the section, or an unknown section.
func SectionDigest(plan Plan, section string) string {
	for _, sec := range sectionParts {
		if sec.name == section {
			return sectionRevision(plan.Policies, sec.part)
		}
	}
	return ""
}

// classify applies rules 4 and 5 to a pod the informer knows.
func classify(snap *classifySnap, req ClassifyRequest, facts PodFacts, seq Seq) PodClassification {
	unknown := func(format string, args ...any) PodClassification {
		return PodClassification{Class: PodUnknown, Reason: fmt.Sprintf(format, args...), Seq: seq}
	}
	// A policy in scope with an error may select the pod: its selector or
	// sections cannot be trusted (selectorFor).
	for _, p := range snap.policies {
		if p.identity.Kind == "SandboxPolicy" && p.identity.Namespace != req.Pod.Namespace {
			continue
		}
		if p.err != nil {
			return unknown("%s %s/%s is in scope and has an error: %v", p.identity.Kind, p.identity.Namespace, p.identity.Name, p.err)
		}
	}
	if len(facts.Containers) == 0 {
		return unknown("pod %s/%s declares no container", req.Pod.Namespace, req.Pod.Name)
	}
	for _, pc := range facts.Containers {
		// "*" matches the kind "regular" only: another spelling would drop
		// the container from wildcard policies.
		if pc.Kind != "regular" && pc.Kind != "init" && pc.Kind != "ephemeral" {
			return unknown("container %s has an invalid kind %q", pc.Name, pc.Kind)
		}
	}
	if req.Container != "" && !slices.ContainsFunc(facts.Containers, func(pc PodContainer) bool { return pc.Name == req.Container }) {
		return unknown("container %s is not in the pod spec", req.Container)
	}
	out := PodClassification{Class: PodSelected, Seq: seq, LabelsDigest: LabelsDigest(facts.Labels, facts.NamespaceLabels)}
	for _, pc := range facts.Containers {
		if req.Container != "" && pc.Name == req.Container {
			// The container's policy overrides the pod's. A container-level
			// Never is not retried even with restartPolicyRules: a refused
			// start has no exit code a rule is sure to match.
			never := facts.RestartNever
			if pc.RestartPolicy != "" {
				never = pc.RestartPolicy == "Never"
			}
			out.StartRetried = pc.Kind != "ephemeral" && !never
		}
	}
	selecting := map[types.UID]PolicyIdentity{}
	// specs holds the spec of each policy selecting a container.
	specs := map[types.UID]api.PolicySpec{}
	// most is the largest number of policies selecting one container: the
	// cap is per container, as for a container binding.
	most := 0
	// perContainer holds, per container, the compiled policies that have a
	// privilege, network or file section.
	perContainer := make([][]CompiledPolicy, 0, len(facts.Containers))
	// over: a container has more than MaxPoliciesPerBinding policies.
	over := false
	for _, pc := range facts.Containers {
		b := Binding{PodUID: req.Pod.UID, Namespace: req.Pod.Namespace, PodName: req.Pod.Name, ContainerName: pc.Name, Kind: pc.Kind, PodLabels: facts.Labels, NamespaceLabels: facts.NamespaceLabels}
		var compiled []CompiledPolicy
		count := 0
		for _, p := range snap.policies {
			if p.spec.Mode == api.ModeOff || !p.matches(b) {
				continue
			}
			count++
			if count > MaxPoliciesPerBinding {
				// Unknown below: only count from here (the reason names
				// the largest count), compile nothing more.
				over = true
			}
			if over {
				continue
			}
			selecting[p.identity.UID] = p.identity
			specs[p.identity.UID] = p.spec
			out.Strict = out.Strict || p.gateStrict()
			out.StrictNotExec = out.StrictNotExec || p.gateStrict() && !p.execStrict()
			out.Exec = out.Exec || p.hasExec()
			if pc.Name == req.Container && p.execStrict() {
				out.ContainerExecStrict = true
			}
			// Before sources: a source must not hide a known class error.
			if err := policyClassError(p, snap.classErrors); err != nil {
				return unknown("policy %s/%s: class error: %v", p.identity.Namespace, p.identity.Name, err)
			}
			// Compile the authored part (without sources, which need the
			// ContainerProfile) before the sources branch too: a source must
			// not hide an authored rule that cannot compile.
			authored := p.spec
			authored.Sources = nil
			if _, err := Compile(context.Background(), p.identity, authored, snap.classes, b, nil); err != nil {
				return unknown("policy %s/%s does not compile: %v", p.identity.Namespace, p.identity.Name, err)
			}
			if len(p.spec.Sources) > 0 {
				// Needs the ContainerProfile, which only the container
				// binding resolves.
				out.Shape |= ShapeSources
				continue
			}
			cp := CompiledPolicy{Identity: p.identity, Mode: p.spec.Mode, Privilege: p.spec.Privilege.DeepCopy(), Network: snap.networkPlans[p.identity.UID], File: snap.filePlans[p.identity.UID]}
			if cp.Privilege != nil || cp.Network != nil || cp.File != nil {
				compiled = append(compiled, cp)
			}
		}
		most = max(most, count)
		perContainer = append(perContainer, compiled)
	}
	if most > MaxPoliciesPerBinding {
		return unknown("%d policies select one container of the pod (at most %d)", most, MaxPoliciesPerBinding)
	}
	if len(selecting) == 0 {
		return PodClassification{Class: PodUnselected, Reason: "unselected", Seq: seq}
	}
	for _, id := range selecting {
		out.Policies = append(out.Policies, id)
	}
	slices.SortFunc(out.Policies, func(a, b PolicyIdentity) int { return cmp.Compare(a.UID, b.UID) })
	if req.ContainerInPodCgroup {
		out.Shape |= ShapeContainerInPodCgroup
	}
	if out.Shape&ShapeSources != 0 {
		return out
	}
	out.Sections = map[string]SectionPlan{}
	for _, sec := range sectionParts {
		// The section's policies of each container, sorted by UID.
		sets := make([][]CompiledPolicy, len(perContainer))
		for i, compiled := range perContainer {
			for _, p := range compiled {
				if sec.part(p) == nil {
					continue
				}
				only := p
				for _, other := range sectionParts {
					if other.name != sec.name {
						other.strip(&only)
					}
				}
				sets[i] = append(sets[i], only)
			}
			slices.SortFunc(sets[i], func(a, b CompiledPolicy) int {
				return cmp.Compare(a.Identity.UID, b.Identity.UID)
			})
		}
		same := true
		for _, set := range sets[1:] {
			same = same && samePolicies(Plan{Policies: sets[0]}, Plan{Policies: set})
		}
		if !same {
			out.Shape |= ShapeDifferentSets
			continue
		}
		if len(sets[0]) == 0 {
			continue
		}
		plan := Plan{Policies: sets[0]}
		// The snapshot's network and file documents stay private: the
		// returned plan holds copies (CodeRabbit 4803846279).
		for i := range plan.Policies {
			plan.Policies[i].Network = plan.Policies[i].Network.deepCopy()
			plan.Policies[i].File = plan.Policies[i].File.deepCopy()
		}
		plan.Revision = digest(plan.Policies)
		strict := slices.ContainsFunc(plan.Policies, func(p CompiledPolicy) bool {
			return p.Mode == api.ModeEnforce || enforceOverride(specs[p.Identity.UID], sec.name)
		})
		// The plan holds this section only, so only it can be named. Every
		// selecting policy is valid here (an errored one in scope made the
		// pod Unknown above), so its overrides are known.
		gate, known := gateStrictSections(plan, validSpecs(snap.policies), nil, nil)
		if !known {
			return unknown("section %s: a policy's overrides are not known", sec.name)
		}
		plan.GateStrict = gate
		out.Sections[sec.name] = SectionPlan{Plan: plan, Digest: SectionDigest(plan, sec.name), Strict: strict}
	}
	return out
}

// deepCopy returns a copy of p that shares no memory with it, or nil for nil.
// A typed copy, not a JSON round trip: ClassifyPod copies every network and
// file document of a Selected pod on the NRI path, where the round trip cost
// about 0.2 ms and 1000 allocations per 128-rule pair. TestPlanDeepCopy
// fills every field by reflection, so a field added to the documents without
// a copy here fails it.
func (p *NetworkPlan) deepCopy() *NetworkPlan {
	if p == nil {
		return nil
	}
	out := *p
	for _, e := range []*netpolicy.Section{&out.Egress.Policy.Egress, &out.Egress.Policy.Listen} {
		e.DefaultOrigin = clonePtr(e.DefaultOrigin)
		e.Rules = slices.Clone(e.Rules)
		for i := range e.Rules {
			r := &e.Rules[i]
			r.Origin = clonePtr(r.Origin)
			r.CIDRs, r.Except, r.Ports = slices.Clone(r.CIDRs), slices.Clone(r.Except), slices.Clone(r.Ports)
		}
	}
	out.Report.Degraded = slices.Clone(out.Report.Degraded)
	out.Report.NotEnforced = slices.Clone(out.Report.NotEnforced)
	return &out
}

// deepCopy returns a copy of p that shares no memory with it, or nil for nil
// (see NetworkPlan.deepCopy).
func (p *FilePlan) deepCopy() *FilePlan {
	if p == nil {
		return nil
	}
	out := *p
	f := &out.Doc.Policy.File
	if f.Defaults != nil {
		defaults := make(map[string]filepolicy.Default, len(f.Defaults))
		for k, d := range f.Defaults {
			d.Origin = clonePtr(d.Origin)
			defaults[k] = d
		}
		f.Defaults = defaults
	}
	f.Rules = slices.Clone(f.Rules)
	for i := range f.Rules {
		r := &f.Rules[i]
		r.Origin = clonePtr(r.Origin)
		r.Access, r.Paths, r.Except = slices.Clone(r.Access), slices.Clone(r.Paths), slices.Clone(r.Except)
	}
	out.Report.Degraded = slices.Clone(out.Report.Degraded)
	out.Report.NotEnforced = slices.Clone(out.Report.NotEnforced)
	return &out
}

// deepCopy returns a copy of the plan that shares no memory with it.
func (p Plan) deepCopy() Plan {
	out := p
	out.GateStrict = maps.Clone(p.GateStrict)
	out.Absent = maps.Clone(p.Absent)
	out.Policies = slices.Clone(p.Policies)
	for i := range out.Policies {
		c := &out.Policies[i]
		c.Exec = *c.Exec.DeepCopy()
		c.Privilege = c.Privilege.DeepCopy()
		c.Network, c.File = c.Network.deepCopy(), c.File.deepCopy()
	}
	return out
}

func clonePtr[T any](v *T) *T {
	if v == nil {
		return nil
	}
	out := *v
	return &out
}

// gateStrict reports whether p makes a pod it selects Strict for the start
// gate. An enforce policy whose only section is http does not: no pod mark
// holds http, and the gateway binds the pod after it starts, as without the
// gate (owner decision, 2026-12-03 batch 7 F2). Any other enforce policy
// does, including one with no section at all. An Audit policy does when a
// rule or default of a section other than http overrides its mode to
// enforce, as the exec fence classes an Audit policy with an enforce exec
// rule Strict (fenceCandidate, igbackend.ExecFenceMode).
//
// p.spec is the spec after expandIdentity, which removes the identity
// section (s.Identity is always nil here): whether it had one, recorded
// before the removal, and what it requested are in p.identityStatus. An
// identity section counts even when it expands to nothing (an allow default
// with no rules), so an enforce policy with identity, alone or next to http, is
// Strict; with no section a pod mark holds, the gate refuses its pod (D1)
// unless every gate-Strict policy of the pod is Strict for exec
// (StrictNotExec).
func (p desiredPolicy) gateStrict() bool {
	s := p.spec
	switch s.Mode {
	case api.ModeEnforce:
		httpOnly := s.HTTP != nil && s.Exec == nil && s.File == nil && s.Network == nil && s.Privilege == nil && !p.identityStatus.Section && len(s.Sources) == 0
		return !httpOnly
	case api.ModeAudit:
		return p.identityStatus.EnforceOverride || slices.ContainsFunc([]string{sectionExec, SectionPrivilege, SectionNetwork, SectionFile}, func(section string) bool {
			return enforceOverride(s, section)
		})
	}
	return false
}

// execStrict reports whether p makes its containers' exec class Strict:
// it has exec rules and is enforce, or Audit with an exec rule or default
// overridden to enforce. A policy that failed to decode is Strict
// (fail-closed, as hasExec).
func (p desiredPolicy) execStrict() bool {
	if !p.hasExec() {
		return false
	}
	return p.err != nil || p.spec.Mode == api.ModeEnforce || enforceOverride(p.spec, sectionExec)
}

// gateClass is p's start-gate class for status writers (WithPolicyGate). A
// policy that failed to decode or validate is Strict (fail-closed).
func (p desiredPolicy) gateClass() PolicyGateClass {
	switch {
	case p.err != nil:
		return PolicyGateStrict
	case p.spec.Mode == api.ModeOff:
		return PolicyGateOff
	case p.gateStrict():
		return PolicyGateStrict
	}
	return PolicyGateAudit
}

// sectionExec is the exec section for enforceOverride; it has no SectionPlan.
const sectionExec = "exec"

// enforceOverride reports whether a rule or the default of a section of spec
// overrides the policy mode to enforce. http is not checked: it never makes
// a pod gate-Strict (owner decision batch 7 F2). An expanded spec has no
// identity section (identityReport.EnforceOverride).
func enforceOverride(spec api.PolicySpec, section string) bool {
	var modes []api.RuleMode
	switch section {
	case sectionExec:
		if s := spec.Exec; s != nil {
			modes = append(modes, s.DefaultMode)
			for _, r := range s.Rules {
				modes = append(modes, r.Mode)
			}
		}
	case SectionPrivilege:
		if s := spec.Privilege; s != nil {
			modes = append(modes, s.DefaultMode)
			for _, r := range s.Rules {
				modes = append(modes, r.Mode)
			}
		}
	case SectionNetwork:
		if s := spec.Network; s != nil {
			if m := s.DefaultMode; m != nil {
				modes = append(modes, m.Egress, m.Listen)
			}
			for _, r := range s.Rules {
				modes = append(modes, r.Mode)
			}
		}
	case SectionFile:
		if s := spec.File; s != nil {
			modes = append(modes, s.DefaultMode)
			if m := s.DefaultModeByAccess; m != nil {
				modes = append(modes, m.Read, m.Write, m.Create, m.Delete, m.Rename, m.Chmod, m.ExecMap)
			}
			for _, r := range s.Rules {
				modes = append(modes, r.Mode)
			}
		}
	}
	return slices.Contains(modes, api.RuleEnforce)
}
