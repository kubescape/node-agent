// Copyright 2026 The Kubescape authors
// SPDX-License-Identifier: Apache-2.0

package retirement

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"sort"
	"strconv"
	"time"

	apiequality "k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
)

// HookSubcommand is the node-agent argument that runs the pre-delete hook.
const HookSubcommand = "fence-retire-hook"

// HookConfig configures the pre-delete hook (design r8 §1.7).
type HookConfig struct {
	Name, ReleaseName, ReleaseNamespace string
	Revision                            int64
	Kube                                kubernetes.Interface
	Dynamic                             dynamic.Interface
	Out                                 io.Writer
	// Budget bounds the whole hook (default 240 s, inside the Job's 300 s).
	Budget time.Duration
	// Poll is the wait-loop period (default 2 s); Stable the least time
	// between the two identical done snapshots (default 2 s).
	Poll, Stable time.Duration
	// Forbidden bounds the 403 retry of the identity reads (RBAC cache
	// propagation after the weight -10 objects; default 10 s).
	Forbidden time.Duration
	// DeleteWait bounds the wait for a replaced stale request (default 10 s).
	DeleteWait time.Duration
	Now        func() time.Time
	Sleep      func(context.Context, time.Duration) error
}

// HookConfigFromEnv reads the rendered environment.
func HookConfigFromEnv(getenv func(string) string) (HookConfig, error) {
	cfg := HookConfig{Name: getenv(EnvName), ReleaseName: getenv(EnvReleaseName), ReleaseNamespace: getenv(EnvReleaseNamespace)}
	revision, err := strconv.ParseInt(getenv(EnvReleaseRevision), 10, 64)
	if err != nil || revision <= 0 {
		return cfg, fmt.Errorf("%s must be a positive integer", EnvReleaseRevision)
	}
	cfg.Revision = revision
	if cfg.Name == "" || cfg.ReleaseName == "" || cfg.ReleaseNamespace == "" {
		return cfg, fmt.Errorf("%s, %s and %s are required", EnvName, EnvReleaseName, EnvReleaseNamespace)
	}
	if cfg.Name != RequestName(cfg.ReleaseNamespace, cfg.ReleaseName) {
		return cfg, fmt.Errorf("%s=%q is not %q", EnvName, cfg.Name, RequestName(cfg.ReleaseNamespace, cfg.ReleaseName))
	}
	return cfg, nil
}

// HookNode is one node of the summary.
type HookNode struct {
	Node       string `json:"node"`
	Phase      string `json:"phase"`
	Reason     string `json:"reason,omitempty"`
	GraphBirth string `json:"graphBirth,omitempty"`
}

// HookSummary is the hook's one JSON output line.
type HookSummary struct {
	Request string     `json:"request"`
	UID     string     `json:"uid,omitempty"`
	Result  string     `json:"result"` // "retired" or "failed"
	Reason  string     `json:"reason,omitempty"`
	Desired int64      `json:"desiredNumberScheduled"`
	Nodes   []HookNode `json:"nodes"`
}

type hook struct {
	cfg     HookConfig
	summary HookSummary
}

// RunHook runs the hook and returns its exit code: 0 only when every target
// node reported Retired or NoGraph for this request; otherwise it deletes
// the request (best effort, so lagging nodes do not lift later) and
// returns 1. It prints one JSON summary line either way.
func RunHook(ctx context.Context, cfg HookConfig) int {
	if cfg.Budget <= 0 {
		cfg.Budget = 240 * time.Second
	}
	if cfg.Poll <= 0 {
		cfg.Poll = 2 * time.Second
	}
	if cfg.Stable <= 0 {
		cfg.Stable = 2 * time.Second
	}
	if cfg.Forbidden <= 0 {
		cfg.Forbidden = 10 * time.Second
	}
	if cfg.DeleteWait <= 0 {
		cfg.DeleteWait = 10 * time.Second
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Sleep == nil {
		cfg.Sleep = sleep
	}
	if cfg.Out == nil {
		cfg.Out = io.Discard
	}
	h := &hook{cfg: cfg, summary: HookSummary{Request: cfg.Name, Result: "failed", Nodes: []HookNode{}}}
	ctx, cancel := context.WithTimeout(ctx, cfg.Budget)
	defer cancel()
	uid, err := h.run(ctx)
	if err == nil {
		h.summary.Result = "retired"
		h.print()
		return 0
	}
	h.summary.Reason = err.Error()
	var unknown *createUnknownError
	if uid != "" || errors.As(err, &unknown) {
		// Best effort and bounded on its own: the budget may be spent.
		delCtx, cancelDel := context.WithTimeout(context.WithoutCancel(ctx), cfg.DeleteWait)
		if uid == "" {
			// The create's outcome is unknown: delete R only if it is the
			// object this hook would have created (same spec), by its UID.
			uid = h.createdUID(delCtx, unknown.want)
		}
		if uid != "" {
			if derr := cfg.Dynamic.Resource(GVR).Delete(delCtx, cfg.Name, metav1.DeleteOptions{Preconditions: &metav1.Preconditions{UID: &uid}}); derr != nil && !apierrors.IsNotFound(derr) {
				h.summary.Reason += fmt.Sprintf("; delete %s: %v", cfg.Name, derr)
			}
		}
		cancelDel()
	}
	h.print()
	return 1
}

func (h *hook) print() {
	line, _ := json.Marshal(h.summary)
	_, _ = fmt.Fprintln(h.cfg.Out, string(line))
}

// forbidden retries fn while it returns 403, for at most cfg.Forbidden.
func (h *hook) forbidden(ctx context.Context, fn func() error) error {
	deadline := h.cfg.Now().Add(h.cfg.Forbidden)
	for {
		err := fn()
		if err == nil || !apierrors.IsForbidden(err) || !h.cfg.Now().Before(deadline) {
			return err
		}
		if serr := h.cfg.Sleep(ctx, 500*time.Millisecond); serr != nil {
			return errors.Join(err, serr)
		}
	}
}

func (h *hook) run(ctx context.Context) (types.UID, error) {
	cfg := h.cfg
	// 1. Identity.
	var nsUID, dsUID types.UID
	if err := h.forbidden(ctx, func() error {
		ns, err := cfg.Kube.CoreV1().Namespaces().Get(ctx, cfg.ReleaseNamespace, metav1.GetOptions{})
		if err == nil {
			nsUID = ns.UID
		}
		return err
	}); err != nil {
		return "", fmt.Errorf("namespace %s: %w", cfg.ReleaseNamespace, err)
	}
	if err := h.forbidden(ctx, func() error {
		ds, err := cfg.Kube.AppsV1().DaemonSets(cfg.ReleaseNamespace).Get(ctx, DaemonSetName, metav1.GetOptions{})
		if err == nil {
			dsUID = ds.UID
		}
		return err
	}); err != nil {
		if apierrors.IsNotFound(err) {
			return "", errors.New("no node-agent: the fence cannot be lifted by uninstall; see break-glass")
		}
		return "", fmt.Errorf("daemonset %s: %w", DaemonSetName, err)
	}
	if nsUID == "" || dsUID == "" {
		return "", errors.New("namespace or DaemonSet has no UID")
	}
	spec := Spec{ReleaseNamespace: cfg.ReleaseNamespace, ReleaseName: cfg.ReleaseName, ReleaseRevision: cfg.Revision,
		NamespaceUID: string(nsUID), DaemonSetName: DaemonSetName, DaemonSetUID: string(dsUID)}
	// 2. Create or adopt R.
	r, err := h.createOrAdopt(ctx, spec)
	if err != nil {
		return "", err
	}
	uid := r.GetUID()
	h.summary.UID = string(uid)
	// 3. Wait.
	var last string
	var lastAt time.Time
	for {
		snapshot, done, err := h.snapshot(ctx, uid, dsUID)
		if err != nil {
			return uid, err
		}
		if done {
			now := h.cfg.Now()
			if last == snapshot && now.Sub(lastAt) >= cfg.Stable {
				return uid, nil
			}
			if last != snapshot {
				last, lastAt = snapshot, now
			}
		} else {
			last = ""
		}
		if err := cfg.Sleep(ctx, cfg.Poll); err != nil {
			return uid, fmt.Errorf("budget exhausted before every node reported Retired or NoGraph: %w", err)
		}
	}
}

// createUnknownError is a Create of R that failed with an error other than
// AlreadyExists: the request may still have been persisted.
type createUnknownError struct {
	err  error
	want *unstructured.Unstructured
}

func (e *createUnknownError) Error() string { return e.err.Error() }
func (e *createUnknownError) Unwrap() error { return e.err }

// createdUID is the UID of R when it exists, is not being deleted and has
// want's spec (the hook's own request, created although Create reported an
// error); "" otherwise or when it cannot be read.
func (h *hook) createdUID(ctx context.Context, want *unstructured.Unstructured) types.UID {
	current, err := h.cfg.Dynamic.Resource(GVR).Get(ctx, h.cfg.Name, metav1.GetOptions{})
	if err != nil || current.GetDeletionTimestamp() != nil || !apiequality.Semantic.DeepEqual(current.Object["spec"], want.Object["spec"]) {
		if err != nil && !apierrors.IsNotFound(err) {
			h.summary.Reason += fmt.Sprintf("; get %s after an unknown create: %v", h.cfg.Name, err)
		}
		return ""
	}
	return current.GetUID()
}

func (h *hook) createOrAdopt(ctx context.Context, spec Spec) (*unstructured.Unstructured, error) {
	client := h.cfg.Dynamic.Resource(GVR)
	want := spec.Object(h.cfg.Name)
	for {
		created, err := client.Create(ctx, want, metav1.CreateOptions{})
		if err == nil {
			return created, nil
		}
		if !apierrors.IsAlreadyExists(err) {
			return nil, &createUnknownError{err: fmt.Errorf("create %s: %w", h.cfg.Name, err), want: want}
		}
		current, err := client.Get(ctx, h.cfg.Name, metav1.GetOptions{})
		if apierrors.IsNotFound(err) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("get %s: %w", h.cfg.Name, err)
		}
		if current.GetDeletionTimestamp() == nil && apiequality.Semantic.DeepEqual(current.Object["spec"], want.Object["spec"]) {
			return current, nil // a retried uninstall of the same install and revision
		}
		// Stale (another install or revision): replace it, only that exact object.
		staleUID := current.GetUID()
		if err := client.Delete(ctx, h.cfg.Name, metav1.DeleteOptions{Preconditions: &metav1.Preconditions{UID: &staleUID}}); err != nil && !apierrors.IsNotFound(err) {
			return nil, fmt.Errorf("delete stale %s: %w", h.cfg.Name, err)
		}
		deadline := h.cfg.Now().Add(h.cfg.DeleteWait)
		for {
			_, err := client.Get(ctx, h.cfg.Name, metav1.GetOptions{})
			if apierrors.IsNotFound(err) {
				break
			}
			if err != nil {
				return nil, fmt.Errorf("get stale %s: %w", h.cfg.Name, err)
			}
			if !h.cfg.Now().Before(deadline) {
				return nil, fmt.Errorf("stale %s was not deleted within %s", h.cfg.Name, h.cfg.DeleteWait)
			}
			if err := h.cfg.Sleep(ctx, 500*time.Millisecond); err != nil {
				return nil, err
			}
		}
	}
}

// snapshot reads R, the DaemonSet and its pods. done: every target node has
// a Retired or NoGraph entry for this request's UID and generation, and
// there are at least desiredNumberScheduled targets.
func (h *hook) snapshot(ctx context.Context, uid, dsUID types.UID) (string, bool, error) {
	cfg := h.cfg
	r, err := cfg.Dynamic.Resource(GVR).Get(ctx, cfg.Name, metav1.GetOptions{})
	if err != nil {
		return "", false, fmt.Errorf("get %s: %w", cfg.Name, err)
	}
	if r.GetUID() != uid || r.GetDeletionTimestamp() != nil {
		return "", false, fmt.Errorf("%s was replaced or is being deleted", cfg.Name)
	}
	ds, err := cfg.Kube.AppsV1().DaemonSets(cfg.ReleaseNamespace).Get(ctx, DaemonSetName, metav1.GetOptions{})
	if err != nil {
		return "", false, fmt.Errorf("daemonset %s: %w", DaemonSetName, err)
	}
	if ds.UID != dsUID {
		return "", false, fmt.Errorf("daemonset %s was replaced", DaemonSetName)
	}
	pods, err := cfg.Kube.CoreV1().Pods(cfg.ReleaseNamespace).List(ctx, metav1.ListOptions{LabelSelector: "app=" + DaemonSetName})
	if err != nil {
		return "", false, fmt.Errorf("list pods: %w", err)
	}
	targets := map[string]bool{}
	unscheduled := 0
	for i := range pods.Items {
		owner := metav1.GetControllerOf(&pods.Items[i])
		if owner == nil || owner.UID != dsUID {
			continue
		}
		if pods.Items[i].Spec.NodeName == "" {
			unscheduled++
			continue
		}
		targets[pods.Items[i].Spec.NodeName] = true
	}
	entries := map[string]Entry{}
	for _, e := range Entries(r) {
		if _, dup := entries[e.Node]; dup {
			// A list map has unique keys; a duplicate is never trusted.
			e = Entry{Node: e.Node, Phase: "Duplicate"}
		}
		entries[e.Node] = e
		targets[e.Node] = true
	}
	nodes := make([]string, 0, len(targets))
	for node := range targets {
		nodes = append(nodes, node)
	}
	sort.Strings(nodes)
	done := unscheduled == 0 && int64(len(nodes)) >= int64(ds.Status.DesiredNumberScheduled)
	h.summary.Desired = int64(ds.Status.DesiredNumberScheduled)
	h.summary.Nodes = h.summary.Nodes[:0]
	type row struct {
		Node, Phase, Reason, Birth, UID string
		Generation                      int64
	}
	rows := make([]row, 0, len(nodes))
	for _, node := range nodes {
		e, ok := entries[node]
		phase := e.Phase
		if !ok {
			phase = "Missing"
		}
		if !ok || e.RequestUID != string(uid) || e.ObservedGeneration != r.GetGeneration() ||
			!slices.Contains([]string{PhaseRetired, PhaseNoGraph}, e.Phase) {
			done = false
		}
		h.summary.Nodes = append(h.summary.Nodes, HookNode{Node: node, Phase: phase, Reason: e.Reason, GraphBirth: e.GraphBirth})
		rows = append(rows, row{node, phase, e.Reason, e.GraphBirth, e.RequestUID, e.ObservedGeneration})
	}
	raw, _ := json.Marshal(struct {
		Desired     int32
		Unscheduled int
		Rows        []row
	}{ds.Status.DesiredNumberScheduled, unscheduled, rows})
	return string(raw), done, nil
}

// HookMain runs the hook in its pod (in-cluster credentials, the rendered
// environment) and returns the exit code. Any setup failure exits 1 without
// creating a request.
func HookMain(ctx context.Context, getenv func(string) string, out io.Writer, inCluster func() (*rest.Config, error)) int {
	fail := func(err error) int {
		line, _ := json.Marshal(HookSummary{Request: getenv(EnvName), Result: "failed", Reason: err.Error(), Nodes: []HookNode{}})
		_, _ = fmt.Fprintln(out, string(line))
		return 1
	}
	cfg, err := HookConfigFromEnv(getenv)
	if err != nil {
		return fail(err)
	}
	restConfig, err := inCluster()
	if err != nil {
		return fail(fmt.Errorf("in-cluster config: %w", err))
	}
	if cfg.Kube, err = kubernetes.NewForConfig(restConfig); err != nil {
		return fail(err)
	}
	if cfg.Dynamic, err = dynamic.NewForConfig(restConfig); err != nil {
		return fail(err)
	}
	cfg.Out = out
	return RunHook(ctx, cfg)
}
