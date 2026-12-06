// Copyright 2026 The Kubescape authors
// SPDX-License-Identifier: Apache-2.0

// Package retirement lifts the exec restart fence for an authorized
// uninstall. The apiserver alone authenticates and authorizes the request:
// the FenceRetirement object named R exists only if an identity RBAC allows
// created it (in the chart, only the transient pre-delete hook ServiceAccount).
// node-agent binds the request to this install and this moment (design r8
// §1.4) and writes the sticky kernel retirement through IG. Every failure
// leaves the fence armed.
package retirement

import (
	"errors"
	"fmt"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

// The request object: cluster-scoped, status subresource (design r8 §1.2).
const (
	Group    = "kubescape.io"
	Version  = "v1alpha1"
	Resource = "fenceretirements"
	Kind     = "FenceRetirement"
)

// GVR is the request resource.
var GVR = schema.GroupVersionResource{Group: Group, Version: Version, Resource: Resource}

// Environment the chart renders (design r8 §1.4, §1.7).
const (
	// EnvName is R, "<release-namespace>.<release-name>" (agent and hook).
	EnvName = "FENCE_RETIREMENT_NAME"
	// EnvReleaseName is the Helm release name (agent and hook).
	EnvReleaseName = "FENCE_RELEASE_NAME"
	// EnvReleaseNamespace is the release namespace (hook; the agent uses its
	// own namespace from the downward API).
	EnvReleaseNamespace = "FENCE_RELEASE_NAMESPACE"
	// EnvReleaseRevision is .Release.Revision as rendered into the stored
	// hook manifest (hook only).
	EnvReleaseRevision = "RELEASE_REVISION"
)

// DaemonSetName is the only DaemonSet the MVP covers (the chart fails to
// render with multiple DaemonSets or the autoscaler).
const DaemonSetName = "node-agent"

// ReleaseConfigMapKey is the key of the dedicated ConfigMap
// "<release>-fence-release" that holds the current release revision.
const ReleaseConfigMapKey = "releaseRevision"

// ReleaseConfigMapName is the dedicated ConfigMap that no pod-template
// checksum covers, so a helm upgrade changes it without rolling the agents.
func ReleaseConfigMapName(release string) string { return release + "-fence-release" }

// RequestName is R for a release.
func RequestName(namespace, release string) string { return namespace + "." + release }

// Phases of a per-node status entry.
const (
	PhaseObserved = "Observed"
	PhaseRetired  = "Retired"
	PhaseNoGraph  = "NoGraph"
	PhaseRefused  = "Refused"
	PhaseFailed   = "Failed"
)

// Bounded reasons.
const (
	ReasonNameMismatch        = "NameMismatch"
	ReasonDeleting            = "Deleting"
	ReasonInvalidSpec         = "InvalidSpec"
	ReasonReleaseMismatch     = "ReleaseMismatch"
	ReasonNamespaceMismatch   = "NamespaceMismatch"
	ReasonDaemonSetMismatch   = "DaemonSetMismatch"
	ReasonRevisionUnavailable = "RevisionUnavailable"
	ReasonRevisionMismatch    = "RevisionMismatch"
	ReasonAPIError            = "APIError"
	ReasonGraphLocked         = "GraphLocked"
	ReasonRequestChanged      = "RequestChanged"
	ReasonRetireFailed        = "RetireFailed"
	ReasonStatusWritePending  = "StatusWritePending"
	ReasonAlreadyRetired      = "AlreadyRetired"
	// ReasonSectionLiftFailed: Config.AfterRetire (the start gate's
	// section lift) failed; retried, never Retired or NoGraph until it
	// succeeds.
	ReasonSectionLiftFailed = "SectionLiftFailed"
)

// Spec is the immutable request spec (written once by the hook).
type Spec struct {
	ReleaseNamespace string
	ReleaseName      string
	ReleaseRevision  int64
	NamespaceUID     string
	DaemonSetName    string
	DaemonSetUID     string
}

var errInvalidSpec = errors.New("invalid FenceRetirement spec")

// ParseSpec reads the spec strictly: every member present with its type, no
// other member, a positive revision.
func ParseSpec(obj *unstructured.Unstructured) (Spec, error) {
	raw, ok := obj.Object["spec"].(map[string]any)
	if !ok {
		return Spec{}, fmt.Errorf("%w: no spec object", errInvalidSpec)
	}
	strings := map[string]*string{}
	var s Spec
	strings["releaseNamespace"] = &s.ReleaseNamespace
	strings["releaseName"] = &s.ReleaseName
	strings["namespaceUID"] = &s.NamespaceUID
	strings["daemonSetName"] = &s.DaemonSetName
	strings["daemonSetUID"] = &s.DaemonSetUID
	if len(raw) != len(strings)+1 {
		return Spec{}, fmt.Errorf("%w: %d members", errInvalidSpec, len(raw))
	}
	for key, target := range strings {
		v, ok := raw[key].(string)
		if !ok || v == "" {
			return Spec{}, fmt.Errorf("%w: %s", errInvalidSpec, key)
		}
		*target = v
	}
	revision, ok := raw["releaseRevision"].(int64)
	if !ok || revision <= 0 {
		return Spec{}, fmt.Errorf("%w: releaseRevision", errInvalidSpec)
	}
	s.ReleaseRevision = revision
	return s, nil
}

// Object renders the spec as the hook creates it.
func (s Spec) Object(name string) *unstructured.Unstructured {
	return &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": Group + "/" + Version,
		"kind":       Kind,
		"metadata":   map[string]any{"name": name},
		"spec": map[string]any{
			"releaseNamespace": s.ReleaseNamespace,
			"releaseName":      s.ReleaseName,
			"releaseRevision":  s.ReleaseRevision,
			"namespaceUID":     s.NamespaceUID,
			"daemonSetName":    s.DaemonSetName,
			"daemonSetUID":     s.DaemonSetUID,
		},
	}}
}

// Entry is one node's status entry (status.nodes, a list map keyed by node).
type Entry struct {
	Node               string `json:"node"`
	NodeUID            string `json:"nodeUID,omitempty"`
	BootID             string `json:"bootID,omitempty"`
	Phase              string `json:"phase"`
	Reason             string `json:"reason,omitempty"`
	GraphBirth         string `json:"graphBirth,omitempty"`
	RequestUID         string `json:"requestUID"`
	ObservedGeneration int64  `json:"observedGeneration"`
	KernelRetired      bool   `json:"kernelRetired,omitempty"`
	LastTransitionTime string `json:"lastTransitionTime,omitempty"`
}

// Entries reads status.nodes. A malformed entry is skipped: it is never
// counted as Retired or NoGraph.
func Entries(obj *unstructured.Unstructured) []Entry {
	list, _, _ := unstructured.NestedSlice(obj.Object, "status", "nodes")
	var out []Entry
	for _, item := range list {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		e := Entry{}
		e.Node, _ = m["node"].(string)
		e.Phase, _ = m["phase"].(string)
		e.Reason, _ = m["reason"].(string)
		e.GraphBirth, _ = m["graphBirth"].(string)
		e.RequestUID, _ = m["requestUID"].(string)
		e.NodeUID, _ = m["nodeUID"].(string)
		e.BootID, _ = m["bootID"].(string)
		e.KernelRetired, _ = m["kernelRetired"].(bool)
		generation, ok := m["observedGeneration"].(int64)
		if e.Node == "" || !ok {
			continue
		}
		e.ObservedGeneration = generation
		out = append(out, e)
	}
	return out
}

func (e Entry) object() map[string]any {
	m := map[string]any{
		"node": e.Node, "phase": e.Phase, "requestUID": e.RequestUID, "observedGeneration": e.ObservedGeneration,
	}
	for key, v := range map[string]string{"nodeUID": e.NodeUID, "bootID": e.BootID, "reason": e.Reason,
		"graphBirth": e.GraphBirth, "lastTransitionTime": e.LastTransitionTime} {
		if v != "" {
			m[key] = v
		}
	}
	if e.KernelRetired {
		m["kernelRetired"] = true
	}
	return m
}
