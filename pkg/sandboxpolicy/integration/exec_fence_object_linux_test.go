//go:build linux

// Copyright 2026 The Kubescape authors
// SPDX-License-Identifier: Apache-2.0

package integration

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	goruntime "runtime"
	"strings"
	"testing"
	"unicode/utf8"

	rf "github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/restartfence"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
	api "github.com/kubescape/storage/pkg/apis/sandbox/v1alpha1"
	"golang.org/x/sys/unix"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

var (
	digestImage = strings.Repeat("a", 64)
	digestOther = strings.Repeat("b", 64)
	digestThird = strings.Repeat("c", 64)
)

func imageDigest(d string, err error) func() (string, error) {
	return func() (string, error) { return d, err }
}

func provisionedObject(d string) *execFenceProvision {
	return &execFenceProvision{outcome: fenceProvisionOutcome{Outcome: fenceProvisionNoOp, ObjectSHA256: d}}
}

func TestExecFenceObjectCheck(t *testing.T) {
	for _, tc := range []struct {
		name      string
		declared  string
		image     func() (string, error)
		provision *execFenceProvision
		want      []string // substrings; nil: no mismatch
		notWant   []string
	}{
		{name: "unset", image: imageDigest(digestImage, nil)},
		{name: "unset with a skewed provisioner", image: imageDigest(digestImage, nil), provision: provisionedObject(digestOther)},
		{name: "match", declared: digestImage, image: imageDigest(digestImage, nil), provision: provisionedObject(digestImage)},
		{name: "match without a provisioning run", declared: digestImage, image: imageDigest(digestImage, nil)},
		{name: "no embedded object and no reported one", declared: digestImage, image: imageDigest("", errors.New("no fence object for this architecture"))},
		{name: "mismatch with the image", declared: digestOther, image: imageDigest(digestImage, nil),
			want: []string{"chart fenceObjectSHA256.amd64 " + digestOther[:12] + "... does not match this node-agent image's fence object (sha256 " + digestImage + ")", "upgrade guard did not protect this upgrade", "cannot be adopted (ExecFenceOrphaned until a reboot)", "set fenceObjectSHA256.amd64 to the image's digest"}},
		{name: "mismatch with the provisioner only", declared: digestImage, image: imageDigest(digestImage, nil), provision: provisionedObject(digestOther),
			// Copilot on #1210: the chart is right here, so the message
			// never tells the operator to change it.
			want: []string{"chart fenceObjectSHA256.amd64 " + digestImage[:12] + "... matches this node-agent's fence object but not fence-provision's (sha256 " + digestOther[:12] + "...)",
				"embed different fence objects", "deploy an image whose binaries share one inspektor-gadget version"},
			notWant: []string{"set fenceObjectSHA256"}},
		{name: "mismatch with both", declared: digestThird, image: imageDigest(digestImage, nil), provision: provisionedObject(digestOther),
			// Copilot on #1210: the image is skewed too, so the chart fix
			// alone is never the advice.
			want: []string{"chart fenceObjectSHA256.amd64 " + digestThird[:12] + "... does not match node-agent's fence object (sha256 " + digestImage[:12] + "...); fence-provision's is " + digestOther[:12] + "...",
				"embed different fence objects", "deploy an image whose binaries share one inspektor-gadget version, then set fenceObjectSHA256.amd64 to its digest"},
			notWant: []string{"to the image's digest"}},
		{name: "chart matches only fence-provision", declared: digestOther, image: imageDigest(digestImage, nil), provision: provisionedObject(digestOther),
			want:    []string{"does not match node-agent's fence object (sha256 " + digestImage[:12] + "...)", "embed different fence objects", "then set fenceObjectSHA256.amd64 to its digest"},
			notWant: []string{"to the image's digest"}},
		{name: "a failed provisioning run is not compared", declared: digestImage, image: imageDigest(digestImage, nil), provision: &execFenceProvision{err: errors.New("crashed"), outcome: fenceProvisionOutcome{ObjectSHA256: digestOther}}},
		{name: "malformed: uppercase", declared: strings.ToUpper(digestImage), image: imageDigest(digestImage, nil),
			want: []string{`chart fenceObjectSHA256.amd64 "` + strings.ToUpper(digestImage)[:40] + `..." is malformed`, "sha256 " + digestImage, "set fenceObjectSHA256.amd64 to the image's digest"}},
		// Copilot on #1210: without the image's digest no message prints
		// an empty digest or recommends it.
		{name: "malformed, image digest unavailable", declared: "abc", image: imageDigest("", errors.New("no fence object for this architecture")),
			want:    []string{`"abc" is malformed`, "this image's own fence object digest is unavailable", "set fenceObjectSHA256.amd64 to the digest documented for this node-agent release"},
			notWant: []string{"(sha256 )", "to the image's digest"}},
		{name: "provisioner mismatch, image digest unavailable", declared: digestImage, image: imageDigest("", errors.New("no fence object for this architecture")), provision: provisionedObject(digestOther),
			want:    []string{"does not match fence-provision's object (sha256 " + digestOther[:12] + "...) (this image's own fence object digest is unavailable)", "set fenceObjectSHA256.amd64 to the digest documented for this node-agent release"},
			notWant: []string{"(sha256 )", "to the image's digest", "matches this node-agent's fence object"}},
		// Copilot on #1210: a malformed value never hides image skew.
		{name: "malformed, image skewed", declared: "abc", image: imageDigest(digestImage, nil), provision: provisionedObject(digestOther),
			want:    []string{`"abc" is malformed`, "node-agent's fence object " + digestImage[:12] + "... is not fence-provision's " + digestOther[:12] + "...", "embed different fence objects", "then set fenceObjectSHA256.amd64 to its digest"},
			notWant: []string{"to the image's digest"}},
		{name: "malformed: short", declared: "abc", image: imageDigest(digestImage, nil), want: []string{`"abc" is malformed`}},
		{name: "malformed: long value is capped", declared: strings.Repeat("x", 2000), image: imageDigest(digestImage, nil), want: []string{"is malformed", "set fenceObjectSHA256.amd64 to the image's digest"}},
		// Copilot on #1210: %.80q bounded the input, not the escapes, so 80
		// backslashes quoted to 160 characters and pushed the guidance past
		// the bound. The preview is cut on whole escapes.
		{name: "malformed: escape-heavy value is capped", declared: strings.Repeat(`\`, 2000), image: imageDigest(digestImage, nil),
			want: []string{`chart fenceObjectSHA256.amd64 "` + strings.Repeat(`\\`, 20) + `..." is malformed`, "set fenceObjectSHA256.amd64 to the image's digest"}},
		{name: "malformed: multi-byte value is cut on a whole escape", declared: strings.Repeat("\x00é", 100), image: imageDigest(digestImage, nil),
			want: []string{`chart fenceObjectSHA256.amd64 "` + strings.Repeat(`\x00é`, 6) + `\x00..." is malformed`}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := execFenceObjectCheck("fenceObjectSHA256.amd64", tc.declared, tc.image, tc.provision)
			if (tc.want == nil) != (got == "") {
				t.Fatalf("check = %q, want mismatch %v", got, tc.want != nil)
			}
			for _, w := range tc.want {
				if !strings.Contains(got, w) {
					t.Fatalf("message %q lacks %q", got, w)
				}
			}
			for _, w := range tc.notWant {
				if strings.Contains(got, w) {
					t.Fatalf("message %q has %q", got, w)
				}
			}
			if len(got) >= api.MaxStatusDiagnosticLength {
				t.Fatalf("message is %d chars, over the status bound", len(got))
			}
		})
	}
}

func stubObjectEnv(t *testing.T, declared string) {
	t.Helper()
	saved, savedDigest := fenceRetirementGetenv, execFenceObjectDigest
	fenceRetirementGetenv = func(k string) string {
		if k == execFenceObjectEnvPrefix+strings.ToUpper(goruntime.GOARCH) {
			return declared
		}
		return ""
	}
	execFenceObjectDigest = imageDigest(digestImage, nil)
	t.Cleanup(func() { fenceRetirementGetenv, execFenceObjectDigest = saved, savedDigest })
}

// The check is reporting only and active-mode only: with the fence active
// the wiring (class, cause, controller fence) is the same with or without a
// mismatching declaration; a dormant fence ignores the declaration.
func TestServiceExecFenceObjectCheckByMode(t *testing.T) {
	prevFs := fenceFsType
	fenceFsType = func(string) (int64, error) { return unix.BPF_FS_MAGIC, nil }
	t.Cleanup(func() { fenceFsType = prevFs })
	stubFenceStatDev(t, func(string) (uint64, error) { return 1, nil })
	roots := map[bool][2]string{}
	for _, leftover := range []bool{false, true} {
		host, adopt := t.TempDir(), t.TempDir()
		if leftover {
			if err := os.MkdirAll(filepath.Join(host, execFenceParent, "fence-v3-enrolled-v1"), 0o700); err != nil {
				t.Fatal(err)
			}
		}
		roots[leftover] = [2]string{host, adopt}
	}
	wire := func(t *testing.T, declared string, leftover bool) *ExecFenceManager {
		stubObjectEnv(t, declared)
		host, adopt := roots[leftover][0], roots[leftover][1]
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		fence, _, controllerFence, err := serviceExecFence(ctx, host, filepath.Join(adopt, "kubescape"), "/", &fenceStatusCapture{}, func(context.Context) *execFenceProvision { return nil })
		if err != nil || controllerFence != nil {
			t.Fatalf("wiring: %v %v", controllerFence, err)
		}
		return fence
	}
	t.Run("active", func(t *testing.T) {
		stubExecFenceGate(t, sandboxpolicy.ExecFenceGate{Active: true})
		for _, leftover := range []bool{false, true} {
			plain := wire(t, "", leftover)
			checked := wire(t, digestOther, leftover)
			pc, pcause := plain.Fallback()
			cc, ccause := checked.Fallback()
			if plain.ObjectMismatch() != "" || checked.ObjectMismatch() == "" || pc != cc || pcause != ccause || plain.Adopted() != checked.Adopted() {
				t.Fatalf("leftover %v: plain %v %q %q, checked %v %q %q", leftover, pc, pcause, plain.ObjectMismatch(), cc, ccause, checked.ObjectMismatch())
			}
			if wire(t, digestImage, leftover).ObjectMismatch() != "" {
				t.Fatal("a matching declaration reported a mismatch")
			}
		}
	})
	t.Run("dormant", func(t *testing.T) {
		stubExecFenceGate(t, sandboxpolicy.ExecFenceGate{})
		if fence := wire(t, digestOther, false); fence != nil {
			t.Fatalf("dormant without a leftover: fence %+v", fence)
		}
		if fence := wire(t, digestOther, true); fence == nil || fence.ObjectMismatch() != "" {
			t.Fatalf("dormant with a leftover: fence %+v, want no mismatch", fence)
		}
	})
}

type objectFence struct {
	fallbackFence
	mismatch string
}

func (f objectFence) ObjectMismatch() string { return f.mismatch }

func writeObjectFence(t *testing.T, f execFenceStatus, degraded *metav1.Condition) *api.NodeStatus {
	t.Helper()
	conditions := []metav1.Condition{{Type: "Ready", Status: metav1.ConditionTrue, Reason: "Reconciled", Message: "engine ready"}}
	if degraded != nil {
		conditions = append(conditions, *degraded)
	}
	capture := &fenceStatusCapture{}
	report := &api.SandboxPolicyNodeStatus{Status: &api.NodeStatus{AppliedGeneration: 5, Conditions: conditions}}
	if err := (execFenceStatusWriter{inner: capture, fence: f}).WriteStatus(context.Background(), report); err != nil {
		t.Fatal(err)
	}
	return capture.last.Status
}

// ExecFenceObjectMismatch merges into Degraded with the other fence reasons,
// right after ExecFenceRetired, and never changes Ready.
func TestExecFenceObjectMismatchStatus(t *testing.T) {
	const mismatch = "the chart's fenceObjectSHA256 differs"
	refusal := errors.New("adoption refused")
	for _, tc := range []struct {
		name       string
		fence      fallbackFence
		readyFalse string // "" Ready stays True
		reason     string
	}{
		{"adopted", fallbackFence{}, "", "ExecFenceObjectMismatch"},
		{"orphaned", fallbackFence{refusal: refusal, fallback: execFenceOrphaned, cause: "enrollment mismatch"}, "ExecFenceOrphaned", "ExecFenceObjectMismatch,ExecFenceOrphaned"},
		{"unavailable", fallbackFence{refusal: refusal, fallback: execFenceUnavailable, cause: "not provisioned"}, "", "ExecFenceObjectMismatch,ExecFenceUnavailable"},
		{"retired", fallbackFence{refusal: rf.ErrRetired, fallback: execFenceRetiredFallback, cause: "retired by a previous uninstall"}, "", "ExecFenceRetired,ExecFenceObjectMismatch,ExecFenceUnavailable"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			plain := writeObjectFence(t, tc.fence, nil)
			status := writeObjectFence(t, objectFence{tc.fence, mismatch}, nil)
			ready, _ := condition(status, "Ready")
			plainReady, _ := condition(plain, "Ready")
			if ready != plainReady || status.AppliedGeneration != plain.AppliedGeneration {
				t.Fatalf("Ready %+v (gen %d), without the mismatch %+v (gen %d)", ready, status.AppliedGeneration, plainReady, plain.AppliedGeneration)
			}
			if (tc.readyFalse == "") != (ready.Status == metav1.ConditionTrue) || (tc.readyFalse != "" && ready.Reason != tc.readyFalse) {
				t.Fatalf("Ready %+v", ready)
			}
			degraded, _ := condition(status, "Degraded")
			if degraded.Status != metav1.ConditionTrue || degraded.Reason != tc.reason || !strings.Contains(degraded.Message, mismatch) {
				t.Fatalf("Degraded %+v, want %s with the mismatch message", degraded, tc.reason)
			}
			if tc.name == "retired" && !strings.HasPrefix(degraded.Message, execFenceRetiredMessage+"; "+mismatch+"; ") {
				t.Fatalf("message order %q", degraded.Message)
			}
		})
	}
}

// Copilot on #1210: the worst-case messages (every digest different, or the
// longest malformed value) merged after ExecFenceRetired keep both messages
// whole within the 512-character bound: the reboot and digest guidance is
// never cut.
func TestExecFenceObjectMismatchFitsAfterRetired(t *testing.T) {
	const key = "fenceObjectSHA256.arm64"
	for name, mismatch := range map[string]string{
		"every digest differs": execFenceObjectCheck(key, digestThird, imageDigest(digestImage, nil), provisionedObject(digestOther)),
		"provisioner only":     execFenceObjectCheck(key, digestImage, imageDigest(digestImage, nil), provisionedObject(digestOther)),
		"chart = provisioner":  execFenceObjectCheck(key, digestOther, imageDigest(digestImage, nil), provisionedObject(digestOther)),
		"malformed and skewed": execFenceObjectCheck(key, strings.Repeat(`\`, 2000), imageDigest(digestImage, nil), provisionedObject(digestOther)),
		"no image digest":      execFenceObjectCheck(key, strings.Repeat(`\`, 2000), imageDigest("", errors.New("no fence object for this architecture")), provisionedObject(digestOther)),
		"malformed, escapes":   execFenceObjectCheck(key, strings.Repeat(`\`, 2000), imageDigest(digestImage, nil), provisionedObject(digestOther)),
		"malformed, multibyte": execFenceObjectCheck(key, strings.Repeat("é\x00", 500), imageDigest(digestImage, nil), nil),
		// The per-architecture messages: a missing entry, and a malformed
		// entry reached through the architecture check.
		"missing arch entry":   execFenceObjectArchCheck(archEnv(map[string]string{"FENCE_OBJECT_SHA256_AMD64": digestImage}), "arm64", imageDigest(digestImage, nil), provisionedObject(digestOther)),
		"malformed arch entry": execFenceObjectArchCheck(archEnv(map[string]string{"FENCE_OBJECT_SHA256_ARM64": strings.Repeat(`\`, 2000)}), "arm64", imageDigest(digestImage, nil), provisionedObject(digestOther)),
	} {
		t.Run(name, func(t *testing.T) {
			if mismatch == "" {
				t.Fatal("no mismatch message")
			}
			engine := &metav1.Condition{Type: "Degraded", Status: metav1.ConditionTrue, Reason: "EngineReason", Message: strings.Repeat("engine detail ", 40)}
			status := writeObjectFence(t, objectFence{fallbackFence{refusal: rf.ErrRetired, fallback: execFenceRetiredFallback, cause: "retired"}, mismatch}, engine)
			degraded, _ := condition(status, "Degraded")
			// The bound counts characters (sandboxpolicy.BoundCondition).
			if n := utf8.RuneCountInString(degraded.Message); n > api.MaxStatusDiagnosticLength {
				t.Fatalf("message is %d chars", n)
			}
			if !strings.HasPrefix(degraded.Message, execFenceRetiredMessage+"; "+mismatch) {
				t.Fatalf("message %q (%d chars): want the retired and the whole mismatch message first", degraded.Message, len(degraded.Message))
			}
		})
	}
}

// The reason survives the 128-character reason bound ahead of the engine's
// own reasons; ExecFenceRetired stays first.
func TestExecFenceObjectMismatchSurvivesReasonBound(t *testing.T) {
	long := []string{}
	for i := 0; i < 8; i++ {
		long = append(long, "EngineReasonNumber"+string(rune('A'+i)))
	}
	engine := &metav1.Condition{Type: "Degraded", Status: metav1.ConditionTrue, Reason: strings.Join(long, ","), Message: "engine degraded"}
	status := writeObjectFence(t, objectFence{fallbackFence{refusal: rf.ErrRetired, fallback: execFenceRetiredFallback, cause: "retired"}, "object mismatch"}, engine)
	degraded, _ := condition(status, "Degraded")
	if len(degraded.Reason) > api.MaxStatusConditionKeyLength || !strings.HasPrefix(degraded.Reason, "ExecFenceRetired,ExecFenceObjectMismatch,") || !strings.HasSuffix(degraded.Reason, ",More") || !status.Truncated {
		t.Fatalf("reason %q (truncated %v)", degraded.Reason, status.Truncated)
	}
}

// The chart declares one digest per architecture; a node checks only its
// own, ignores the legacy scalar, and refuses (reports) a declaration that
// covers other architectures but not its own.
func TestExecFenceObjectArchCheck(t *testing.T) {
	env := func(kv map[string]string) func(string) string {
		return func(k string) string { return kv[k] }
	}
	cases := []struct {
		name    string
		arch    string
		env     map[string]string
		image   func() (string, error)
		prov    *execFenceProvision
		want    []string
		notWant []string
		wantNil bool
	}{
		{name: "nothing declared", arch: "arm64", env: nil, image: imageDigest(digestImage, nil), wantNil: true},
		{name: "legacy scalar only is ignored", arch: "amd64", env: map[string]string{"FENCE_OBJECT_SHA256": digestOther}, image: imageDigest(digestImage, nil), wantNil: true},
		{name: "own entry matches", arch: "arm64", env: map[string]string{"FENCE_OBJECT_SHA256_AMD64": digestOther, "FENCE_OBJECT_SHA256_ARM64": digestImage}, image: imageDigest(digestImage, nil), wantNil: true},
		{name: "own entry matches, legacy scalar differs", arch: "amd64", env: map[string]string{"FENCE_OBJECT_SHA256": digestOther, "FENCE_OBJECT_SHA256_AMD64": digestImage}, image: imageDigest(digestImage, nil), wantNil: true},
		{name: "own entry differs", arch: "arm64", env: map[string]string{"FENCE_OBJECT_SHA256_AMD64": digestImage, "FENCE_OBJECT_SHA256_ARM64": digestOther}, image: imageDigest(digestImage, nil), want: []string{"does not match", digestImage}},
		{name: "another architecture's entry is never used", arch: "amd64", env: map[string]string{"FENCE_OBJECT_SHA256_ARM64": digestImage}, image: imageDigest(digestImage, nil), want: []string{"no amd64 entry", "it declares arm64", "fenceObjectSHA256.amd64 to " + digestImage, ExecFenceOrphanedReason}},
		// Copilot on #1214: with the image skewed, a chart entry alone
		// cannot fix adoption, so the image's digest is not the advice.
		{name: "missing entry, image skewed", arch: "arm64", env: map[string]string{"FENCE_OBJECT_SHA256_AMD64": digestOther}, image: imageDigest(digestImage, nil), prov: provisionedObject(digestOther),
			want:    []string{"no arm64 entry", "node-agent's fence object " + digestImage[:12] + "... is not fence-provision's " + digestOther[:12] + "...", "embed different fence objects", "then set fenceObjectSHA256.arm64 to its digest"},
			notWant: []string{"fenceObjectSHA256.arm64 to " + digestImage}},
		{name: "missing entry, no image digest", arch: "arm64", env: map[string]string{"FENCE_OBJECT_SHA256_AMD64": digestOther}, image: imageDigest("", errors.New("no fence object for this architecture")), want: []string{"no arm64 entry", "the digest documented for this node-agent release"}},
		{name: "own entry malformed beside another architecture's", arch: "arm64", env: map[string]string{"FENCE_OBJECT_SHA256_AMD64": digestImage, "FENCE_OBJECT_SHA256_ARM64": "abc"}, image: imageDigest(digestImage, nil), want: []string{`"abc" is malformed`}},
		{name: "own entry matches the image, not fence-provision", arch: "amd64", env: map[string]string{"FENCE_OBJECT_SHA256_AMD64": digestImage}, image: imageDigest(digestImage, nil), prov: provisionedObject(digestOther), want: []string{"fence-provision"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := execFenceObjectArchCheck(env(tc.env), tc.arch, tc.image, tc.prov)
			if tc.wantNil {
				if got != "" {
					t.Fatalf("message %q, want none", got)
				}
				return
			}
			for _, w := range tc.want {
				if !strings.Contains(got, w) {
					t.Fatalf("message %q lacks %q", got, w)
				}
			}
			for _, w := range tc.notWant {
				if strings.Contains(got, w) {
					t.Fatalf("message %q has %q", got, w)
				}
			}
			if len(got) >= api.MaxStatusDiagnosticLength {
				t.Fatalf("message is %d chars, over the status bound", len(got))
			}
		})
	}
}

// archEnv is a getenv over env.
func archEnv(env map[string]string) func(string) string {
	return func(k string) string { return env[k] }
}
