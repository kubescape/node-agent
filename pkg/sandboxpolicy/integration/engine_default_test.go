package integration

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"maps"
	"reflect"
	goruntime "runtime"
	"slices"
	"strings"
	"testing"

	"github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/fullruntime"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/runtime/local"
	"github.com/kubescape/node-agent/pkg/config"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy/igbackend"
	api "github.com/kubescape/storage/pkg/apis/sandbox/v1alpha1"
	"github.com/opencontainers/image-spec/specs-go"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	"github.com/spf13/viper"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"oras.land/oras-go/v2"
	"oras.land/oras-go/v2/content/memory"
)

const (
	// testBTF and testOtherBTF are two fake kernels (any BTF: no kernel list
	// exists).
	testBTF      = "1111111111111111111111111111111111111111111111111111111111111111"
	testOtherBTF = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"
	// testRelease is the release of the fake running kernel.
	testRelease = "6.1.0-test.x86_64"
)

func testProductImages() map[string]config.SandboxSharedImage {
	return map[string]config.SandboxSharedImage{testBTF: {Image: "shared:product", ProfileFile: "/etc/sandbox-shared-profiles/a.json", ManifestDigest: "sha256:" + strings.Repeat("b", 64)}}
}

// fakeKernel makes the running kernel btf: IG's product kernel gate admits it
// unless check names the check it fails (like fullruntime.SharedProductKernel,
// the refusal wraps the *KernelCheckError and ErrSharedNativeUnavailable).
func fakeKernel(t *testing.T, btf, check string) {
	t.Helper()
	gate := sharedProductKernel
	t.Cleanup(func() { sharedProductKernel = gate })
	sharedProductKernel = func() (fullruntime.KernelIdentity, error) {
		if check != "" {
			return fullruntime.KernelIdentity{}, fmt.Errorf("shared product node refused: %w: %w", &fullruntime.KernelCheckError{Check: check, Err: errors.New("fake " + check + " failure")}, fullruntime.ErrSharedNativeUnavailable)
		}
		return fullruntime.KernelIdentity{Arch: goruntime.GOARCH, Release: testRelease, BTF: btf, BuildID: "00"}, nil
	}
}

func readyCondition(t *testing.T, engine igbackend.FullEngine) metav1.Condition {
	t.Helper()
	shared, ok := engine.(*igbackend.SharedEngine)
	if !ok {
		t.Fatalf("engine %T, want the shared engine", engine)
	}
	status := &api.NodeStatus{Conditions: []metav1.Condition{{Type: "Ready", Status: metav1.ConditionTrue, Reason: "Reconciled"}}}
	igbackend.ApplySharedNodeHealth(status, shared.Health(), 1, metav1.Now())
	return status.Conditions[0]
}

// The compiled-in image is IG's g19pkg512 image, with IG's profile for it.
// A build that recorded no manifest digests (any build but the agent
// image's, this test binary included) has none, and both the start check and
// the image build's archive check refuse.
func TestCompiledInImageWithoutRecordedDigestsRefuses(t *testing.T) {
	images := fullruntime.SharedProductImages()
	i := slices.IndexFunc(images, func(p fullruntime.SharedProductImage) bool { return p.Profile == sharedProductProfile })
	if i < 0 {
		t.Fatalf("IG has no %s image", sharedProductProfile)
	}
	image := compiledProductImage
	if image.Image != images[i].Image || image.Image != "enforce-exec-shared:"+sharedProductProfile || image.ProfileFile != "" {
		t.Fatalf("compiled-in image %+v, IG image %+v", image, images[i])
	}
	if image.Profile == nil || *image.Profile != images[i].SharedProfile {
		t.Fatalf("compiled-in profile %+v, IG %+v", image.Profile, images[i].SharedProfile)
	}
	if _, err := image.Profile.Validate(); err != nil {
		t.Fatalf("profile: %v", err)
	}
	if p := productProfile("g19pkg0"); p != nil {
		t.Fatalf("profile %+v for an unknown image", p)
	}
	if !maps.Equal(compiledProductManifests, map[string]string{"amd64": "", "arm64": ""}) || image.ManifestDigest != "" {
		t.Fatalf("a build without recorded digests has manifests %v, image %q", compiledProductManifests, image.ManifestDigest)
	}
	if err := VerifyCompiledInImages(context.Background(), memory.New()); err == nil || !strings.Contains(err.Error(), "no recorded manifest for amd64") {
		t.Fatalf("archive check without recorded digests: %v", err)
	}
}

// productTestStore holds the product image with one manifest per product
// architecture, each with the given eBPF object layers; it returns the
// manifest digests.
func productTestStore(t *testing.T, objects ...string) (*memory.Store, map[string]string) {
	t.Helper()
	ctx := context.Background()
	store := memory.New()
	digests := map[string]string{}
	var manifests []ocispec.Descriptor
	for _, arch := range []string{"amd64", "arm64"} {
		var layers []ocispec.Descriptor
		for _, object := range objects {
			layer, err := oras.PushBytes(ctx, store, "application/vnd.gadget.ebpf.program.v1+binary", []byte(object+"-"+arch))
			if err != nil {
				t.Fatal(err)
			}
			layers = append(layers, layer)
		}
		m, err := oras.PackManifest(ctx, store, oras.PackManifestVersion1_1, "application/vnd.gadget.config.v1+yaml", oras.PackManifestOptions{Layers: layers})
		if err != nil {
			t.Fatal(err)
		}
		m.Platform = &ocispec.Platform{OS: "linux", Architecture: arch}
		manifests = append(manifests, m)
		digests[arch] = m.Digest.String()
	}
	data, err := json.Marshal(ocispec.Index{Versioned: specs.Versioned{SchemaVersion: 2}, MediaType: ocispec.MediaTypeImageIndex, Manifests: manifests})
	if err != nil {
		t.Fatal(err)
	}
	index, err := oras.PushBytes(ctx, store, ocispec.MediaTypeImageIndex, data)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Tag(ctx, index, "ghcr.io/inspektor-gadget/gadget/"+compiledProductImage.Image); err != nil {
		t.Fatal(err)
	}
	return store, digests
}

// TestVerifyCompiledInImagesRefusesTwoObjectLayers: the image build's archive
// check refuses a product manifest with two eBPF object layers even when its
// digest is the recorded one, as the agent's start check does.
func TestVerifyCompiledInImagesRefusesTwoObjectLayers(t *testing.T) {
	store, digests := productTestStore(t, "elf", "other-elf")
	old := maps.Clone(compiledProductManifests)
	t.Cleanup(func() { maps.Copy(compiledProductManifests, old) })
	maps.Copy(compiledProductManifests, digests)
	err := VerifyCompiledInImages(context.Background(), store)
	if err == nil || !strings.Contains(err.Error(), "2 eBPF object layers, want 1") {
		t.Fatalf("archive check of a two-layer manifest: %v", err)
	}
}

// productManifestMarker gives the test this package's import path.
type productManifestMarker struct{}

// TestProductManifestFlagsNameLinkedVariables: the image build reads the
// archive's manifest of each architecture and records it with -X flags on
// this package's variables. The linker ignores -X for a name that does not
// exist, so each flag must name a string variable of this package.
func TestProductManifestFlagsNameLinkedVariables(t *testing.T) {
	ctx := context.Background()
	store, digests := productTestStore(t, "elf")
	flags, err := ProductManifestFlags(ctx, store)
	if err != nil {
		t.Fatal(err)
	}
	want := "-X " + productManifestPackage + ".productManifestAmd64=" + digests["amd64"] + " -X " + productManifestPackage + ".productManifestArm64=" + digests["arm64"]
	if flags != want {
		t.Fatalf("flags %q, want %q", flags, want)
	}
	// -X sets a package-level string variable; the linker silently ignores
	// any other name. The test binary carries no symbol table (go test
	// strips it), so check the package path and that the variables are
	// declared as uninitialized strings in the source.
	if got := reflect.TypeOf(productManifestMarker{}).PkgPath(); got != productManifestPackage {
		t.Fatalf("productManifestPackage %q, package path %q", productManifestPackage, got)
	}
	file, err := parser.ParseFile(token.NewFileSet(), "engine_kernels.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	declared := map[string]bool{}
	for _, d := range file.Decls {
		g, ok := d.(*ast.GenDecl)
		if !ok || g.Tok != token.VAR {
			continue
		}
		for _, spec := range g.Specs {
			v := spec.(*ast.ValueSpec)
			if typ, ok := v.Type.(*ast.Ident); ok && typ.Name == "string" && len(v.Values) == 0 {
				for _, n := range v.Names {
					declared[n.Name] = true
				}
			}
		}
	}
	for _, name := range []string{"productManifestAmd64", "productManifestArm64"} {
		if !declared[name] || !strings.Contains(flags, productManifestPackage+"."+name+"=") {
			t.Errorf("-X target %s: declared as an uninitialized string %v, in the flags %v", name, declared[name], strings.Contains(flags, name))
		}
	}
	// An archive without the image, or without one architecture, records
	// nothing.
	if _, err := ProductManifestFlags(ctx, memory.New()); err == nil {
		t.Fatal("flags for an archive without the product image")
	}
}

// The engine comes from the running kernel. A runtime-less service makes
// the shared product constructor fail ("runtime and trusted shared image
// store"), which proves it was reached.
func TestDefaultEngineSelection(t *testing.T) {
	ctx := context.Background()
	const reachedShared = "runtime and trusted shared image store"
	for _, tc := range []struct {
		name   string
		btf    string
		check  string // the check IG's gate fails
		engine config.SandboxPolicyEngineConfig
		// want: "shared" (constructor reached) or the Ready reason of a
		// refused engine.
		want, message string
	}{
		{name: "admitted kernel", btf: testOtherBTF, want: "shared"},
		{name: "another admitted kernel", btf: testBTF, want: "shared"},
		{name: "admitted kernel, ignored image entries", btf: testOtherBTF, engine: config.SandboxPolicyEngineConfig{SharedImages: testProductImages()}, want: "shared"},
		// The architecture or an identity check: KernelNotQualified.
		{name: "other architecture", btf: testOtherBTF, check: fullruntime.KernelCheckArch, want: "KernelNotQualified", message: "arch check"},
		{name: "arm64 below the release floor", btf: testOtherBTF, check: fullruntime.KernelCheckMinRelease, want: "KernelNotQualified", message: "min-release check"},
		{name: "unreadable BTF", btf: testOtherBTF, check: fullruntime.KernelCheckBTF, want: "KernelNotQualified", message: "btf check"},
		{name: "unreadable release", btf: testOtherBTF, check: fullruntime.KernelCheckRelease, want: "KernelNotQualified", message: "release check"},
		{name: "unreadable build-id", btf: testOtherBTF, check: fullruntime.KernelCheckBuildID, want: "KernelNotQualified", message: "build-id check"},
		{name: "no proc_ns_file", btf: testOtherBTF, check: fullruntime.KernelCheckTraceTarget, want: "KernelNotQualified", message: "trace-target check"},
		// A control check: SharedEngineUnavailable with the check.
		{name: "no bpf LSM", btf: testOtherBTF, check: fullruntime.KernelCheckBPFLSM, want: "SharedEngineUnavailable", message: "fake bpf-lsm failure"},
		{name: "ftrace off", btf: testBTF, check: fullruntime.KernelCheckFtrace, want: "SharedEngineUnavailable", message: "fake ftrace failure"},
		{name: "livepatched", btf: testOtherBTF, check: fullruntime.KernelCheckLivepatch, want: "SharedEngineUnavailable", message: "fake livepatch failure"},
		// Old keys keep loading; the engine key is ignored.
		{name: "old full engine", btf: testBTF, engine: config.SandboxPolicyEngineConfig{Engine: "full", SharedImages: testProductImages()}, want: "shared"},
		{name: "old shared engine", btf: testBTF, engine: config.SandboxPolicyEngineConfig{Engine: "shared", SharedImages: testProductImages()}, want: "shared"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fakeKernel(t, tc.btf, tc.check)
			engine, err := newFullEngine(ctx, nil, nil, nil, ServiceOptions{Engine: tc.engine, ImageName: "enforce_exec:old", MaxOwners: 3}, nil)
			switch tc.want {
			case "shared":
				if err == nil || !strings.Contains(err.Error(), reachedShared) {
					t.Fatalf("shared engine not selected: %T %v", engine, err)
				}
			default:
				if err != nil {
					t.Fatal(err)
				}
				c := readyCondition(t, engine)
				if c.Status != metav1.ConditionFalse || c.Reason != tc.want || !strings.Contains(c.Message, tc.message) {
					t.Fatalf("ready %+v", c)
				}
				if h := engine.(*igbackend.SharedEngine).Health(); h.Started || !errors.Is(h.Unavailable, fullruntime.ErrSharedNativeUnavailable) {
					t.Fatalf("refused engine %+v", h)
				}
			}
		})
	}
}

// selectKernelEngine returns the identity IG's gate admitted; a refusal
// keeps the check, and an error that names no check is a control refusal
// (never KernelNotQualified, never the shared engine).
func TestSelectKernelEngine(t *testing.T) {
	fakeKernel(t, testOtherBTF, "")
	if engine, id, err := selectKernelEngine(); err != nil || engine != engineShared || id.Release != testRelease || id.BTF != testOtherBTF {
		t.Fatalf("admitted: %v %+v %v", engine, id, err)
	}
	sharedProductKernel = func() (fullruntime.KernelIdentity, error) {
		return fullruntime.KernelIdentity{}, errors.New("gate failed")
	}
	if engine, _, err := selectKernelEngine(); engine != engineRefused || err == nil || errors.Is(err, igbackend.ErrKernelNotQualified) {
		t.Fatalf("untyped refusal: %v %v", engine, err)
	}
	fakeKernel(t, testBTF, fullruntime.KernelCheckArch)
	if engine, _, err := selectKernelEngine(); engine != engineRefused || !errors.Is(err, igbackend.ErrKernelNotQualified) {
		t.Fatalf("arch refusal: %v %v", engine, err)
	}
}

// Configuration never selects the engine or the image: the old engine key
// and sandboxPolicySharedImages, even an entry for the running kernel, are
// reported once as ignored on the warning path, and a kernel IG refuses
// stays refused.
func TestDefaultEngineConfigIgnored(t *testing.T) {
	image := config.SandboxSharedImage{Image: "shared:product", ProfileFile: "/p.json", ManifestDigest: "sha256:" + strings.Repeat("b", 64)}
	for name, engine := range map[string]config.SandboxPolicyEngineConfig{
		"image entry":                {SharedImages: map[string]config.SandboxSharedImage{testOtherBTF: image}},
		"image entry, shared engine": {Engine: "shared", SharedImages: map[string]config.SandboxSharedImage{testOtherBTF: image}},
		"image entry, full engine":   {Engine: "full", SharedImages: map[string]config.SandboxSharedImage{testOtherBTF: image}},
		"undigested image entry":     {SharedImages: map[string]config.SandboxSharedImage{testOtherBTF: {Image: "x"}}},
	} {
		t.Run(name, func(t *testing.T) {
			fakeKernel(t, testOtherBTF, fullruntime.KernelCheckArch)
			var reported, errs []string
			options := ServiceOptions{Engine: engine, OnWarning: func(err error) { reported = append(reported, err.Error()) }}
			e, err := newFullEngine(context.Background(), local.New(), nil, memory.New(), options, func(err error) { errs = append(errs, err.Error()) })
			if err != nil {
				t.Fatal(err)
			}
			if c := readyCondition(t, e); c.Reason != "KernelNotQualified" {
				t.Fatalf("ready %+v", c)
			}
			ignored := slices.DeleteFunc(slices.Clone(reported), func(r string) bool {
				return !strings.Contains(r, "sandboxPolicySharedImages is ignored") || !strings.Contains(r, testOtherBTF) || !strings.Contains(r, compiledProductImage.Image)
			})
			if len(ignored) != 1 {
				t.Fatalf("ignored entries not reported once: %q", reported)
			}
			if engine.Engine != "" && !slices.ContainsFunc(reported, func(r string) bool { return strings.Contains(r, "deprecated and ignored") }) {
				t.Fatalf("deprecated engine key not reported: %q", reported)
			}
			// Warnings stay off the error path; the refusal itself is an error.
			if slices.ContainsFunc(errs, func(r string) bool { return strings.Contains(r, "ignored") }) || !slices.ContainsFunc(errs, func(r string) bool { return strings.Contains(r, "architecture, identity or trace-target check") }) {
				t.Fatalf("error path %q", errs)
			}
		})
	}
	// Without the keys nothing is reported.
	fakeKernel(t, testOtherBTF, fullruntime.KernelCheckArch)
	var reported []error
	if _, err := newFullEngine(context.Background(), local.New(), nil, memory.New(), ServiceOptions{OnWarning: func(err error) { reported = append(reported, err) }}, nil); err != nil || len(reported) != 0 {
		t.Fatalf("%v %v", reported, err)
	}
	// sandboxPolicyImage is a legacy key: reported once as ignored, never
	// used.
	reported = nil
	if _, err := newFullEngine(context.Background(), local.New(), nil, memory.New(), ServiceOptions{ImageName: "enforce_exec:old", OnWarning: func(err error) { reported = append(reported, err) }}, nil); err != nil || len(reported) != 1 || !strings.Contains(reported[0].Error(), "sandboxPolicyImage \"enforce_exec:old\" is ignored") {
		t.Fatalf("%v %v", reported, err)
	}
}

// Edge cases: a host whose BTF IG cannot read is refused
// (KernelNotQualified), and the old shared key is reported as ignored while
// the shared engine runs.
func TestDefaultEngineSelectionEdges(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name    string
		setup   func(t *testing.T)
		engine  config.SandboxPolicyEngineConfig
		reason  string // Ready reason of a refused engine; "" for the shared engine
		message string // in the Ready message
		warning string // in a warning
	}{
		{
			name: "host with unreadable BTF",
			setup: func(t *testing.T) {
				fakeKernel(t, testBTF, fullruntime.KernelCheckBTF)
			},
			reason: "KernelNotQualified", message: "btf check",
		},
		{
			name:    "old shared key",
			setup:   func(t *testing.T) { fakeKernel(t, testBTF, "") },
			engine:  config.SandboxPolicyEngineConfig{Engine: "shared"},
			warning: "sandboxPolicyEngine \"shared\" is deprecated and ignored",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.setup(t)
			var warnings []string
			options := ServiceOptions{Engine: tc.engine, OnWarning: func(err error) { warnings = append(warnings, err.Error()) }}
			engine, err := newFullEngine(ctx, nil, nil, nil, options, nil)
			if tc.reason == "" {
				if err == nil || !strings.Contains(err.Error(), "runtime and trusted shared image store") {
					t.Fatalf("shared engine not selected: %T %v", engine, err)
				}
			} else {
				if err != nil {
					t.Fatal(err)
				}
				if c := readyCondition(t, engine); c.Status != metav1.ConditionFalse || c.Reason != tc.reason || !strings.Contains(c.Message, tc.message) {
					t.Fatalf("ready %+v", c)
				}
			}
			if tc.warning != "" && !slices.ContainsFunc(warnings, func(w string) bool { return strings.Contains(w, tc.warning) }) {
				t.Fatalf("warnings %q, want %q", warnings, tc.warning)
			}
		})
	}
}

// A configuration the default build cannot validate is refused before any
// kernel check (unchanged from the engine-key era).
func TestDefaultEngineConfigRefused(t *testing.T) {
	fakeKernel(t, testBTF, "")
	for name, engine := range map[string]config.SandboxPolicyEngineConfig{
		"unknown engine":           {Engine: "legacy"},
		"profile file":             {Engine: "shared", SharedProfileFile: "/etc/config/sandbox-shared-profile.json"},
		"profile file, no engine":  {SharedProfileFile: "/etc/config/sandbox-shared-profile.json"},
		"relative image host root": {SharedImageHostRoot: "host"},
	} {
		if _, err := newFullEngine(context.Background(), nil, nil, nil, ServiceOptions{Engine: engine}, nil); err == nil || strings.Contains(err.Error(), "runtime and trusted") {
			t.Fatalf("%s: %v", name, err)
		}
	}
}

// Selection happens at agent start, from ServiceOptions.Engine only (never
// the global viper). The agent's gate admits the fake kernel; the engine
// then runs IG's real gate again and binds the compiled-in image, which the
// empty store lacks: the engine is built unavailable with IG's typed reason,
// not with KernelNotQualified.
func TestDefaultSharedEngineSelectedAtStart(t *testing.T) {
	t.Cleanup(viper.Reset)
	viper.Reset()
	viper.Set("sandboxPolicyEngine", "legacy")
	fakeKernel(t, testOtherBTF, "")
	var reported []error
	engine, err := newFullEngine(context.Background(), local.New(), nil, memory.New(), ServiceOptions{Engine: config.SandboxPolicyEngineConfig{SharedImages: testProductImages()}}, func(err error) { reported = append(reported, err) })
	if err != nil {
		t.Fatal(err)
	}
	shared, ok := engine.(*igbackend.SharedEngine)
	if !ok {
		t.Fatalf("engine %T", engine)
	}
	if h := shared.Health(); h.Started || !errors.Is(h.Unavailable, fullruntime.ErrSharedNativeUnavailable) || errors.Is(h.Unavailable, igbackend.ErrKernelNotQualified) || len(reported) != 1 {
		t.Fatalf("health %+v reported %v", h, reported)
	}
}

// The engine configuration always carries the compiled-in image, whatever
// sandboxPolicySharedImages says.
func TestSharedProductConfig(t *testing.T) {
	c, err := sharedProductConfig(config.SandboxSharedProduct{Images: testProductImages(), ImageProcRoot: "/host/proc", ImageHostRoot: "/host", ExecBindingSlots: config.SandboxPolicyExecBindingSlotsMax}, nil, ServiceOptions{ContainerdSocket: "/run/containerd/containerd.sock"})
	if err != nil || c.Image.Image != compiledProductImage.Image || c.Image.ManifestDigest != compiledProductImage.ManifestDigest || c.Image.Profile == nil || *c.Image.Profile != *compiledProductImage.Profile || c.ContainerdAddress != "/run/containerd/containerd.sock" || c.ImageProcRoot != "/host/proc" || c.ImageHostRoot != "/host" {
		t.Fatalf("config %+v: %v", c, err)
	}
}

// sandboxPolicyExecBindingSlots sizes the compiled-in profile through IG's
// ProfileWithBindings: 8 slots load an 8-binding profile with the same
// per-binding share, and a count IG refuses is an error, never clamped. The
// config package's maximum is IG's.
func TestSharedProductConfigBindingSlots(t *testing.T) {
	if config.SandboxPolicyExecBindingSlotsMax != fullruntime.SharedProductMaxBindings {
		t.Fatalf("config maximum %d, IG %d", config.SandboxPolicyExecBindingSlotsMax, fullruntime.SharedProductMaxBindings)
	}
	c, err := sharedProductConfig(config.SandboxSharedProduct{ExecBindingSlots: 8}, nil, ServiceOptions{})
	if err != nil || c.Image.Profile.Bindings != 8 || c.Image.Profile.PerBinding != compiledProductImage.Profile.PerBinding || c.Image.Profile.Tasks != 8*compiledProductImage.Profile.PerBinding.Tasks {
		t.Fatalf("8 slots: %+v %v", c.Image.Profile, err)
	}
	if compiledProductImage.Profile.Bindings != 32 || c.Image.Profile == compiledProductImage.Profile {
		t.Fatalf("the compiled-in profile changed: %+v", compiledProductImage.Profile)
	}
	if compiledProductImage.Profile.PerBinding.Tasks != 512 {
		t.Fatalf("TASK share %d, want 512 (g19pkg512)", compiledProductImage.Profile.PerBinding.Tasks)
	}
	for _, n := range []int{0, 33} {
		if _, err := sharedProductConfig(config.SandboxSharedProduct{ExecBindingSlots: n}, nil, ServiceOptions{}); err == nil {
			t.Fatalf("%d slots accepted", n)
		}
	}
}
