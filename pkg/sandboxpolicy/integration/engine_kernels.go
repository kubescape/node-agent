package integration

import (
	"context"
	"errors"
	"fmt"
	"maps"
	goruntime "runtime"
	"slices"
	"strings"

	"github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/fullruntime"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy/igbackend"
	"oras.land/oras-go/v2"
)

// sharedProductProfile is the product object geometry compiled in.
const sharedProductProfile = "g19pkg512"

// productManifestAmd64 and productManifestArm64 are the linux/amd64 and
// linux/arm64 manifest digests of the product image in the tracers.tar the
// agent image ships. The image build records them at link time
// (ProductManifestFlags; build/Dockerfile) from that same archive, and
// checks that archive against them before the image is assembled. In any
// other build they are empty, and the engine refuses.
var productManifestAmd64, productManifestArm64 string

// compiledProductManifests are the recorded manifest digests, one per product
// architecture.
var compiledProductManifests = map[string]string{
	"amd64": productManifestAmd64,
	"arm64": productManifestArm64,
}

// compiledProductImage is the one product image the shared engine runs, on
// every kernel IG's product kernel gate admits: the image is kernel-neutral
// (one CO-RE object per profile and architecture). Its manifest is the
// running architecture's compiledProductManifests entry; an empty digest
// (a build that recorded none, or an architecture without one) matches no
// manifest, so the engine refuses there. Its profile is IG's SharedProfile
// for sharedProductProfile at its full binding count; sharedProductConfig
// sizes it for sandboxPolicyExecBindingSlots. Configuration never replaces
// the image.
var compiledProductImage = igbackend.SharedProductImage{
	Image:          "enforce-exec-shared:" + sharedProductProfile,
	ManifestDigest: compiledProductManifests[goruntime.GOARCH],
	Profile:        productProfile(sharedProductProfile),
}

// productProfile is the SharedProfile of IG's product image for profile, or
// nil if IG has no such image (the engine then refuses: no profile file is
// configured for the compiled-in image).
func productProfile(profile string) *fullruntime.SharedProfile {
	for _, image := range fullruntime.SharedProductImages() {
		if image.Profile == profile {
			return &image.SharedProfile
		}
	}
	return nil
}

// productProfileWithBindings is IG's profile of the product image for
// profile, sized for n binding slots.
func productProfileWithBindings(profile string, n int) (fullruntime.SharedProfile, error) {
	for _, image := range fullruntime.SharedProductImages() {
		if image.Profile == profile {
			return image.ProfileWithBindings(n)
		}
	}
	return fullruntime.SharedProfile{}, fmt.Errorf("IG has no %s product image", profile)
}

// ProductManifestFlags reads the product image in store (the tracers.tar an
// agent image will ship) and returns the linker flags that record its
// manifest digests in the agent binary (-X for productManifestAmd64 and
// productManifestArm64). Each architecture must resolve to exactly one
// manifest with one eBPF object layer and an accepted class-change
// annotation, whose blobs are present and digest-verified
// (igbackend.SharedImageManifest).
func ProductManifestFlags(ctx context.Context, store oras.ReadOnlyTarget) (string, error) {
	vars := map[string]string{"amd64": "productManifestAmd64", "arm64": "productManifestArm64"}
	var flags []string
	for _, arch := range slices.Sorted(maps.Keys(compiledProductManifests)) {
		manifest, err := igbackend.SharedImageManifest(ctx, store, compiledProductImage.Image, arch)
		if err != nil {
			return "", fmt.Errorf("product image %s (%s): %w", compiledProductImage.Image, arch, err)
		}
		flags = append(flags, "-X "+productManifestPackage+"."+vars[arch]+"="+manifest)
	}
	return strings.Join(flags, " "), nil
}

// SameProductManifests fails unless the exec product image in shipped (the
// exported tracers.tar) has the manifests of the one in built (the product
// images archive built for the pinned IG commit), each read as
// ProductManifestFlags reads it. make gadgets runs it after the export: the
// shared ig store can hand the export another build's product image under
// the same name.
func SameProductManifests(ctx context.Context, built, shipped oras.ReadOnlyTarget) error {
	want, err := ProductManifestFlags(ctx, built)
	if err != nil {
		return fmt.Errorf("built product images: %w", err)
	}
	got, err := ProductManifestFlags(ctx, shipped)
	if err != nil {
		return err
	}
	if got != want {
		return fmt.Errorf("product image manifests differ from the built ones: %q, built %q", got, want)
	}
	return nil
}

// productManifestPackage is this package's import path, the -X prefix.
const productManifestPackage = "github.com/kubescape/node-agent/pkg/sandboxpolicy/integration"

// VerifyCompiledInImages checks the exec and section product images in store (the
// agent's tracers.tar) with the agent's own start check, for every product
// architecture: each name resolves to an index with exactly one manifest of
// that architecture, whose digest is the recorded one, with exactly one eBPF
// object layer and an accepted class-change annotation, and every blob that
// manifest references is present and digest-verified. The agent image build
// runs it (cmd/check-product-images, linked with the same flags as the
// agent) on the archive it ships, so an agent image cannot ship a binary and
// an archive that disagree. A build that recorded no digest fails here.
func VerifyCompiledInImages(ctx context.Context, store oras.ReadOnlyTarget) error {
	for _, arch := range slices.Sorted(maps.Keys(compiledProductManifests)) {
		if err := igbackend.VerifySharedImage(ctx, store, compiledProductImage.Image, compiledProductManifests[arch], arch); err != nil {
			return fmt.Errorf("product image %s (%s): %w", compiledProductImage.Image, arch, err)
		}
		// The start check also needs exactly one eBPF object layer and an
		// accepted class-change annotation.
		if _, err := igbackend.SharedImageManifest(ctx, store, compiledProductImage.Image, arch); err != nil {
			return fmt.Errorf("product image %s (%s): %w", compiledProductImage.Image, arch, err)
		}
	}
	return igbackend.VerifySectionImages(ctx, store)
}

// sharedProductKernel is IG's product kernel gate; tests replace it.
var sharedProductKernel = fullruntime.SharedProductKernel

// kernelEngine is the engine the running kernel selects.
type kernelEngine int

const (
	// engineShared: IG's product kernel gate admits the kernel.
	engineShared kernelEngine = iota + 1
	// engineRefused: any other kernel.
	engineRefused
)

// selectKernelEngine selects the engine from the running kernel, never from
// configuration: a kernel IG's product kernel gate admits
// (fullruntime.SharedProductKernel: the agent's own arch, amd64 or arm64;
// readable BTF digest, release and build-id; on arm64 a release of 6.0 or
// newer; bpf LSM active, ftrace enabled, no livepatch; the functions the
// product attaches to and the kfuncs it calls, in the kernel BTF) selects the shared
// engine and returns its identity. Every kernel is admitted the same way;
// there is no kernel list. A refusal keeps the reason: the architecture, the
// arm64 release floor, an identity check or a missing trace target or kfunc (check trace-target) with
// igbackend.ErrKernelNotQualified, a failed control check (bpf LSM, ftrace,
// livepatch) with that check's error.
func selectKernelEngine() (kernelEngine, fullruntime.KernelIdentity, error) {
	id, err := sharedProductKernel()
	if err == nil {
		return engineShared, id, nil
	}
	var check *fullruntime.KernelCheckError
	if errors.As(err, &check) {
		switch check.Check {
		case fullruntime.KernelCheckArch, fullruntime.KernelCheckMinRelease, fullruntime.KernelCheckBTF, fullruntime.KernelCheckRelease, fullruntime.KernelCheckBuildID, fullruntime.KernelCheckTraceTarget:
			return engineRefused, fullruntime.KernelIdentity{}, fmt.Errorf("%w: %s check: %w", igbackend.ErrKernelNotQualified, check.Check, err)
		}
	}
	return engineRefused, fullruntime.KernelIdentity{}, fmt.Errorf("kernel check: %w", err)
}
