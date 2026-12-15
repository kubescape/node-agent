//go:build !sandbox_shared_qualification

package integration

import (
	"context"
	"errors"
	"fmt"
	"maps"
	goruntime "runtime"
	"slices"

	"github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/fullruntime"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy/igbackend"
	"oras.land/oras-go/v2"
)

// sharedProductProfile is the product object geometry compiled in.
const sharedProductProfile = "g19pkg128"

// compiledProductManifests are the linux/<arch> manifest digests of the
// product image, one per product architecture: IG's
// fullruntime.SharedProductImagePins() entry for sharedProductProfile (its
// Platforms), copied here so that a pin rotation in IG needs a reviewed
// change here (TestCompiledInImageMatchesIGPin).
var compiledProductManifests = map[string]string{
	"amd64": "sha256:909fd38064ca2a2d15636b470be8da481d9e93402c984c52598097342ff49fb3",
	"arm64": "sha256:5f8c429b099fe7bfbb4eb53b8cb866b1ce24d847e301805c4c876e03483b4872",
}

// compiledProductImage is the one product image the shared engine runs, on
// every kernel IG's product kernel gate admits: the image is kernel-neutral
// (one CO-RE object per profile and architecture). Its manifest is the
// running architecture's compiledProductManifests entry; an architecture
// without one has an empty digest, which no manifest matches, so the engine
// refuses there. Its profile is the pin's SharedProfile. `make gadgets`
// rebuilds the image from the pinned IG checkout into tracers.tar and `make
// check-product-images` checks every architecture's manifest there.
// Configuration never replaces it.
var compiledProductImage = igbackend.SharedProductImage{
	Image:          "enforce-exec-shared:g19pkg128",
	ManifestDigest: compiledProductManifests[goruntime.GOARCH],
	Profile:        pinnedProductProfile(sharedProductProfile),
}

// pinnedProductProfile is the SharedProfile of IG's product image pin for
// profile, or nil if IG pins no such image (the engine then refuses: no
// profile file is configured for the compiled-in image).
func pinnedProductProfile(profile string) *fullruntime.SharedProfile {
	for _, pin := range fullruntime.SharedProductImagePins() {
		if pin.Profile == profile {
			return &pin.SharedProfile
		}
	}
	return nil
}

// VerifyCompiledInImages checks the exec and section product images in store (the
// agent's tracers.tar) with the agent's own start check, for every product
// architecture: each name resolves to an index with exactly one manifest of
// that architecture, whose digest is the compiled-in one, and every blob that
// manifest references is present and digest-verified. `make
// check-product-images` runs it on the built archive, so an agent image (one
// archive for every architecture) cannot ship with a missing or different
// product image.
func VerifyCompiledInImages(ctx context.Context, store oras.ReadOnlyTarget) error {
	for _, arch := range slices.Sorted(maps.Keys(compiledProductManifests)) {
		if err := igbackend.VerifySharedImage(ctx, store, compiledProductImage.Image, compiledProductManifests[arch], arch); err != nil {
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
// product attaches to in the kernel BTF) selects the shared
// engine and returns its identity. Every kernel is admitted the same way;
// there is no kernel list. A refusal keeps the reason: the architecture, the
// arm64 release floor, an identity check or a missing trace target with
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
