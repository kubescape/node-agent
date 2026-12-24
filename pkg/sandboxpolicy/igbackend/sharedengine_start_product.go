package igbackend

// G020 shared node engine, product start (default build): the engine runs
// the one compiled-in product image on every kernel IG's product kernel gate
// admits (fullruntime.SharedProductKernel). The gate runs again at agent
// start and right before the node starts, the image's manifest digest is
// bound both times, and the node starts through fullruntime.WithSharedNodeHost
// (IG runs its gate a third time and admits only the eBPF object of the bound
// manifest: SharedEngineConfig.ProductObjectSHA256).

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	goruntime "runtime"

	"github.com/distribution/reference"
	"github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/fullruntime"
	gadgetcontext "github.com/inspektor-gadget/inspektor-gadget/pkg/gadget-context"
	instancemanager "github.com/inspektor-gadget/inspektor-gadget/pkg/gadget-service/instance-manager"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/oci"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/runtime"
	"github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	"gopkg.in/yaml.v3"
	"oras.land/oras-go/v2"
	"oras.land/oras-go/v2/content"
)

// ErrSharedManifestMismatch: the trusted store resolves the selected image
// to a manifest other than the configured one.
var ErrSharedManifestMismatch = errors.New("shared image manifest digest mismatch")

// ErrKernelNotQualified: the running kernel fails the architecture or an
// identity check of IG's product kernel gate (another architecture, or an
// unreadable BTF digest, release or GNU build-id), or its BTF lacks a function
// the product attaches to (trace-target). Health reports it with
// reason KernelNotQualified.
var ErrKernelNotQualified = errors.New("running kernel fails the architecture, identity or trace-target check of IG's product kernel gate")

// SharedProductImage is the product image: the image reference in Store, the
// profile it was built with (Profile when set, else the JSON at ProfileFile)
// and the digest of its manifest for this architecture.
type SharedProductImage struct {
	Image, ProfileFile, ManifestDigest string
	Profile                            *fullruntime.SharedProfile
}

// SharedProductConfig is the product engine's administrator configuration.
type SharedProductConfig struct {
	// Image is the one product image, the same on every kernel.
	Image SharedProductImage
	// Store is the agent's read-only image archive.
	Store oras.ReadOnlyTarget
	// ContainerdAddress, ImageProcRoot and ImageHostRoot as in
	// SharedEngineConfig.
	ContainerdAddress            string
	ImageProcRoot, ImageHostRoot string
}

// sharedProductKernel is IG's product kernel gate; tests replace it.
var sharedProductKernel = fullruntime.SharedProductKernel

// NewSharedProductEngine runs IG's product kernel gate now, at agent start,
// loads the image's profile and binds its manifest digest. Any refusal
// leaves an engine that never starts: every Start fails and Health reports
// the reason (wrapping fullruntime.ErrSharedNativeUnavailable); nothing falls
// back to another image or engine. Otherwise the node starts on the first
// Start, through a manager of the borrowed runtime, after running the gate
// and binding the manifest again.
func NewSharedProductEngine(ctx context.Context, rt runtime.Runtime, c SharedProductConfig, onError func(error)) (*SharedEngine, error) {
	if fullruntime.SharedNodeAPIVersion != SharedEngineAPIVersion {
		return nil, fmt.Errorf("IG shared node API version %d, engine requires %d", fullruntime.SharedNodeAPIVersion, SharedEngineAPIVersion)
	}
	if rt == nil || c.Store == nil {
		return nil, fmt.Errorf("runtime and trusted shared image store are required")
	}
	manager, err := instancemanager.New(rt)
	if err != nil {
		return nil, err
	}
	e := newSharedEngine(nil, onError)
	config, err := selectSharedProduct(ctx, c)
	if err != nil {
		e.refuse(err)
		return e, nil
	}
	e.profile = &config.Profile
	e.imageClassChange = config.classChange
	e.imageArgv = config.argv
	e.start = func(ctx context.Context) (sharedNode, error) {
		// The kernel controls can change after agent start, and IG resolves
		// the same reference in the same read-only store: check both again
		// right before the start.
		kernel, err := admitSharedProductKernel()
		if err != nil {
			return nil, err
		}
		if err := verifySharedManifest(ctx, c.Store, c.Image.Image, c.Image.ManifestDigest); err != nil {
			return nil, fmt.Errorf("kernel %s: %w: %w", kernel.Release, err, fullruntime.ErrSharedNativeUnavailable)
		}
		return e.startNode(ctx, manager, config, productHost)
	}
	return e, nil
}

// NewUnavailableSharedEngine returns a product engine refused at agent start
// for reason (for example ErrKernelNotQualified): it never starts, every
// Start fails and Health reports the reason, wrapping
// fullruntime.ErrSharedNativeUnavailable. The reason is reported once.
func NewUnavailableSharedEngine(reason error, onError func(error)) *SharedEngine {
	e := newSharedEngine(nil, onError)
	e.refuse(reason)
	return e
}

// refuse makes e unavailable for reason. Construction only.
func (e *SharedEngine) refuse(reason error) {
	if !errors.Is(reason, fullruntime.ErrSharedNativeUnavailable) {
		reason = fmt.Errorf("%w: %w", reason, fullruntime.ErrSharedNativeUnavailable)
	}
	e.unavailable = fmt.Errorf("shared product engine unavailable: %w", reason)
	e.start = func(context.Context) (sharedNode, error) { return nil, e.unavailable }
	e.report(e.unavailable)
}

// admitSharedProductKernel runs IG's product kernel gate and refuses a
// malformed admission (an identity of another architecture than this
// binary's, or with an empty field).
// Every refusal wraps fullruntime.ErrSharedNativeUnavailable.
func admitSharedProductKernel() (fullruntime.KernelIdentity, error) {
	kernel, err := sharedProductKernel()
	if err != nil {
		if !errors.Is(err, fullruntime.ErrSharedNativeUnavailable) {
			err = fmt.Errorf("%w: %w", err, fullruntime.ErrSharedNativeUnavailable)
		}
		return fullruntime.KernelIdentity{}, err
	}
	if kernel.Arch != goruntime.GOARCH || kernel.Release == "" || kernel.BTF == "" || kernel.BuildID == "" {
		return fullruntime.KernelIdentity{}, fmt.Errorf("product kernel gate admitted a malformed kernel identity %+v: %w", kernel, fullruntime.ErrSharedNativeUnavailable)
	}
	return kernel, nil
}

// selectSharedProduct runs IG's product kernel gate, loads the image's
// profile and binds its manifest digest. Every refusal wraps
// fullruntime.ErrSharedNativeUnavailable.
func selectSharedProduct(ctx context.Context, c SharedProductConfig) (SharedEngineConfig, error) {
	kernel, err := admitSharedProductKernel()
	if err != nil {
		return SharedEngineConfig{}, err
	}
	image := c.Image
	var profile fullruntime.SharedProfile
	if image.Profile != nil {
		profile = *image.Profile
	} else if profile, err = LoadSharedProfile(image.ProfileFile); err != nil {
		return SharedEngineConfig{}, fmt.Errorf("kernel %s: %w: %w", kernel.Release, err, fullruntime.ErrSharedNativeUnavailable)
	}
	manifest, err := selectSharedManifest(ctx, c.Store, image.Image, image.ManifestDigest, goruntime.GOARCH)
	if err != nil {
		return SharedEngineConfig{}, fmt.Errorf("kernel %s: %w: %w", kernel.Release, err, fullruntime.ErrSharedNativeUnavailable)
	}
	classChange, err := sharedImageAnnotation(ctx, c.Store, manifest, fullruntime.SharedClassChangeAnnotation)
	if err != nil {
		return SharedEngineConfig{}, fmt.Errorf("kernel %s: %w: %w", kernel.Release, err, fullruntime.ErrSharedNativeUnavailable)
	}
	argv, err := sharedImageAnnotation(ctx, c.Store, manifest, fullruntime.SharedArgvAnnotation)
	if err != nil {
		return SharedEngineConfig{}, fmt.Errorf("kernel %s: %w: %w", kernel.Release, err, fullruntime.ErrSharedNativeUnavailable)
	}
	object, err := sharedProductObject(manifest)
	if err != nil {
		return SharedEngineConfig{}, fmt.Errorf("kernel %s: shared image %q: %w: %w", kernel.Release, image.Image, err, fullruntime.ErrSharedNativeUnavailable)
	}
	return SharedEngineConfig{Profile: profile, Image: image.Image, Store: c.Store, ProductObjectSHA256: object, ContainerdAddress: c.ContainerdAddress, ImageProcRoot: c.ImageProcRoot, ImageHostRoot: c.ImageHostRoot, classChange: classChange, argv: argv}, nil
}

// sharedProgramMediaType is the media type of a gadget image's eBPF object
// layer (IG pkg/oci).
const sharedProgramMediaType = "application/vnd.gadget.ebpf.program.v1+binary"

// sharedProductObject is the hex sha256 of the one eBPF object layer of
// manifest: the object IG must load (fullruntime.SharedNodeConfig
// ProductObjectSHA256). A manifest with no or more than one such layer, or
// a non-sha256 digest, is refused.
func sharedProductObject(manifest ocispec.Manifest) (string, error) {
	var objects []ocispec.Descriptor
	for _, layer := range manifest.Layers {
		if layer.MediaType == sharedProgramMediaType {
			objects = append(objects, layer)
		}
	}
	if len(objects) != 1 {
		return "", fmt.Errorf("%d eBPF object layers, want 1", len(objects))
	}
	if err := objects[0].Digest.Validate(); err != nil || objects[0].Digest.Algorithm() != digest.SHA256 {
		return "", fmt.Errorf("eBPF object layer digest %q is not a sha256 digest", objects[0].Digest)
	}
	return objects[0].Digest.Encoded(), nil
}

// sharedImageClassChange reads the class-change capability the image
// advertises (fullruntime.SharedClassChangeAnnotation "1") from its config
// blob, IG's gadget metadata, fetched digest- and size-verified. IG admits
// the image at node start only if the annotation matches the object
// (sharedClassChangeOf), and the started node's answer then replaces this
// one (nodeClassChange.Supported).
func sharedImageAnnotation(ctx context.Context, store oras.ReadOnlyTarget, manifest ocispec.Manifest, name string) (bool, error) {
	data, err := content.FetchAll(ctx, store, manifest.Config)
	if err != nil {
		return false, fmt.Errorf("shared image config: %w", err)
	}
	var metadata struct {
		Annotations map[string]string `yaml:"annotations"`
	}
	if err := yaml.Unmarshal(data, &metadata); err != nil {
		return false, fmt.Errorf("shared image config: %w", err)
	}
	switch value := metadata.Annotations[name]; value {
	case "":
		return false, nil
	case "1":
		return true, nil
	default:
		return false, fmt.Errorf("shared image %s %q, want \"1\" or none", name, value)
	}
}

// verifySharedManifest is the agent's start check of a product image:
// selectSharedManifest for the running architecture.
func verifySharedManifest(ctx context.Context, store oras.ReadOnlyTarget, image, expected string) error {
	_, err := selectSharedManifest(ctx, store, image, expected, goruntime.GOARCH)
	return err
}

// selectSharedManifest resolves image the way IG's OCI handler does (its
// normalized name must be an image index; the first manifest of arch is the
// one loaded) and requires that manifest's digest to be expected. The index
// and the manifest are fetched digest- and size-verified, and the manifest
// is returned. An index with a manifest without a platform, or with more
// than one manifest of arch, is refused.
func selectSharedManifest(ctx context.Context, store oras.ReadOnlyTarget, image, expected, arch string) (ocispec.Manifest, error) {
	var manifest ocispec.Manifest
	if expected == "" {
		return manifest, fmt.Errorf("shared image %q: no recorded manifest for %s", image, arch)
	}
	selected, err := sharedIndexManifest(ctx, store, image, arch)
	if err != nil {
		return manifest, err
	}
	if selected.Digest.String() != expected {
		return manifest, fmt.Errorf("shared image %q: %w: resolved %s, configured %s", image, ErrSharedManifestMismatch, selected.Digest, expected)
	}
	if selected.MediaType != ocispec.MediaTypeImageManifest {
		return manifest, fmt.Errorf("shared image %q: manifest %s is %s", image, selected.Digest, selected.MediaType)
	}
	data, err := content.FetchAll(ctx, store, selected)
	if err != nil {
		return manifest, fmt.Errorf("shared image %q: manifest: %w", image, err)
	}
	if err := json.Unmarshal(data, &manifest); err != nil {
		return manifest, fmt.Errorf("shared image %q: manifest: %w", image, err)
	}
	return manifest, nil
}

// sharedIndexManifest resolves image the way IG's OCI handler does (its
// normalized name must be an image index, fetched digest- and
// size-verified) and returns the one manifest descriptor of arch. An index
// with a manifest without a platform, or with no or more than one manifest
// of arch, is refused.
func sharedIndexManifest(ctx context.Context, store oras.ReadOnlyTarget, image, arch string) (ocispec.Descriptor, error) {
	ref, err := normalizeSharedImage(image)
	if err != nil {
		return ocispec.Descriptor{}, err
	}
	desc, err := store.Resolve(ctx, ref)
	if err != nil {
		return ocispec.Descriptor{}, fmt.Errorf("shared image %q: resolve %q: %w", image, ref, err)
	}
	if desc.MediaType != ocispec.MediaTypeImageIndex {
		return ocispec.Descriptor{}, fmt.Errorf("shared image %q: %s is not an image index", image, desc.MediaType)
	}
	data, err := content.FetchAll(ctx, store, desc)
	if err != nil {
		return ocispec.Descriptor{}, fmt.Errorf("shared image %q: index: %w", image, err)
	}
	var index ocispec.Index
	if err := json.Unmarshal(data, &index); err != nil {
		return ocispec.Descriptor{}, fmt.Errorf("shared image %q: index: %w", image, err)
	}
	var selected []ocispec.Descriptor
	for _, m := range index.Manifests {
		if m.Platform == nil {
			return ocispec.Descriptor{}, fmt.Errorf("shared image %q: index manifest %s has no platform", image, m.Digest)
		}
		if m.Platform.Architecture == arch {
			selected = append(selected, m)
		}
	}
	if len(selected) != 1 {
		return ocispec.Descriptor{}, fmt.Errorf("shared image %q: %d manifests for %s, want 1", image, len(selected), arch)
	}
	return selected[0], nil
}

// SharedImageManifest is the build-time read of a product image in the
// archive an agent image will ship: the digest of its one manifest of arch,
// after the same checks as VerifySharedImage with that digest (every blob
// present and digest-verified), a manifest with exactly one eBPF object
// layer, and a config whose class-change annotation the start check accepts.
// The image build records the result in the agent binary.
func SharedImageManifest(ctx context.Context, store oras.ReadOnlyTarget, image, arch string) (string, error) {
	selected, err := sharedIndexManifest(ctx, store, image, arch)
	if err != nil {
		return "", err
	}
	manifest, err := verifySharedImage(ctx, store, image, selected.Digest.String(), arch)
	if err != nil {
		return "", err
	}
	if _, err := sharedProductObject(manifest); err != nil {
		return "", fmt.Errorf("shared image %q (%s): %w", image, arch, err)
	}
	// The start check also reads the class-change and argv annotations of
	// the config.
	for _, name := range []string{fullruntime.SharedClassChangeAnnotation, fullruntime.SharedArgvAnnotation} {
		if _, err := sharedImageAnnotation(ctx, store, manifest, name); err != nil {
			return "", fmt.Errorf("shared image %q (%s): %w", image, arch, err)
		}
	}
	return selected.Digest.String(), nil
}

// VerifySharedImage is the build-time check of a product image in the
// agent's tracers.tar: the agent's start check for arch (the image's
// architecture, amd64 or arm64, not the builder's), then every blob the manifest references
// (its config and layers) is fetched digest- and size-verified, so the
// archive cannot ship content other than the recorded image's.
func VerifySharedImage(ctx context.Context, store oras.ReadOnlyTarget, image, expected, arch string) error {
	_, err := verifySharedImage(ctx, store, image, expected, arch)
	return err
}

func verifySharedImage(ctx context.Context, store oras.ReadOnlyTarget, image, expected, arch string) (ocispec.Manifest, error) {
	manifest, err := selectSharedManifest(ctx, store, image, expected, arch)
	if err != nil {
		return manifest, err
	}
	for _, blob := range append([]ocispec.Descriptor{manifest.Config}, manifest.Layers...) {
		if _, err := content.FetchAll(ctx, store, blob); err != nil {
			return manifest, fmt.Errorf("shared image %q: blob %s: %w", image, blob.Digest, err)
		}
	}
	return manifest, nil
}

// normalizeSharedImage is IG's image name normalization (pkg/oci: the IG
// default registry for a name without one, then the tag "latest" if none).
func normalizeSharedImage(image string) (string, error) {
	domain, remainder := oci.SplitIGDomain(image)
	named, err := reference.ParseNormalizedNamed(domain + "/" + remainder)
	if err != nil {
		return "", fmt.Errorf("shared image %q: %w", image, err)
	}
	return reference.TagNameOnly(named).String(), nil
}

func productHost(ctx context.Context, run func(context.Context, gadgetcontext.Option) (func(context.Context) error, <-chan error, error)) context.Context {
	return fullruntime.WithSharedNodeHost(ctx, fullruntime.SharedNodeHost{Run: run})
}
