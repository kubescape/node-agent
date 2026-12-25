package igbackend

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"maps"
	goruntime "runtime"
	"slices"

	instancemanager "github.com/inspektor-gadget/inspektor-gadget/pkg/gadget-service/instance-manager"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/operators"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/runtime"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	"oras.land/oras-go/v2"
	"oras.land/oras-go/v2/content"
)

// These manifests, per section and architecture (ig image build always
// builds an index over linux/amd64 and linux/arm64), are built by make
// gadgets with IG v0.57.0 and SOURCE_DATE_EPOCH=0. Review and rotate a pin
// when its gadget changes. An architecture without a pin is refused.
var sectionManifests = map[string]map[string]string{
	sandboxpolicy.SectionPrivilege: {
		"amd64": "sha256:bf8deac20f16421931258629b235222d254c561a5daeaa981db6be49a7c4d9a7",
		"arm64": "sha256:344081c877b77fc37fed4557c31833d848570c2ae4409a40a4a2cf981c82ac54",
	},
	sandboxpolicy.SectionNetwork: {
		"amd64": "sha256:b5137b3e6a759bf9439585eddd0ef1bc334a8719e0c7a2b1eb47b2758e7cf6f6",
		"arm64": "sha256:04bdc46f82ca05cfd82e2d11dae6bc493598ea45be534dbcb7b17665a53d8699",
	},
	sandboxpolicy.SectionFile: {
		"amd64": "sha256:72b30880b38f91b6da424b55c827ae21976ef304d62eaa0f5b902230c9b9aa47",
		"arm64": "sha256:9598bf4e668720acc09e1ca2fff0d5daba5783de9c4c8c267f4fa13066c881f6",
	},
}

// sectionSources digests the sources each pinned section image was built from
// (sectionSourceDigest in section_sources_test.go). It moves with the pins:
// a gadget source change fails TestSectionSourcesMatchPins until it is
// updated here, after a rebuild with make gadgets and make
// check-section-images, which says which pins to rotate.
var sectionSources = map[string]string{
	sandboxpolicy.SectionPrivilege: "sha256:3c7194d6db922f05f314456b3c320e6fe49cbb94af1774862135d8eba7755406",
	sandboxpolicy.SectionNetwork:   "sha256:596ebe2b623f55e33039cba73fe8085c5043efe40834e6aac447903a2951c484",
	sandboxpolicy.SectionFile:      "sha256:5ec4381ccb58e75e284bfc93c0e385e4d6a16b33c9dd8b4b5aa681d9416dceb7",
}

// VerifySectionImages checks the release archive with the same manifest
// selection and blob verification as the exec product image, for every
// architecture of every section.
func VerifySectionImages(ctx context.Context, store oras.ReadOnlyTarget) error {
	for _, section := range slices.Sorted(maps.Keys(sectionManifests)) {
		pins := sectionManifests[section]
		for _, arch := range slices.Sorted(maps.Keys(pins)) {
			if err := VerifySharedImage(ctx, store, "enforce_"+section+":latest", pins[arch], arch); err != nil {
				return fmt.Errorf("%s (%s): %w", section, arch, err)
			}
		}
	}
	return nil
}

// sectionImageStore keeps the resolved index for the lifetime of the engine.
// Admission, IG and restart identity all resolve the same descriptor even if
// a caller retags its backing store between construction and Start.
type sectionImageStore struct {
	content.ReadOnlyStorage
	ref   string
	index ocispec.Descriptor
}

func (s sectionImageStore) Resolve(_ context.Context, name string) (ocispec.Descriptor, error) {
	ref, err := normalizeSharedImage(name)
	if err != nil || ref != s.ref {
		return ocispec.Descriptor{}, fmt.Errorf("unexpected section image %q (want %q)", name, s.ref)
	}
	return s.index, nil
}

// IG consumes Fetch streams directly. Verify the bytes it receives against
// the descriptor, including the config and eBPF layers of the pinned manifest.
func (s sectionImageStore) Fetch(ctx context.Context, desc ocispec.Descriptor) (io.ReadCloser, error) {
	data, err := content.FetchAll(ctx, s.ReadOnlyStorage, desc)
	if err != nil {
		return nil, err
	}
	return io.NopCloser(bytes.NewReader(data)), nil
}

func admitSectionImage(ctx context.Context, store oras.ReadOnlyTarget, image, pin string) (sectionImageStore, error) {
	ref, err := normalizeSharedImage(image)
	if err != nil {
		return sectionImageStore{}, err
	}
	index, err := store.Resolve(ctx, ref)
	if err != nil {
		return sectionImageStore{}, fmt.Errorf("resolve %q: %w", ref, err)
	}
	bound := sectionImageStore{ReadOnlyStorage: store, ref: ref, index: index}
	if err := VerifySharedImage(ctx, bound, image, pin, goruntime.GOARCH); err != nil {
		return sectionImageStore{}, err
	}
	return bound, nil
}

func newNativeNodeEngine(rt runtime.Runtime, kube operators.DataOperator, store oras.ReadOnlyTarget, image, section string, report SectionReporter) (nativeNodeEngine, error) {
	if rt == nil || kube == nil || store == nil || image == "" {
		return nativeNodeEngine{}, fmt.Errorf("runtime, Kubernetes operator, OCI store and %s image are required", section)
	}
	// An architecture without a pin has an empty digest, which no manifest
	// matches: the section is refused there.
	bound, err := admitSectionImage(context.Background(), store, image, sectionManifests[section][goruntime.GOARCH])
	if err != nil {
		return nativeNodeEngine{}, &sandboxpolicy.EnforcementUnavailableError{Section: section, Reason: "SectionImageNotAdmitted", Detail: err.Error()}
	}
	manager, err := instancemanager.New(rt)
	if err != nil {
		return nativeNodeEngine{}, err
	}
	return nativeNodeEngine{manager: manager, kube: kube, store: bound, image: image, report: report}, nil
}
