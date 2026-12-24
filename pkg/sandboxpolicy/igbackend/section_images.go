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
		"amd64": "sha256:d6b599f9f1899ea65c12baf0bf6138641fb3a69a5cdc47355f419a57eb19d7ad",
		"arm64": "sha256:3b51b0cbada2cba1b42056f6cd57f5a77ce31f82ab4b9e664af46c8c7cb87400",
	},
	sandboxpolicy.SectionFile: {
		"amd64": "sha256:dee740deb3b28351affbfadc1a8a7193401c6cb6b6563f53cd01a513da2d0f54",
		"arm64": "sha256:7721e129775a6f9f247cc0895b5428a8bd562de229f62cd9981d4fd825da83e3",
	},
}

// sectionSources digests the sources each pinned section image was built from
// (sectionSourceDigest in section_sources_test.go). It moves with the pins:
// a gadget source change fails TestSectionSourcesMatchPins until it is
// updated here, after a rebuild with make gadgets and make
// check-section-images, which says which pins to rotate.
var sectionSources = map[string]string{
	sandboxpolicy.SectionPrivilege: "sha256:3c7194d6db922f05f314456b3c320e6fe49cbb94af1774862135d8eba7755406",
	sandboxpolicy.SectionNetwork:   "sha256:5e68280eb7176eab3abc0b58a8ed32b8eaa436a85587681560e803ab39e5eee5",
	sandboxpolicy.SectionFile:      "sha256:0f18e1534c7d64a8cbc609f1c31fde55a82055516e79748d4b75f4dc717c31b6",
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
