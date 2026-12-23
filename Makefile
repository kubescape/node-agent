DOCKERFILE_PATH=./build/Dockerfile
BINARY_NAME=node-agent

# Release images are built for linux/amd64 and linux/arm64 by
# .github/workflows/pr-merged.yaml when a PR labeled "release" merges.
IMAGE?=quay.io/kubescape/$(BINARY_NAME)
# GADGETS are built from the sources of the inspektor-gadget commit go.mod pins
# (see the gadgets target). trace_open and trace_exec are
# intentionally NOT here: they are vendored and built from source (see
# BUILT_GADGETS). trace_open so the fpath resolver can resolve relative opens
# against their dirfd/cwd; both so their syscall enter side is a kprobe, not a
# syscalls:sys_enter_* tracepoint (docs/features/syscall-enter-ksyscall.md).
GADGETS=advise_seccomp trace_capabilities trace_dns
VERSION=v0.57.0
KUBESCAPE_GADGETS=bpf enforce_file enforce_network enforce_privilege exit fork hardlink http iouring_new iouring_old kmod network ptrace randomx ssh symlink unshare
# BUILT_GADGETS are vendored under pkg/ebpf/gadgets and built under their full
# upstream image name+tag so node-agent's pinned openImageName keeps resolving.
# They have no wasm module and no nested go.mod (TestNoNestedModuleInGadgets):
# consumers build them from node-agent's module copy, which leaves nested
# modules out.
BUILT_GADGETS=trace_exec trace_open
TAG?=test
# TAG?=v0.0.1
# PRODUCT_IMAGES is the enforce_exec shared product image the agent runs
# (pkg/sandboxpolicy/integration/engine_kernels.go, compiledProductImage).
# IG builds one image per profile, kernel-neutral: the same image runs on
# every kernel IG's gate admits. It is never pulled from a registry:
# product-images rebuilds it in the IG checkout that go.mod pins (the digests
# depend on IG's own module versions, so never from this module), and it is
# exported to tracers.tar. The agent image build records its manifest digests
# from that tracers.tar in the agent binary (PRODUCT_LDFLAGS); no digest is
# kept in this repository.
PRODUCT_IMAGES=enforce-exec-shared:g19pkg128
IG_PRODUCT_REPO?=https://github.com/kubescape/inspektor-gadget.git
# The commit of the inspektor-gadget replace pseudo-version in go.mod.
ifeq ($(origin IG_PRODUCT_COMMIT),undefined)
IG_PRODUCT_COMMIT:=$(lastword $(subst -, ,$(shell GOWORK=off GOFLAGS= go list -m -f '{{.Replace.Version}}' github.com/inspektor-gadget/inspektor-gadget)))
endif
# Outside the repository: the docker build context is the repository. It
# holds the IG clone, and per IG commit one checkout, one build directory and
# one image archive.
# IG's pinned container writes the objects as root, so removing the build
# directories needs sudo; the archives are the cache (CI caches them).
PRODUCT_IMAGES_DIR?=$(HOME)/.cache/node-agent/product-images
PRODUCT_IMAGES_TAR=$(PRODUCT_IMAGES_DIR)/$(IG_PRODUCT_COMMIT).tar
# The inspektor-gadget clone, shared by every IG commit, and the checkout at
# IG_PRODUCT_COMMIT (make ig-checkout): a git worktree of the clone that only
# this commit uses, so a build for another commit (another node-agent
# worktree) never switches it. The gadgets are also built in it, see the
# gadgets target. Absolute, because the gadget builds change directory and ig
# compares it with its working directory.
IG_CLONE=$(abspath $(PRODUCT_IMAGES_DIR)/inspektor-gadget)
IG_CHECKOUT=$(abspath $(PRODUCT_IMAGES_DIR)/ig-$(IG_PRODUCT_COMMIT))
# Fails unless the exec product image in tracers.tar has the manifests of the
# one built for IG_PRODUCT_COMMIT ($(PRODUCT_IMAGES_TAR)). ig's local store is
# shared by every build on the host and the image name does not carry the
# commit, so a concurrent make gadgets for another pin can replace the image
# between the import and the export: this catches a mixed tracers.tar, it does
# not prevent one.
CHECK_SAME_PRODUCT=GOWORK=off GOFLAGS= CGO_ENABLED=0 go run ./cmd/check-product-images -same-product $(PRODUCT_IMAGES_TAR) tracers.tar
# Fails unless IG_CHECKOUT is at IG_PRODUCT_COMMIT with no tracked change.
IG_CHECKOUT_VERIFY=./scripts/check-ig-checkout.sh $(IG_CHECKOUT) $(IG_PRODUCT_COMMIT)
IG_GADGET_STAGE=$(IG_CHECKOUT)/node-agent-gadgets
# The v0.57.0 gadget builder, as in the trace_exec and trace_open Makefiles.
IG_BUILDER_IMAGE?=ghcr.io/inspektor-gadget/gadget-builder@sha256:1586c58ae4731fb8fb12546c031a352db34c0ce334709b9b54e6c648edae76ad
IN_PLACE_GADGETS=$(filter enforce_%,$(KUBESCAPE_GADGETS))
FORK_HEADER_GADGETS=$(filter-out enforce_%,$(KUBESCAPE_GADGETS))
# SKIP_PRODUCT_IMAGES=1 builds tracers.tar without the product images, for
# jobs that only run tests. No agent image may be built from such an archive.
SKIP_PRODUCT_IMAGES?=
ifneq ($(SKIP_PRODUCT_IMAGES),)
ifneq ($(filter docker-build docker-build-only docker-push,$(MAKECMDGOALS)),)
$(error SKIP_PRODUCT_IMAGES is set: tracers.tar would lack the enforce_exec product images; unset it to build the agent image)
endif
endif
# Run IG's make with none of this make's flags or command-line variables
# (TAG, IMAGE, ...), which IG's Makefile would otherwise pick up.
IG_PRODUCT_MAKE=env -u MAKEFLAGS -u MAKEOVERRIDES -u MFLAGS $(foreach o,$(MAKEOVERRIDES),-u $(firstword $(subst =, ,$(o)))) GOWORK=off GOFLAGS= $(MAKE)

# Rebuild the committed eBPF objects of pkg/sandboxpolicy/httpgateway (the
# gateway redirect is loaded with cilium/ebpf, not as a gadget image). Needs
# docker; run it after changing a .bpf.c file there and commit the result.
HTTPGATEWAY_BPF_IMAGE?=golang:1.27.4-trixie
.PHONY: httpgateway-bpf
httpgateway-bpf:
	docker run --rm -v $(CURDIR):/src -w /src/pkg/sandboxpolicy/httpgateway -e GOFLAGS=-buildvcs=false $(HTTPGATEWAY_BPF_IMAGE) sh -c \
		'apt-get update -qq && apt-get install -y -qq --no-install-recommends clang llvm libbpf-dev linux-libc-dev >/dev/null && BPF_ASM_INCLUDE=/usr/include/$$(uname -m)-linux-gnu go generate ./...'

# The architecture of `make binary` and of the local docker builds (the
# release workflows build linux/amd64 and linux/arm64 with buildx).
BINARY_GOARCH ?= amd64
DOCKER_PLATFORM ?= linux/$(BINARY_GOARCH)

binary:
	CGO_ENABLED=0 GOOS=linux GOARCH=$(BINARY_GOARCH) go build -tags fence_retirement_helper -o $(BINARY_NAME) ./cmd

.PHONY: check-legacy-packages
check-legacy-packages:
	go test ./tests/containerprofilecache -run TestLegacyPackagesDeleted

# Guard against merging a temporary inspektor-gadget replace pin that was
# never re-pinned to a merged commit (see scripts/check-inspektor-gadget-pin.sh).
.PHONY: check-ig-pin
check-ig-pin:
	./scripts/check-inspektor-gadget-pin.sh go.mod

# The NRI start gate is opt-in (sandboxPolicyStartGateEnabled, default off),
# and a release binary must match its build constant and carry no test-only
# tag (scripts/check-startgate-release.sh). Run it on the binary the image ships.
.PHONY: check-startgate-release
check-startgate-release: binary
	./scripts/check-startgate-release.sh --tags fence_retirement_helper $(BINARY_NAME)

# The image build records the product manifest digests of tracers.tar in the
# agent binary (PRODUCT_LDFLAGS, read from the archive by check-product-images
# -ldflags) and checks the archive against them before the image is
# assembled (build/Dockerfile).
docker-build-only:
	flags=$$($(PRODUCT_LDFLAGS_CMD)) && \
	docker buildx build --platform $(DOCKER_PLATFORM) -t $(IMAGE):$(TAG) -f $(DOCKERFILE_PATH) --build-arg PRODUCT_LDFLAGS="$$flags" --load .

docker-build: gadgets
	$(MAKE) docker-build-only

docker-push: docker-build
	docker push $(IMAGE):$(TAG)

# Check out the inspektor-gadget commit go.mod pins, in its own worktree of
# the shared clone. Needs git. The clone fetches every branch head, so the
# commit is found wherever it was merged.
.PHONY: ig-checkout
ig-checkout:
	@test -n "$(IG_PRODUCT_COMMIT)" || { echo "ig-checkout: no inspektor-gadget replace commit in go.mod" >&2; exit 1; }
	test -d $(IG_CLONE)/.git || git clone --filter=blob:none --no-checkout $(IG_PRODUCT_REPO) $(IG_CLONE)
	git -C $(IG_CLONE) cat-file -e $(IG_PRODUCT_COMMIT)^{commit} 2>/dev/null || git -C $(IG_CLONE) fetch --filter=blob:none origin '+refs/heads/*:refs/remotes/origin/*'
	git -C $(IG_CLONE) worktree prune
	test -e $(IG_CHECKOUT)/.git || git -C $(IG_CLONE) worktree add --detach $(IG_CHECKOUT) $(IG_PRODUCT_COMMIT)
	$(IG_CHECKOUT_VERIFY)

# Fail unless the checkout is at the pinned commit (scripts/check-ig-checkout.sh).
.PHONY: ig-checkout-verify
ig-checkout-verify:
	$(IG_CHECKOUT_VERIFY)

# Build the product images once per IG commit, in the IG checkout go.mod pins
# (pinned clang container, then IG's cmd/productimages, which builds each
# image twice and fails unless both builds are identical), into the archive
# $(PRODUCT_IMAGES_TAR). The checkout is checked again before the archive is
# written. Needs docker and go.
$(PRODUCT_IMAGES_TAR): | ig-checkout
	$(IG_PRODUCT_MAKE) -C $(IG_CHECKOUT) enforce-exec-product-images ENFORCE_EXEC_PRODUCT_OUT=$(PRODUCT_IMAGES_DIR)/$(IG_PRODUCT_COMMIT)
	$(IG_CHECKOUT_VERIFY)
	tar -C $(PRODUCT_IMAGES_DIR)/$(IG_PRODUCT_COMMIT)/layout -cf $@.tmp oci-layout index.json blobs
	mv $@.tmp $@

# Import the product images into ig's local store for the export below.
.PHONY: product-images
product-images: $(PRODUCT_IMAGES_TAR)
	sudo ig image import $(PRODUCT_IMAGES_TAR)

# Print the IG commit the product images are built from (the CI cache key).
.PHONY: ig-product-commit
ig-product-commit:
	@echo $(IG_PRODUCT_COMMIT)

# Read tracers.tar as an agent image build does: the section images must
# resolve to their pinned manifests, and the exec product image to exactly one
# manifest per architecture (amd64 and arm64) with its blobs; it prints the
# linker flags that record those manifests in the agent binary.
# docker-build-only and the release workflow pass them to build/Dockerfile,
# which checks the archive against them again with the agent's start check.
# The flags are printed only after CHECK_SAME_PRODUCT passes, which fails when
# $(PRODUCT_IMAGES_TAR) is missing or tracers.tar has another product image.
PRODUCT_LDFLAGS_CMD=$(CHECK_SAME_PRODUCT) >&2 && GOWORK=off GOFLAGS= CGO_ENABLED=0 go run ./cmd/check-product-images -ldflags tracers.tar
.PHONY: check-product-images
check-product-images:
	@$(PRODUCT_LDFLAGS_CMD)

# Check the privilege, network and file section images only. It needs no
# product images, so it also runs on the tracers.tar of
# `make gadgets SKIP_PRODUCT_IMAGES=1` (the unit-test job): a gadget source
# change without a pin rotation fails it. The cheap guard without a build is
# TestSectionSourcesMatchPins (pkg/sandboxpolicy/igbackend).
.PHONY: check-section-images
check-section-images:
	GOWORK=off GOFLAGS= CGO_ENABLED=0 go run ./cmd/check-product-images -sections tracers.tar

# Every gadget that filters by container is built with the headers of the
# inspektor-gadget commit go.mod pins, not with the ones of the builder image:
# the filter is in those headers (include/gadget), and it must match the Go
# side (docs/features/inspektor-gadget-fork.md). `ig image build` takes the
# headers of IG_SOURCE_PATH only for a gadget inside that tree, so node-agent's
# gadgets are copied into the checkout for the build, and GADGETS are built
# from the checkout's own sources. The enforce_* gadgets do not use the
# container filter and are pinned by digest: they are built in place.
gadgets: ig-checkout $(if $(SKIP_PRODUCT_IMAGES),,product-images)
	sudo rm -rf $(IG_GADGET_STAGE)
	mkdir -p $(IG_GADGET_STAGE)
	$(foreach img,$(FORK_HEADER_GADGETS) $(BUILT_GADGETS),cp -r ./pkg/ebpf/gadgets/$(img) $(IG_GADGET_STAGE)/$(img) || exit 1;)
	$(foreach img,$(FORK_HEADER_GADGETS),$(MAKE) -C $(IG_GADGET_STAGE)/$(img) build IMAGE=$(img) TAG=latest IG_HEADERS_SOURCE=$(IG_CHECKOUT) || exit 1;)
	$(foreach img,$(IN_PLACE_GADGETS),$(MAKE) -C ./pkg/ebpf/gadgets/$(img) build IMAGE=$(img) TAG=latest || exit 1;)
	$(foreach img,$(BUILT_GADGETS),$(MAKE) -C $(IG_GADGET_STAGE)/$(img) build IMAGE=ghcr.io/inspektor-gadget/gadget/$(img) TAG=$(VERSION) IG_HEADERS_SOURCE=$(IG_CHECKOUT) || exit 1;)
	$(foreach img,$(GADGETS),cd $(IG_CHECKOUT)/gadgets/$(img) && sudo TMPDIR=$$TMPDIR IG_SOURCE_PATH=$(IG_CHECKOUT) ig image build -t ghcr.io/inspektor-gadget/gadget/$(img):$(VERSION) . --builder-image $(IG_BUILDER_IMAGE) || exit 1;)
	sudo rm -rf $(IG_GADGET_STAGE)
	$(IG_CHECKOUT_VERIFY)
	sudo ig image export $(foreach img,$(GADGETS) $(BUILT_GADGETS),ghcr.io/inspektor-gadget/gadget/$(img):$(VERSION)) $(foreach img,$(KUBESCAPE_GADGETS),$(img):latest) $(if $(SKIP_PRODUCT_IMAGES),,$(PRODUCT_IMAGES)) tracers.tar
	$(if $(SKIP_PRODUCT_IMAGES),,$(CHECK_SAME_PRODUCT))
