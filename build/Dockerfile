FROM --platform=$BUILDPLATFORM golang:1.27.4-trixie AS builder

ENV GO111MODULE=on CGO_ENABLED=0
WORKDIR /work
ARG TARGETOS TARGETARCH
# PRODUCT_LDFLAGS records the manifest digests of the exec product image in
# the tracers.tar this image ships, in node-agent (make docker-build-only
# reads them from that archive with check-product-images -ldflags). The
# archive check below fails the build unless the archive is the one the
# binary records. PRODUCT_IMAGES=none builds from a tracers.tar without the
# product images: the binary then records nothing and its exec engine
# refuses at start (PRODUCT_LDFLAGS must stay empty).
ARG PRODUCT_LDFLAGS=
ARG PRODUCT_IMAGES=
# One image for both exec restart fence modes: node-agent is always built
# with fence_retirement_helper (the fence is compiled in and stays dormant
# unless the DaemonSet sets EXEC_RESTART_FENCE=enabled), and IG's node-local
# fence provisioner /usr/bin/fence-provision is always shipped, built from the
# same IG module version as node-agent (go.mod), so both embed the same fence
# object. node-agent runs it as a child process only with the fence active.
# FENCE_DESIGNATED is gone: a non-empty value fails the build.
ARG FENCE_DESIGNATED=

RUN --mount=target=. \
    --mount=type=cache,target=/root/.cache/go-build \
    --mount=type=cache,target=/go/pkg \
    set -e; \
    if [ -n "$FENCE_DESIGNATED" ]; then echo "FENCE_DESIGNATED is gone: every image carries the exec restart fence, enabled at runtime with EXEC_RESTART_FENCE=enabled (see build/README.md); drop the build arg" >&2; exit 1; fi; \
    GOOS=$TARGETOS GOARCH=$TARGETARCH GOEXPERIMENT=greenteagc go build -tags fence_retirement_helper -o /out/node-agent -ldflags="-s -w $PRODUCT_LDFLAGS" ./cmd; \
    GOOS=$TARGETOS GOARCH=$TARGETARCH GOEXPERIMENT=greenteagc go build -tags fence_retirement_helper,fence_retirement_provisioner \
      -o /out/fence-provision -ldflags="-s -w" github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/restartfence/cmd/fence-provision; \
    GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags="-s -w" -o /out/ig-container-hook-gatekeeper \
      github.com/inspektor-gadget/inspektor-gadget/cmd/container-hook-gatekeeper; \
    GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags="-s -w" -o /out/netns-connector ./cmd/netns-connector

RUN --mount=target=. \
    --mount=type=cache,target=/root/.cache/go-build \
    --mount=type=cache,target=/go/pkg \
    GOOS=$TARGETOS GOARCH=$TARGETARCH GOEXPERIMENT=greenteagc go build -o /out/sbom-scanner -ldflags="-s -w" ./cmd/sbom-scanner/main.go

# Archive check: check-product-images, linked with the same PRODUCT_LDFLAGS
# as node-agent, runs the agent's start check on every architecture of the
# tracers.tar the image ships (build platform; the check reads, it loads
# nothing).
RUN --mount=target=. \
    --mount=type=cache,target=/root/.cache/go-build \
    --mount=type=cache,target=/go/pkg \
    set -e; \
    case "$PRODUCT_IMAGES" in \
    none) if [ -n "$PRODUCT_LDFLAGS" ]; then echo "PRODUCT_IMAGES=none: PRODUCT_LDFLAGS must be empty" >&2; exit 1; fi ;; \
    "") go run -ldflags="$PRODUCT_LDFLAGS" ./cmd/check-product-images tracers.tar ;; \
    *) echo "PRODUCT_IMAGES=$PRODUCT_IMAGES: want none or empty" >&2; exit 1 ;; \
    esac

# Release gate: refuse an image whose binaries do not match the NRI start
# gate's build constant or carry a test-only tag
# (scripts/check-startgate-release.sh; binary checks only).
RUN --mount=target=. \
    ./scripts/check-startgate-release.sh --binaries-only --tags fence_retirement_helper /out/node-agent --tags none --without-startgate /out/sbom-scanner

FROM gcr.io/distroless/static-debian13:latest

COPY --from=builder /out/node-agent /usr/bin/node-agent
COPY --from=builder /out/sbom-scanner /usr/bin/sbom-scanner
COPY --from=builder /out/fence-provision /usr/bin/fence-provision
# The container hook's fanotify gatekeeper, from the same IG module version;
# the hook looks for it here first (else it re-executes node-agent).
COPY --from=builder /out/ig-container-hook-gatekeeper /usr/bin/ig-container-hook-gatekeeper
# The sandbox gateway's netns connector: its own container of the DaemonSet runs it.
COPY --from=builder /out/netns-connector /usr/bin/netns-connector
COPY tracers.tar /root/tracers.tar
COPY configuration/ig-config.yaml /root/.ig/config.yaml

ARG image_version
ENV RELEASE=$image_version

WORKDIR /root
ENTRYPOINT ["node-agent"]
