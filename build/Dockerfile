FROM --platform=$BUILDPLATFORM golang:1.27.4-trixie AS builder

ENV GO111MODULE=on CGO_ENABLED=0
WORKDIR /work
ARG TARGETOS TARGETARCH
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
    GOOS=$TARGETOS GOARCH=$TARGETARCH GOEXPERIMENT=greenteagc go build -tags fence_retirement_helper -o /out/node-agent -ldflags="-s -w" ./cmd; \
    GOOS=$TARGETOS GOARCH=$TARGETARCH GOEXPERIMENT=greenteagc go build -tags fence_retirement_helper,fence_retirement_provisioner \
      -o /out/fence-provision -ldflags="-s -w" github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/restartfence/cmd/fence-provision; \
    GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags="-s -w" -o /out/ig-container-hook-gatekeeper \
      github.com/inspektor-gadget/inspektor-gadget/cmd/container-hook-gatekeeper; \
    GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags="-s -w" -o /out/netns-connector ./cmd/netns-connector

RUN --mount=target=. \
    --mount=type=cache,target=/root/.cache/go-build \
    --mount=type=cache,target=/go/pkg \
    GOOS=$TARGETOS GOARCH=$TARGETARCH GOEXPERIMENT=greenteagc go build -o /out/sbom-scanner -ldflags="-s -w" ./cmd/sbom-scanner/main.go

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
