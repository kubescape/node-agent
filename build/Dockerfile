FROM --platform=$BUILDPLATFORM golang:1.27.4-trixie AS builder

ENV GO111MODULE=on CGO_ENABLED=0
WORKDIR /work
ARG TARGETOS TARGETARCH
# FENCE_DESIGNATED=true builds the designated exec restart fence image:
# node-agent with fence_designated_agent,fence_retirement_helper, plus IG's
# node-local fence provisioner /usr/bin/fence-provision, built from the same
# IG module version as node-agent (go.mod), so both embed the same fence
# object. node-agent runs it as a child process before it opens the fence.
# Empty (default): the default build, without the provisioner.
ARG FENCE_DESIGNATED=

RUN --mount=target=. \
    --mount=type=cache,target=/root/.cache/go-build \
    --mount=type=cache,target=/go/pkg \
    set -e; mkdir -p /out/fence; \
    tags=; if [ "$FENCE_DESIGNATED" = true ]; then tags=fence_designated_agent,fence_retirement_helper; \
    elif [ -n "$FENCE_DESIGNATED" ]; then echo "FENCE_DESIGNATED must be empty or true" >&2; exit 1; fi; \
    GOOS=$TARGETOS GOARCH=$TARGETARCH GOEXPERIMENT=greenteagc go build -tags "$tags" -o /out/node-agent -ldflags="-s -w" ./cmd; \
    if [ "$FENCE_DESIGNATED" = true ]; then \
      GOOS=$TARGETOS GOARCH=$TARGETARCH GOEXPERIMENT=greenteagc go build -tags fence_retirement_helper,fence_retirement_provisioner \
        -o /out/fence/fence-provision -ldflags="-s -w" github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/restartfence/cmd/fence-provision; \
    fi

RUN --mount=target=. \
    --mount=type=cache,target=/root/.cache/go-build \
    --mount=type=cache,target=/go/pkg \
    GOOS=$TARGETOS GOARCH=$TARGETARCH GOEXPERIMENT=greenteagc go build -o /out/sbom-scanner -ldflags="-s -w" ./cmd/sbom-scanner/main.go

FROM gcr.io/distroless/static-debian13:latest

COPY --from=builder /out/node-agent /usr/bin/node-agent
COPY --from=builder /out/sbom-scanner /usr/bin/sbom-scanner
# Empty unless FENCE_DESIGNATED=true.
COPY --from=builder /out/fence/ /usr/bin/
COPY tracers.tar /root/tracers.tar
COPY configuration/ig-config.yaml /root/.ig/config.yaml

ARG image_version
ENV RELEASE=$image_version

WORKDIR /root
ENTRYPOINT ["node-agent"]
