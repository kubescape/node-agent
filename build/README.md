# Building NodeAgent

This directory contains the Docker build configuration for NodeAgent.

## Quick Start

```bash
# Build tracers.tar, then the Docker image
make docker-build IMAGE=node-agent TAG=latest

# The same by hand: each step runs only if the one before it passed
make gadgets && flags=$(make -s check-product-images) && \
  docker buildx build -t node-agent -f build/Dockerfile \
  --build-arg PRODUCT_LDFLAGS="$flags" --load .
```

Every `docker buildx build` below runs only after `make gadgets` has passed
(chain it with `&&`), and passes the product manifest digests of that
`tracers.tar` as `PRODUCT_LDFLAGS` (see [Building Gadgets](#building-gadgets));
without them the build fails its archive check.

## Build Options

### Standard Build

Build for your local architecture:

```bash
docker buildx build -t node-agent:latest -f build/Dockerfile \
  --build-arg PRODUCT_LDFLAGS="$(make -s check-product-images)" --load .
```

### Multi-Architecture Build

Build for multiple platforms (requires Docker buildx):

```bash
docker buildx build \
  --platform linux/amd64,linux/arm64 \
  --build-arg PRODUCT_LDFLAGS="$(make -s check-product-images)" \
  -t node-agent:latest \
  -f build/Dockerfile \
  --push .
```

### Exec Restart Fence

Every image carries the exec restart fence (see
`docs/features/sandbox-policy.md`): node-agent is built with the tag
`fence_retirement_helper`, and IG's node-local fence provisioner ships as
`/usr/bin/fence-provision`, built from the same Inspektor Gadget module
version as node-agent. The fence stays dormant unless the DaemonSet sets
`EXEC_RESTART_FENCE=enabled`. The former `FENCE_DESIGNATED` build argument is
gone; setting it fails the build.

### Container-hook gatekeeper

Every image ships IG's fanotify gatekeeper as
`/usr/bin/ig-container-hook-gatekeeper`, built from the same Inspektor Gadget
module version as node-agent so it speaks the hook's protocol. The container
hook runs it to answer runc's fanotify permission events with a deadline, so
a stalled node-agent cannot freeze `runc` on the node. Without it the hook
re-executes node-agent as the gatekeeper (more memory, charged to
node-agent's cgroup). See `docs/features/liveness-checks.md`.

### Debug Build

Build with debug symbols and tools:

```bash
docker buildx build -t node-agent:debug -f build/Dockerfile.debug \
  --build-arg PRODUCT_LDFLAGS="$(make -s check-product-images)" --load .
```

### Build with Custom Tag

```bash
docker buildx build -t quay.io/kubescape/node-agent:v1.0.0 -f build/Dockerfile \
  --build-arg PRODUCT_LDFLAGS="$(make -s check-product-images)" --load .
```

## Using the Makefile

The project Makefile provides convenient build targets:

```bash
# Build binary only
make binary

# Build Docker image
make docker-build

# Build Docker image with gadgets
make docker-build  # This includes gadget building

# Push to registry
make docker-push

# Build all gadgets
make gadgets
```

## Build Prerequisites

- **Go 1.27+** - For building the binary
- **Docker** with buildx - For building container images
- **Linux** - Required for eBPF gadget compilation
- **Root/sudo** - Required for running gadget builds

## Build Arguments

The Dockerfile supports the following build arguments:

| Argument | Default | Description |
|----------|---------|-------------|
| `TARGETOS` | `linux` | Target operating system; buildx sets it from `--platform` |
| `TARGETARCH` | `amd64` | Target architecture (amd64, arm64); buildx sets it from `--platform`, which also selects the base image of the final stage |
| `PRODUCT_LDFLAGS` | empty | Linker flags that record the product manifest digests of `tracers.tar` (`make -s check-product-images`); required unless `PRODUCT_IMAGES=none` |
| `PRODUCT_IMAGES` | empty | `none` for a `tracers.tar` without the product images: no archive check, and the exec engine refuses at start |

Example:
```bash
docker buildx build \
  --platform linux/arm64 \
  --build-arg PRODUCT_LDFLAGS="$(make -s check-product-images)" \
  -t node-agent:arm64 \
  -f build/Dockerfile \
  --load .
```

## Image Variants

| Image | Dockerfile | Description |
|-------|------------|-------------|
| `node-agent:latest` | `Dockerfile` | Production image, minimal size |
| `node-agent:debug` | `Dockerfile.debug` | Includes debug tools (delve, shell); like the release image, it ships `/usr/bin/fence-provision` and `/usr/bin/ig-container-hook-gatekeeper` |

## Building Gadgets

NodeAgent uses image-based eBPF gadgets. To build all gadgets:

```bash
# Build all Kubescape gadgets
make gadgets

# Build a specific gadget
make -C ./pkg/ebpf/gadgets/exec build IMAGE=exec TAG=latest
```

The gadgets are packaged into `tracers.tar` and loaded at runtime.

`make gadgets` builds the gadgets with the headers of the IG commit pinned in
`go.mod`: it checks that commit out under `PRODUCT_IMAGES_DIR` (target
`ig-checkout`, needs git; one worktree per commit, `ig-<commit>`, of the shared
clone `inspektor-gadget`) and builds the gadgets inside the checkout. A gadget
built on its own with `make -C ./pkg/ebpf/gadgets/<name> build` gets the
headers of the builder image instead, which is fine for a compile check only.
See `docs/features/inspektor-gadget-fork.md`.

`make gadgets` also rebuilds the enforce_exec shared product images from the
IG commit pinned in `go.mod` (target `product-images`: a git checkout under
`PRODUCT_IMAGES_DIR`, default `~/.cache/node-agent/product-images`, built in
IG's pinned clang container, so it needs docker) and exports the compiled-in
one (`enforce-exec-shared:g19pkg128`, the same on every kernel) into
`tracers.tar`. The build runs once per IG commit: its result is
cached as `PRODUCT_IMAGES_DIR/<commit>.tar` and later runs only import it (the
per-commit build directories are root-owned; remove them with sudo, then run
`git -C PRODUCT_IMAGES_DIR/inspektor-gadget worktree prune`). The archive is
written, and `tracers.tar` exported, only while the checkout is still at its
commit with no tracked change (`scripts/check-ig-checkout.sh`). Concurrent
`make gadgets` runs for different pins on one host share ig's local image
store, where the product image has the same name for every pin, so one run
can export another's product image. After the export, `make gadgets` fails
unless the product image in `tracers.tar` has the manifests of the archive it
built for its own pin (`check-product-images -same-product`): this catches a
mixed `tracers.tar`, it does not prevent one, so run such builds one after
the other.
`make check-product-images` first runs the same `-same-product` comparison
(it fails when the per-commit archive is missing or `tracers.tar` has another
product image), then checks the image in the built archive and prints
the linker flags that record its manifest digests in the agent binary;
`make docker-build` passes them to `build/Dockerfile` as `PRODUCT_LDFLAGS`, and
the builder stage checks the archive against the binary again. A
`docker build` without `PRODUCT_LDFLAGS` fails that check;
`--build-arg PRODUCT_IMAGES=none` skips it for a `tracers.tar` without the
product images, and that image's exec engine refuses at start. `SKIP_PRODUCT_IMAGES=1` leaves the product images
out of `tracers.tar` for test-only jobs; `docker-build`, `docker-build-only`
and `docker-push` refuse to run with it set. See
[docs/features/sandbox-policy.md](../docs/features/sandbox-policy.md).

## Troubleshooting

### Build fails with "permission denied"

Ensure Docker daemon is running and you have permissions:
```bash
sudo usermod -aG docker $USER
# Log out and back in
```

### Cross-compilation issues

For cross-platform builds, ensure QEMU is set up:
```bash
docker run --privileged --rm tonistiigi/binfmt --install all
```

### Out of disk space

Clean up Docker build cache:
```bash
docker builder prune -f
```

## See Also

- [Main README](../README.md)
- [Development Guide](../README.md#-development)
- [Makefile](../Makefile)