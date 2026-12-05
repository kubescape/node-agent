//go:build !sandbox_shared_qualification

// Command check-product-images checks the exec and section product images
// in a built tracers.tar against the agent's compiled-in pins
// (integration.VerifyCompiledInImages): each must resolve in the archive to its
// pinned manifest digest for every architecture (amd64 and arm64: one
// tracers.tar serves both agent images), and every blob each manifest
// references must be present and digest-verified.
//
// With -sections it checks the section images only, for an archive built
// without the product images (make gadgets SKIP_PRODUCT_IMAGES=1).
//
// Usage: check-product-images [-sections] [TRACERS_TAR]   (default tracers.tar)
package main

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"

	"github.com/kubescape/node-agent/pkg/sandboxpolicy/igbackend"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy/integration"
	orasoci "oras.land/oras-go/v2/content/oci"
)

func main() {
	archive := "tracers.tar"
	args := os.Args[1:]
	sections := len(args) > 0 && args[0] == "-sections"
	if sections {
		args = args[1:]
	}
	switch len(args) {
	case 0:
	case 1:
		archive = args[0]
	default:
		fmt.Fprintln(os.Stderr, "usage: check-product-images [-sections] [TRACERS_TAR]")
		os.Exit(2)
	}
	verify, checked := integration.VerifyCompiledInImages, "all enforcement images"
	if sections {
		verify, checked = igbackend.VerifySectionImages, "the section images"
	}
	ctx := context.Background()
	if _, err := os.Stat(archive); errors.Is(err, fs.ErrNotExist) {
		fmt.Fprintf(os.Stderr, "check-product-images: %s does not exist; run `make gadgets` first\n", archive)
		os.Exit(1)
	}
	store, err := orasoci.NewFromTar(ctx, archive)
	if err == nil {
		err = verify(ctx, store)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "check-product-images: %s: %v\n", archive, err)
		os.Exit(1)
	}
	fmt.Printf("check-product-images: %s: %s match their pinned manifest digests and their blobs verify\n", archive, checked)
}
