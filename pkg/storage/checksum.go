package storage

import (
	"context"

	"github.com/kubescape/node-agent/pkg/storage/profileclient"
)

// The conditional-fetch names live in package profileclient, which does not
// import the generated storage clientset. These are the same values under
// their old names: ErrProfileUnchanged is the same error (errors.Is matches
// either name), and both checksum functions use the same context key, so a
// checksum attached through one package is read through the other.

// ContainerProfileChecksumAnnotationKey is profileclient.ContainerProfileChecksumAnnotationKey.
const ContainerProfileChecksumAnnotationKey = profileclient.ContainerProfileChecksumAnnotationKey

// ErrProfileUnchanged is profileclient.ErrProfileUnchanged.
var ErrProfileUnchanged = profileclient.ErrProfileUnchanged

// WithKnownChecksum calls profileclient.WithKnownChecksum.
func WithKnownChecksum(ctx context.Context, checksum string) context.Context {
	return profileclient.WithKnownChecksum(ctx, checksum)
}

// KnownChecksumFromContext calls profileclient.KnownChecksumFromContext.
func KnownChecksumFromContext(ctx context.Context) string {
	return profileclient.KnownChecksumFromContext(ctx)
}
