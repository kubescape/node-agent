package storage

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/kubescape/node-agent/pkg/storage/profileclient"
	"github.com/stretchr/testify/assert"
)

// The old names in package storage and the new ones in profileclient must be
// interchangeable: callers on either side of the move talk to each other.
func TestChecksumAliasesMatchProfileClient(t *testing.T) {
	assert.Equal(t, profileclient.ContainerProfileChecksumAnnotationKey, ContainerProfileChecksumAnnotationKey)

	// Same error value, so errors.Is matches across names, also wrapped.
	assert.True(t, ErrProfileUnchanged == profileclient.ErrProfileUnchanged)
	assert.True(t, errors.Is(fmt.Errorf("fetch: %w", profileclient.ErrProfileUnchanged), ErrProfileUnchanged))
	assert.True(t, errors.Is(fmt.Errorf("fetch: %w", ErrProfileUnchanged), profileclient.ErrProfileUnchanged))

	// Same context key: set through one name, read through the other.
	ctx := context.Background()
	assert.Equal(t, "sha256:old", profileclient.KnownChecksumFromContext(WithKnownChecksum(ctx, "sha256:old")))
	assert.Equal(t, "sha256:new", KnownChecksumFromContext(profileclient.WithKnownChecksum(ctx, "sha256:new")))
	assert.Equal(t, "", KnownChecksumFromContext(ctx))
}
