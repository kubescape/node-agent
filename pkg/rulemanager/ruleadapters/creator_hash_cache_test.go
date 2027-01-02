package ruleadapters

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/goradd/maps"
	"github.com/kubescape/node-agent/pkg/dnsmanager"
	"github.com/kubescape/node-agent/pkg/processtree"
	"github.com/kubescape/node-agent/pkg/utils"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCachedFileHashesKeyedByProcessStartTime(t *testing.T) {
	path := filepath.Join(t.TempDir(), "binary")
	require.NoError(t, os.WriteFile(path, []byte("first"), 0o600))

	const pid uint32 = 123
	ptm := processtree.NewProcessTreeManagerMock()
	ptm.SetProcessBootTimeNs(pid, 1_000_000_000)
	creator := NewRuleFailureCreator(nil, dnsmanager.CreateDNSManagerMock(), NewEventRuleAdapterFactory(), 0, "test", new(maps.SafeMap[string, uint32]), ptm)

	firstSHA1, firstMD5, ok := creator.cachedFileHashes(path, pid)
	require.True(t, ok)

	require.NoError(t, os.WriteFile(path, []byte("second"), 0o600))
	cachedSHA1, cachedMD5, ok := creator.cachedFileHashes(path, pid)
	require.True(t, ok)
	assert.Equal(t, firstSHA1, cachedSHA1, "same process incarnation must reuse the cached hash")
	assert.Equal(t, firstMD5, cachedMD5)

	ptm.SetProcessBootTimeNs(pid, 2_000_000_000)
	reusedSHA1, reusedMD5, ok := creator.cachedFileHashes(path, pid)
	require.True(t, ok)
	wantSHA1, wantMD5, err := utils.CalculateFileHashes(path)
	require.NoError(t, err)
	assert.Equal(t, wantSHA1, reusedSHA1, "a reused pid must not reuse the previous process incarnation's hash")
	assert.Equal(t, wantMD5, reusedMD5)
	assert.NotEqual(t, firstSHA1, reusedSHA1)
}

func TestCachedFileHashesBypassesCacheForUnknownStartTime(t *testing.T) {
	path := filepath.Join(t.TempDir(), "binary")
	require.NoError(t, os.WriteFile(path, []byte("first"), 0o600))

	const pid uint32 = 456
	ptm := processtree.NewProcessTreeManagerMock()
	ptm.SetProcessBootTimeNs(pid, 0)
	creator := NewRuleFailureCreator(nil, dnsmanager.CreateDNSManagerMock(), NewEventRuleAdapterFactory(), 0, "test", new(maps.SafeMap[string, uint32]), ptm)

	firstSHA1, _, ok := creator.cachedFileHashes(path, pid)
	require.True(t, ok)

	require.NoError(t, os.WriteFile(path, []byte("second"), 0o600))
	secondSHA1, _, ok := creator.cachedFileHashes(path, pid)
	require.True(t, ok)
	assert.NotEqual(t, firstSHA1, secondSHA1, "an unknown start time must not match a cached entry")
	assert.Zero(t, creator.hashCache.Len(), "hashes for a process with unknown start time must not be cached")
}
