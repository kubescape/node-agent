package overlaylayer

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func Test_Markers_Hides(t *testing.T) {
	m := Markers{
		Whiteouts: map[string]struct{}{
			"/usr/local/lib/node_modules/npm": {},
			"/etc/old.conf":                   {},
		},
		Opaque: map[string]struct{}{
			"/opt/app": {},
		},
	}
	tests := []struct {
		path string
		want bool
	}{
		{"/usr/local/lib/node_modules/npm", true},
		{"/usr/local/lib/node_modules/npm/package.json", true},
		{"/usr/local/lib/node_modules/npm/node_modules/@npmcli/arborist/package.json", true},
		{"usr/local/lib/node_modules/npm/package.json", true}, // relative spelling
		{"/usr/local/lib/node_modules/npmx/package.json", false},
		{"/usr/local/lib/node_modules/corepack/package.json", false},
		{"/etc/old.conf", true},
		{"/etc/old.conf.d/x", false},
		{"/opt/app", false}, // an opaque directory itself stays
		{"/opt/app/lib/x.jar", true},
		{"/", false},
	}
	for _, tt := range tests {
		t.Run(tt.path, func(t *testing.T) {
			assert.Equal(t, tt.want, m.Hides(tt.path))
		})
	}
	assert.False(t, Markers{}.Hides("/usr/local/lib/node_modules/npm"))
}

func TestScanMarkers_UnreadableDirectoryIsAnError(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can read the directory anyway")
	}
	layer := t.TempDir()
	locked := filepath.Join(layer, "usr/lib")
	require.NoError(t, os.MkdirAll(locked, 0o755))
	require.NoError(t, os.Chmod(locked, 0))
	t.Cleanup(func() { _ = os.Chmod(locked, 0o755) })

	_, err := ScanMarkers(layer)
	assert.Error(t, err)
}

func TestScanMarkers_PlainDirectoryHasNone(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "app"), []byte("bin"), 0o644))
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "opt/app"), 0o755))

	m, err := ScanMarkers(dir)
	require.NoError(t, err)
	assert.Empty(t, m.Whiteouts)
	assert.Empty(t, m.Opaque)
}

func TestScanMarkers_MissingLayerIsAnError(t *testing.T) {
	_, err := ScanMarkers(filepath.Join(t.TempDir(), "missing"))
	assert.Error(t, err)
}
