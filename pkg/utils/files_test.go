package utils

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestIsSensitivePath(t *testing.T) {
	tests := []struct {
		name     string
		fullPath string
		paths    []string
		want     bool
	}{
		{
			name:     "empty full path",
			fullPath: "",
			paths:    []string{"/etc/shadow"},
			want:     false,
		},
		{
			name:     "empty sensitive paths slice",
			fullPath: "/etc/shadow",
			paths:    nil,
			want:     false,
		},
		{
			name:     "ignores empty entries in sensitive paths",
			fullPath: "/tmp/app.log",
			paths:    []string{"", "/etc/shadow"},
			want:     false,
		},
		{
			name:     "exact match",
			fullPath: "/etc/shadow",
			paths:    []string{"/etc/shadow"},
			want:     true,
		},
		{
			name:     "normalizes relative paths",
			fullPath: "etc/shadow",
			paths:    []string{"/etc/shadow"},
			want:     true,
		},
		{
			name:     "matches file inside sensitive directory",
			fullPath: "/etc/kubernetes/admin.conf",
			paths:    []string{"/etc/kubernetes"},
			want:     true,
		},
		{
			name:     "non-matching path",
			fullPath: "/var/log/app.log",
			paths:    []string{"/etc/shadow", "/etc/kubernetes"},
			want:     false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, IsSensitivePath(tt.fullPath, tt.paths))
		})
	}
}

func TestGetFileSize(t *testing.T) {
	_, err := GetFileSize(filepath.Join(t.TempDir(), "missing.txt"))
	assert.Error(t, err)

	tmpDir := t.TempDir()
	emptyFile := filepath.Join(tmpDir, "empty.txt")
	require.NoError(t, os.WriteFile(emptyFile, nil, 0o600))
	size, err := GetFileSize(emptyFile)
	require.NoError(t, err)
	assert.Equal(t, int64(0), size)

	sampleFile := filepath.Join(tmpDir, "sample.txt")
	require.NoError(t, os.WriteFile(sampleFile, []byte("kubescape"), 0o600))
	size, err = GetFileSize(sampleFile)
	require.NoError(t, err)
	assert.Equal(t, int64(9), size)
}

func TestCurrentDir(t *testing.T) {
	dir := CurrentDir()
	require.NotEmpty(t, dir)
	assert.Equal(t, "utils", filepath.Base(dir))

	info, err := os.Stat(dir)
	require.NoError(t, err)
	assert.True(t, info.IsDir())
}
