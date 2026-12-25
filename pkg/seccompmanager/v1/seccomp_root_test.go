package seccompmanager

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestSeccompProfileRoot(t *testing.T) {
	for _, operation := range []string{"add", "read", "delete"} {
		t.Run(operation, func(t *testing.T) {
			kubelet := t.TempDir()
			t.Setenv("KUBELET_ROOT", kubelet)
			dir := filepath.Join(kubelet, "seccomp")
			require.NoError(t, os.Mkdir(dir, 0755))
			manager, err := NewSeccompManager()
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, manager.Close()) })

			const name = "profile.json"
			path := "ns/" + name
			obj := seccompProfile("ns", path)
			ns := filepath.Join(dir, "ns")
			if operation == "delete" {
				require.NoError(t, manager.AddSeccompProfile(obj))
				require.NoError(t, os.Rename(ns, filepath.Join(dir, "original")))
			}
			outside := t.TempDir()
			require.NoError(t, os.Symlink(outside, ns))
			target := filepath.Join(outside, name)
			if operation == "add" {
				err := manager.AddSeccompProfile(obj)
				require.NoFileExists(t, target)
				require.Error(t, err)
				return
			}

			const content = `{"defaultAction":"SCMP_ACT_ERRNO"}`
			require.NoError(t, os.WriteFile(target, []byte(content), 0600))
			if operation == "read" {
				_, err := manager.GetSeccompProfile(name, &path)
				require.Error(t, err)
				return
			}
			err = manager.DeleteSeccompProfile(obj)
			got, readErr := os.ReadFile(target)
			require.NoError(t, readErr)
			require.Equal(t, content, string(got))
			require.Error(t, err)
		})
	}
}
