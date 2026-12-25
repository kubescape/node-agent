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

// Creating or opening the profiles directory is deferred until first use.
func TestSeccompProfileRootUnavailableAtStartup(t *testing.T) {
	kubelet := t.TempDir()
	t.Setenv("KUBELET_ROOT", kubelet)
	dir := filepath.Join(kubelet, "seccomp")
	require.NoError(t, os.WriteFile(dir, nil, 0600))

	manager, err := NewSeccompManager()
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, manager.Close()) })
	obj := seccompProfile("ns", "profile.json")
	require.Error(t, manager.AddSeccompProfile(obj))
	require.NoError(t, os.Remove(dir))
	require.NoError(t, os.Mkdir(dir, 0755))
	require.NoError(t, manager.AddSeccompProfile(obj))
	require.FileExists(t, filepath.Join(dir, "ns", "profile.json"))
}

func TestSeccompProfilePathResolutionFailurePreventsInitialization(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can traverse a mode-000 directory")
	}
	kubelet := t.TempDir()
	blocked := filepath.Join(kubelet, "blocked")
	require.NoError(t, os.Mkdir(blocked, 0755))
	require.NoError(t, os.Chmod(blocked, 0000))
	t.Cleanup(func() { require.NoError(t, os.Chmod(blocked, 0755)) })
	t.Setenv("KUBELET_ROOT", filepath.Join(blocked, "nested"))
	_, err := NewSeccompManager()
	require.ErrorIs(t, err, os.ErrPermission)
}

func TestSeccompProfileDeleteRetriesAfterRepair(t *testing.T) {
	kubelet := t.TempDir()
	t.Setenv("KUBELET_ROOT", kubelet)
	manager, err := NewSeccompManager()
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, manager.Close()) })
	obj := seccompProfile("ns", "profile.json")
	require.NoError(t, manager.AddSeccompProfile(obj))

	dir := filepath.Join(kubelet, "seccomp")
	ns := filepath.Join(dir, "ns")
	require.NoError(t, os.Rename(ns, ns+".old"))
	require.NoError(t, os.Symlink(t.TempDir(), ns))
	require.Error(t, manager.DeleteSeccompProfile(obj))
	require.NoError(t, os.Remove(ns))
	require.NoError(t, os.Rename(ns+".old", ns))
	require.NoError(t, manager.DeleteSeccompProfile(obj))
	require.NoFileExists(t, filepath.Join(ns, "profile.json"))
}

// os.Root accepts internal relative symlinks and refuses absolute symlinks,
// including absolute targets that happen to point inside the root.
func TestSeccompProfileRootInternalSymlinks(t *testing.T) {
	for _, absolute := range []bool{false, true} {
		t.Run(map[bool]string{false: "relative", true: "absolute"}[absolute], func(t *testing.T) {
			kubelet := t.TempDir()
			t.Setenv("KUBELET_ROOT", kubelet)
			manager, err := NewSeccompManager()
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, manager.Close()) })
			dir := filepath.Join(kubelet, "seccomp")
			dest := filepath.Join(dir, "real")
			require.NoError(t, os.MkdirAll(dest, 0755))
			target := "real"
			if absolute {
				target = dest
			}
			require.NoError(t, os.Symlink(target, filepath.Join(dir, "ns")))
			err = manager.AddSeccompProfile(seccompProfile("ns", "profile.json"))
			if absolute {
				require.Error(t, err)
				require.NoFileExists(t, filepath.Join(dest, "profile.json"))
			} else {
				require.NoError(t, err)
				require.FileExists(t, filepath.Join(dest, "profile.json"))
			}
		})
	}
}

func TestSeccompProfileFailedRefreshKeepsPreviouslyWrittenPath(t *testing.T) {
	kubelet := t.TempDir()
	t.Setenv("KUBELET_ROOT", kubelet)
	manager, err := NewSeccompManager()
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, manager.Close()) })
	obj := seccompProfile("ns", "profile.json")
	require.NoError(t, manager.AddSeccompProfile(obj))

	ns := filepath.Join(kubelet, "seccomp", "ns")
	require.NoError(t, os.Rename(ns, ns+".old"))
	require.NoError(t, os.Symlink(t.TempDir(), ns))
	require.Error(t, manager.AddSeccompProfile(obj))
	require.NoError(t, os.Remove(ns))
	require.NoError(t, os.Rename(ns+".old", ns))
	require.NoError(t, manager.DeleteSeccompProfile(obj))
	require.NoFileExists(t, filepath.Join(ns, "profile.json"))
}

func TestSeccompProfileSuccessfulRefreshKeepsEarlierPathForDeletion(t *testing.T) {
	kubelet := t.TempDir()
	t.Setenv("KUBELET_ROOT", kubelet)
	manager, err := NewSeccompManager()
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, manager.Close()) })
	obj := seccompProfile("ns", "old.json")
	require.NoError(t, manager.AddSeccompProfile(obj))
	obj.Spec.Containers[0].Path = "new.json"
	require.NoError(t, manager.AddSeccompProfile(obj))

	old := filepath.Join(kubelet, "seccomp", "ns", "old.json")
	new := filepath.Join(kubelet, "seccomp", "ns", "new.json")
	require.FileExists(t, old)
	require.FileExists(t, new)
	require.NoError(t, manager.DeleteSeccompProfile(obj))
	require.NoFileExists(t, old)
	require.NoFileExists(t, new)
}

func TestSeccompProfileRootRejectsRelativeEscape(t *testing.T) {
	kubelet := t.TempDir()
	t.Setenv("KUBELET_ROOT", kubelet)
	dir := filepath.Join(kubelet, "seccomp")
	require.NoError(t, os.Mkdir(dir, 0755))
	outside := t.TempDir()
	target, err := filepath.Rel(dir, outside)
	require.NoError(t, err)
	require.NoError(t, os.Symlink(target, filepath.Join(dir, "ns")))

	manager, err := NewSeccompManager()
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, manager.Close()) })
	err = manager.AddSeccompProfile(seccompProfile("ns", "profile.json"))
	require.Error(t, err)
	require.NoFileExists(t, filepath.Join(outside, "profile.json"))
	require.NoError(t, os.WriteFile(filepath.Join(outside, "profile.json"), []byte("{}"), 0600))
	path := "ns/profile.json"
	_, err = manager.GetSeccompProfile("profile", &path)
	require.Error(t, err)
}
