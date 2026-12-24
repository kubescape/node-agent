package hostsensormanager

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func numberOrRoot(id int) string {
	if id == 0 {
		return "root"
	}
	return strconv.Itoa(id)
}

// The ownership controls compare the names with "root" and "etcd".
func TestFileOwnerHasTheNamesOfTheHost(t *testing.T) {
	uid, gid := os.Getuid(), os.Getgid()
	owner := func(t *testing.T, passwd, group string, links ...string) *FileOwnership {
		t.Helper()
		root := t.TempDir()
		t.Cleanup(SetHostFSPrefixForTest(root))
		require.NoError(t, os.MkdirAll(filepath.Join(root, "etc", "kubernetes"), 0o755))
		file := filepath.Join(root, "etc", "kubernetes", "admin.conf")
		require.NoError(t, os.WriteFile(file, nil, 0o600))
		if passwd != "" {
			require.NoError(t, os.WriteFile(filepath.Join(root, "etc", "passwd"), []byte(passwd), 0o644))
			require.NoError(t, os.WriteFile(filepath.Join(root, "etc", "group"), []byte(group), 0o644))
		}
		for _, name := range links {
			target := filepath.Join("/var", "lib", "accounts", name)
			require.NoError(t, os.MkdirAll(filepath.Join(root, filepath.Dir(target)), 0o755))
			require.NoError(t, os.Rename(filepath.Join(root, "etc", name), filepath.Join(root, target)))
			require.NoError(t, os.Symlink(target, filepath.Join(root, "etc", name)))
		}
		info, err := MakeChangedRootFileInfo(root, "/etc/kubernetes/admin.conf", false)
		require.NoError(t, err)
		require.Equal(t, int64(uid), info.Ownership.UID)
		require.Equal(t, int64(gid), info.Ownership.GID)
		return info.Ownership
	}

	t.Run("names of the host", func(t *testing.T) {
		got := owner(t,
			fmt.Sprintf("# comment:x:%d:0::/:/bin/sh\nother:x:99999:%[1]d::/:/bin/sh\netcd-user:x:%[1]d:99999::/:/bin/sh\n", uid),
			fmt.Sprintf("other:x:99999:%d\netcd-group:x:%[1]d:other\n", gid))
		assert.Equal(t, "etcd-user", got.Username)
		assert.Equal(t, "etcd-group", got.Groupname)
	})
	t.Run("absolute symlinks on the host", func(t *testing.T) {
		got := owner(t, fmt.Sprintf("etcd-user:x:%d:99999::/:/bin/sh\n", uid), fmt.Sprintf("etcd-group:x:%d:\n", gid), "passwd", "group")
		assert.Equal(t, "etcd-user", got.Username)
		assert.Equal(t, "etcd-group", got.Groupname)
	})
	t.Run("IDs without a name", func(t *testing.T) {
		got := owner(t, "other:x:99999:99999::/:/bin/sh\n", "other:x:99999:\n")
		assert.Equal(t, numberOrRoot(uid), got.Username)
		assert.Equal(t, numberOrRoot(gid), got.Groupname)
	})
	t.Run("host without the files", func(t *testing.T) {
		got := owner(t, "", "")
		assert.Equal(t, numberOrRoot(uid), got.Username)
		assert.Equal(t, numberOrRoot(gid), got.Groupname)
	})
}
