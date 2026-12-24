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

// The ownership controls compare the names with "root" and "etcd".
func TestFileOwnerHasTheNamesOfTheHost(t *testing.T) {
	uid, gid := os.Getuid(), os.Getgid()
	if uid == 0 {
		uid, gid = 1234, 1234
	}
	// a normal user can have the group ID 0, which is always root
	groupName := func(name string) string {
		if gid == 0 {
			return "root"
		}
		return name
	}
	owner := func(t *testing.T, passwd, group string, links ...string) *FileOwnership {
		t.Helper()
		root := t.TempDir()
		t.Cleanup(SetHostFSPrefixForTest(root))
		require.NoError(t, os.MkdirAll(filepath.Join(root, "etc", "kubernetes"), 0o755))
		file := filepath.Join(root, "etc", "kubernetes", "admin.conf")
		require.NoError(t, os.WriteFile(file, nil, 0o600))
		require.NoError(t, os.Chown(file, uid, gid))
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
		assert.Equal(t, groupName("etcd-group"), got.Groupname)
	})
	t.Run("absolute symlinks on the host", func(t *testing.T) {
		got := owner(t, fmt.Sprintf("etcd-user:x:%d:99999::/:/bin/sh\n", uid), fmt.Sprintf("etcd-group:x:%d:\n", gid), "passwd", "group")
		assert.Equal(t, "etcd-user", got.Username)
		assert.Equal(t, groupName("etcd-group"), got.Groupname)
	})
	t.Run("IDs without a name", func(t *testing.T) {
		got := owner(t, "other:x:99999:99999::/:/bin/sh\n", "other:x:99999:\n")
		assert.Equal(t, strconv.Itoa(uid), got.Username)
		assert.Equal(t, groupName(strconv.Itoa(gid)), got.Groupname)
	})
	t.Run("name root for another ID", func(t *testing.T) {
		got := owner(t, fmt.Sprintf("root:x:%d:0::/:/bin/sh\n", uid), fmt.Sprintf("root:x:%d:\n", gid))
		assert.Equal(t, strconv.Itoa(uid), got.Username)
		assert.Equal(t, groupName(strconv.Itoa(gid)), got.Groupname)
	})
	t.Run("host without the files", func(t *testing.T) {
		got := owner(t, "", "")
		assert.Equal(t, strconv.Itoa(uid), got.Username)
		assert.Equal(t, groupName(strconv.Itoa(gid)), got.Groupname)
	})
}

// ID 0 can have more names, and root is not always the first one.
func TestFileOwnerZeroIsRoot(t *testing.T) {
	for name, files := range map[string][2]string{
		"alias before root": {"toor:x:0:0::/:/bin/sh\nroot:x:0:0::/:/bin/sh\n", "wheel:x:0:\nroot:x:0:\n"},
		"only an alias":     {"admin:x:0:0::/:/bin/sh\n", "wheel:x:0:\n"},
		"empty files":       {"", ""},
	} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			t.Cleanup(SetHostFSPrefixForTest(root))
			require.NoError(t, os.MkdirAll(filepath.Join(root, "etc"), 0o755))
			require.NoError(t, os.WriteFile(filepath.Join(root, "etc", "passwd"), []byte(files[0]), 0o644))
			require.NoError(t, os.WriteFile(filepath.Join(root, "etc", "group"), []byte(files[1]), 0o644))
			// a directory that root owns, so that the test does not have to run as root
			info, err := MakeFileInfo("/", false)
			require.NoError(t, err)
			require.Zero(t, info.Ownership.UID)
			require.Zero(t, info.Ownership.GID)
			assert.Equal(t, "root", info.Ownership.Username)
			assert.Equal(t, "root", info.Ownership.Groupname)
		})
	}
}
