package seccompmanager

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	mapset "github.com/deckarep/golang-set/v2"
	"github.com/kubescape/storage/pkg/apis/softwarecomposition/v1beta1"
	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/types"
)

const testProfilesDir = "/seccomp"

func newTestManager(t *testing.T) (*SeccompManager, afero.Fs) {
	t.Helper()
	kubelet := t.TempDir()
	t.Setenv("KUBELET_ROOT", kubelet)
	s, err := NewSeccompManager()
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, s.Close()) })
	// Fixture paths such as /etc/x.json are relative to the temporary kubelet.
	return s, afero.NewBasePathFs(afero.NewOsFs(), kubelet)
}

func seccompProfile(namespace, path string) *v1beta1.SeccompProfile {
	return &v1beta1.SeccompProfile{
		Name:      "replicaset-nginx-77b4fdf86c",
		Namespace: namespace,
		UID:       types.UID("uid-" + namespace),
		Spec: v1beta1.SeccompProfileSpec{
			Containers: []v1beta1.SingleSeccompProfile{{
				Name: "nginx",
				Path: path,
				Spec: v1beta1.SingleSeccompProfileSpec{DefaultAction: "SCMP_ACT_ALLOW"},
			}},
		},
	}
}

// writeFixture creates a file that the object under test must not touch.
func writeFixture(t *testing.T, fs afero.Fs, path, content string) {
	t.Helper()
	require.NoError(t, fs.MkdirAll(filepath.Dir(path), 0755))
	require.NoError(t, afero.WriteFile(fs, path, []byte(content), 0644))
}

func assertContent(t *testing.T, fs afero.Fs, path, want string) {
	t.Helper()
	got, err := afero.ReadFile(fs, path)
	require.NoError(t, err, path)
	assert.Equal(t, want, string(got), path)
}

func assertNotExist(t *testing.T, fs afero.Fs, path string) {
	t.Helper()
	_, err := fs.Stat(path)
	assert.ErrorIs(t, err, os.ErrNotExist, path)
}

func TestSeccompManager(t *testing.T) {
	const platformProfile = testProfilesDir + "/platform/strict.json"
	const platformContent = `{"defaultAction":"SCMP_ACT_ERRNO"}`

	tests := []struct {
		name      string
		namespace string
		path      string
		// wantFile is the path on disk, relative to the profiles directory, that Add
		// writes and Delete removes. Empty means Add must write nothing.
		wantFile string
		// mustNotExist lists paths that must not exist after Add.
		mustNotExist []string
	}{
		{
			name:      "path that starts with the namespace is kept where it is",
			namespace: "default",
			path:      "default/replicaset-nginx-77b4fdf86c-nginx.json",
			wantFile:  "default/replicaset-nginx-77b4fdf86c-nginx.json",
		},
		{
			name:      "nested path under the namespace is kept",
			namespace: "default",
			path:      "default/sub/dir/profile.json",
			wantFile:  "default/sub/dir/profile.json",
		},
		{
			name:      "path without the namespace is placed under the namespace",
			namespace: "tenant-a",
			path:      "profile.json",
			wantFile:  "tenant-a/profile.json",
		},
		{
			name:         "path naming another namespace is placed under the object's namespace",
			namespace:    "tenant-a",
			path:         "platform/strict.json",
			wantFile:     "tenant-a/platform/strict.json",
			mustNotExist: nil, // platformProfile keeps its content, checked below
		},
		{
			name:         "parent traversal hidden behind the namespace is rejected",
			namespace:    "tenant-a",
			path:         "tenant-a/../platform/strict.json",
			mustNotExist: []string{testProfilesDir + "/tenant-a/platform/strict.json"},
		},
		{
			name:         "parent traversal is rejected",
			namespace:    "tenant-a",
			path:         "../ks-poc/stand-in",
			mustNotExist: []string{"/ks-poc/stand-in", "/ks-poc"},
		},
		{
			name:         "deep parent traversal is rejected",
			namespace:    "tenant-a",
			path:         "../../../../run/x.json",
			mustNotExist: []string{"/run/x.json", "/run"},
		},
		{
			name:         "absolute path is rejected",
			namespace:    "tenant-a",
			path:         "/etc/passwd",
			mustNotExist: []string{"/etc/passwd", testProfilesDir + "/etc/passwd", testProfilesDir + "/tenant-a/etc/passwd"},
		},
		{
			name:      "path that cleans to the profiles directory is rejected",
			namespace: "tenant-a",
			path:      "sub/..",
		},
		{
			name:      "dot path is rejected",
			namespace: "tenant-a",
			path:      ".",
		},
		{
			name:         "path that is only the namespace is rejected",
			namespace:    "tenant-a",
			path:         "tenant-a",
			mustNotExist: []string{testProfilesDir + "/tenant-a"},
		},
		{
			name:         "namespace with parent traversal is rejected",
			namespace:    "../other",
			path:         "profile.json",
			mustNotExist: []string{"/other/profile.json", "/other"},
		},
		{
			name:         "namespace with a slash is rejected",
			namespace:    "a/b",
			path:         "profile.json",
			mustNotExist: []string{testProfilesDir + "/a/b/profile.json", testProfilesDir + "/a"},
		},
		{
			name:         "object without namespace is rejected",
			namespace:    "",
			path:         "profile.json",
			mustNotExist: []string{testProfilesDir + "/profile.json"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s, fs := newTestManager(t)
			writeFixture(t, fs, platformProfile, platformContent)
			obj := seccompProfile(tt.namespace, tt.path)
			wantContent, err := json.Marshal(obj.Spec.Containers[0].Spec)
			require.NoError(t, err)

			err = s.AddSeccompProfile(obj)
			if tt.wantFile == "" {
				assert.Error(t, err)
			} else {
				require.NoError(t, err)
				onDisk := filepath.Join(testProfilesDir, tt.wantFile)
				assertContent(t, fs, onDisk, string(wantContent))
				got, err := s.GetSeccompProfile(obj.Name, &tt.wantFile)
				require.NoError(t, err)
				assert.Equal(t, obj.Spec.Containers[0].Spec, got.Spec)
			}
			for _, p := range tt.mustNotExist {
				assertNotExist(t, fs, p)
			}
			// the profile of another namespace is never touched
			assertContent(t, fs, platformProfile, platformContent)
			// the profiles directory is still a directory and nothing else was written at its root
			entries, err := afero.ReadDir(fs, testProfilesDir)
			require.NoError(t, err)
			for _, e := range entries {
				assert.Truef(t, e.IsDir(), "%s at the root of the profiles directory must be a namespace directory", e.Name())
			}

			err = s.DeleteSeccompProfile(obj)
			assert.NoError(t, err)
			if tt.wantFile != "" {
				assertNotExist(t, fs, filepath.Join(testProfilesDir, tt.wantFile))
			}
			assertContent(t, fs, platformProfile, platformContent)
		})
	}
}

func TestSeccompManager_GetSeccompProfile_rejectsPathsOutsideProfilesDir(t *testing.T) {
	const content = `{"defaultAction":"SCMP_ACT_ALLOW"}`
	for _, path := range []string{"../etc/x.json", "/etc/x.json", "sub/../../etc/x.json", "a/../b.json", ".", "sub/.."} {
		t.Run(path, func(t *testing.T) {
			s, fs := newTestManager(t)
			// files exist outside the directory, where an unchecked join would land,
			// and where a cleaned ".." element would land
			writeFixture(t, fs, "/etc/x.json", content)
			writeFixture(t, fs, testProfilesDir+"/etc/x.json", content)
			writeFixture(t, fs, testProfilesDir+"/b.json", content)
			p := path
			_, err := s.GetSeccompProfile("x", &p)
			assert.Error(t, err)
		})
	}
}

func TestSeccompManager_GetSeccompProfile_readsNestedPath(t *testing.T) {
	s, fs := newTestManager(t)
	writeFixture(t, fs, testProfilesDir+"/default/sub/x.json", `{"defaultAction":"SCMP_ACT_ALLOW"}`)
	p := "default/sub/x.json"
	got, err := s.GetSeccompProfile("x", &p)
	require.NoError(t, err)
	assert.Equal(t, "SCMP_ACT_ALLOW", string(got.Spec.DefaultAction))
}

func TestSeccompManager_DeleteSeccompProfile_onlyRemovesFilesInsideNamespaceDir(t *testing.T) {
	s, fs := newTestManager(t)
	writeFixture(t, fs, "/etc/x.json", "keep")
	writeFixture(t, fs, testProfilesDir+"/platform/strict.json", "keep")
	writeFixture(t, fs, testProfilesDir+"/default/x.json", "remove")
	obj := seccompProfile("default", "default/x.json")
	s.profilesPaths.Set(obj.GetUID(), mapset.NewSet(
		"/etc/x.json", "platform/strict.json", "default/x.json"))

	err := s.DeleteSeccompProfile(obj)
	assert.Error(t, err)
	assertContent(t, fs, "/etc/x.json", "keep")
	assertContent(t, fs, testProfilesDir+"/platform/strict.json", "keep")
	assertNotExist(t, fs, testProfilesDir+"/default/x.json")
}

func TestSeccompManager_DeleteSeccompProfile_untrackedObjectIsNoop(t *testing.T) {
	s, _ := newTestManager(t)
	assert.NoError(t, s.DeleteSeccompProfile(seccompProfile("default", "default/x.json")))
}

func Test_ProfilesDir(t *testing.T) {
	tests := []struct {
		name        string
		hostRoot    string
		kubeletRoot string
		want        string
		wantErr     assert.ErrorAssertionFunc
	}{
		{
			name:    "default values",
			want:    "/host/var/lib/kubelet/seccomp",
			wantErr: assert.NoError,
		},
		{
			name:     "set HOST_ROOT",
			hostRoot: "/host2",
			want:     "/host2/var/lib/kubelet/seccomp",
			wantErr:  assert.NoError,
		},
		{
			name:        "set KUBELET_ROOT",
			kubeletRoot: "/var/lib/kubelet2",
			want:        "/var/lib/kubelet2/seccomp",
			wantErr:     assert.NoError,
		},
		{
			name:        "set HOST_ROOT and KUBELET_ROOT",
			hostRoot:    "/host2",
			kubeletRoot: "/var/lib/kubelet2",
			want:        "/var/lib/kubelet2/seccomp",
			wantErr:     assert.NoError,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.hostRoot != "" {
				t.Setenv("HOST_ROOT", tt.hostRoot)
			}
			if tt.kubeletRoot != "" {
				t.Setenv("KUBELET_ROOT", tt.kubeletRoot)
			}
			got, err := ProfilesDir()
			if !tt.wantErr(t, err, "ProfilesDir()") {
				return
			}
			assert.Equalf(t, tt.want, got, "ProfilesDir()")
		})
	}
}
