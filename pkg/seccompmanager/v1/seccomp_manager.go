package seccompmanager

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	securejoin "github.com/cyphar/filepath-securejoin"
	mapset "github.com/deckarep/golang-set/v2"
	"github.com/goradd/maps"
	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	"github.com/kubescape/node-agent/pkg/seccompmanager"
	"github.com/kubescape/storage/pkg/apis/softwarecomposition/v1beta1"
	v1beta1api "github.com/kubescape/storage/pkg/apis/softwarecomposition/v1beta1"
	"github.com/spf13/afero"
	"go.uber.org/multierr"
	"k8s.io/apimachinery/pkg/types"
)

type SeccompManager struct {
	appFs              afero.Fs
	profilesPaths      maps.SafeMap[types.UID, mapset.Set[string]]
	seccompProfilesDir string
}

func NewSeccompManager() (*SeccompManager, error) {
	seccompProfilesDir, err := ProfilesDir()
	if err != nil {
		return nil, err
	}
	return &SeccompManager{
		appFs:              afero.NewOsFs(),
		seccompProfilesDir: seccompProfilesDir,
	}, nil
}

var _ seccompmanager.SeccompManagerClient = (*SeccompManager)(nil)

func (s *SeccompManager) AddSeccompProfile(sp *v1beta1api.SeccompProfile) error {
	// store the profile for each container
	var errs error
	profilePaths := mapset.NewSet[string]()
	for _, containerProfile := range slices.Concat(sp.Spec.Containers, sp.Spec.InitContainers, sp.Spec.EphemeralContainers) {
		if containerProfile.Path == "" {
			errs = multierr.Append(errs, fmt.Errorf("seccomp profile path is empty for %s", containerProfile.Name))
			continue
		}
		profilePath, err := s.profilePath(sp.Namespace, containerProfile.Path)
		if err != nil {
			errs = multierr.Append(errs, fmt.Errorf("invalid seccomp profile path for %s: %w", containerProfile.Name, err))
			continue
		}
		logger.L().Debug("SeccompManager - adding seccomp profile", helpers.String("namespace", sp.Namespace), helpers.String("name", sp.Name),
			helpers.String("container", containerProfile.Name), helpers.String("path", profilePath))
		profileBytes, err := json.Marshal(containerProfile.Spec)
		if err != nil {
			errs = multierr.Append(errs, fmt.Errorf("failed to marshal seccomp profile for %s: %w", containerProfile.Name, err))
			continue
		}
		if err := s.appFs.MkdirAll(filepath.Dir(profilePath), 0755); err != nil {
			errs = multierr.Append(errs, fmt.Errorf("failed to make dirs: %w", err))
			continue
		}
		if err := writeFileAtomic(s.appFs, profilePath, profileBytes, 0644); err != nil {
			errs = multierr.Append(errs, fmt.Errorf("failed to write seccomp profile: %w", err))
			continue
		}
		profilePaths.Add(profilePath)
	}
	s.profilesPaths.Set(sp.GetUID(), profilePaths)
	return errs
}

func (s *SeccompManager) DeleteSeccompProfile(obj *v1beta1api.SeccompProfile) error {
	uid := obj.GetUID()
	paths, ok := s.profilesPaths.Load(uid)
	if !ok {
		logger.L().Debug("SeccompManager - no profiles tracked for seccomp profile, nothing to delete",
			helpers.String("namespace", obj.Namespace), helpers.String("name", obj.Name))
		return nil
	}
	namespaceDir := filepath.Join(s.seccompProfilesDir, obj.Namespace)
	var errs error
	for _, path := range paths.ToSlice() {
		if obj.Namespace == "" || !insideDir(namespaceDir, path) {
			errs = multierr.Append(errs, fmt.Errorf("refusing to delete %s: outside the profiles directory of namespace %q", path, obj.Namespace))
			continue
		}
		logger.L().Debug("SeccompManager - deleting seccomp profile", helpers.String("path", path))
		if err := s.appFs.Remove(path); err != nil {
			errs = multierr.Append(errs, fmt.Errorf("failed to delete seccomp profile: %w", err))
		}
	}
	s.profilesPaths.Delete(uid)
	return errs
}

func (s *SeccompManager) GetSeccompProfile(name string, path *string) (v1beta1.SingleSeccompProfile, error) {
	if path == nil {
		return v1beta1.SingleSeccompProfile{}, nil
	}
	relPath, err := cleanRelativePath(*path)
	if err != nil {
		return v1beta1.SingleSeccompProfile{}, fmt.Errorf("invalid seccomp profile path: %w", err)
	}
	profilePath := filepath.Join(s.seccompProfilesDir, relPath)
	logger.L().Debug("SeccompManager - getting seccomp profile", helpers.String("path", profilePath))
	profileBytes, err := afero.ReadFile(s.appFs, profilePath)
	if err != nil {
		return v1beta1.SingleSeccompProfile{}, fmt.Errorf("failed to read seccomp profile: %w", err)
	}
	sp := v1beta1.SingleSeccompProfile{
		Name: name,
		Path: *path,
	}
	err = json.Unmarshal(profileBytes, &sp.Spec)
	if err != nil {
		return v1beta1.SingleSeccompProfile{}, fmt.Errorf("failed to unmarshal seccomp profile: %w", err)
	}
	return sp, nil
}

// cleanRelativePath checks, lexically, that path stays inside the directory it
// is joined to: it must be relative, non-empty, must not name the directory
// itself and must not contain a ".." element, not even one that a later Clean
// would collapse. This matches the rule the API server applies to a pod's
// seccompProfile.localhostProfile, which the kubelet joins to the same directory.
func cleanRelativePath(path string) (string, error) {
	if slices.Contains(strings.Split(path, "/"), "..") {
		return "", fmt.Errorf("%q contains a parent directory element", path)
	}
	cleaned := filepath.Clean(path)
	if !filepath.IsLocal(cleaned) || cleaned == "." {
		return "", fmt.Errorf("%q is not a relative path inside the seccomp profiles directory", path)
	}
	return cleaned, nil
}

// profilePath returns where the profile of a container of a SeccompProfile in
// namespace is stored on disk. Profiles are stored under a directory named after
// the namespace, so objects of different namespaces cannot write or delete the
// same file. A path that already starts with the namespace is kept as is, which
// is the layout producers have used so far (<namespace>/<name>-<container>.json);
// any other path is placed under the namespace directory.
func (s *SeccompManager) profilePath(namespace, path string) (string, error) {
	if namespace == "" {
		return "", fmt.Errorf("seccomp profile has no namespace")
	}
	if strings.Contains(namespace, "/") || !filepath.IsLocal(namespace) || namespace == "." {
		return "", fmt.Errorf("%q is not a valid namespace", namespace)
	}
	rel, err := cleanRelativePath(path)
	if err != nil {
		return "", err
	}
	if first, rest, _ := strings.Cut(rel, "/"); first == namespace {
		rel = rest
	}
	if rel == "" {
		return "", fmt.Errorf("%q names the namespace directory, not a profile", path)
	}
	return filepath.Join(s.seccompProfilesDir, namespace, rel), nil
}

// insideDir reports whether path is a file below dir.
func insideDir(dir, path string) bool {
	rel, err := filepath.Rel(dir, path)
	return err == nil && filepath.IsLocal(rel) && rel != "."
}

// ProfilesDir returns the kubelet's seccomp profiles directory as seen from
// this container: <HOST_ROOT>/<KUBELET_ROOT>/seccomp, with HOST_ROOT defaulting
// to /host and KUBELET_ROOT to /var/lib/kubelet.
func ProfilesDir() (string, error) {
	hostRoot, exists := os.LookupEnv("HOST_ROOT")
	if !exists {
		hostRoot = "/host"
	}
	kubeletRoot, exists := os.LookupEnv("KUBELET_ROOT")
	if !exists {
		kubeletRoot = "/var/lib/kubelet"
	} else {
		// When KUBELET_ROOT is set it is already a path inside this container, so
		// HOST_ROOT is not prepended. This allows two separate mounts: the host root
		// read-only and the kubelet directory read-write.
		hostRoot = ""
	}
	seccompProfilesDir, err := securejoin.SecureJoin(hostRoot, filepath.Join(kubeletRoot, "seccomp"))
	if err != nil {
		return "", fmt.Errorf("failed to join seccomp profiles dir: %w", err)
	}
	return seccompProfilesDir, nil
}

func writeFileAtomic(fs afero.Fs, path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := afero.TempFile(fs, dir, ".seccomp-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = fs.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := fs.Chmod(tmpName, perm); err != nil {
		return err
	}
	if err := fs.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}
