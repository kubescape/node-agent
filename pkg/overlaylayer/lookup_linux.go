package overlaylayer

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/moby/sys/mountinfo"
	"github.com/spf13/afero"
	runtime "k8s.io/cri-api/pkg/apis/runtime/v1"
)

// Lookup reads a container's mounts and resolves lowerdirs under the host root.
type Lookup struct {
	FS       afero.Fs
	HostRoot string
	ProcDir  string
}

// ImageStatus requests the verbose CRI metadata for the original image name.
func ImageStatus(ctx context.Context, client runtime.ImageServiceClient, imageID string) (*runtime.ImageStatusResponse, error) {
	return client.ImageStatus(ctx, &runtime.ImageStatusRequest{
		Image:   &runtime.ImageSpec{Image: imageID},
		Verbose: true,
	})
}

// MountedVolumes preserves SBOM discovery: the first overlay's lowerdirs in
// top-first order, or the live container root if no overlay is present.
// Image-only callers must skip the result unless rootOverlay is true. A nested
// overlay mount can belong to a volume unrelated to the container image.
func (s Lookup) MountedVolumes(pid string) (volumes []string, rootOverlay bool, err error) {
	f, err := s.FS.Open(filepath.Join(s.ProcDir, pid, "mountinfo"))
	if err != nil {
		return nil, false, fmt.Errorf("failed to open /proc/%s/mountinfo: %w", pid, err)
	}
	defer func() {
		_ = f.Close()
	}()
	mounts, err := mountinfo.GetMountsFromReader(f, func(info *mountinfo.Info) (skip, stop bool) {
		if info.FSType == "overlay" {
			return false, true
		}
		return true, false
	})
	if err != nil {
		return nil, false, fmt.Errorf("failed to get mounts: %w", err)
	}
	if len(mounts) == 0 {
		// No overlay mount found — container is using a non-overlay snapshotter (e.g. ZFS, btrfs).
		// /proc/<pid>/root is a kernel-provided path that exposes the container's merged root
		// filesystem on the host regardless of the underlying snapshotter.
		return []string{filepath.Join(s.ProcDir, pid, "root")}, false, nil
	}
	var lowerdir, snapshotRoot string
	for option := range strings.SplitSeq(mounts[0].VFSOptions, ",") {
		key, value, _ := strings.Cut(option, "=")
		switch key {
		case "lowerdir":
			lowerdir = value
		case "upperdir", "workdir":
			// Containerd shortens lowerdirs relative to its snapshots directory
			// when mount options exceed a page. The upper/work directory stays
			// absolute at <root>/snapshots/<id>/{fs,work}, including on k3s/RKE2.
			if filepath.IsAbs(value) {
				root := filepath.Dir(filepath.Dir(value))
				if filepath.Base(root) == "snapshots" {
					snapshotRoot = root
				}
			}
		}
	}
	if lowerdir == "" {
		return nil, false, fmt.Errorf("failed to find lowerdir in %s", mounts[0].VFSOptions)
	}
	for volume := range strings.SplitSeq(lowerdir, ":") {
		if !filepath.IsAbs(volume) {
			if snapshotRoot == "" {
				return nil, false, fmt.Errorf("failed to resolve relative lowerdir %q: no absolute snapshot upperdir or workdir in %s", volume, mounts[0].VFSOptions)
			}
			volume = filepath.Join(snapshotRoot, volume)
		}
		volume = unmapIDMappedLowerdir(volume)
		volume, err = s.resolveLayerLink(filepath.Join(s.HostRoot, volume))
		if err != nil {
			return nil, false, err
		}
		volumes = append(volumes, volume)
	}
	return volumes, mounts[0].Mountpoint == "/", nil
}

// maxLayerLinkHops bounds how many symlinks resolveLayerLink follows.
const maxLayerLinkHops = 8

// resolveLayerLink resolves an overlay lowerdir that is a symlink, like the
// <root>/l/<link> -> ../<id>/diff links containers/storage (CRI-O, Podman)
// uses as lowerdirs, to the layer directory it points to. The layer is
// walked for whiteout and opaque markers, and that walk does not follow a
// symlinked root. Only the lowerdir itself is resolved, one link at a time:
// a relative target is taken relative to the link, and an absolute target is
// a host path, so it is put under hostRoot. Paths that are not symlinks, or
// a filesystem that cannot read links, are returned unchanged.
func (s Lookup) resolveLayerLink(volume string) (string, error) {
	lstater, ok := s.FS.(afero.Lstater)
	if !ok {
		return volume, nil
	}
	reader, ok := s.FS.(afero.LinkReader)
	if !ok {
		return volume, nil
	}
	for range maxLayerLinkHops {
		info, _, err := lstater.LstatIfPossible(volume)
		if err != nil || info.Mode()&os.ModeSymlink == 0 {
			// A missing path is reported by the scanner with its own context.
			return volume, nil
		}
		target, err := reader.ReadlinkIfPossible(volume)
		if err != nil {
			return "", fmt.Errorf("failed to read layer link %s: %w", volume, err)
		}
		if filepath.IsAbs(target) {
			volume = filepath.Join(s.HostRoot, target)
		} else {
			volume = filepath.Join(filepath.Dir(volume), target)
		}
		if !isWithin(s.HostRoot, volume) {
			return "", fmt.Errorf("layer link %s points outside the host root", volume)
		}
	}
	return "", fmt.Errorf("too many links resolving layer %s", volume)
}

// isWithin reports whether path is root or below it.
func isWithin(root, path string) bool {
	if root == "" {
		root = "/"
	}
	rel, err := filepath.Rel(root, path)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// unmapIDMappedLowerdir returns the real layer path for a lowerdir that
// containers/storage (CRI-O, Podman) rewrote to go through an idmapped mount.
// For user-namespaced pods (hostUsers: false) it bind-mounts the overlay root
// at <root>/<id>/mapped/<n> and uses <root>/<id>/mapped/<n>/l/<link> as the
// lowerdir, then detaches that mount once the overlay is mounted, so the path
// is empty on the host. The same layer is still reachable as <root>/l/<link>.
// Other paths are returned unchanged.
func unmapIDMappedLowerdir(volume string) string {
	link := filepath.Base(volume)
	linkDir := filepath.Dir(volume)
	if filepath.Base(linkDir) != "l" {
		return volume
	}
	n := filepath.Dir(linkDir)
	if _, err := strconv.ParseUint(filepath.Base(n), 10, 32); err != nil {
		return volume
	}
	mapped := filepath.Dir(n)
	if filepath.Base(mapped) != "mapped" {
		return volume
	}
	root := filepath.Dir(filepath.Dir(mapped))
	if root == "/" || root == "." {
		return volume
	}
	return filepath.Join(root, "l", link)
}
