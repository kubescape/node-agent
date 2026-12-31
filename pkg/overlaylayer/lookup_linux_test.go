package overlaylayer

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/spf13/afero"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	runtime "k8s.io/cri-api/pkg/apis/runtime/v1"
)

func TestResolveLayerLink(t *testing.T) {
	hostRoot := t.TempDir()
	overlay := filepath.Join(hostRoot, "var/lib/containers/storage/overlay")
	diff := filepath.Join(overlay, "abc", "diff")
	require.NoError(t, os.MkdirAll(diff, 0o755))
	require.NoError(t, os.MkdirAll(filepath.Join(overlay, "l"), 0o755))
	link := func(name, target string) string {
		p := filepath.Join(overlay, "l", name)
		require.NoError(t, os.Symlink(target, p))
		return p
	}
	s := Lookup{FS: afero.NewOsFs(), HostRoot: hostRoot}

	for name, tc := range map[string]struct{ in, want string }{
		"relative link":      {link("REL", "../abc/diff"), diff},
		"absolute host path": {link("ABS", "/var/lib/containers/storage/overlay/abc/diff"), diff},
		"link to a link":     {link("CHAIN", "REL"), diff},
		"plain directory":    {diff, diff},
		"missing path":       {filepath.Join(overlay, "l", "GONE"), filepath.Join(overlay, "l", "GONE")},
	} {
		got, err := s.resolveLayerLink(tc.in)
		require.NoError(t, err, name)
		require.Equal(t, tc.want, got, name)
	}

	_, err := s.resolveLayerLink(link("ESCAPE", "../../../../../../../../../../etc"))
	require.ErrorContains(t, err, "outside the host root")
	link("LOOP1", "LOOP2")
	_, err = s.resolveLayerLink(link("LOOP2", "LOOP1"))
	require.ErrorContains(t, err, "too many links")

	// A filesystem that cannot read links leaves the path alone.
	mem := Lookup{FS: afero.NewMemMapFs(), HostRoot: hostRoot}
	got, err := mem.resolveLayerLink(filepath.Join(overlay, "l", "REL"))
	require.NoError(t, err)
	require.Equal(t, filepath.Join(overlay, "l", "REL"), got)
}

func TestUnmapIDMappedLowerdir(t *testing.T) {
	for in, want := range map[string]string{
		"/var/lib/containers/storage/overlay/abc/mapped/0/l/ZZQ":  "/var/lib/containers/storage/overlay/l/ZZQ",
		"/var/lib/containers/storage/overlay/abc/mapped/12/l/ZZQ": "/var/lib/containers/storage/overlay/l/ZZQ",
		"/custom/root/overlay/abc/mapped/1/l/XYZ":                 "/custom/root/overlay/l/XYZ",
		// Unchanged: regular containers/storage and containerd lowerdirs.
		"/var/lib/containers/storage/overlay/l/ZZQ":                                  "/var/lib/containers/storage/overlay/l/ZZQ",
		"/var/lib/containerd/io.containerd.snapshotter.v1.overlayfs/snapshots/12/fs": "/var/lib/containerd/io.containerd.snapshotter.v1.overlayfs/snapshots/12/fs",
		"/var/lib/containers/storage/overlay/abc/mapped/x/l/ZZQ":                     "/var/lib/containers/storage/overlay/abc/mapped/x/l/ZZQ",
		"/var/lib/containers/storage/overlay/abc/notmapped/0/l/ZZQ":                  "/var/lib/containers/storage/overlay/abc/notmapped/0/l/ZZQ",
		"/var/lib/containers/storage/overlay/abc/mapped/0/def/diff":                  "/var/lib/containers/storage/overlay/abc/mapped/0/def/diff",
		"/abc/mapped/0/l/ZZQ": "/abc/mapped/0/l/ZZQ",
	} {
		require.Equal(t, want, unmapIDMappedLowerdir(in), in)
	}
}

type imageClient struct {
	runtime.ImageServiceClient
	request  *runtime.ImageStatusRequest
	response *runtime.ImageStatusResponse
}

func (c *imageClient) ImageStatus(_ context.Context, req *runtime.ImageStatusRequest, _ ...grpc.CallOption) (*runtime.ImageStatusResponse, error) {
	c.request = req
	return c.response, nil
}

func TestImageStatusRequestsVerboseMetadataByOriginalName(t *testing.T) {
	const image = "registry.example.com/team/app:latest"
	client := &imageClient{response: &runtime.ImageStatusResponse{}}
	got, err := ImageStatus(t.Context(), client, image)
	require.NoError(t, err)
	require.Same(t, client.response, got)
	require.Equal(t, image, client.request.GetImage().GetImage())
	require.True(t, client.request.GetVerbose())
}

func TestMountedVolumesNestedOverlayIsNotImageRoot(t *testing.T) {
	fs := afero.NewMemMapFs()
	const info = "36 25 0:32 / / rw - btrfs /dev/sda rw\n" +
		"37 36 0:33 / /data rw - overlay overlay rw,lowerdir=/other/layer\n"
	require.NoError(t, afero.WriteFile(fs, "/proc/123/mountinfo", []byte(info), 0o644))

	lookup := Lookup{FS: fs, ProcDir: "/proc", HostRoot: "/host"}
	mounts, rootOverlay, err := lookup.MountedVolumes("123")
	require.NoError(t, err)
	require.Equal(t, []string{"/host/other/layer"}, mounts, "keep the existing SBOM lookup")
	require.False(t, rootOverlay)
}
