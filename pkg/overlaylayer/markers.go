// Package overlaylayer discovers image layers and reads overlay filesystem markers.
package overlaylayer

import (
	"io/fs"
	"path"
	"path/filepath"
)

// Markers holds the overlayfs markers found in one image layer's
// directory. containerd's overlay snapshotter writes them when it unpacks a
// layer, translating the OCI ".wh.<name>" and ".wh..wh..opq" tar entries:
//
//   - a whiteout (a 0/0 character device at <name>) removes <name>, and
//     everything below it, from the layers underneath;
//   - an opaque directory (xattr trusted.overlay.opaque=y, or
//     user.overlay.opaque=y with userxattr) hides the contents the layers
//     underneath have in that directory.
//
// The kernel applies them when it mounts the container's root filesystem.
// NodeResolver reads the layer directories one by one, so it has to apply
// them itself.
// Keys are absolute image paths. The zero value has no markers.
type Markers struct {
	Whiteouts map[string]struct{}
	Opaque    map[string]struct{}
}

// IsWhiteout reports whether p is a whiteout marker of this layer. A marker
// is not a file of the image.
func (m Markers) IsWhiteout(p string) bool {
	_, ok := m.Whiteouts[cleanPath(p)]
	return ok
}

// Hides reports whether these markers remove p from the layers underneath:
// p or one of its parent directories is whited out, or a parent directory
// is opaque.
func (m Markers) Hides(p string) bool {
	if len(m.Whiteouts) == 0 && len(m.Opaque) == 0 {
		return false
	}
	p = cleanPath(p)
	if _, ok := m.Whiteouts[p]; ok {
		return true
	}
	for dir := p; dir != "/"; {
		dir = path.Dir(dir)
		if _, ok := m.Whiteouts[dir]; ok {
			return true
		}
		if _, ok := m.Opaque[dir]; ok {
			return true
		}
	}
	return false
}

// ScanMarkers walks one layer directory and collects its whiteouts and
// opaque directories, as image paths ("/usr/local/lib/node_modules/npm").
//
// Any walk error fails the scan: a directory that can't be read may hold
// markers, and missing them would put files removed by this layer back into
// the SBOM.
//
// root is used as given and never resolved. Overlay lowerdirs reach this
// point already resolved to the real layer directory (Lookup.MountedVolumes),
// and the /proc/<pid>/root fallback for non-overlay snapshotters is a procfs
// magic link that path-based resolution would turn into the agent's own "/".
func ScanMarkers(root string) (Markers, error) {
	m := Markers{
		Whiteouts: map[string]struct{}{},
		Opaque:    map[string]struct{}{},
	}
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return nil
		}
		imagePath := cleanPath(filepath.ToSlash(rel))
		switch {
		case d.Type()&fs.ModeCharDevice != 0:
			if isWhiteoutDevice(p) {
				m.Whiteouts[imagePath] = struct{}{}
			}
		case d.IsDir():
			if isOpaqueDir(p) {
				m.Opaque[imagePath] = struct{}{}
			}
		}
		return nil
	})
	return m, err
}

func cleanPath(p string) string {
	return path.Clean("/" + p)
}
