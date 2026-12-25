package httpgateway

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// ensureLinkDir creates the link directory 0755, and refuses one that is not a directory node-agent owns.
func ensureLinkDir(dir string) error {
	if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir || dir == "/" {
		return fmt.Errorf("httpgateway: netns link directory must be a clean absolute path other than /, got %q", dir)
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("httpgateway: netns link directory: %w", err)
	}
	fi, err := os.Lstat(dir)
	if err != nil {
		return fmt.Errorf("httpgateway: netns link directory: %w", err)
	}
	if !fi.IsDir() {
		return fmt.Errorf("httpgateway: netns link directory %s is not a directory", dir)
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && int(st.Uid) != os.Geteuid() {
		return fmt.Errorf("httpgateway: netns link directory %s is owned by uid %d, not node-agent's %d", dir, st.Uid, os.Geteuid())
	}
	if fi.Mode().Perm() != 0o755 {
		if err := os.Chmod(dir, 0o755); err != nil {
			return fmt.Errorf("httpgateway: netns link directory: %w", err)
		}
	}
	return nil
}
