package filetree

import (
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
)

// SnapshotManager manages file tree snapshots with size constraints
type SnapshotManager struct {
	maxNodes         int
	currentSnapshot  *FileTree
	previousSnapshot *FileTree
	config           SnapshotConfig

	unreadPaths int   // paths that the running scan could not read
	unreadError error // the first error of these paths

	keptNodes map[*FileNode]*FileNode // nodes of the last snapshot in the running scan, with their new parent
}

// SnapshotConfig holds configuration for snapshot creation
type SnapshotConfig struct {
	MaxScanDepth    int      // Maximum directory depth to scan
	IncludeHidden   bool     // Whether to include hidden files
	ExcludePatterns []string // Glob patterns to exclude
	MaxFileSize     int64    // Maximum file size to track
	FollowSymlinks  bool     // Whether to follow symbolic links
}

// NewSnapshotManager creates a new snapshot manager
func NewSnapshotManager(maxNodes int, config SnapshotConfig) *SnapshotManager {
	return &SnapshotManager{
		maxNodes: maxNodes,
		config:   config,
	}
}

// CreateSnapshot creates a new snapshot from the given root path. The first snapshot must be
// complete. Later, a path that cannot be read keeps the state of the last snapshot, so that it is
// not reported as deleted. If CreateSnapshot fails, the last snapshot stays the current one.
func (sm *SnapshotManager) CreateSnapshot(rootPath string) (*FileTree, error) {
	tree := NewFileTree()
	sm.unreadPaths, sm.unreadError = 0, nil
	sm.keptNodes = make(map[*FileNode]*FileNode)
	defer func() { sm.keptNodes = nil }()
	var lastRoot *FileNode
	if sm.currentSnapshot != nil {
		lastRoot = sm.currentSnapshot.GetRoot()
	}

	// Build tree with node counting
	err := sm.buildTreeRecursive(rootPath, tree, 0, nil, lastRoot)
	if err != nil {
		logger.L().Error("Failed to build tree",
			helpers.String("root", rootPath),
			helpers.Error(err))
		return nil, err
	}

	if sm.unreadPaths > 0 {
		if sm.currentSnapshot == nil {
			return nil, fmt.Errorf("incomplete first snapshot, %d paths cannot be read: %w", sm.unreadPaths, sm.unreadError)
		}
		logger.L().Warning("FIM cannot read some paths and keeps their last known state",
			helpers.String("root", rootPath),
			helpers.Int("paths", sm.unreadPaths),
			helpers.Error(sm.unreadError))
	}

	// Check size limits
	if tree.GetNodeCount() > sm.maxNodes {
		logger.L().Error("Snapshot exceeds maximum node limit",
			helpers.Int("current", tree.GetNodeCount()),
			helpers.Int("limit", sm.maxNodes),
			helpers.String("path", rootPath))

		return nil, fmt.Errorf("snapshot node count %d exceeds limit %d", tree.GetNodeCount(), sm.maxNodes)
	}

	// The scan is accepted, so the kept nodes now belong to its tree
	for node, parent := range sm.keptNodes {
		parent.AddChild(node)
	}

	// Rotate snapshots
	sm.previousSnapshot = sm.currentSnapshot
	sm.currentSnapshot = tree

	return tree, nil
}

// buildTreeRecursive recursively builds the file tree. lastNode is the node of the path in the last
// snapshot, or nil.
func (sm *SnapshotManager) buildTreeRecursive(path string, tree *FileTree, depth int, parentNode, lastNode *FileNode) error {
	// Check depth limit
	if depth > sm.config.MaxScanDepth {
		return nil
	}

	// Check if we should exclude this path
	if sm.shouldExclude(path) {
		return nil
	}

	// Get file info
	info, err := os.Lstat(path)
	if err != nil {
		sm.keepLast(err, tree, parentNode, lastNode)
		return nil
	}

	// Handle symlinks
	if info.Mode()&os.ModeSymlink != 0 {
		if !sm.config.FollowSymlinks {
			return nil
		}
		// Follow symlink
		target, err := os.Readlink(path)
		if err != nil {
			sm.keepLast(err, tree, parentNode, lastNode)
			return nil
		}
		// Resolve relative symlinks
		if !filepath.IsAbs(target) {
			target = filepath.Join(filepath.Dir(path), target)
		}
		info, err = os.Stat(target)
		if err != nil {
			sm.keepLast(err, tree, parentNode, lastNode)
			return nil
		}
	}

	// Check file size limit
	if !info.IsDir() && info.Size() > sm.config.MaxFileSize {
		return nil
	}

	// Create node
	nodeName := filepath.Base(path)
	if depth == 0 {
		nodeName = "/"
	}

	node := NewFileNode(nodeName, path, info.IsDir())

	// Get detailed stat info
	if stat, ok := info.Sys().(*syscall.Stat_t); ok {
		node.SetMetadata(info, stat)
		if info.IsDir() {
			node.BirthTime = birthTime(path, node.Inode)
		}
	} else {
		// Fallback for non-Unix systems
		node.SetMetadata(info, nil)
	}

	// Add to tree
	if depth == 0 {
		tree.SetRoot(node)
	} else if parentNode != nil {
		// Add as child of parent node
		parentNode.AddChild(node)
		tree.IncrementNodeCount()
	}

	// Recurse into directories
	if info.IsDir() {
		entries, err := os.ReadDir(path)
		if err != nil {
			var lastChildren []*FileNode
			if lastNode != nil {
				lastChildren = slices.Collect(maps.Values(lastNode.GetChildren()))
			}
			sm.keepLast(err, tree, node, lastChildren...)
			return nil
		}

		for _, entry := range entries {
			// Check hidden files
			if !sm.config.IncludeHidden && strings.HasPrefix(entry.Name(), ".") {
				continue
			}

			entryPath := filepath.Join(path, entry.Name())

			// Check node count limit during building
			if tree.GetNodeCount() >= sm.maxNodes {
				return fmt.Errorf("reached maximum node limit %d during tree building", sm.maxNodes)
			}

			var lastChild *FileNode
			if lastNode != nil {
				lastChild = lastNode.GetChild(entry.Name())
			}
			err := sm.buildTreeRecursive(entryPath, tree, depth+1, node, lastChild)
			if err != nil {
				return err
			}
		}
	}

	return nil
}

// keepLast handles a path that cannot be read. If nothing is there, because it was removed during
// the scan or because a symlink has no target, the path is left out. Otherwise the nodes that the
// last snapshot has there are added to the tree.
func (sm *SnapshotManager) keepLast(err error, tree *FileTree, parentNode *FileNode, lastNodes ...*FileNode) {
	if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ENOTDIR) || errors.Is(err, syscall.ELOOP) {
		return
	}
	sm.unreadPaths++
	if sm.unreadError == nil {
		sm.unreadError = err
	}
	for _, last := range lastNodes {
		if last == nil {
			continue
		}
		if parentNode == nil {
			tree.SetRoot(last)
		} else {
			// The parent of last is set later, because the last snapshot stays if this scan fails
			parentNode.Children[last.Name] = last
			sm.keptNodes[last] = parentNode
			tree.IncrementNodeCount()
		}
		countDescendants(tree, last)
	}
}

// countDescendants adds the nodes below node to the node count of the tree
func countDescendants(tree *FileTree, node *FileNode) {
	for _, child := range node.GetChildren() {
		tree.IncrementNodeCount()
		countDescendants(tree, child)
	}
}

// shouldExclude checks if a path should be excluded based on patterns
func (sm *SnapshotManager) shouldExclude(path string) bool {
	baseName := filepath.Base(path)

	for _, pattern := range sm.config.ExcludePatterns {
		if matched, _ := filepath.Match(pattern, baseName); matched {
			return true
		}
	}

	return false
}

// GetCurrentSnapshot returns the current snapshot
func (sm *SnapshotManager) GetCurrentSnapshot() *FileTree {
	return sm.currentSnapshot
}

// GetPreviousSnapshot returns the previous snapshot
func (sm *SnapshotManager) GetPreviousSnapshot() *FileTree {
	return sm.previousSnapshot
}

// HasPreviousSnapshot checks if there's a previous snapshot
func (sm *SnapshotManager) HasPreviousSnapshot() bool {
	return sm.previousSnapshot != nil
}

// GetSnapshotStats returns statistics about the snapshots
func (sm *SnapshotManager) GetSnapshotStats() (currentNodes, previousNodes int) {
	if sm.currentSnapshot != nil {
		currentNodes = sm.currentSnapshot.GetNodeCount()
	}
	if sm.previousSnapshot != nil {
		previousNodes = sm.previousSnapshot.GetNodeCount()
	}
	return
}

// Cleanup removes old snapshots to free memory
func (sm *SnapshotManager) Cleanup() {
	if sm.previousSnapshot != nil {
		sm.previousSnapshot.Clear()
		sm.previousSnapshot = nil
	}
}
