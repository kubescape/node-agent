package filetree

import (
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	fimtypes "github.com/kubescape/node-agent/pkg/hostfimsensor"
)

const (
	// MaxRecursionDepth limits the maximum depth of directory recursion to prevent stack overflow
	MaxRecursionDepth = 50
)

// buildPathFromComponents efficiently builds a full path from components
func buildPathFromComponents(components []string) string {
	if len(components) == 0 {
		return "/"
	}
	return "/" + strings.Join(components, "/")
}

// ChangeType represents the type of change detected
type ChangeType string

const (
	ChangeTypeCreate ChangeType = "create"
	ChangeTypeModify ChangeType = "modify"
	ChangeTypeDelete ChangeType = "delete"
	ChangeTypeMove   ChangeType = "move"
	ChangeTypeChmod  ChangeType = "chmod"
	ChangeTypeRename ChangeType = "rename"
)

// FileChange represents a detected change in the file system
type FileChange struct {
	Type      ChangeType
	Path      string
	OldNode   *FileNode // nil for create
	NewNode   *FileNode // nil for delete
	Timestamp time.Time
}

// TreeComparator compares two file tree snapshots and detects changes
type TreeComparator struct {
}

// NewTreeComparator creates a new tree comparator
func NewTreeComparator() *TreeComparator {
	return &TreeComparator{}
}

// CompareSnapshots compares two snapshots and returns detected changes
func (tc *TreeComparator) CompareSnapshots(oldTree, newTree *FileTree) []*FileChange {
	if oldTree == nil || newTree == nil {
		logger.L().Warning("Cannot compare snapshots: one or both are nil")
		return nil
	}

	var changes []*FileChange

	// Phase 1: Collect all basic changes (CREATE, DELETE, MODIFY, CHMOD)
	// Start with empty path components for root
	changes = append(changes, tc.compareNodes(oldTree.GetRoot(), newTree.GetRoot(), []string{}, 0)...)

	// Phase 2: Analyze changes to detect MOVE and RENAME operations
	changes = tc.detectMoveAndRenameOperations(changes)

	return changes
}

// detectMoveAndRenameOperations analyzes changes to detect MOVE and RENAME operations
func (tc *TreeComparator) detectMoveAndRenameOperations(changes []*FileChange) []*FileChange {
	var result []*FileChange
	var creates []*FileChange
	var deletes []*FileChange

	// Separate creates and deletes for analysis
	for _, change := range changes {
		switch change.Type {
		case ChangeTypeCreate:
			creates = append(creates, change)
		case ChangeTypeDelete:
			deletes = append(deletes, change)
		default:
			// Keep other changes as-is
			result = append(result, change)
		}
	}

	// Try to match deletes with creates to identify moves/renames
	matchedCreates := make(map[*FileChange]bool)
	matchedDeletes := make(map[*FileChange]bool)

	for _, deleteChange := range deletes {
		for _, createChange := range creates {
			if matchedCreates[createChange] || matchedDeletes[deleteChange] {
				continue
			}

			// Check if this could be a move/rename operation
			if tc.couldBeMoveOrRename(deleteChange.OldNode, createChange.NewNode) {
				// Determine if it's a move or rename based on directory changes
				if tc.isRenameOperation(deleteChange.OldNode, createChange.NewNode) {
					// Create a RENAME change
					result = append(result, &FileChange{
						Type:      ChangeTypeRename,
						Path:      createChange.NewNode.Path,
						OldNode:   deleteChange.OldNode,
						NewNode:   createChange.NewNode,
						Timestamp: time.Now(),
					})
				} else {
					// Create a MOVE change
					result = append(result, &FileChange{
						Type:      ChangeTypeMove,
						Path:      createChange.NewNode.Path,
						OldNode:   deleteChange.OldNode,
						NewNode:   createChange.NewNode,
						Timestamp: time.Now(),
					})
				}

				// The permissions or the owner can change together with the name
				if isSameFile(deleteChange.OldNode, createChange.NewNode) && attributesAreDifferent(deleteChange.OldNode, createChange.NewNode) {
					result = append(result, &FileChange{
						Type:      ChangeTypeChmod,
						Path:      createChange.NewNode.Path,
						OldNode:   deleteChange.OldNode,
						NewNode:   createChange.NewNode,
						Timestamp: time.Now(),
					})
				}

				matchedCreates[createChange] = true
				matchedDeletes[deleteChange] = true
				break
			}
		}
	}

	// Add unmatched creates and deletes
	for _, createChange := range creates {
		if !matchedCreates[createChange] {
			result = append(result, createChange)
		}
	}

	for _, deleteChange := range deletes {
		if !matchedDeletes[deleteChange] {
			result = append(result, deleteChange)
		}
	}

	return result
}

// compareNodes recursively compares two nodes and their children
func (tc *TreeComparator) compareNodes(oldNode, newNode *FileNode, pathComponents []string, depth int) []*FileChange {
	var changes []*FileChange

	// Check recursion depth limit to prevent stack overflow
	if depth > MaxRecursionDepth {
		currentPath := buildPathFromComponents(pathComponents)
		logger.L().Warning("Maximum recursion depth exceeded", helpers.String("path", currentPath), helpers.Int("depth", depth))
		return changes
	}

	// Handle nil nodes
	if oldNode == nil && newNode == nil {
		return changes
	}

	if oldNode == nil {
		// New node created
		currentPath := buildPathFromComponents(pathComponents)
		changes = append(changes, &FileChange{
			Type:      ChangeTypeCreate,
			Path:      currentPath,
			OldNode:   nil,
			NewNode:   newNode,
			Timestamp: time.Now(),
		})
		// Recurse into children
		for _, child := range newNode.GetChildren() {
			childPathComponents := append(pathComponents, child.Name)
			changes = append(changes, tc.compareNodes(nil, child, childPathComponents, depth+1)...)
		}
		return changes
	}

	if newNode == nil {
		// Node deleted
		currentPath := buildPathFromComponents(pathComponents)
		changes = append(changes, &FileChange{
			Type:      ChangeTypeDelete,
			Path:      currentPath,
			OldNode:   oldNode,
			NewNode:   nil,
			Timestamp: time.Now(),
		})
		// Recurse into children
		for _, child := range oldNode.GetChildren() {
			childPathComponents := append(pathComponents, child.Name)
			changes = append(changes, tc.compareNodes(child, nil, childPathComponents, depth+1)...)
		}
		return changes
	}

	// Both nodes exist, compare them. A path that stays cannot have moved. The content and the
	// attributes are separate changes, because each has its own option in the path configuration.
	if contentIsDifferent(oldNode, newNode) {
		changes = append(changes, &FileChange{
			Type:      ChangeTypeModify,
			Path:      buildPathFromComponents(pathComponents),
			OldNode:   oldNode,
			NewNode:   newNode,
			Timestamp: time.Now(),
		})
	}
	if attributesAreDifferent(oldNode, newNode) {
		changes = append(changes, &FileChange{
			Type:      ChangeTypeChmod,
			Path:      buildPathFromComponents(pathComponents),
			OldNode:   oldNode,
			NewNode:   newNode,
			Timestamp: time.Now(),
		})
	}

	// Compare children
	oldChildren := oldNode.GetChildren()
	newChildren := newNode.GetChildren()

	// Check for deleted children
	for name, oldChild := range oldChildren {
		if _, exists := newChildren[name]; !exists {
			childPathComponents := append(pathComponents, name)
			changes = append(changes, tc.compareNodes(oldChild, nil, childPathComponents, depth+1)...)
		}
	}

	// Check for new children
	for name, newChild := range newChildren {
		if _, exists := oldChildren[name]; !exists {
			childPathComponents := append(pathComponents, name)
			changes = append(changes, tc.compareNodes(nil, newChild, childPathComponents, depth+1)...)
		}
	}

	// Recurse into existing children
	for name, oldChild := range oldChildren {
		if newChild, exists := newChildren[name]; exists {
			childPathComponents := append(pathComponents, name)
			changes = append(changes, tc.compareNodes(oldChild, newChild, childPathComponents, depth+1)...)
		}
	}

	return changes
}

// contentIsDifferent checks if a path was written, or replaced by another file or directory
func contentIsDifferent(oldNode, newNode *FileNode) bool {
	if !isSameFile(oldNode, newNode) {
		return true
	}
	if newNode.IsDir {
		// The size and the times change with the entries, which are compared one by one.
		return false
	}
	if oldNode.Size != newNode.Size || !oldNode.Mtime.Equal(newNode.Mtime) {
		return true
	}
	// Other attributes also change the status change time. Without them it is another change.
	return !oldNode.Ctime.Equal(newNode.Ctime) && !attributesAreDifferent(oldNode, newNode)
}

// attributesAreDifferent checks if the permissions, the owner or the hard links of a file differ. The
// fanotify backend reports the permissions and the owner as chmod too.
func attributesAreDifferent(oldNode, newNode *FileNode) bool {
	// A new or removed hard link also changes the status change time, but is not a write. A file that
	// replaces another one has its own links. The link count of a directory changes with its
	// subdirectories, which are compared one by one.
	if !newNode.IsDir && isSameFile(oldNode, newNode) && oldNode.Nlink != newNode.Nlink {
		return true
	}
	return os.FileMode(oldNode.Mode)&^os.ModeType != os.FileMode(newNode.Mode)&^os.ModeType ||
		oldNode.Uid != newNode.Uid || oldNode.Gid != newNode.Gid
}

// isSameFile checks if two nodes are the same file or directory, with any content
func isSameFile(oldNode, newNode *FileNode) bool {
	return oldNode.Inode == newNode.Inode && oldNode.Device == newNode.Device &&
		os.FileMode(oldNode.Mode).Type() == os.FileMode(newNode.Mode).Type()
}

// IsWrite checks if the change is a write to a file that stays, not a replaced file. If only the
// status change time is new, it can also be another change, which must not hide a later write.
func (c *FileChange) IsWrite() bool {
	return c.Type == ChangeTypeModify && isSameFile(c.OldNode, c.NewNode) &&
		(c.OldNode.Size != c.NewNode.Size || !c.OldNode.Mtime.Equal(c.NewNode.Mtime))
}

// ConvertToFimEvents converts file changes to FIM events
func (tc *TreeComparator) ConvertToFimEvents(changes []*FileChange, hostPath string) []fimtypes.FimEvent {
	var events []fimtypes.FimEvent

	for _, change := range changes {
		event := tc.convertChangeToFimEvent(change, hostPath)
		if event != nil {
			events = append(events, event)
		}
	}

	return events
}

// convertChangeToFimEvent converts a single change to a FIM event
func (tc *TreeComparator) convertChangeToFimEvent(change *FileChange, hostPath string) fimtypes.FimEvent {
	var event fimtypes.FimEventImpl

	// Set basic event properties
	event.Timestamp = change.Timestamp

	// Determine event type and strip hostPath prefix from paths
	switch change.Type {
	case ChangeTypeCreate:
		event.EventType = fimtypes.FimEventTypeCreate
		event.Path = tc.stripHostPath(change.NewNode.Path, hostPath)
		tc.populateEventMetadata(&event, change.NewNode)
	case ChangeTypeModify:
		event.EventType = fimtypes.FimEventTypeChange
		event.Path = tc.stripHostPath(change.NewNode.Path, hostPath)
		tc.populateEventMetadata(&event, change.NewNode)
	case ChangeTypeDelete:
		event.EventType = fimtypes.FimEventTypeRemove
		event.Path = tc.stripHostPath(change.OldNode.Path, hostPath)
		tc.populateEventMetadata(&event, change.OldNode)
	case ChangeTypeMove:
		event.EventType = fimtypes.FimEventTypeMove
		event.Path = tc.stripHostPath(change.NewNode.Path, hostPath)
		tc.populateEventMetadata(&event, change.NewNode)
	case ChangeTypeChmod:
		event.EventType = fimtypes.FimEventTypeChmod
		event.Path = tc.stripHostPath(change.NewNode.Path, hostPath)
		tc.populateEventMetadata(&event, change.NewNode)
	case ChangeTypeRename:
		event.EventType = fimtypes.FimEventTypeRename
		event.Path = tc.stripHostPath(change.NewNode.Path, hostPath)
		tc.populateEventMetadata(&event, change.NewNode)
	}

	// Set host information
	event.HostName = tc.getHostInfo()
	event.AgentId = "kubescape-node-agent"

	return &event
}

// populateEventMetadata populates event metadata from a file node
func (tc *TreeComparator) populateEventMetadata(event *fimtypes.FimEventImpl, node *FileNode) {
	event.FileSize = node.Size
	event.FileInode = node.Inode
	event.FileDevice = node.Device
	event.FileMtime = node.Mtime
	event.FileCtime = node.Ctime
	event.Uid = node.Uid
	event.Gid = node.Gid
	event.Mode = node.Mode

	// Only a regular file has content to hash. Opening a pipe can block the scan.
	if os.FileMode(node.Mode).IsRegular() {
		event.FileHash = tc.calculateFileHash(node)
	}
}

// calculateFileHash calculates SHA256 hash of a file
func (tc *TreeComparator) calculateFileHash(node *FileNode) string {
	filePath := node.Path
	// the file can have become a pipe after the scan
	file, err := os.OpenFile(filePath, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		logger.L().Debug("Could not open file for hashing",
			helpers.String("path", filePath),
			helpers.Error(err))
		return ""
	}
	defer file.Close()
	return hashFileIfUnchanged(node, file, file.Stat)
}

// hashFileIfUnchanged returns the SHA256 hash of the content read from file only if the open file
// has the sampled identity and version before and after the read. The status change time catches a
// same-size write with a restored modification time. The stat after the read catches a write during
// the read, so that the hash never describes different content from the sampled metadata.
func hashFileIfUnchanged(node *FileNode, file io.Reader, stat func() (os.FileInfo, error)) string {
	info, err := stat()
	if err != nil || !matchesSampledFile(node, info) {
		return ""
	}

	hash := sha256.New()
	if _, err := io.Copy(hash, file); err != nil {
		logger.L().Debug("Could not read file for hashing",
			helpers.String("path", node.Path),
			helpers.Error(err))
		return ""
	}

	info, err = stat()
	if err != nil || !matchesSampledFile(node, info) {
		return ""
	}

	return fmt.Sprintf("%x", hash.Sum(nil))
}

// matchesSampledFile checks that info has the identity and version of the sampled node.
func matchesSampledFile(node *FileNode, info os.FileInfo) bool {
	if info == nil || !info.Mode().IsRegular() {
		return false
	}
	// a symlink, another file or a new file in the inode of the deleted one
	if info.Size() != node.Size || !info.ModTime().Equal(node.Mtime) {
		return false
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Ino != node.Inode || uint64(stat.Dev) != node.Device {
		return false
	}

	ctime, hasCtime := statusChangeTime(stat)
	if hasCtime && !node.Ctime.IsZero() && !ctime.Equal(node.Ctime) {
		return false
	}

	return true
}

// stripHostPath removes the hostPath prefix from a file path
func (tc *TreeComparator) stripHostPath(filePath, hostPath string) string {
	if hostPath == "" || hostPath == "/" {
		return filePath
	}

	// Ensure both paths end with / for consistent comparison
	normalizedFilePath := filePath
	normalizedHostPath := hostPath

	if !strings.HasSuffix(normalizedFilePath, "/") {
		normalizedFilePath += "/"
	}
	if !strings.HasSuffix(normalizedHostPath, "/") {
		normalizedHostPath += "/"
	}

	// Check if the file path starts with the host path
	if after, ok := strings.CutPrefix(normalizedFilePath, normalizedHostPath); ok {
		// Remove the host path prefix but keep any leading slash
		stripped := after
		if !strings.HasPrefix(stripped, "/") {
			stripped = "/" + stripped
		}
		// Remove only the trailing slash
		return strings.TrimRight(stripped, "/")
	}

	// If no prefix match, return the original path
	return filePath
}

// getHostInfo gets basic host information
func (tc *TreeComparator) getHostInfo() string {
	hostname, err := os.Hostname()
	if err != nil {
		return "unknown"
	}
	return hostname
}

// couldBeMoveOrRename checks if two nodes could represent a move/rename operation
func (tc *TreeComparator) couldBeMoveOrRename(oldNode, newNode *FileNode) bool {
	if oldNode == nil || newNode == nil {
		return false
	}

	// Both nodes must be the same type (file or directory)
	if oldNode.IsDir != newNode.IsDir {
		return false
	}

	// A moved file or directory keeps its inode
	if oldNode.Inode != newNode.Inode {
		return false
	}
	if oldNode.Device != newNode.Device {
		return false
	}

	if oldNode.IsDir {
		// The size and the modification time change with the entries. A deleted directory can give
		// its inode to the next one that is created, but not its birth time.
		return oldNode.BirthTime.IsZero() || newNode.BirthTime.IsZero() || oldNode.BirthTime.Equal(newNode.BirthTime)
	}

	// For files, check if content is the same
	if oldNode.Size != newNode.Size {
		return false
	}
	// Allow small time differences for move/rename operations
	timeDiff := oldNode.Mtime.Sub(newNode.Mtime)
	return timeDiff >= -time.Second && timeDiff <= time.Second
}

// isRenameOperation determines if a change is a rename (same directory) vs move (different directory)
func (tc *TreeComparator) isRenameOperation(oldNode, newNode *FileNode) bool {
	if oldNode == nil || newNode == nil {
		return false
	}

	// Get parent directories
	oldParent := filepath.Dir(oldNode.Path)
	newParent := filepath.Dir(newNode.Path)

	// If parent directories are the same, it's a rename
	return oldParent == newParent
}
