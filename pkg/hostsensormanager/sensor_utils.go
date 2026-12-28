package hostsensormanager

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"path"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"

	securejoin "github.com/cyphar/filepath-securejoin"
	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
)

const (
	procDirName    = "/proc"
	passwdFileName = "/etc/passwd"
	groupFileName  = "/etc/group"
	// maxSensedFileSize bounds a file whose path can come from the command line or the environment of a process.
	maxSensedFileSize = 1 << 20
)

// hostFSPrefix holds the mount point for the host filesystem. It is an
// atomic.Pointer rather than a plain string so that HostFSPrefix() and
// SetHostFSPrefixForTest -- called from a different goroutine or a different
// package's test -- never race under go test -race.
var hostFSPrefix atomic.Pointer[string]

func init() {
	prefix := "/host_fs"
	if val := os.Getenv("HOST_ROOT"); val != "" { // use HOST_ROOT as inspektor gadget
		prefix = val
	}
	hostFSPrefix.Store(&prefix)
}

// --- File Utilities ---

// HostFSPrefix returns the configured mount point for the host filesystem
// (defaults to "/host_fs", overridable via the HOST_ROOT env var). Exported so
// other packages (e.g. pkg/hostidentity, sbommanager) can reuse the same
// host-root derivation instead of re-reading the env var themselves.
func HostFSPrefix() string {
	return *hostFSPrefix.Load()
}

// SetHostFSPrefixForTest overrides the host filesystem prefix and returns a
// restore func. It exists so tests in other packages (e.g. pkg/hostidentity)
// can exercise host-root-relative code paths without depending on the
// HOST_ROOT env var being set before this package's init() runs.
func SetHostFSPrefixForTest(prefix string) (restore func()) {
	orig := hostFSPrefix.Load()
	hostFSPrefix.Store(&prefix)
	return func() { hostFSPrefix.Store(orig) }
}

// hostPath converts a path to the host filesystem path
func hostPath(p string) string {
	prefix := HostFSPrefix()
	if strings.HasPrefix(p, prefix) {
		return p
	}
	return path.Join(prefix, p)
}

// readFileOnHostFileSystem reads a file from the host filesystem
func readFileOnHostFileSystem(filePath string) ([]byte, error) {
	hPath := hostPath(filePath)
	content, err := os.ReadFile(hPath)
	if err != nil {
		return nil, fmt.Errorf("failed to read file %s: %w", hPath, err)
	}
	return content, nil
}

// readRegularFile reads a regular file of at most limit bytes. It refuses pipes, devices and sockets,
// and it does not block when it opens a pipe that has no writer.
func readRegularFile(filePath string, limit int64) ([]byte, error) {
	file, err := os.OpenFile(filePath, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer file.Close()

	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", filePath)
	}
	content, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(content)) > limit {
		return nil, fmt.Errorf("%s is larger than %d bytes", filePath, limit)
	}
	return content, nil
}

// hostIDName returns the name that a user or group ID has in the passwd or group file of the host.
// Only ID 0 is root, also when the file has another name for it or gives the name root to another ID.
// An ID without a name is returned as a number.
func hostIDName(dbFile string, id int64) string {
	if id == 0 {
		return "root"
	}
	number := strconv.FormatInt(id, 10)
	var content []byte
	// the file can be an absolute symlink, which must stay in the filesystem of the host
	if hostFile, err := securejoin.SecureJoin(HostFSPrefix(), dbFile); err == nil {
		// without a readable file, only the ID is known
		content, _ = readRegularFile(hostFile, maxSensedFileSize)
	}
	for line := range strings.Lines(string(content)) {
		// name:password:ID:...
		fields := strings.Split(strings.TrimSpace(line), ":")
		if len(fields) > 2 && fields[2] == number && fields[0] != "" && fields[0] != "root" && !strings.ContainsAny(fields[0][:1], "#+-") {
			return fields[0]
		}
	}
	return number
}

// MakeFileInfo returns a FileInfo object for given path
func MakeFileInfo(filePath string, readContent bool) (*FileInfo, error) {
	ret := FileInfo{Path: filePath}

	// Permissions
	info, err := os.Stat(filePath)
	if err != nil {
		return nil, err
	}
	ret.Permissions = int(info.Mode().Perm())

	// Ownership
	asUnix, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		ret.Ownership = &FileOwnership{Err: "not a unix filesystem"}
	} else {
		ret.Ownership = &FileOwnership{
			UID: int64(asUnix.Uid),
			GID: int64(asUnix.Gid),
		}
		ret.Ownership.Username = hostIDName(passwdFileName, ret.Ownership.UID)
		ret.Ownership.Groupname = hostIDName(groupFileName, ret.Ownership.GID)
	}

	// Content
	if readContent {
		content, err := readRegularFile(filePath, maxSensedFileSize)
		if err != nil {
			return nil, err
		}
		ret.Content = content
	}

	return &ret, nil
}

// MakeChangedRootFileInfo makes a file info object for the given path on the given root directory.
func MakeChangedRootFileInfo(rootDir string, filePath string, readContent bool) (*FileInfo, error) {
	fullPath := path.Join(rootDir, filePath)
	obj, err := MakeFileInfo(fullPath, readContent)
	if err != nil {
		return obj, err
	}
	obj.Path = filePath
	return obj, nil
}

// --- Process Utilities ---

type ProcessDetails struct {
	CmdLine []string `json:"cmdline"`
	PID     int32    `json:"pid"`
}

func (p ProcessDetails) RootDir() string {
	return hostPath(fmt.Sprintf("/proc/%d/root", p.PID))
}

func (p ProcessDetails) RawCmd() string {
	return strings.Join(p.CmdLine, " ")
}

// GetArg returns the value of a flag. The last one wins if the flag is repeated, as in the
// flag parsers of Kubernetes and etcd.
func (p ProcessDetails) GetArg(argName string) (value string, found bool) {
	for idx := 0; idx < len(p.CmdLine); idx++ {
		arg := p.CmdLine[idx]
		if !strings.HasPrefix(arg, argName) {
			continue
		}
		val := arg[len(argName):]
		if val != "" {
			if strings.HasPrefix(val, "=") {
				value, found = val[1:], true
			}
			continue
		}
		if idx+1 < len(p.CmdLine) {
			idx++ // the value can look like the flag
			value, found = p.CmdLine[idx], true
		} else {
			value, found = "", true
		}
	}
	return value, found
}

// LocateProcessByExecSuffix locates process with executable name ends with processSuffix.
func LocateProcessByExecSuffix(processSuffix string) (*ProcessDetails, error) {
	hProcDir := hostPath(procDirName)
	procDir, err := os.Open(hProcDir)
	if err != nil {
		return nil, fmt.Errorf("failed to open processes dir %s: %w", hProcDir, err)
	}
	defer procDir.Close()

	var pidDirs []string
	for pidDirs, err = procDir.Readdirnames(100); err == nil; pidDirs, err = procDir.Readdirnames(100) {
		for _, pidDir := range pidDirs {
			pid, err := strconv.ParseInt(pidDir, 10, 32)
			if err != nil {
				continue
			}
			cmdLinePath := hostPath(path.Join(procDirName, pidDir, "cmdline"))
			cmdLine, err := os.ReadFile(cmdLinePath)
			if err != nil {
				continue
			}
			cmdLineSplitted := bytes.Split(cmdLine, []byte{00})
			if len(cmdLineSplitted) == 0 || len(cmdLineSplitted[0]) == 0 {
				continue
			}
			processName := cmdLineSplitted[0]
			if processName[0] != '/' && processName[0] != '[' {
				processName = append([]byte{'/'}, processName...)
			}
			if bytes.HasSuffix(processName, []byte(processSuffix)) {
				res := &ProcessDetails{PID: int32(pid), CmdLine: make([]string, 0, len(cmdLineSplitted))}
				for _, part := range cmdLineSplitted {
					if len(part) > 0 {
						res.CmdLine = append(res.CmdLine, string(part))
					}
				}
				return res, nil
			}
		}
	}
	return nil, fmt.Errorf("process with suffix %s not found", processSuffix)
}

// --- Verbose Helpers ---

func makeHostFileInfoVerbose(ctx context.Context, filePath string, readContent bool, failMsgs ...helpers.IDetails) *FileInfo {
	var fileInfo *FileInfo
	// the file can be an absolute symlink, which must stay in the filesystem of the host
	hostFile, err := securejoin.SecureJoin(HostFSPrefix(), filePath)
	if err == nil {
		fileInfo, err = MakeFileInfo(hostFile, readContent)
	}
	if err != nil {
		logArgs := append([]helpers.IDetails{helpers.String("path", filePath), helpers.Error(err)}, failMsgs...)
		logger.L().Ctx(ctx).Debug("failed to MakeHostFileInfo", logArgs...)
		return nil
	}
	fileInfo.Path = filePath
	return fileInfo
}

func makeContaineredFileInfoVerbose(ctx context.Context, p *ProcessDetails, filePath string, readContent bool, failMsgs ...helpers.IDetails) *FileInfo {
	fileInfo, err := MakeChangedRootFileInfo(p.RootDir(), filePath, readContent)
	if err != nil {
		logArgs := append([]helpers.IDetails{helpers.String("path", filePath), helpers.Error(err)}, failMsgs...)
		logger.L().Ctx(ctx).Debug("failed to makeContaineredFileInfo", logArgs...)
	}
	return fileInfo
}

func makeContaineredFileInfoFromListVerbose(ctx context.Context, p *ProcessDetails, filePathList []string, readContent bool, failMsgs ...helpers.IDetails) *FileInfo {
	for _, filePath := range filePathList {
		fileInfo := makeContaineredFileInfoVerbose(ctx, p, filePath, readContent, failMsgs...)
		if fileInfo != nil {
			return fileInfo
		}
	}
	return nil
}

func makeHostDirFilesInfoVerbose(ctx context.Context, dir string, recursive bool, recursionLevel int) ([]*FileInfo, error) {
	if recursionLevel > 5 { // Limit recursion
		return nil, nil
	}
	hDirPath := hostPath(dir)
	dirInfo, err := os.Open(hDirPath)
	if err != nil {
		return nil, fmt.Errorf("failed to open dir %s: %w", hDirPath, err)
	}
	defer dirInfo.Close()

	var fileInfos []*FileInfo
	var fileNames []string
	for fileNames, err = dirInfo.Readdirnames(100); err == nil; fileNames, err = dirInfo.Readdirnames(100) {
		for _, fileName := range fileNames {
			filePath := path.Join(dir, fileName)
			hFilePath := hostPath(filePath)
			stats, err := os.Stat(hFilePath)
			if err != nil {
				continue
			}
			if stats.IsDir() && recursive {
				innerInfos, _ := makeHostDirFilesInfoVerbose(ctx, filePath, recursive, recursionLevel+1)
				fileInfos = append(fileInfos, innerInfos...)
			} else if !stats.IsDir() {
				info := makeHostFileInfoVerbose(ctx, filePath, false)
				if info != nil {
					fileInfos = append(fileInfos, info)
				}
			}
		}
	}
	return fileInfos, nil
}
