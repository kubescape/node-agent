package igbackend

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"runtime"
	"sync"

	"golang.org/x/sys/unix"
)

// holdFS is a one-file FUSE file system for the blocked-exec drain test
// (TestExecSwitchDrainE2EKernel, case fuse). Its file is served with direct
// I/O, so every read reaches this process: a read at offset 0 (the first
// page an exec reads before the LSM check, prepare_binprm) is answered at
// once, and the first read past it (binfmt_elf's program headers, after
// bprm_check_security) is held until release. The exec then sits inside
// bprm_execve, holding the claim IG's check took on the route.
//
// Only what an exec of the file needs is answered (INIT, LOOKUP, GETATTR,
// OPEN, READ, FLUSH, RELEASE); everything else is ENOSYS.
type holdFS struct {
	dev       *os.File
	name      string
	content   []byte
	blocked   chan struct{} // closed when the first read past offset 0 is held
	released  chan struct{}
	blockOnce sync.Once
	closeOnce sync.Once
}

const (
	fuseLookup    = 1
	fuseForget    = 2
	fuseGetattr   = 3
	fuseOpen      = 14
	fuseRead      = 15
	fuseRelease   = 18
	fuseFlush     = 25
	fuseInit      = 26
	fuseInterrupt = 36
	fuseBatchFgt  = 42

	fuseRootID       = 1
	fuseFileID       = 2
	fuseInHeaderLen  = 40
	fuseOutHeaderLen = 16
	fuseDirectIO     = 1 << 0 // FOPEN_DIRECT_IO
)

// mountHoldFS mounts a holdFS holding name (content) at target in the mount
// namespace of pid. The mount runs on a thread that leaves the host's mount
// namespace (unshare CLONE_FS, then setns): that thread is never unlocked,
// so it exits with its goroutine and no other goroutine runs on it.
func mountHoldFS(pid uint32, target, name string, content []byte) (*holdFS, error) {
	fd, err := unix.Open("/dev/fuse", unix.O_RDWR|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, fmt.Errorf("open /dev/fuse: %w", err)
	}
	mntns, err := os.Open(fmt.Sprintf("/proc/%d/ns/mnt", pid))
	if err != nil {
		_ = unix.Close(fd)
		return nil, err
	}
	defer mntns.Close()
	opts := fmt.Sprintf("fd=%d,rootmode=40000,user_id=0,group_id=0,allow_other,default_permissions", fd)
	errc := make(chan error, 1)
	go func() {
		runtime.LockOSThread()
		if err := unix.Unshare(unix.CLONE_FS); err != nil {
			errc <- fmt.Errorf("unshare CLONE_FS: %w", err)
			return
		}
		if err := unix.Setns(int(mntns.Fd()), unix.CLONE_NEWNS); err != nil {
			errc <- fmt.Errorf("setns mnt of %d: %w", pid, err)
			return
		}
		if err := unix.Mount("kt-hold", target, "fuse", unix.MS_NOSUID|unix.MS_NODEV, opts); err != nil {
			errc <- fmt.Errorf("mount fuse on %s in the mount namespace of %d: %w", target, pid, err)
			return
		}
		errc <- nil
	}()
	if err := <-errc; err != nil {
		_ = unix.Close(fd)
		return nil, err
	}
	// A non-blocking fd goes through Go's poller: Close ends a pending Read.
	fs := &holdFS{dev: os.NewFile(uintptr(fd), "/dev/fuse"), name: name, content: content,
		blocked: make(chan struct{}), released: make(chan struct{})}
	go fs.serve()
	return fs, nil
}

// release answers the held reads and every later one.
func (fs *holdFS) release() {
	select {
	case <-fs.released:
	default:
		close(fs.released)
	}
}

// close releases the held reads and closes the connection: the kernel
// aborts what is left (the mount answers ENOTCONN).
func (fs *holdFS) close() {
	fs.closeOnce.Do(func() {
		fs.release()
		_ = fs.dev.Close()
	})
}

func (fs *holdFS) serve() {
	buf := make([]byte, 1<<20)
	for {
		n, err := fs.dev.Read(buf)
		if err != nil {
			// ENOENT: a request interrupted before it was read.
			if errors.Is(err, unix.ENOENT) || errors.Is(err, unix.EINTR) || errors.Is(err, unix.EAGAIN) {
				continue
			}
			return // closed, or ENODEV once unmounted
		}
		if n < fuseInHeaderLen {
			continue
		}
		req := append([]byte(nil), buf[:n]...)
		le := binary.LittleEndian
		opcode, unique, node := le.Uint32(req[4:]), le.Uint64(req[8:]), le.Uint64(req[16:])
		fs.handle(opcode, unique, node, req[fuseInHeaderLen:])
	}
}

func (fs *holdFS) handle(opcode uint32, unique, node uint64, body []byte) {
	le := binary.LittleEndian
	switch opcode {
	case fuseForget, fuseBatchFgt, fuseInterrupt:
		// No reply.
	case fuseInit:
		out := make([]byte, 64)
		le.PutUint32(out[0:], 7)
		le.PutUint32(out[4:], 31)
		le.PutUint32(out[8:], le.Uint32(body[8:])) // max_readahead
		le.PutUint16(out[16:], 16)                 // max_background
		le.PutUint16(out[18:], 12)                 // congestion_threshold
		le.PutUint32(out[20:], 4096)               // max_write
		le.PutUint32(out[24:], 1)                  // time_gran
		fs.reply(unique, 0, out)
	case fuseGetattr:
		if node != fuseRootID && node != fuseFileID {
			fs.reply(unique, unix.ENOENT, nil)
			return
		}
		out := make([]byte, 16, 16+88)
		le.PutUint64(out[0:], 3600) // attr_valid
		fs.reply(unique, 0, append(out, fs.attr(node)...))
	case fuseLookup:
		name, _, _ := bytes.Cut(body, []byte{0})
		if node != fuseRootID || string(name) != fs.name {
			fs.reply(unique, unix.ENOENT, nil)
			return
		}
		out := make([]byte, 40, 40+88)
		le.PutUint64(out[0:], fuseFileID)
		le.PutUint64(out[16:], 3600) // entry_valid
		le.PutUint64(out[24:], 3600) // attr_valid
		fs.reply(unique, 0, append(out, fs.attr(fuseFileID)...))
	case fuseOpen:
		if node != fuseFileID {
			fs.reply(unique, unix.EISDIR, nil)
			return
		}
		out := make([]byte, 16)
		le.PutUint64(out[0:], 1)
		le.PutUint32(out[8:], fuseDirectIO)
		fs.reply(unique, 0, out)
	case fuseRead:
		off, size := le.Uint64(body[8:]), uint64(le.Uint32(body[16:]))
		data := []byte{}
		if off < uint64(len(fs.content)) {
			data = fs.content[off:min(off+size, uint64(len(fs.content)))]
		}
		if off == 0 {
			fs.reply(unique, 0, data)
			return
		}
		select {
		case <-fs.released:
			fs.reply(unique, 0, data)
		default:
			fs.blockOnce.Do(func() { close(fs.blocked) })
			go func() {
				<-fs.released
				fs.reply(unique, 0, data)
			}()
		}
	case fuseFlush, fuseRelease:
		fs.reply(unique, 0, nil)
	default:
		fs.reply(unique, unix.ENOSYS, nil)
	}
}

// attr is a fuse_attr (88 bytes): the root directory or the file.
func (fs *holdFS) attr(node uint64) []byte {
	le := binary.LittleEndian
	a := make([]byte, 88)
	le.PutUint64(a[0:], node) // ino
	mode, nlink := uint32(unix.S_IFDIR|0o755), uint32(2)
	if node == fuseFileID {
		le.PutUint64(a[8:], uint64(len(fs.content)))
		le.PutUint64(a[16:], (uint64(len(fs.content))+511)/512)
		mode, nlink = unix.S_IFREG|0o755, 1
	}
	le.PutUint32(a[60:], mode)
	le.PutUint32(a[64:], nlink)
	le.PutUint32(a[80:], 4096) // blksize
	return a
}

func (fs *holdFS) reply(unique uint64, errno unix.Errno, data []byte) {
	le := binary.LittleEndian
	out := make([]byte, fuseOutHeaderLen, fuseOutHeaderLen+len(data))
	le.PutUint32(out[0:], uint32(fuseOutHeaderLen+len(data)))
	le.PutUint32(out[4:], uint32(-int32(errno)))
	le.PutUint64(out[8:], unique)
	_, _ = fs.dev.Write(append(out, data...))
}
