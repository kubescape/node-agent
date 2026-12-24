//go:build linux

package hostfimsensor

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"os"

	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	"github.com/opcoder0/fanotify"
	"golang.org/x/sys/unix"
)

// The kernel names the directory and the file of an event instead of opening the file (Linux 5.9).
const fanotifyInitFlags = unix.FAN_CLASS_NOTIF | unix.FAN_CLOEXEC | unix.FAN_NONBLOCK | unix.FAN_REPORT_DFID_NAME

// fanotifyListener reads the events of one path. The listener of the fanotify library loses
// events that arrive together, and it cannot be closed while it reads.
type fanotifyListener struct {
	file  *os.File
	path  string
	isDir bool
}

func newFanotifyListener(path string, isDir bool, eventTypes fanotify.EventType) (*fanotifyListener, error) {
	fd, err := unix.FanotifyInit(fanotifyInitFlags, unix.O_RDONLY|unix.O_LARGEFILE|unix.O_CLOEXEC)
	if err != nil {
		return nil, fmt.Errorf("fanotify_init: %w", err)
	}
	if err := unix.FanotifyMark(fd, unix.FAN_MARK_ADD, uint64(eventTypes)|unix.FAN_EVENT_ON_CHILD, unix.AT_FDCWD, path); err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("fanotify_mark: %w", err)
	}
	return &fanotifyListener{file: os.NewFile(uintptr(fd), "fanotify"), path: path, isDir: isDir}, nil
}

// run calls handle for every event until the listener is closed.
func (l *fanotifyListener) run(handle func(fanotify.Event)) {
	buf := make([]byte, 64*1024)
	for {
		n, err := l.file.Read(buf)
		if err != nil {
			if !errors.Is(err, os.ErrClosed) {
				logger.L().Error("failed to read FIM events", helpers.String("path", l.path), helpers.Error(err))
			}
			return
		}
		l.parse(buf[:n], handle)
	}
}

// close ends run, also while it waits for an event.
func (l *fanotifyListener) close() {
	_ = l.file.Close()
}

// parse splits the result of one read, which holds one or more events.
func (l *fanotifyListener) parse(buf []byte, handle func(fanotify.Event)) {
	for len(buf) >= unix.FAN_EVENT_METADATA_LEN {
		var metadata unix.FanotifyEventMetadata
		if _, err := binary.Decode(buf, binary.NativeEndian, &metadata); err != nil {
			return
		}
		size, start := int(metadata.Event_len), int(metadata.Metadata_len)
		if metadata.Vers != unix.FANOTIFY_METADATA_VERSION || start < unix.FAN_EVENT_METADATA_LEN || size < start || size > len(buf) {
			logger.L().Error("unexpected fanotify event", helpers.String("path", l.path))
			return
		}
		info := buf[start:size]
		buf = buf[size:]

		if metadata.Mask&unix.FAN_Q_OVERFLOW != 0 {
			logger.L().Warning("too many FIM events, the kernel dropped some", helpers.String("path", l.path))
			continue
		}
		event := fanotify.Event{Fd: unix.FAN_NOFD, Path: l.path, EventTypes: fanotify.EventType(metadata.Mask), Pid: int(metadata.Pid)}
		if l.isDir {
			event.FileName = fanotifyFileName(info)
		}
		handle(event)
	}
}

// fanotifyFileName returns the name in a FAN_EVENT_INFO_TYPE_DFID_NAME record: a header of
// 4 bytes, the file system id of 8 bytes, the size and type of the directory handle of 4 bytes
// each, the handle, and the name with a null byte at its end.
func fanotifyFileName(info []byte) string {
	const handleStart = 20
	if len(info) < handleStart || info[0] != unix.FAN_EVENT_INFO_TYPE_DFID_NAME {
		return ""
	}
	nameStart := handleStart + int(binary.NativeEndian.Uint32(info[12:]))
	if nameStart > len(info) {
		return ""
	}
	name, _, _ := bytes.Cut(info[nameStart:], []byte{0})
	return string(name)
}
