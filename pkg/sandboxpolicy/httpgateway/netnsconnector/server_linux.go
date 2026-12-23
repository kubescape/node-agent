// Copyright 2026 The Kubescape Authors
// SPDX-License-Identifier: Apache-2.0

package netnsconnector

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy/httpgateway"
	"golang.org/x/sys/unix"
)

// Config is the connector's setup. Every path is as the connector's container sees it.
type Config struct {
	// Socket is the unix socket it listens on; its directory must be root-owned and not writable by others.
	Socket string
	// SocketGID may connect to the socket (the gateway Envoy's group).
	SocketGID int
	// GatewayUID is the only peer uid served (the gateway Envoy's).
	GatewayUID uint32
	// SocketUID owns the sockets it creates (their sk_uid): the gateway Envoy's, never root.
	SocketUID int
	// PinDir is node-agent's pin directory: conns, bindings and the gateway pods' link pins.
	PinDir string
	// LinkDir holds node-agent's per pod IP links to the pod's network namespace.
	LinkDir string
	// CgroupRoot is the host's cgroup v2 mount; ProcRoot the host's /proc (host pid namespace).
	CgroupRoot, ProcRoot string
	// MaxInflight bounds the requests served at once; Timeout each request.
	MaxInflight int
	Timeout     time.Duration
	Limits      Limits
	Log         *slog.Logger
}

// Server answers the gateway's socket requests.
type Server struct {
	cfg      Config
	ownPath  string
	own      *os.File // the connector's own cgroup
	ownID    uint64
	lim      *limiter
	inflight chan struct{}
	logEvery *rateLog

	mu    sync.Mutex
	names map[ebpf.ProgramID]string
}

// New checks where the connector runs and returns a server: in a leaf cgroup of its own with a
// memory limit (the upstream sockets' buffers are charged to it), with a socket directory only
// root can write.
func New(cfg Config) (*Server, error) {
	if cfg.SocketUID <= 0 {
		return nil, errors.New("the sockets' owner must not be root")
	}
	if !filepath.IsAbs(cfg.Socket) {
		return nil, fmt.Errorf("the socket path %q must be absolute", cfg.Socket)
	}
	if cfg.MaxInflight <= 0 || cfg.Timeout <= 0 {
		return nil, errors.New("MaxInflight and Timeout must be positive")
	}
	if cfg.Log == nil {
		cfg.Log = slog.Default()
	}
	own, err := hostCgroupPath(cfg.ProcRoot, os.Getpid())
	if err != nil {
		return nil, fmt.Errorf("own cgroup: %w", err)
	}
	if own == "/" {
		return nil, errors.New("the connector runs in the root cgroup; it needs a container of its own")
	}
	dir, ownID, err := openCgroup(cfg.CgroupRoot, own)
	if err != nil {
		return nil, err
	}
	s := &Server{cfg: cfg, ownPath: own, own: dir, ownID: ownID, lim: newLimiter(cfg.Limits), inflight: make(chan struct{}, cfg.MaxInflight), logEvery: &rateLog{}, names: map[ebpf.ProgramID]string{}}
	if err := s.checkCgroup(); err != nil {
		_ = dir.Close()
		return nil, err
	}
	if err := checkSocketDir(filepath.Dir(cfg.Socket)); err != nil {
		_ = dir.Close()
		return nil, err
	}
	return s, nil
}

// checkCgroup refuses a cgroup with children (sockets made there would carry another cgroup) or no memory.max.
func (s *Server) checkCgroup() error {
	entries, err := os.ReadDir(s.own.Name())
	if err != nil {
		return err
	}
	for _, e := range entries {
		if e.IsDir() {
			return fmt.Errorf("the connector's cgroup %s has a child cgroup %s", s.ownPath, e.Name())
		}
	}
	limit, err := os.ReadFile(filepath.Join(s.own.Name(), "memory.max"))
	if err != nil {
		return fmt.Errorf("the connector's cgroup has no memory controller: %w", err)
	}
	if strings.TrimSpace(string(limit)) == "max" {
		return errors.New("the connector's container needs a memory limit: every upstream socket's buffers are charged to it")
	}
	return nil
}

// checkSocketDir refuses a directory another user could swap the socket in: it, and every directory
// above it, must be root-owned and writable only by root (or sticky, where only an entry's owner may
// rename it).
func checkSocketDir(dir string) error {
	var st unix.Stat_t
	if err := unix.Lstat(dir, &st); err != nil {
		return fmt.Errorf("socket directory: %w", err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Uid != 0 || st.Mode&0o022 != 0 {
		return fmt.Errorf("socket directory %s must be a root-owned directory only root can write", dir)
	}
	for d := filepath.Dir(filepath.Clean(dir)); ; d = filepath.Dir(d) {
		if err := unix.Lstat(d, &st); err != nil {
			return fmt.Errorf("socket directory: %w", err)
		}
		if st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Uid != 0 || (st.Mode&0o022 != 0 && st.Mode&unix.S_ISVTX == 0) {
			return fmt.Errorf("socket directory %s: %s above it could let another user replace it", dir, d)
		}
		if d == "/" {
			return nil
		}
	}
}

// Close releases the server's own cgroup handle.
func (s *Server) Close() error { return s.own.Close() }

// Guarded returns an error until every guard program is attached to the connector's own cgroup and
// node-agent has pinned their links, so the guard outlives node-agent with the sockets handed out.
func (s *Server) Guarded() error {
	for _, p := range httpgateway.ConnectorPrograms() {
		res, err := link.QueryPrograms(link.QueryOptions{Target: int(s.own.Fd()), Attach: p.Attach})
		if err != nil {
			return fmt.Errorf("query %s programs: %w", p.Attach, err)
		}
		found := false
		for _, a := range res.Programs {
			if s.programName(a.ID) == p.Name {
				found = true
				break
			}
		}
		if !found {
			return fmt.Errorf("%s is not attached to the connector's cgroup %s", p.Name, s.ownPath)
		}
	}
	pinned, err := httpgateway.ConnectorGuardPinned(s.cfg.PinDir, s.ownID)
	if err != nil {
		return fmt.Errorf("read connector cgroups: %w", err)
	}
	if !pinned {
		return fmt.Errorf("node-agent has not pinned the guard of the connector's cgroup %s", s.ownPath)
	}
	return nil
}

func (s *Server) programName(id ebpf.ProgramID) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if n, ok := s.names[id]; ok {
		return n
	}
	p, err := ebpf.NewProgramFromID(id)
	if err != nil {
		return ""
	}
	defer func() { _ = p.Close() }()
	info, err := p.Info()
	if err != nil {
		return ""
	}
	if len(s.names) > 256 {
		clear(s.names)
	}
	s.names[id] = info.Name
	return info.Name
}

// Listen creates the socket: mode 0660, owned by root and SocketGID. A socket an earlier run
// left is replaced; any other file there is an error.
func (s *Server) Listen() (*net.UnixListener, error) {
	var st unix.Stat_t
	switch err := unix.Lstat(s.cfg.Socket, &st); {
	case err == nil && st.Mode&unix.S_IFMT == unix.S_IFSOCK:
		if err := os.Remove(s.cfg.Socket); err != nil {
			return nil, err
		}
	case err == nil:
		return nil, fmt.Errorf("%s exists and is not a socket", s.cfg.Socket)
	case !errors.Is(err, fs.ErrNotExist):
		return nil, err
	}
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: s.cfg.Socket, Net: "unix"})
	if err != nil {
		return nil, err
	}
	l.SetUnlinkOnClose(true)
	if err := errors.Join(os.Chown(s.cfg.Socket, 0, s.cfg.SocketGID), os.Chmod(s.cfg.Socket, 0o660)); err != nil {
		_ = l.Close()
		return nil, err
	}
	return l, nil
}

// Serve answers requests until ctx ends.
func (s *Server) Serve(ctx context.Context, l *net.UnixListener) error {
	go func() {
		<-ctx.Done()
		_ = l.Close()
	}()
	for {
		c, err := l.AcceptUnix()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			return err
		}
		select {
		case s.inflight <- struct{}{}:
			go func() {
				defer func() { <-s.inflight }()
				s.handle(c)
			}()
		default:
			_ = c.SetDeadline(time.Now().Add(s.cfg.Timeout))
			_, _ = c.Write(FormatErr(unix.EAGAIN))
			_ = c.Close()
		}
	}
}

// refusal is a request answered with an errno, and why.
type refusal struct {
	errno  syscall.Errno
	reason string
}

func (r *refusal) Error() string { return r.reason }

func refuse(errno syscall.Errno, format string, args ...any) error {
	return &refusal{errno: errno, reason: fmt.Sprintf(format, args...)}
}

func (s *Server) handle(c *net.UnixConn) {
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(s.cfg.Timeout))
	src, dst, fd, err := s.serve(c)
	if err == nil && fd < 0 {
		_, _ = c.Write(FormatCheckOK())
		return
	}
	if err != nil {
		errno := unix.EPERM
		var r *refusal
		var e syscall.Errno
		if errors.As(err, &r) {
			errno = r.errno
		} else if errors.As(err, &e) {
			errno = e
		}
		if s.logEvery.ok(time.Now()) {
			s.cfg.Log.Info("netns connector: refused", "pod", src.String(), "errno", int(errno), "reason", err.Error())
		}
		_, _ = c.Write(FormatErr(errno))
		return
	}
	defer func() { _ = unix.Close(fd) }()
	if _, _, err := c.WriteMsgUnix(FormatOK(dst), unix.UnixRights(fd), nil); err != nil && s.logEvery.ok(time.Now()) {
		s.cfg.Log.Info("netns connector: reply", "pod", src.String(), "error", err.Error())
	}
}

// serve checks the peer and the request and returns a socket in the pod's namespace connecting to dst,
// or for a check request no socket (fd -1) and no error.
func (s *Server) serve(c *net.UnixConn) (src, dst netip.AddrPort, fd int, err error) {
	// The request is read first (at most MaxRequest bytes, under the deadline), so a refused peer
	// gets its answer instead of a closed socket under its write.
	line, readErr := readLine(c)
	if err := s.peerAllowed(c); err != nil {
		return src, dst, -1, refuse(unix.EACCES, "peer: %v", err)
	}
	if readErr != nil {
		return src, dst, -1, refuse(unix.EINVAL, "request: %v", readErr)
	}
	if IsCheck(line) {
		if err := s.Guarded(); err != nil {
			return src, dst, -1, refuse(unix.ENOLINK, "not guarded: %v", err)
		}
		return src, dst, -1, nil
	}
	var listener uint16
	if src, listener, err = ParseRequest(line); err != nil {
		return src, dst, -1, refuse(unix.EINVAL, "request %q: %v", line, err)
	}
	if err := s.Guarded(); err != nil {
		return src, dst, -1, refuse(unix.ENOLINK, "not guarded: %v", err)
	}
	conn, err := s.liveConn(src, listener)
	if err != nil {
		return src, dst, -1, err
	}
	if !s.lim.allow(src, time.Now()) {
		return src, dst, -1, refuse(unix.EPERM, "rate limited")
	}
	ns, err := s.podNetns(src.Addr(), conn.PID)
	if err != nil {
		return src, dst, -1, err
	}
	defer func() { _ = ns.Close() }()
	dst = conn.OrigDst
	family := unix.AF_INET6
	if dst.Addr().Is4() {
		family = unix.AF_INET
	}
	fd, err = socketIn(ns, family, s.cfg.SocketUID)
	if err != nil {
		return src, dst, -1, refuse(unix.EPERM, "socket: %v", err)
	}
	if err := unix.Connect(fd, sockaddr(dst)); err != nil && !errors.Is(err, unix.EINPROGRESS) {
		_ = unix.Close(fd)
		return src, dst, -1, err
	}
	return src, dst, fd, nil
}

// peerAllowed accepts only the gateway's uid in a process below a gateway pod's cgroup (one node-agent limits).
func (s *Server) peerAllowed(c *net.UnixConn) error {
	raw, err := c.SyscallConn()
	if err != nil {
		return err
	}
	var cred *unix.Ucred
	var credErr error
	if err := raw.Control(func(fd uintptr) { cred, credErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED) }); err != nil {
		return err
	}
	if credErr != nil {
		return credErr
	}
	if cred.Uid != s.cfg.GatewayUID {
		return fmt.Errorf("uid %d is not the gateway's %d", cred.Uid, s.cfg.GatewayUID)
	}
	p, err := hostCgroupPath(s.cfg.ProcRoot, int(cred.Pid))
	if err != nil {
		return err
	}
	gateways, err := httpgateway.GatewayCgroups(s.cfg.PinDir)
	if err != nil {
		return err
	}
	for dir := path.Dir(p); dir != "/" && dir != "."; dir = path.Dir(dir) {
		if id, err := cgroupID(s.cfg.CgroupRoot, dir); err == nil && gateways[id] {
			return nil
		}
	}
	return fmt.Errorf("pid %d (%s) is not in a gateway pod", cred.Pid, p)
}

// liveConn returns the conns entry of src on listener (0: the only gateway listener with one), refusing one whose
// binding is gone or changed.
func (s *Server) liveConn(src netip.AddrPort, listener uint16) (httpgateway.Conn, error) {
	var none httpgateway.Conn
	// Opened per request: node-agent may replace a pin.
	conns, err := ebpf.LoadPinnedMap(filepath.Join(s.cfg.PinDir, httpgateway.MapConns), &ebpf.LoadPinOptions{ReadOnly: true})
	if err != nil {
		return none, refuse(unix.EPERM, "conns: %v", err)
	}
	defer func() { _ = conns.Close() }()
	ports := []uint16{listener}
	if listener == 0 {
		if ports, err = httpgateway.GatewayListenerPorts(s.cfg.PinDir); err != nil {
			return none, refuse(unix.EPERM, "cfg: %v", err)
		}
	}
	var value [httpgateway.ConnValueSize]byte
	found := 0
	for _, p := range ports {
		var v [httpgateway.ConnValueSize]byte
		if conns.Lookup(httpgateway.EncodeConnKey(httpgateway.ConnKey{Addr: src.Addr(), Port: src.Port(), Listener: p}), &v) == nil {
			value, found = v, found+1
		}
	}
	if found == 0 {
		return none, refuse(unix.EPERM, "no live redirected connection from %s", src)
	}
	// The same pod socket on two listeners: two connections, and the request names neither.
	if found > 1 {
		return none, refuse(unix.EPERM, "%s has a live connection on more than one gateway listener", src)
	}
	conn, err := httpgateway.DecodeConn(value[:])
	if err != nil {
		return none, refuse(unix.EPERM, "conns: %v", err)
	}
	bindings, err := ebpf.LoadPinnedMap(filepath.Join(s.cfg.PinDir, httpgateway.MapBindings), &ebpf.LoadPinOptions{ReadOnly: true})
	if err != nil {
		return none, refuse(unix.EPERM, "bindings: %v", err)
	}
	defer func() { _ = bindings.Close() }()
	var bv [httpgateway.BindingValueSize]byte
	if err := bindings.Lookup(conn.CgroupID, &bv); err != nil {
		return none, refuse(unix.EPERM, "cgroup %d of %s is not bound", conn.CgroupID, src)
	}
	if b, err := httpgateway.DecodeBinding(bv[:]); err != nil || b.ID != conn.BindingID {
		return none, refuse(unix.EPERM, "binding of %s changed", src)
	}
	if !conn.OrigDst.IsValid() || conn.OrigDst.Port() == 0 || conn.OrigDst.Addr().IsUnspecified() {
		return none, refuse(unix.EPERM, "conns entry of %s has no destination", src)
	}
	// A connection made straight to the gateway listener is recorded too, but never forwarded.
	listeners, err := httpgateway.GatewayListeners(s.cfg.PinDir)
	if err != nil {
		return none, refuse(unix.EPERM, "cfg: %v", err)
	}
	for _, l := range listeners {
		if conn.OrigDst == l {
			return none, refuse(unix.EPERM, "%s connected straight to the gateway listener", src)
		}
	}
	return conn, nil
}

// podNetns opens node-agent's link for addr and checks it is the namespace of the process that made the connection.
func (s *Server) podNetns(addr netip.Addr, pid uint32) (*os.File, error) {
	f, err := os.Open(filepath.Join(s.cfg.LinkDir, addr.String()))
	if err != nil {
		return nil, refuse(unix.EPERM, "netns link of %s: %v", addr, err)
	}
	st, err := netnsOf(f)
	if err != nil {
		_ = f.Close()
		return nil, refuse(unix.EPERM, "%v", err)
	}
	var owner unix.Stat_t
	if err := unix.Stat(filepath.Join(s.cfg.ProcRoot, strconv.FormatUint(uint64(pid), 10), "ns/net"), &owner); err != nil {
		_ = f.Close()
		return nil, refuse(unix.EPERM, "netns of pid %d: %v", pid, err)
	}
	if owner.Dev != st.Dev || owner.Ino != st.Ino {
		_ = f.Close()
		return nil, refuse(unix.EPERM, "the netns link of %s is not the namespace of pid %d", addr, pid)
	}
	return f, nil
}

func sockaddr(a netip.AddrPort) unix.Sockaddr {
	if a.Addr().Is4() {
		return &unix.SockaddrInet4{Port: int(a.Port()), Addr: a.Addr().As4()}
	}
	return &unix.SockaddrInet6{Port: int(a.Port()), Addr: a.Addr().As16()}
}

// readLine reads up to MaxRequest bytes ending in a newline.
func readLine(c *net.UnixConn) ([]byte, error) {
	buf := make([]byte, 0, MaxRequest)
	chunk := make([]byte, MaxRequest)
	for len(buf) < MaxRequest {
		n, err := c.Read(chunk[:MaxRequest-len(buf)])
		buf = append(buf, chunk[:n]...)
		if bytes.IndexByte(buf, '\n') >= 0 {
			return buf, nil
		}
		if err != nil {
			return nil, err
		}
	}
	return nil, errors.New("request too long")
}

// rateLog lets through at most 10 log lines a second, so a flood of refusals does not flood the log.
type rateLog struct {
	mu     sync.Mutex
	second int64
	n      int
}

func (r *rateLog) ok(now time.Time) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if s := now.Unix(); s != r.second {
		r.second, r.n = s, 0
	}
	r.n++
	return r.n <= 10
}
