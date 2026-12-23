// Copyright 2026 The Kubescape Authors
// SPDX-License-Identifier: Apache-2.0

package netnsconnector

import (
	"context"
	"flag"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"golang.org/x/time/rate"
)

// Main parses args (the command line without the program name) and serves until SIGTERM.
func Main(args []string) error {
	fs := flag.NewFlagSet("netns-connector", flag.ContinueOnError)
	cfg := Config{Limits: DefaultLimits}
	var gatewayUID uint
	var podRate, connRate float64
	fs.StringVar(&cfg.Socket, "socket", "/run/kubescape-sandbox-connector/connector.sock", "unix socket to serve on; its directory must be root-owned and not writable by others")
	fs.IntVar(&cfg.SocketGID, "socket-gid", 101, "group that may connect to the socket (the gateway Envoy's)")
	fs.UintVar(&gatewayUID, "gateway-uid", 101, "the only peer uid served (the gateway Envoy's)")
	fs.IntVar(&cfg.SocketUID, "socket-uid", 101, "owner of the upstream sockets (their sk_uid); never 0")
	fs.StringVar(&cfg.PinDir, "pin-dir", "/sys/fs/bpf/kubescape-sandbox/http", "node-agent's gateway pin directory (conns, bindings, gateway pod links)")
	fs.StringVar(&cfg.LinkDir, "link-dir", "/run/kubescape-sandbox/netns", "node-agent's netns link directory")
	fs.StringVar(&cfg.CgroupRoot, "cgroup-root", "/sys/fs/cgroup", "the host's cgroup v2 mount")
	fs.StringVar(&cfg.ProcRoot, "proc-root", "/proc", "the host's /proc (the container needs the host pid namespace)")
	fs.IntVar(&cfg.MaxInflight, "max-inflight", 64, "requests served at once; more are refused with EAGAIN")
	fs.DurationVar(&cfg.Timeout, "timeout", 2*time.Second, "deadline of one request")
	fs.Float64Var(&podRate, "pod-rate", float64(cfg.Limits.PodRate), "sockets per second per pod address")
	fs.IntVar(&cfg.Limits.PodBurst, "pod-burst", cfg.Limits.PodBurst, "burst of sockets per pod address")
	fs.Float64Var(&connRate, "conn-rate", float64(cfg.Limits.ConnRate), "sockets per second per redirected connection")
	fs.IntVar(&cfg.Limits.ConnBurst, "conn-burst", cfg.Limits.ConnBurst, "burst of sockets per redirected connection")
	check := fs.Bool("check", false, "exit 0 when the guard is attached to this container's cgroup, 1 otherwise")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg.GatewayUID = uint32(gatewayUID)
	cfg.Limits.PodRate, cfg.Limits.ConnRate = rate.Limit(podRate), rate.Limit(connRate)
	cfg.Log = slog.New(slog.NewJSONHandler(os.Stderr, nil))

	s, err := New(cfg)
	if err != nil {
		return err
	}
	defer func() { _ = s.Close() }()
	if *check {
		return s.Guarded()
	}
	l, err := s.Listen()
	if err != nil {
		return err
	}
	if err := s.Guarded(); err != nil {
		cfg.Log.Info("netns connector: waiting for node-agent's guard; refusing every request until then", "reason", err.Error())
	}
	cfg.Log.Info("netns connector: serving", "socket", cfg.Socket)
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()
	return s.Serve(ctx, l)
}
