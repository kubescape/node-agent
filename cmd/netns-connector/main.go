// Copyright 2026 The Kubescape Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux

// Command netns-connector opens the sandbox gateway's upstream connections in the source pod's
// network namespace and hands them to the gateway's Envoy, which holds no capability. It runs as
// root in its own container of node-agent's DaemonSet; see pkg/sandboxpolicy/httpgateway/netnsconnector.
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/kubescape/node-agent/pkg/sandboxpolicy/httpgateway/netnsconnector"
	"golang.org/x/time/rate"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "netns-connector: %v\n", err)
		os.Exit(1)
	}
}

func run() error {
	cfg := netnsconnector.Config{Limits: netnsconnector.DefaultLimits}
	var gatewayUID uint
	var podRate, connRate float64
	flag.StringVar(&cfg.Socket, "socket", "/run/kubescape-sandbox-connector/connector.sock", "unix socket to serve on; its directory must be root-owned and not writable by others")
	flag.IntVar(&cfg.SocketGID, "socket-gid", 101, "group that may connect to the socket (the gateway Envoy's)")
	flag.UintVar(&gatewayUID, "gateway-uid", 101, "the only peer uid served (the gateway Envoy's)")
	flag.IntVar(&cfg.SocketUID, "socket-uid", 101, "owner of the upstream sockets (their sk_uid); never 0")
	flag.StringVar(&cfg.PinDir, "pin-dir", "/sys/fs/bpf/kubescape-sandbox/http", "node-agent's gateway pin directory (conns, bindings, gateway pod links)")
	flag.StringVar(&cfg.LinkDir, "link-dir", "/run/kubescape-sandbox/netns", "node-agent's netns link directory")
	flag.StringVar(&cfg.CgroupRoot, "cgroup-root", "/sys/fs/cgroup", "the host's cgroup v2 mount")
	flag.StringVar(&cfg.ProcRoot, "proc-root", "/proc", "the host's /proc (the container needs the host pid namespace)")
	flag.IntVar(&cfg.MaxInflight, "max-inflight", 64, "requests served at once; more are refused with EAGAIN")
	flag.DurationVar(&cfg.Timeout, "timeout", 2*time.Second, "deadline of one request")
	flag.Float64Var(&podRate, "pod-rate", float64(cfg.Limits.PodRate), "sockets per second per pod address")
	flag.IntVar(&cfg.Limits.PodBurst, "pod-burst", cfg.Limits.PodBurst, "burst of sockets per pod address")
	flag.Float64Var(&connRate, "conn-rate", float64(cfg.Limits.ConnRate), "sockets per second per redirected connection")
	flag.IntVar(&cfg.Limits.ConnBurst, "conn-burst", cfg.Limits.ConnBurst, "burst of sockets per redirected connection")
	check := flag.Bool("check", false, "exit 0 when the guard is attached to this container's cgroup, 1 otherwise")
	flag.Parse()
	cfg.GatewayUID = uint32(gatewayUID)
	cfg.Limits.PodRate, cfg.Limits.ConnRate = rate.Limit(podRate), rate.Limit(connRate)
	cfg.Log = slog.New(slog.NewJSONHandler(os.Stderr, nil))

	s, err := netnsconnector.New(cfg)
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
