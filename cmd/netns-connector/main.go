// Copyright 2026 The Kubescape Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux

// Command netns-connector opens the sandbox gateway's upstream connections in the source pod's
// network namespace and hands them to the gateway's Envoy, which holds no capability. It runs as
// root in its own container of node-agent's DaemonSet; see pkg/sandboxpolicy/httpgateway/netnsconnector.
package main

import (
	"fmt"
	"os"

	"github.com/kubescape/node-agent/pkg/sandboxpolicy/httpgateway/netnsconnector"
)

func main() {
	if err := netnsconnector.Main(os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "netns-connector: %v\n", err)
		os.Exit(1)
	}
}
