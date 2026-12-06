//go:build linux

// Copyright 2026 The Kubescape authors
// SPDX-License-Identifier: Apache-2.0

package integration

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strings"

	"github.com/kubescape/node-agent/pkg/sandboxpolicy/retirement"
)

// enrolledFenceRoot is IG's enrolled graph root (restartfence
// enrolledHelperRoot: "/sys/fs/bpf/kubescape/" + "fence-v3" + "-enrolled-v1").
// Its absence (ENOENT) is the only NoGraph evidence.
var enrolledFenceRoot = "/sys/fs/bpf/kubescape/fence-v3-enrolled-v1"

// bootIDPath is the kernel's boot id (the same in every mount namespace).
var bootIDPath = "/proc/sys/kernel/random/boot_id"

// fenceRetirementGetenv reads the chart's environment (replaced in tests).
var fenceRetirementGetenv = os.Getenv

// runFenceRetirement runs the FenceRetirement consumer until ctx ends, when
// the chart names the request. A misconfiguration is reported and starts no
// consumer: nothing lifts, and the hook times out (fail closed).
func runFenceRetirement(ctx context.Context, s *Service) {
	name, release := fenceRetirementGetenv(retirement.EnvName), fenceRetirementGetenv(retirement.EnvReleaseName)
	if name == "" && release == "" {
		return
	}
	if ownerRetire == nil {
		s.report(fmt.Errorf("fence retirement consumer not started: %w", errOwnerRetireNotBuilt))
		return
	}
	if s.execFence == nil || s.Controller == nil {
		s.report(errors.New("fence retirement consumer not started: no exec fence manager or controller"))
		return
	}
	c, err := newFenceRetirementConsumer(s, name, release)
	if err != nil {
		s.report(err)
		return
	}
	c.Run(ctx)
}

// newFenceRetirementConsumer builds the consumer (replaced in tests).
var newFenceRetirementConsumer = func(s *Service, name, release string) (*retirement.Consumer, error) {
	return retirement.NewConsumer(retirement.Config{
		Name: name, ReleaseName: release, Namespace: s.options.AgentNamespace, PodName: s.options.PodName,
		NodeName: s.options.NodeName, NodeUID: string(s.nodeUID),
		Dynamic: s.options.Dynamic, Kube: s.options.Kubernetes,
		Fence:       managerFence{m: s.execFence, retire: ownerRetire},
		Statuses:    s.Controller,
		Entries:     retirement.ApplyEntries{Client: s.options.Dynamic},
		GraphAbsent: enrolledGraphAbsent,
		BootID:      readBootID,
		Report:      s.report,
		AfterRetire: s.fenceAfterRetire(),
	})
}

// fenceAfterRetire is the consumer's AfterRetire: with the start gate enabled,
// the retirement also lifts the sections' pinned sets, verified, before this
// node's Retired or NoGraph entry (owner OD-1(a)); without it, nil (nothing
// changes).
func (s *Service) fenceAfterRetire() func(context.Context) error {
	if !sectionLiftGated() {
		return nil
	}
	return s.liftSections
}

// managerFence adapts the ExecFenceManager to the consumer.
type managerFence struct {
	m      *ExecFenceManager
	retire func(context.Context, func(context.Context) error) (retirement.Receipt, error)
}

func (f managerFence) Retire(ctx context.Context, recheck func(context.Context) error) (retirement.Receipt, error) {
	return f.m.RetireByOwner(ctx, f.retire, recheck)
}
func (f managerFence) Retired() bool { return f.m.Retired() }
func (f managerFence) Adopted() bool { return f.m.Adopted() }

func enrolledGraphAbsent() bool {
	_, err := os.Lstat(enrolledFenceRoot)
	return errors.Is(err, fs.ErrNotExist)
}

func readBootID() string {
	b, err := os.ReadFile(bootIDPath)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}
