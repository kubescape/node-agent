// Copyright 2026 The Kubescape Authors
// SPDX-License-Identifier: Apache-2.0

package httpgateway

import (
	"github.com/containerd/containerd/v2/contrib/seccomp"
	"github.com/opencontainers/runtime-spec/specs-go"
)

// runtimeDefaultProfile is containerd's RuntimeDefault for a container with this bounding set, on this node.
func runtimeDefaultProfile(bounding []string) (*specs.LinuxSeccomp, error) {
	return seccomp.DefaultProfile(&specs.Spec{Process: &specs.Process{Capabilities: &specs.LinuxCapabilities{Bounding: bounding}}}), nil
}
