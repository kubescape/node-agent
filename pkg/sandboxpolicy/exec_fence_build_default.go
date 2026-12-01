//go:build !(fence_designated_agent && fence_retirement_helper && go1.27)

// Copyright 2026 The Kubescape authors
// SPDX-License-Identifier: Apache-2.0

package sandboxpolicy

// ExecFenceDesignatedBuild is false: the default build has no exec restart
// fence (node-agent builds no fence manager, guard or coordinator), and
// StopReporting writes AgentStopping as before the fence.
const ExecFenceDesignatedBuild = false
