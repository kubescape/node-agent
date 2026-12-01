//go:build fence_designated_agent && fence_retirement_helper && go1.27

// Copyright 2026 The Kubescape authors
// SPDX-License-Identifier: Apache-2.0

package sandboxpolicy

// ExecFenceDesignatedBuild is true: node-agent attaches the exec restart
// fence, and StopReporting without an armed-fence attestation writes
// AgentStoppingUnconfirmed.
const ExecFenceDesignatedBuild = true
