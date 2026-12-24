// Copyright 2026 The Kubescape Authors
// SPDX-License-Identifier: Apache-2.0

package runtime

import (
	"maps"
	"sync"

	"github.com/cilium/ebpf/btf"
	"github.com/kubescape/node-agent/pkg/ebpf/gadgets/common/enforcement"
)

// The processMemory rules have one program, ig_file_ptrace on
// ptrace_access_check. It is optional: on a kernel whose hook does not match
// Hooks, the gadget starts without attaching it (the other hooks keep
// enforcing) and the owner reports the processMemory rules as not enforced
// (ProcessMemoryUnavailable).
const (
	memoryHook    = "ptrace_access_check"
	memoryProgram = "ig_file_ptrace"
	// disabledProgram is Inspektor Gadget's attach_to value that loads a
	// program and never attaches it (pkg/operators/ebpf, attach.go).
	disabledProgram = "gadget_program_disabled"
)

var (
	memoryOnce   sync.Once
	memoryReason string
	// memoryCheck returns why the memory hook cannot be used, or "";
	// replaced in tests.
	memoryCheck = func() string {
		kernel, err := btf.LoadKernelSpec()
		if err != nil {
			return "kernel BTF: " + err.Error()
		}
		if err := enforcement.LSMHookArgMismatches(kernel, map[string][]int{memoryHook: {Hooks[memoryHook]}})[memoryHook]; err != nil {
			return err.Error()
		}
		return ""
	}
)

// ProcessMemoryUnavailable returns why this kernel cannot judge
// processMemory rules (another process's memory read through the ptrace
// access check), or "" when it can.
func ProcessMemoryUnavailable() string {
	memoryOnce.Do(func() { memoryReason = memoryCheck() })
	return memoryReason
}

// requiredHooks are the hooks whose mismatch refuses the gadget: all but the
// optional memory hook.
func requiredHooks() map[string]int {
	hooks := allHooks()
	delete(hooks, memoryHook)
	return hooks
}

// attachedPrograms are the programs that must have a live link: all but the
// memory program when it is not attached.
func attachedPrograms(memory bool) map[string]string {
	programs := maps.Clone(Programs)
	if !memory {
		delete(programs, memoryProgram)
	}
	return programs
}
