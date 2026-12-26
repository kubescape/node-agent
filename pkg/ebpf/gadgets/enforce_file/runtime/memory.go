// Copyright 2026 The Kubescape Authors
// SPDX-License-Identifier: Apache-2.0

package runtime

import (
	"maps"
	"slices"
	"strings"
	"sync"

	"github.com/cilium/ebpf/btf"
	"github.com/kubescape/node-agent/pkg/ebpf/gadgets/common/enforcement"
)

// The processMemory rules have two programs: ig_file_ptrace on
// ptrace_access_check and ig_file_traceme on ptrace_traceme. They are one
// optional unit for the attach: on a kernel where either hook does not match
// Hooks, neither is attached and the owner reports the processMemory rules
// as not enforced (ProcessMemoryUnavailable). Both are still loaded, so the
// other hooks keep enforcing only when the programs load: a hook with more
// arguments. A missing hook, or one with fewer arguments, fails the load and
// the gadget does not start.
var memoryPrograms = map[string]string{
	"ig_file_ptrace":  "ptrace_access_check",
	"ig_file_traceme": "ptrace_traceme",
}

// disabledProgram is Inspektor Gadget's attach_to value that loads a program
// and never attaches it (pkg/operators/ebpf, attach.go).
const disabledProgram = "gadget_program_disabled"

var (
	memoryOnce   sync.Once
	memoryReason string
	// memoryCheck returns why the memory hooks cannot be used, or "";
	// replaced in tests.
	memoryCheck = func() string {
		kernel, err := btf.LoadKernelSpec()
		if err != nil {
			return "kernel BTF: " + err.Error()
		}
		want := map[string][]int{}
		for _, hook := range memoryPrograms {
			want[hook] = []int{Hooks[hook]}
		}
		var reasons []string
		for _, err := range enforcement.LSMHookArgMismatches(kernel, want) {
			reasons = append(reasons, err.Error())
		}
		slices.Sort(reasons)
		return strings.Join(reasons, "; ")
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
// optional memory hooks.
func requiredHooks() map[string]int {
	hooks := allHooks()
	for _, hook := range memoryPrograms {
		delete(hooks, hook)
	}
	return hooks
}

// attachedPrograms are the programs that must have a live link: all but the
// memory programs when they are not attached.
func attachedPrograms(memory bool) map[string]string {
	programs := maps.Clone(Programs)
	if !memory {
		for program := range memoryPrograms {
			delete(programs, program)
		}
	}
	return programs
}
