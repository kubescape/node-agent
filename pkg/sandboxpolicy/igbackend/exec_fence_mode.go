package igbackend

import (
	"fmt"

	"github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/fullpolicy"
	"github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/restartfence"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
)

// ExecFenceMode uses compiler-owned effective modes, including rule overrides.
// No policy means an authoritatively unselected child; callers must establish
// that the plan is complete before invoking this helper.
func ExecFenceMode(b sandboxpolicy.Binding, plan sandboxpolicy.Plan) (restartfence.Mode, error) {
	if len(plan.Policies) == 0 {
		return restartfence.Off, nil
	}
	policies, err := fullPolicies(b, plan)
	if err != nil {
		return 0, err
	}
	mode := restartfence.Audit
	for _, p := range policies {
		object, err := fullpolicy.CompileSharedPolicy(p)
		if err != nil {
			return 0, err
		}
		class, err := object.ExecutionClass()
		if err != nil {
			return 0, err
		}
		classMode, err := fenceModeOfClass(class)
		if err != nil {
			return 0, err
		}
		if classMode == restartfence.Strict {
			mode = restartfence.Strict
		}
	}
	return mode, nil
}

// fenceModeOfClass maps a compiled execution class to its fence child class.
// The fence denies every fault in every mode and Off is an allow, so no
// class, known or not, maps to Off: Off is only for a binding with no exec
// policy (an empty plan, above). The engine's per-task categories (such as
// the untracked ENTRY class) are not execution classes and never reach here.
func fenceModeOfClass(class uint32) (restartfence.Mode, error) {
	switch class {
	case 1:
		return restartfence.Audit, nil
	case 2:
		return restartfence.Strict, nil
	}
	return 0, fmt.Errorf("unknown compiled execution class %d", class)
}
