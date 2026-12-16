package igbackend

import (
	"context"

	"github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/fullpolicy"
	"github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/fullruntime"
	execruntime "github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/runtime"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
)

// FullStartConfig supplies trusted runtime evidence, never policy annotations.
// Acquire transfers ownership of its lease (including partial error results) to
// the instance. ImageOrigins must remain pinned by that lease until Stop succeeds.
type FullStartConfig struct {
	Binding      sandboxpolicy.Binding
	Program      *fullpolicy.KernelProgram
	Acquire      func(context.Context) (fullruntime.BindingLease, error)
	ImageOrigins *execruntime.ImageOriginSnapshot
	// Plan is the resolved plan Program was compiled from. Engines that compile
	// in-kernel publications themselves (the shared node engine) need it.
	Plan sandboxpolicy.Plan
}

// FullEngine prepares one binding instance without activating its first policy.
// Install event provenance BEFORE Start and Activate. A non-nil instance returned
// with an error still owns resources: retain it and retry Stop until successful.
// Start may run concurrently for distinct bindings. Instance operations are
// serialized per binding; Close runs only after all Start/instance work joins.
// Event callbacks must not reenter lifecycle methods or block on their locks.
type FullEngine interface {
	Start(context.Context, string, FullStartConfig, func(RawFullVerdict)) (FullInstance, error)
}

// sharedAuditFaultEngine is implemented only by the shared node engine
// (product and qualification starts): its decoders admit the shared Audit
// fault (G020 D1). Other engines (test doubles) decode faults as before.
type sharedAuditFaultEngine interface {
	decodesSharedAuditFaults() bool
}

// FullEngineCloser optionally owns node-wide resources shared by instances.
// The backend calls Close after it tried to stop every instance, also when a
// stop failed or a record's lock was not taken in time: Close must refuse, and
// change nothing, while it owns an instance (a Strict route may still be
// bound), and must not wait for a start past ctx. An error retains ownership
// for retry; success is called only once.
// Close must not release the borrowed runtime or binding source: their caller
// closes those only after backend Close succeeds. Legacy engines need no Close.
type FullEngineCloser interface {
	Close(context.Context) error
}

// FullInstance reloads the same kernel owner; it never replaces the gadget.
// A publication error may have Committed=true. Resume the same pending generation
// rather than creating another owner or rolling back successful role epochs.
type FullInstance interface {
	Activate(context.Context) (fullruntime.PublicationResult, error)
	Update(context.Context, *fullpolicy.KernelProgram) (fullruntime.PublicationResult, error)
	Resume(context.Context) (fullruntime.PublicationResult, error)
	Generation() uint64
	PendingGeneration() uint64
	Epochs() map[string]uint64
	Check(context.Context) error
	// Detached confirms manager teardown, even if releasing pins still fails.
	Detached() bool
	Stop(context.Context) error
}

// FullKernelCounterSource is optional telemetry, independent of readiness.
// Successful Stop must retain a Final snapshot or an explicit unavailable error.
type FullKernelCounterSource interface {
	KernelEventCounters() (fullruntime.KernelEventCounters, error)
}

// KernelEventTotals contains successfully read kernel counter contributions.
// On read failure, the last successful sample is retained as a lower bound.
// These counters exclude early native owner refusals; Lost measures failed ring
// reservations, not userspace queue loss or complete denied-exec event coverage.
type KernelEventTotals struct {
	Submitted, Lost, ObservationErrors uint64
}

// KernelEventStats covers this backend's lifetime (not process restarts).
// Owned includes partial-startup and retiring instances. Retired retains final
// snapshots after instance removal. Unavailable counts MUST be checked before
// interpreting zero loss. Live snapshots are not atomic across CPUs/instances.
type KernelEventStats struct {
	Owned, Retired                       KernelEventTotals
	OwnedInstances, OwnedUnavailable     uint64
	RetiredInstances, RetiredUnavailable uint64
}

// FullPlanUpdater optionally receives the resolved plan with each reload. The
// backend calls UpdatePlan instead of Update when an instance implements it;
// program is the backend's compilation of plan at its pending generation and
// keeps the Update contract (result generation, pending/commit semantics).
type FullPlanUpdater interface {
	UpdatePlan(context.Context, sandboxpolicy.Plan, *fullpolicy.KernelProgram) (fullruntime.PublicationResult, error)
}

// FullPendingAborter optionally discards an uncommitted candidate without
// changing the last committed policy. A committed candidate must not abort.
type FullPendingAborter interface {
	AbortPending(context.Context) error
}

// FullTerminalReporter optionally reports that an instance can never publish
// again: TerminalError reports whether the latched route can only audit and
// IG's refusal (a refused root-task adoption or a withdrawn route; nil:
// none).
// Its pending publication is already discarded; the backend keeps the
// instance until Withdraw, publishes nothing, and returns a
// *sandboxpolicy.ExecBindingTerminalError on every Replace, Audit only while
// the latched route and the current plan are both Audit-only.
type FullTerminalReporter interface {
	TerminalError() (audit bool, cause error)
}
