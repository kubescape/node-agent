# Execution-policy backend

The public service uses `NewFull` with the G020 shared node engine (below) and
`NewContainerdFullSource`; there is no other exec engine or exec backend (the
per-binding engine and the path-only `NewNative` / `Compile` backend were
removed), and unsupported full policies are refused, never converted.

`FullBackend` installs immutable generation provenance before native startup or
publication. Kernel commit is irreversible even if reopening/finalization
fails; reconciliation resumes that generation rather than rolling it back.
Unsupported inputs are refused. Exact cgroups stay exclusively reserved until
actual detach and release; failed cleanup remains owned and retryable. The
trusted containerd client closes only after every lease has been consumed.

The combined lease pins the exact proc allocation, cgroup, workload mount
namespace, initial-host PID/mount/user namespaces (the workload must share the
host user namespace), stable root and complete lower image inode index. It authenticates containerd task/image/CRI metadata, never
policy annotations. The protected socket and administrator host mounts are
trusted deployment inputs, not proven authentic merely by their path names.
No inferred helper exemptions exist.

`FullVerdictCatalog` keeps at most 16 generation-specific decoders, including
active and staged provenance. Evicted/unknown generations are dropped rather
than attributed to a newer plan. Full verdicts use the kernel's typed four-word
match bitmap, with explicit incomplete matches for operational failures. UID,
argv, actor and image facts remain absent when the event does not supply them.
Exporter failures do not change kernel decisions.

No image is implicitly downloaded or trusted: the local OCI archive is
privileged administrator-supplied code, and IG skips its signature
verification for explicit local targets.

## Shared node engine (G020)

`sharedengine.go` implements `FullEngine` over one node-wide IG shared
collection, started lazily on the first binding, through the product start
(`sharedengine_start_product.go`):
`NewSharedProductEngine` runs IG's product kernel gate
(`fullruntime.SharedProductKernel`) at agent start, loads the one
compiled-in image's profile and requires the trusted store to resolve the
image to the manifest digest recorded in the agent binary; it runs the gate
and binds the digest again before `StartNode`, and passes the manifest's eBPF
layer digest to IG as the only object it may load
(`SharedNodeConfig.ProductObjectSHA256`). It starts through `fullruntime.WithSharedNodeHost`.
Any refusal, a malformed gate result included, leaves an engine that never
starts and reports the reason (`SharedEngineUnavailable`).
`NewUnavailableSharedEngine` builds such an engine for a refusal made at
engine selection; a reason wrapping
`ErrKernelNotQualified` is reported as `KernelNotQualified`.

Start binds the trusted cgroup/init/CRI container ID; Activate and `UpdatePlan` compile the
binding's single policy through IG (several exec policies are merged into one first,
`mergeFull`), check
that IG's matched-rule mapping equals the backend's provenance, stage the route
generation before `PublishCompiled`, and retry stale compilations a bounded
number of times. The binding's route scope (its registration's scope cookie) is
recorded before anything is staged. A revision IG proves not committed
(`fullruntime.ErrSharedRevisionNotCommitted`: its route read back as the
previous one, or a publish that never ran) is a definite refusal: nothing stays
pending. That includes a revision that the end of its context stopped while it
waited for the slot or stage lock, ran a stage command or waited for a drain,
when IG can read the route back. A stage that fails for another reason, or a
route IG cannot read back, is an error IG does not classify. A drain timeout is
`fullruntime.ErrSharedRevisionDraining`, a definite refusal. A publication whose outcome is unknown
(`fullruntime.ErrSharedPublishUnknown`, or an error IG does not classify)
stays pending with its staging (Resume republishes it, AbortPending discards
it); after a revision's `ErrSharedPublishUnknown` IG makes the session
terminal, so the resume ends the binding (`ErrSharedBindingWithdrawn`) and
IG reports the slot Degraded (`PublishUnconfirmed`) until it is withdrawn or
recycled. The kernel may run that revision until then: its route staging
(`latchedRoute`) and verdict provenance (`FullVerdictCatalog.Retain`, not
Abort) stay with the binding, so its verdicts are still attributed. A refused root-task adoption (`fullruntime.ErrSharedAdoptionRefused`) or
a withdrawn route (`fullruntime.ErrSharedBindingWithdrawn`) is terminal: the
instance discards its pending publication, latches IG's refusal
(`FullTerminalReporter`) and refuses every later publication without calling
IG; `FullBackend.Replace` then keeps the instance until Withdraw and returns a
`sandboxpolicy.ExecBindingTerminalError` on every call. A refusal of IG's
first adoption pass (`fullruntime.AdoptionRefusedIdentity`: tasks besides the
init's, as when the workload forked before the bind) sets its
`ForkedBeforeBind` (`terminalBindingError`): a restart repeats it, and the
policy reports `ExecForkedBeforeBind`. It is Audit only while
the current plan is Audit-only, the first published plan (whose class IG froze
for the route) and the refused plan were Audit-only, and IG's refusal was not
Strict. Otherwise the health check still runs: the binding status faults
that the refusal itself causes (the refused adoption, the unpublished or
withdrawn route and its generation, a status `Fault` wrapping the refusal or
the withdrawal) go inside the terminal error, so the policy can report
`ExecBindingTerminal`; any other cause (the node not Ready, a protocol fault,
unattached receipts, another `Fault`) stays beside it, and the policy reports
`ProtectionUnconfirmed`. An Audit terminal binding skips the health check (nothing
enforces); a protocol fault its record latched still stays beside the
terminal error, unconfirmed. A node that is not Ready is reported for every
policy by `ApplySharedNodeHealth` (`SharedNodeNotReady`). Verdict events are demultiplexed by the bound cgroup (so events
between the kernel commit and its receipt are delivered), must carry the
registered scope, and are translated from route generations to backend
generations; stopped bindings tombstone their (cgroup, scope), so a reused
cgroup ID never receives a retired binding's in-flight events. A first
publication whose outcome is unknown (`fullruntime.ErrSharedPublishUnknown`)
carries the scope IG minted for it; that scope is kept only so Stop tombstones
it too (the latched route's late events are dropped, not reported as unbound),
and never attributes an event. A revision's unknown outcome carries the live
route's own scope, which Stop tombstones anyway. Unbound-cgroup reports are
rate-limited. Shared events must carry a nonzero `load_epoch` (a missing or
zero epoch is refused); consumers key an exec on `Verdict.LoadEpoch`,
`TaskCookie` and `ExecID` together, since task cookies restart on every load.
Only this engine opts its decoders into the D1 Audit fault on shared events
(`deny 1, mode 1, error 1` as a would-deny `operational_error`); a decoder
without that opt-in refuses a shared-event Audit fault. A non-shared Audit
fault (the base event ABI) still decodes as a would-deny
`operational_error`. A
binding's `Check` passes only when the node is Ready and
`SharedBindingStatus.Protected` holds at the route generation the binding
committed (attached, published, not WithdrawPending, no refused adoption, no
fault).
`ApplySharedNodeHealth` maps node Ready, the node's Degraded conditions and the
fail-closed, fact and verdict-loss witnesses into node conditions (Degraded
never makes Ready False, D2); a Ready product node keeps the controller's Ready
condition. The integration status writer applies it to every node status when
the shared engine is selected.

### Live class change

A revision with the switch intent (`Plan.ExecClassChange`) whose exec class
differs from the class the instance froze asks IG for the class change
(`AllowClassChange`) only when the product object supports it and the fence's
class-change guard kept the handover, in both directions. Toward Strict,
`FullBackend.ExecStrictEligibility` reads IG's census of the live Audit route
(`BindingSession.ClassChangeEligibility`) as a `sandboxpolicy.ExecStrictCensus`:
IG's tainted, quarantined and unreadable tasks are summed as live Audit
history, with the untracked tasks, IG's sticky history (root or mount change, mapping-gate would-deny, unevaluated birth), and an
unstamped census; a census that disagrees with IG's own verdict is reported
unstamped (never eligible). A history IG cannot read
(`fullruntime.ErrSharedClassChangeUnstamped`) is an error of that read, and at
the commit of a fresh publication an `ExecModeSwitchTaintedError` with only
`Unstamped` set when IG also proves the revision not committed (on a resume the
earlier publication stays pending, as below). IG's census refusal at the commit
(`fullruntime.ErrSharedClassChangeTainted`) on a fresh publication is a
definite refusal: `sandboxpolicy.ExecModeSwitchTaintedError` with the counts,
nothing pending, the last-good Audit route kept. On a resume of a publication
whose outcome is unknown it keeps that publication pending and is reported as
`sandboxpolicy.ErrPublicationPending`. A kernel refusal (`Kernel` set: the
taint token moved after the census) sets `ExecStrictCensus.KernelMoved`, since
its counts are the census that passed. `FullBackend.AttestCommittedAuditGeneration` attests
the committed Audit route for the fence's rollback of a strengthened child.
