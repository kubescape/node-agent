# SandboxPolicy execution enforcement (experimental)

The public service runs IG's shared CO-RE exec engine (the G020 shared node
engine) on every kernel IG's probe-based admission accepts, with no path-only
fallback and no other engine. The privilege, network and file sections use the
same admission, without exec's `trace-target` check. Controller/watch/status behavior has client-backed regression
tests. Admission is not a proof of hook ordering or verdict semantics on a
kernel no suite ran on (see
[What is and is not proved](#what-is-and-is-not-proved)). Private OTel export
is out of scope. The IG dependency remains merge-gated until PR #15 is merged.

## Configuration and prerequisites

Disabled by default:

```json
{"sandboxPolicyEnabled": false,
 "sandboxPolicyContainerdSocket": "",
 "sandboxPolicyStartGateEnabled": false}
```

`sandboxPolicyStartGateEnabled` turns on the NRI start gate and needs
`sandboxPolicyEnabled`; see [Enabling the start gate](#enabling-the-start-gate).

The exec engine runs the product image compiled into the agent (in
`tracers.tar`, built from the pinned IG revision); configuration never selects
an image. IG's gate admits any amd64 (x86_64) or arm64
kernel with the bpf LSM active, ftrace on, no livepatch, a readable identity and `proc_ns_file` in its BTF, the same way on
every kernel; for the supported minimum see
[Shared engine: supported kernels](#shared-engine-supported-kernels).
`sandboxPolicyImage`, `sandboxPolicyControlRoot` and `sandboxPolicyMaxOwners`
are legacy keys: they still load (so older configurations keep working) but
default builds ignore them, and a non-empty `sandboxPolicyImage` or
`sandboxPolicyControlRoot`, or a `sandboxPolicyMaxOwners` other than 2, is
reported once at start at Warning level. None is required.
Every image carries the exec restart fence (node-agent built with
`fence_retirement_helper` and Go 1.27, plus IG's node-local fence
provisioner `/usr/bin/fence-provision`; see `build/README.md`). The fence
runs in one of two modes, fixed at start by the container's environment
(only someone who can edit the DaemonSet sets it; no config file or
ConfigMap key does):

- **Active**: `EXEC_RESTART_FENCE=enabled`, or, while that is unset, a
  non-empty `FENCE_RETIREMENT_NAME` (the chart renders it only with
  `fenceRetirement.enabled`). node-agent runs the provisioner (a fixed path,
  not a configuration key) as a child process, then opens, adopts and arms
  the fence (see
  [Node-local fence provisioning](#node-local-fence-provisioning-active-fence)),
  and runs the retirement consumer.
- **Dormant** (otherwise): no provisioner, no open, adoption, arming or
  registration, no retirement consumer; exec is enforced as before the
  fence. At start it only reads (creates nothing) `/sys/fs/bpf/kubescape/`
  on the host and in the container, with the active mode's presence probe,
  except that a view where statfs shows no bpffs mounted proves absence
  (no pin can live there): a `fence-*` entry, or an absence that cannot be
  proven (a stat, statfs or read error), is a graph no agent owns that may deny exec in Strict pods, so exec policies report
  Ready False `ExecFenceOrphaned` (re-enable
  `nodeAgent.sandboxPolicy.fenceRetirement`, or reboot or break-glass the
  node). The one exception is a **retired** graph, the tombstone that the
  documented way off leaves until a reboot (uninstall with the fence active,
  then turn it off). With a `fence-*` entry, the dormant agent asks IG
  (`restartfence.InspectNodeGraph`, read-only: it creates, writes and locks
  nothing) whether the graph is retired. Only when the container's
  `/sys/fs/bpf` is the host bpffs, its `/sys/fs/bpf/kubescape` is the very
  directory the host view shows (same device and inode, so not a directory
  bind-mounted from elsewhere), the only `fence-*` entry is the
  enrolled graph of this image's fence object and this boot, and its state
  is retired, does it report what an active agent reports for that graph:
  `Degraded` `ExecFenceRetired` and `ExecFenceUnavailable`, with `Ready`
  from the engine. Anything else (another entry next to it, another object
  or boot, a private bpffs in the container, an armed graph, or an
  inspection error) stays `ExecFenceOrphaned`, and its message says why the
  graph is not proven retired. With no entry, there is no fence reason at
  all.

Any other `EXEC_RESTART_FENCE` value, or a set gate in a binary built
without `fence_retirement_helper`, is a configuration error: it is logged,
the fence stays dormant, and exec policies report it (`Degraded`
`ExecFenceUnavailable`, or in the `ExecFenceOrphaned` message). An invalid
`EXEC_RESTART_FENCE` beside `FENCE_RETIREMENT_NAME` also leaves no
retirement consumer, so an uninstall's pre-delete hook waits until its
timeout and fails: fail closed, with the gate problem in the status; fix
the env value. No image is implicitly
downloaded, trusted or published by this change. IG treats an explicit local OCI target as pretrusted and skips its signature
verification. The archive must therefore be authenticated by the administrator
as part of the agent-image supply chain; the verification flag alone does not
authenticate it. Policy authors cannot choose the image/archive.

Enabling also requires an explicit administrator-trusted canonical absolute
`sandboxPolicyContainerdSocket` path. The socket and its parent must be
protected from workload substitution. The host root/proc mount must be a trusted
host mount, not a workload-supplied path. Unsupported kernels, runtimes and
images refuse admission rather than falling back to another engine.

The host-root (`/host`) volumeMount must use `mountPropagation: HostToContainer`
(checked on every lease); the chart sets it on `/run` too. Bind-volume provenance opens each bind
source through the host root and requires the same inode as the container
destination. Sources the host mounts after the agent starts, such as the pod
sandbox `/dev/shm` tmpfs and kubelet secret/projected tmpfs volumes (including
the default service-account token), are invisible through a host root with the
default `None` propagation, and every such bind is refused as an inode mismatch.
Each lease therefore requires the host-root mount to carry a `master:` or
`shared:` propagation tag in `/proc/self/mountinfo` and otherwise refuses with
a message naming the setting. Propagation is one-way: workload containers gain
nothing. It also means the agent sees whatever host-root processes mount later,
including a mount stacked over the containerd socket path. The host root is
already trusted (see the socket requirement above), so this adds no new trust.

Requires Kubernetes, BPF LSM with working attachment support, cgroup v2, and
host-visible procfs/cgroup discovery. Runtime container IDs, pod UID, PID, mount
namespace, cgroup path and cgroup inode must agree. Root cgroups and incomplete or
reused identities are refused. BPF verification or a kernel version string alone
does not establish these capabilities.

The host's PID 1 (through the host procfs) must be in the kernel's initial
cgroup namespace; cgroup membership is read there because a pod-confined agent
sees namespace-relative paths. Container root overlays must use the overlay
module defaults below (`/sys/module/overlay/parameters`: `index`,
`xino_auto`, `redirect_dir`, `metacopy` and `nfs_export` N;
`redirect_always_follow` Y or N). `xino_auto` Y (Ubuntu 26.04) is accepted
only when the upper dir and every lower dir have one `st_dev`: with all layers
on one filesystem the kernel never enables xino (`ovl_get_layers`), so overlay
inode numbers are the real ones. These are checked before and after every root
observation, because mountinfo omits options equal to the current defaults.
Accepted overlay options are `lowerdir`, `upperdir`, `workdir`, `rw`,
`relatime`, `nosuid`, `nodev`, `noexec`, `seclabel`, `nouserxattr` (the
default, printed by Linux 7.0), `uuid=on`, `index=off`,
`xino=off`, `metacopy=off` and `redirect_dir=off|nofollow`; anything else,
including `metacopy=on`, is refused.

Enforcement is independent of runtime-detection/application-profile switches.
There are **no inferred helper, host-mount-namespace or agent exemptions**. Strict
cgroup scope can block container-runtime helpers (`kubectl exec`, probes and
lifecycle helpers), including a helper that shares the target cgroup. An entrant
without accepted birth lineage can quarantine the owner: subsequent revisions
remain NotReady/protection-unconfirmed, rather than silently adopting that helper
or resetting roles. Explicit withdrawal can still drain and detach safely; a new
policy revision alone does not redeem structural lineage faults. Roll out
only in an explicitly selected test workload before production use.

Install the four CRDs from storage's SandboxPolicy API first. The agent needs:

- `kubescape.io`: get/list/watch SandboxPolicy, ClusterSandboxPolicy and
  SandboxPolicyClasses; get/create/list/delete SandboxPolicyNodeStatus and
  update its `status` subresource. List and delete are for the cleanup of
  removed nodes (below).
- `coordination.k8s.io`: create, and get/update the
  `kubescape-sandbox-nodestatus-gc` Lease in the agent namespace.
- Core API: get the node UID; list Nodes for the cleanup of removed nodes; list pods on the node and namespaces for selectors.
- Storage API: get referenced ContainerProfiles read-only.
- Restart survival: get its own pod, and get/list/watch DaemonSets (`apps`) in
  the agent namespace, to tell an uninstall from a restart at shutdown.
  Without them the pinned sets stay after an uninstall until the node reboots
  (fail closed).

This change does not grant chart RBAC, change a chart version or store policy in
SQLite/files. Kubernetes owns the CRD objects. Per-policy/node status resources
are output; the agent does not write parent aggregate status.

### Reports of removed nodes

Each report is named from the policy UID and the node UID. Its only
ownerReference is the policy, so Kubernetes deletes the report when the policy
goes. Kubernetes keeps an object while any of its owners exists. Thus a Node
ownerReference next to the policy one cannot remove the report of a removed
node. Without a cleanup, every removed node (for example, a node that an
autoscaler removed) leaves one report per policy.

One agent removes these reports. The agents elect it with the
`kubescape-sandbox-nodestatus-gc` Lease in the agent namespace. Every 10 minutes
the elected agent:

1. Lists the Nodes. It stops when the list is empty.
2. Lists the reports in pages of 500.
3. Keeps a report whose `spec.nodeRef.uid` is a listed Node, or that has no node
   reference. It skips a report that is already being deleted (it has a
   `deletionTimestamp`); such a report does not count as progress.
4. Gets the Node by `spec.nodeRef.name`, once for each node UID. It keeps the
   report when that Node exists with the same UID, or when the lookup fails.
5. Deletes the report with UID and resourceVersion preconditions.

The cleanup uses its own API client (5 QPS, burst 10), so a large first pass
does not slow the agent's other requests. A first pass over 20,000 reports of
removed nodes takes more than an hour. When the list continue token expires
during a pass, the pass lists again from the start, but only after it deleted a
report since the last start. Otherwise the pass stops with the error and the
next pass runs at its scheduled time. Two agents can both lead for
a moment; the deletes are idempotent. When any Lease get, create or
update is forbidden (an older chart, or partial RBAC), the agent logs one
warning and stops the cleanup until it restarts.

To remove the reports of removed nodes before an agent with this cleanup runs,
use the commands below. Do not run them when the Node list is empty. A report of
a node that joins while they run can be deleted; its agent writes it again
within the 5-minute heartbeat.

```sh
kubectl get nodes -o jsonpath='{range .items[*]}{.metadata.uid}{"\n"}{end}' > /tmp/live-node-uids
test -s /tmp/live-node-uids && kubectl get sandboxpolicynodestatuses -A -o json \
  | jq -r --rawfile live /tmp/live-node-uids '($live | split("\n") | map(select(. != ""))) as $u
      | .items[] | (.spec.nodeRef.uid // "") as $n
      | select($n != "" and ($n | IN($u[]) | not))
      | "\(.metadata.namespace) \(.metadata.name)"' \
  | xargs -r -n 2 -P 8 sh -c 'kubectl -n "$0" delete sandboxpolicynodestatus "$1" --wait=false'
```

Each report carries `appliedGeneration`, the oldest policy generation still
installed on the node, counting container bindings and privilege pod cgroup
bindings. It stays on the last-good generation while a newer revision is
rejected, and is absent when no binding enforces the policy. `stale` is set only
when an installed binding lags the desired generation or its protection cannot be
confirmed: a failure that leaves the current generation enforced is `Ready=False`
with `stale: false`, and its message says "applied on N binding(s), failed on M":
N bindings enforce the desired generation and M bindings that select the policy
failed to apply it in the last reconcile. When no binding failed to apply it (a
withdrawal or the snapshot failed), the message says "applied on N binding(s);
another step failed". At
startup the agent reads the host's active LSM list once. Every section enforces
through BPF LSM, so when `bpf` is missing every report says `tier: none`, and
every enabled policy reports `Ready=False` with reason `BPFLSMInactive`.

A privilege pod cgroup binding counts only where the witness counters confirm
it: the pod was bound before any of its containers existed, in the instance
that enforces now, and its slot has no tracking fault. "Its containers exist"
comes from the pod's API status and from the container collection (by pod UID
and by cgroup path); a container created after that snapshot is seen at the
next call. A pod whose containers already exist gets no pod binding; its
containers rely on their own bindings. A bound pod whose plan changes later
moves to its new slot, unconfirmed; it keeps its last-good binding until that
slot is ready, and a pod whose cgroup changes keeps its old binding until the
new cgroup's slot is ready. A pod plan keeps last-good per policy, as a container
binding does: a policy that is invalid, has a class error or does not compile
keeps its version from the pod's last plan (or is left out), and the other
policies still apply. Too many policies keep the pod binding as it is. While
the instance is not ready, every pod binding is unconfirmed.
A pod binding whose slot has a fault makes the policy report
`ProtectionUnconfirmed`. For a Strict slot a node tracking fault (a lost child
mark of a `CLONE_INTO_CGROUP` fork anywhere on the node) is a fault too. A heal
arms the bound tasks again in the running instance (no reload) and restarts the
count; node faults alone heal at most every 10 minutes, because their cause may
persist. A heal cannot confirm a slot that a pod binding covers (a pod binding
never arms), so such a fault stays reported. When a fault counter or the node
witness cannot be read, and nothing else is wrong, the policy reports
`Ready=Unknown` with reason `WitnessUnknown`: the protection is unknown, not
lost. A real fault next to it keeps `ProtectionUnconfirmed`. A pod binding
reports only that it is faulted, so a policy with a faulted pod binding
reports `ProtectionUnconfirmed`, also when the cause is an unreadable counter.
The privilege instance is not ready while its credential record (the
overridden credentials it judges, see the gadget README) is at least 90%
full: a Strict binding would soon be refused new credentials.
A Strict binding refuses an operation it cannot track (a fork whose child
mark fails, an exec whose mark cannot be prepared, or credentials the record
cannot hold) with `EPERM`, as every Strict deny; an Audit binding allows it
and counts it. A refused credential preparation is the one exception user
space sees: the kernel's `prepare_creds()` and `cred_alloc_blank()` turn the
hook's refusal into a NULL credential, so the syscall (including a fork)
fails with `ENOMEM`; an io_uring request under a personality still fails with
`EPERM`. The file section keeps the same credential record
(`enforce_file` `ig_file_cred_prepare` and `ig_file_cred_alloc_blank`, through
`common/creds.h`), so a Strict file binding that cannot record new
credentials refuses them the same way, and user space sees `ENOMEM` there too.
A new Strict binding (privilege or file section) whose container holds io_uring
rings opened before it is refused: the policy reports `NotReady` with reason
`IoUringHeld`, and the refresh binds it once the rings are closed (an io_uring
worker thread that stays after that does not count). A workload that opens its
rings at start opens them again after a restart, so it stays refused until it
closes them. Upgrade note: Strict bindings written by an agent from before the
io_uring check flag (`BINDING_RING_CHECKED`) carry no flag, so the first agent
that takes them over checks them again: a container that opened its rings after
its bind is then refused (`IoUringHeld`) and its old binding stays enforced but
`ProtectionUnconfirmed`, until it closes those rings (for a workload that keeps
its rings open, until it restarts without them). An Audit binding with rings binds; the policy reports
`Degraded=True` with reason `IoUringHeld`, and the agent logs a warning.

The shared exec engine loads `sandboxPolicyExecBindingSlots` binding slots per
node (1 to 32, default 32; see [CONFIGURATION.md](../CONFIGURATION.md#sandbox-policy-exec-binding-slots)).
At most that many containers per node are exec-enforced. The product object
(`g19pkg512`) is the same for every count: IG sizes its maps for the count at
load (`ProfileWithBindings`), so they lock about 2 MiB plus 2.4 MiB per slot of
kernel memory, about 78 MiB at 32. That memory is locked whatever the number of
bound containers. Each binding has a TASK share of 512 (it was 128 before
`g19pkg512`): at most 512 processes and threads of one container are tracked at
once, and the own-limit text reads "N of 512". The count is read at engine
start, so a change needs an agent restart, and an invalid count fails the
start. The exec binding after the last slot is refused (IG
`ErrSharedBindingCapacity`): the container runs without exec enforcement,
and each refresh retries the binding. A policy with only exec rules reports
`Ready=False` with reason `ExecBindingCapacityExhausted`. A policy that also has
other sections binds those, and reports `ProtectionUnconfirmed`, with a
condition `ExecBindingCapacity` (reason `ExecBindingCapacityExhausted`) that
carries the refusal message. The message names who holds the node's slots at
the refusal, counts first:

```
exec slots at the refusal: 2 bound in this namespace, 14 bound in other namespaces,
1 removed with cleanup pending, 1 being bound (may hold a slot), 1 refused adoption(s)
with no live binding, at least 13 of 32 held by IG with no live node-agent binding
(removed route retained or recycling); held in this namespace: web-0/app, web-1/app; ...
```

Only bindings in the refused container's namespace are named (pod/container,
at most 8, then `+N more`), because the status is stored in the policy's
namespace. Bindings in other namespaces are only counted. The last count is
the slot count the node loaded (`NodeEnforcer.BindingSlots`, "of N") minus every slot node-agent can attribute: its own
sessions whose route slot IG reports reserved (bound, or removed with cleanup
pending), and the refused adoptions that
IG reports with no live binding (`AdoptionReport`), one per slot. A
`MigratedAfterRelease` report is not counted: IG keeps it until node teardown,
but its slot is already recycled. A report on a slot that a live binding holds
now is not counted either. A session whose refused adoption IG already
released holds no route slot: it is not counted or named, only logged
(`released, holds no route slot`). While the node is not live, IG reports no
slot for any session, so each one counts as "bound with slot unknown (may hold a
slot)". The refusal waits at most 200 ms (less near the caller's deadline) for
these reads, because a session's read waits while another caller publishes on
it. A session not read in time also counts as "slot unknown", and so does the
adoption report ("refused adoptions unknown"). With any unknown slot the last
count reads `at least`. At most one collection of these reads runs per node. A
refusal made while one is still blocked reads nothing and reports every
session as "slot unknown". IG does not list the other
slots it holds, so these slots are counted but never named or guessed. A
binding still being bound may not hold a slot yet. Each one is subtracted, and
then the count reads `at least`. It is exact when no binding is being bound.
When the adoption report cannot be read, the message says `refused adoptions
unknown`, never 0, and those slots are part of the last count. The counts are a
snapshot taken just after IG refused, so a slot freed and taken again in
between can move from one count to another. The counts fit the condition
bound (512 characters). The names can be cut there (`truncated` is set).
`status.error` (up to 2048 characters) carries them too. The agent logs every holder (namespace, pod,
container, state), across all namespaces, at most once a minute. A slot frees
when a binding is removed and its route is recycled. A refused adoption (for
example an early fork, or IG's root contract refusal of an init that chrooted
or left the host user namespace after node-agent's last lease Check) frees its
slot once IG's poller releases its route (kubescape/inspektor-gadget#49, #52):
under Strict the route stays latched fail-closed until the refused
container's cgroup is empty; under Audit it is withdrawn at once, but the slot
is recycled only after the container's adopted tasks are gone. In practice a
refused container keeps its slot until it is removed, in either mode: it costs
the one slot a normal binding of it would, never more (measured on Debian 13
and Ubuntu 26.04 with the earlier 2-slot product objects: of two fresh pods
only one bound while the refused container ran, the other was refused for
capacity, and both bound once it was removed). A refusal
node-agent makes itself, before IG binds (at Prepare or a lease Check), takes
no slot.

The slot sections (privilege, network, file) load with no kernel list, like
the shared exec engine; the file section also refuses a kernel older than
6.12. The root
barrier loads with the file section, so the file section's check gates it
too. At start each section runs IG's kernel admission
(`fullruntime.AdmitKernel`, the shared exec engine's gate without its
`trace-target` check; see [Shared engine: supported kernels](#shared-engine-supported-kernels)):
amd64 or arm64 (the agent's own architecture; on arm64 a release of 6.0 or
newer), `bpf` in the active LSM list, `ftrace_enabled=1`, no livepatch and a readable identity (BTF sha256,
release, GNU build-id). The section's own load
then checks its types and attach targets (CO-RE and the verifier).
Configuration never changes the check. When it fails, the section's gadget is not loaded, nothing
falls back, and every policy with that section reports `tier: none` and
`Ready=False` with a reason from the failed check: `<Section>KernelUnqualified`
(another architecture, or an unreadable identity; for example
`NetworkKernelUnqualified`), `BPFLSMInactive`, `FtraceDisabled` or
`KernelLivepatched`. On a kernel the suites did not run on, hook ordering and
verdict semantics are not proved by a suite (see
[What is and is not proved](#what-is-and-is-not-proved)). The check runs once
at start: a section refused at start stays unloaded until node-agent
restarts, even after the node is fixed.

Ftrace and livepatch are re-read at every status write. Ftrace is detected,
not guarded: with `ftrace_enabled=0` the BPF LSM trampolines do not run, so a
deny becomes an allow. While the check fails, every policy with a loaded slot
section reports `tier: none`, `Ready=False` (`FtraceDisabled` or
`KernelLivepatched`), `stale: true` and no applied generation: its bindings are
unprotected until the check passes again. The root barrier's attestation also
reads `/proc/sys/kernel/ftrace_enabled` (from procfs only) at each check and
fails unless it is 1, so a Strict file slot is refused while ftrace is off. A
kernel without `CONFIG_FUNCTION_TRACER` has no such file, so the attestation
fails there (closed).

Hook canary. An attached link is not a hook that runs (bpf missing from the
boot `lsm=` list, ftrace off, a hook call the kernel never switches on). Right
after each start of a privilege, network or file instance (in the background:
the start does not wait), and then every 5 minutes while it runs, node-agent
proves that the section's BPF LSM programs run: it uses the exec engine's
attach canary (IG `fullruntime.RunAttachCanary`), which turns on BPF run
statistics, runs a child, and requires the run count of each program to rise.
The child is node-agent itself
(`/proc/self/exe __sandbox-section-canary <hooks> <dir>`), which exits in
`init` after one harmless call per hook (`igbackend/canary_child_linux.go`):
AF_UNIX `connect`, `sendmsg`, and `bind`, `listen` and a non-blocking `accept` on an abstract socket; file calls in a temporary directory that
node-agent makes and removes; the root barrier's no-op mount probes; its own
keyring, IDs and capabilities; an exec of a missing path. Only the run counts
decide. One exception: a hook that did not run, and whose every call was
refused with EPERM, EACCES or ENOSYS, or whose call could not get the file or
io_uring ring it needs, may have been stopped before the hook by another layer
in node-agent's container (seccomp, a missing capability, another LSM). It is
reported as not proven, not as silent. ENOSPC counts only for `userns_create`
(the user namespace quota comes first), and a fork's EAGAIN only for
`task_alloc` and `ptrace_traceme`. `cred_alloc_blank`'s call gets EPERM after the
hook on a working node, and seccomp or an LSM at the keyring lookup can return
it before: its EPERM counts too, and a rising run count still proves it. For
`uring_override_creds` the call's result is the no-op request's completion.

Hooks not proven to run are in the status of the section's policies; Ready
stays True, because the section enforces. Three privilege hooks have no
harmless trigger on any node (`kernel_read_file`, `kernel_load_data`,
`kernel_module_request`): the Ready message names them. A hook not proven on
this node (a refused call, or `uring_override_creds` and `userns_create` on a
node where io_uring or user namespaces are off) makes the policy `Degraded`,
reason `<Section>HooksUnproven` (for example `PrivilegeHooksUnproven`), with
each hook and why. node-agent logs them at every canary run. From the start of a
section instance until its first canary result, its policies are not Ready
(`<Section>CanaryUnavailable`, "has not run yet"). The result is read at every
status write, after the ftrace and livepatch check:

- a hook that did not run: `<Section>HooksSilent` (for example
  `PrivilegeHooksSilent`), latched until node-agent restarts;
- a canary that could not run (run statistics, the child, its temporary
  directory, a missing link): `<Section>CanaryUnavailable`, retried after 30
  seconds, then 60, and latched after 3 failures in a row.

Both report like `FtraceDisabled`: `tier: none`, `Ready=False`, `stale: true`
and no applied generation. Like ftrace, it is detected, not guarded: the
instance stays loaded. Cost: one child process per section every 5 minutes;
while the canary runs (under a second), every BPF program on the node also
counts its run time. Each instance start waits for its first canary: under a
second on the AL2023 kernels, at most 5 seconds (the budget) when a hook is
silent or its call is refused.

Runtime reporting rule. The slot sections count, per slot, the judged checks
and forks (attempts), the fail-closed refusals and faults of Strict bindings,
and the judgements Audit bindings lost; arming sections add node faults (a
lost child mark of a `CLONE_INTO_CGROUP` fork, whose target cgroup is not
known) and, with the operator's consent, exempted execs. A node fault counts
as a failure of every Strict slot and as a notice of every Audit slot: it makes
an Audit policy `Degraded` for 60 s, never `NotReady`. The counters are pinned, and the
owner samples them at every service refresh (about every 5 s) into a window
that survives heals, reloads and new instances. A policy that is otherwise
Ready reports `Ready=False` with reason `FailClosedRate` when more than 0.1 % of
the attempts failed over 5 minutes, `Ready=Unknown` with reason
`WitnessUnknown` when a counter cannot be read or moved backwards (never a zero
rate). Its own `Degraded` condition is `True` (`FailClosedRecent`) after any
failure in the last 60 s, `Unknown` (`WitnessUnknown`) when a counter cannot be
read, else `False`. It is also `True` (`VerdictsSuppressed`) when a section of
the policy counted denies with no verdict event in the last 60 s (the kernel's
per-CPU report limit, 100 reports per CPU per second, or a full ring buffer). That loses
evidence for every consumer (log and export), not enforcement: `Ready` keeps its
state. The count is per section for the whole node, so every policy of that
section on the node shows it. With a stronger reason the note is added to its
message. When a verdict counter cannot be read (or the counters were created
again), the loss cannot be counted: `Degraded` is `Unknown`
(`VerdictLossUnknown`) until a full 60 s of readable samples follows, never a
zero loss. On a node with the shared exec engine, its status writer keeps an
`Unknown` `Degraded` condition of the sections; a degraded shared node makes it
`True` and the `Unknown` reason moves to the message. The `node_agent.sandbox_policy.section_kernel.events.total` metric (`rate_limited`,
`dropped`) has the same counts. See the [verdict ring measurements and
per-node budget](../../pkg/ebpf/gadgets/common/README.md#verdict-ring-buffers).
A Strict slot fault also keeps the binding
`ProtectionUnconfirmed` until a heal arms its tasks again; a reload alone does
not clear it. A policy edit (a new policy combination) starts a new window, so
the policy reads `Ready=Unknown` (`WitnessUnknown`, "less than 1m0s of counter
samples") for about 60 s after each edit, until the window holds a full minute
of samples.

Lost verdicts leave summary records. Each section gadget counts a rule decision
it could not report (rate limited, or a full ring buffer) in a hash map
(`verdict_summaries`, 4096 keys) under its generation, slot, rule, hook, detail
(the privilege capability and syscall, the file access kind), mode and cgroup,
with the count, the first and last time, and the first and last task (pid and
name). Nothing is evicted: once a hidden attempt has its key, a flood cannot
remove it. When the map is full, a new key is not added; that deny is counted in
the `summary_overflow` result of the section kernel metric (an insert that
fails for lack of memory counts there too), and the `VerdictsSuppressed`
message says how many lost denies have no summary record.
The task name is in the value, not the key, so renaming tasks makes no keys. A
hidden attempt that shares the flood's key (same rule, hook and detail; under a
default deny, the default rule) is counted in the flood's summary. The service
drains the map at each refresh (about every 5 s), and drains an instance before
and after it stops it. It logs one `sandbox <section> verdict summary` line per
key (rule, mode, hook, detail, tasks, cgroup, container, count, reason, first,
last), and gives the record to the section receivers that implement
`sandboxpolicy.VerdictSummaryReceiver` (none yet: the export schema for
summaries is a follow-up). A summary has no path or destination. Counts are
approximate: an element the drain deletes can be reused at once, so a deny
counted just then can land on the next key that uses it (rarely another
cgroup's); the `rate_limited` and `dropped` counters stay exact. Root barrier denials and operational faults that
hit the limit are not summarized (only the counters). After a restart, a
previous run's kept links count their lost denies in their own summary map,
which no process drains: those have the counters only.

The `ActiveRevision` condition lists each installed generation with its
binding scope: `scope=exact` for a container cgroup binding, `scope=subtree`
for a pod cgroup binding (it covers the cgroups of that pod's containers, and
nothing outside the pod).

Pod cgroup bindings do not exempt OCI runtime helpers by default: a
createContainer or startContainer hook that runs inside the pod cgroup is
judged like the workload, so a Strict policy that denies what the hook does
fails the container start. The host operator can consent to the exemption with
`sandboxPolicyRuntimeHelperExemption: true`. Pod bindings then carry the
`RuntimeHelpers` flag, and each policy with such bindings reports the
`RuntimeHelperExemption` condition with the number of flagged pod bindings and
the execs the exemption left unjudged on the node (`ExemptExecs`; `Unknown`
when the counter cannot be read).

Each section (privilege, network) runs one long-lived node-wide gadget instance.
A new or changed policy combination is compiled alone and published into a
free slot of that instance: the policy is written into the slot's inactive
buffer, then one map write flips the slot (no BPF reload, no second instance).
A failed publish keeps the last-good policy. A slot no binding uses is freed
and reused only after a quarantine (2 s). Prepare keeps 4 slots free for the
combinations of starting containers; a container that finds no free slot drops
the slots only Prepare wanted, and binds at the next try. The instance is
replaced only when it is not ready.

A privilege change commits in two phases: the privilege slot is prepared first
(a publication into the running instance; it binds nothing), then exec
commits, then the privilege bind is a live map write. A failed prepare leaves both sections on
their last-good plan. Removing the privilege section withdraws it first: a
withdraw on an instance that is not ready stays pending and is retried, and exec
does not change meanwhile.

## Shared engine: supported kernels

**Minimum for sandbox policies, all sections, with `bpf` in the active LSM
list: amd64 Linux 6.12, arm64 Linux 6.18.** Older kernels are not supported.

These are the kernels IG's CI loads the exec object on (job
`test-enforce-exec-product-load`): amd64 6.12 and 6.18, and arm64 6.18 only,
the tested arm64 baseline. IG's gate has no release list for exec. It
requires every kfunc the exec object calls in the kernel BTF (check
`trace-target`), on both architectures. On mainline the last of these
kfuncs are in 6.12, so the gate refuses an older kernel. CI checks the
refusal on amd64 6.1 and 6.11. An arm64 kernel without these kfuncs is
refused the same way, and the gate also refuses arm64 kernels before 6.0.
The file section checks the release itself: `checkRelease` in
`pkg/ebpf/gadgets/enforce_file/runtime/runtime.go` refuses a kernel older
than 6.12, on either architecture. Another section, for example in a
privilege-only policy, may still load on an older kernel; that is not
supported. The kernel versions given elsewhere for a hook, a helper or a
kernel change are technical facts, not supported versions.

The G020 shared node engine runs one node-wide IG collection for every
binding; it is the only exec engine. The agent selects the engine itself, at
start, from the running kernel; configuration never selects it. The IG
contract is in the IG `gadgets/enforce_exec/fullruntime/README.md`, section
"Shared engine: supported kernels", which this section follows.

### Engine selection

Every kernel is admitted the same way, by IG's probes; there is no kernel
list. At start the agent
(`pkg/sandboxpolicy/integration/engine_kernels.go`, `selectKernelEngine`)
runs IG's product kernel gate (`fullruntime.SharedProductKernel`): amd64 or arm64, a readable vmlinux BTF sha256,
release and GNU build-id, `bpf` in the active LSM list, `ftrace_enabled=1`,
no livepatch, and, in the kernel BTF, `bool proc_ns_file(const struct file *)`
(the exec object attaches a fexit to it) and every kfunc the exec object
calls (both check `trace-target`; the refusal names each missing kfunc). It logs the admitted kernel's release at start. The
admitted architecture must be the agent's own (`GOARCH`); IG picks the
product object of that architecture.

| Running kernel | Engine | Policy node status |
|---|---|---|
| Any kernel IG's gate admits | shared engine on the compiled-in image | as below (`SharedNodeNotReady`, ...) |
| A kernel failing bpf LSM, ftrace or livepatch | none | Ready False, `SharedEngineUnavailable` (the check) |
| A kernel of another architecture, an arm64 kernel older than 6.0 (`min-release`), one with an unreadable BTF digest, release or build-id, or one whose BTF has no `proc_ns_file` with that prototype or lacks a kfunc of the exec object (`trace-target`) | none | Ready False, `KernelNotQualified` (the failed check); never started, never retried |

The arm64 6.0 check is only IG's first cut (arm64 BPF trampolines, which
BPF LSM needs, start at 6.0). The kfunc part of `trace-target` refuses a
kernel without `bpf_path_d_path`, `bpf_get_task_exe_file` or `bpf_put_file`
(6.12 on mainline), on either architecture, so such a kernel no longer
passes the gate and then fails at load. A kernel that has these kfuncs but
lacks another verifier feature the exec object needs (a backport, for
example) still passes the gate; its node start fails
(`SharedNodeStartFailed`).

An engine refused at agent start (`KernelNotQualified` or
`SharedEngineUnavailable`) never starts: every start returns the refusal at
once (`SharedEngine.ensureNode`), with no backoff and no retry.

The `trace-target` check is for exec only. A node that fails it enforces no
exec policy (the exec object cannot load there); the privilege, network and
file sections do not use that check and run as before (the file section
still applies its own 6.12 release check). An agent built
before IG `85aeacac` did not need it. AL2023 6.12 and 6.18 have it, on
x86_64 and aarch64.

Nothing falls back to another engine or image. The shared engine runs IG's
gate again when it is built (at agent start) and right before the node
starts, and IG runs it a third time in `StartNode`. A failed or malformed gate
result never starts the node.

The product object also carries IG's root barrier: seven `rb_*` LSM programs
(`path_chroot`, `sb_pivotroot`, `userns_create`, `capable`, `sb_mount`,
`move_mount` and `sb_umount`). At start, after the attach checks and before the
canary, IG attests the barrier's links and runs its self-test
(`rootbarrier.Verify`). A failure leaves the node NotReady
(`SharedNodeNotReady`). The barrier has four preconditions that the gate
above does not probe, so a kernel can pass the gate and still fail here:

- the `userns_create` LSM hook (added in Linux 6.1). Without it `rb_userns` cannot
  attach, and the start fails with a start error, not `SharedEngineUnavailable`;
- a `setns` that really calls `proc_ns_file`: a kernel built with LTO can
  inline it although its BTF lists it. IG makes one setns at start and
  refuses to start if the fexit did not see it;
- user namespaces enabled (`user.max_user_namespaces` > 0), or the self-test fails;
- the agent's `CAP_SYS_ADMIN` and `CAP_SYS_CHROOT`, and no AppArmor profile
  that denies `mount` (the chart runs the agent AppArmor unconfined). The
  container runtime's default set gives `CAP_SYS_CHROOT` on containerd, not
  on CRI-O, so on CRI-O the agent needs it added explicitly.

The barrier's faults are a fail-closed class of their own in IG's health; they
reach the policy status through the shared node's Degraded and NotReady states.

The barrier is what keeps a Strict binding's root fixed after adoption, so
workloads need no particular seccomp profile (RuntimeDefault, Localhost and
Unconfined are accepted) and may hold `CAP_SYS_CHROOT` (containerd's default
capabilities). Before adoption, node-agent's lease and IG's adoption
root check hold it. See [Workload root contract](#workload-root-contract) for
what is refused (`CAP_SYS_ADMIN`, `CAP_CHECKPOINT_RESTORE`, a user namespace
other than the host's, a moved root) and for the Audit limits.

### What is and is not proved

On every admitted kernel, at start and while it runs:

- the product object's own load checks every type, field, kfunc and attach
  target it uses (CO-RE relocation and the verifier);
- IG probes `FMODE_BACKING` and the overlay `private_data` layout live. A
  failed `FMODE_BACKING` probe does not refuse the engine: image-origin facts
  are then unavailable, the node reports them Degraded and `fromImage`
  policies are refused, while path rules keep enforcing. A failure is never
  cached, and no kernel has a pinned fallback;
- the exec engine's startup canary proves every attached program of the
  product object runs (the privilege, network and file sections have their own
  canary, with the hooks it does not prove: see "Hook canary");
- the live witness latches NotReady when an exec or fork reaches its
  tracepoint without its LSM hook's mark, or when ftrace goes off.

Not proved on a kernel the kernel suites did not run on: hook ordering and
verdict semantics across the exec paths. CO-RE relocates field offsets but
cannot prove those, nor exec-path behaviour changed by vendor backports under
the same version string. There is no startup deny self-test: a test binding
would hold one of the shared engine's route slots until the node stops.

The node's identity (BTF sha256, GNU build-id from `/sys/kernel/notes`,
release from `uname -r`) must be readable, and is reported, not matched
against a list. Ftrace and livepatch are re-read at every node Ready. Ftrace
is detected, not guarded: root can set `kernel.ftrace_enabled=0` on a running
node (the kernel accepts it), the BPF LSM programs then stop running (a
denied exec is allowed), and the shared node's Ready reports NotReady.
Treat a node whose shared Ready fails as unprotected; this is an accepted,
detected limitation. IG also checks the loaded eBPF object: its sha256 must
be one of IG's product objects, on every kernel alike.

### Compiled-in enforcement images

The agent runs one exec product image, `enforce-exec-shared:g19pkg512`
(profile `g19pkg512`), and ships it inside the agent image's `tracers.tar`.
A product image is kernel-neutral (one CO-RE object per profile and
architecture), so the same image runs on every admitted kernel. Its index has
one manifest per architecture. No digest of it is kept in this repository or
in IG: the agent image build records the manifests of the archive it ships
in the agent binary.

- The name and the profile (`SharedProfile`) are IG's
  `fullruntime.SharedProductImages()` entry for `g19pkg512`.
- The image is never pulled from a registry. `make gadgets` (target
  `product-images`) checks out the IG commit that `go.mod` pins, runs its
  `make enforce-exec-product-images` there (the pinned clang container, then
  `cmd/productimages`, which builds the image twice and fails unless both
  builds are identical; it runs in the IG checkout because the digests
  depend on IG's own module versions), imports the layout into ig's local
  store and exports `enforce-exec-shared:g19pkg512` into `tracers.tar` next
  to the other gadgets. It needs git, docker, go and `sudo ig`.
- `make check-product-images` first fails unless the exec product image in
  `tracers.tar` has the manifests of the archive built for the pinned IG
  commit (`-same-product`, also when that archive is missing), then opens
  the built `tracers.tar`, checks the
  privilege, network and file images against their pinned manifests, and
  reads the exec product image's manifest for amd64 and for arm64 (one
  `tracers.tar` serves both agent images): exactly one manifest per
  architecture, with exactly one eBPF object layer and a config whose
  class-change annotation the start check accepts, its digest and every blob
  it references verified (`igbackend.SharedImageManifest`). It prints the
  linker flags that set `productManifestAmd64` and `productManifestArm64`
  (`integration.ProductManifestFlags`).
- `make docker-build` and the release workflow pass those flags to
  `build/Dockerfile` (`PRODUCT_LDFLAGS`). The builder stage links node-agent
  with them, then runs `check-product-images` linked with the same flags on
  the `tracers.tar` the image ships (the agent's start check, both
  architectures), so the agent binary and the archive in one image agree.
- A binary built without the flags (`go build`, tests, an image built with
  `PRODUCT_IMAGES=none`) records no manifest: its exec engine refuses at
  start ("no recorded manifest").
- At start, and again before the node starts, the agent resolves the image
  in `tracers.tar` the way IG does and refuses an image whose manifest for
  its own architecture differs from the recorded one, or an index with more
  than one manifest of that architecture or a manifest without a platform.
  The manifest content-addresses the config and the eBPF layer. The agent
  passes the eBPF layer's digest to IG as the expected object
  (`SharedNodeConfig.ProductObjectSHA256`), and IG refuses to load any other
  object.
- `sandboxPolicySharedImageProcRoot` and `sandboxPolicySharedImageHostRoot`
  (default `/host/proc` and `/host`) locate the host procfs and root; the
  chart takes them as `sandboxPolicy.imageProcRoot` and `imageHostRoot`.
- `sandboxPolicyImage` is a legacy key: not required and ignored; a
  non-empty value is reported once at start.

The privilege, network and file engines accept a configured image reference
when its manifest for the agent's architecture matches that section's
compiled-in digest for that architecture (`sectionManifests`, amd64 and
arm64; `ig image build` always builds both). A missing
or unpinned image leaves that section unavailable. Policies using it report
`Ready=False` with reason `SectionImageNotAdmitted`.

To rotate a section pin, build its gadget from the reviewed source with the
release's IG version and the section Makefile. The Makefile fixes
`SOURCE_DATE_EPOCH` because the build timestamp is part of the manifest.
Update both architectures' manifest digests in
`pkg/sandboxpolicy/igbackend/section_images.go`, then run
`make check-product-images` on the rebuilt archive.

**Release note.** Upgrading to this version turns enforcement on for every
node that IG's gate admits and that has `sandboxPolicyEnabled: true`: the
shared engine starts on the compiled-in image, with no chart change.

**Older configuration (deploy skew).** `sandboxPolicyEngine` and
`sandboxPolicySharedImages` are deprecated and ignored by the default build.
`sandboxPolicyEngine` `""`, `"full"` and `"shared"` all load (any other value
is still a configuration error). `sandboxPolicySharedImages` is still
decoded, but it can no longer supply an image: it is not validated and never
used. A non-empty value of either key is reported once at start at Warning
level ("sandbox policy configuration"), not as an error. So a chart that
renders `sandboxPolicyEngine: "shared"` and the image map keeps working
unchanged.

**Rollout order.** Three agent version floors govern the chart keys:

- **Engine floor:** the first release with commit `bec29be9` (the engine is
  selected from the running kernel). Agents older than it refuse
  `sandboxPolicySharedImages` without `sandboxPolicyEngine: "shared"`, and
  `cmd/main.go` makes that refusal Fatal: the whole node-agent crash-loops,
  not just sandbox enforcement. While any such agent may run, the chart must
  keep rendering `sandboxPolicyEngine: "shared"` whenever `sharedImages` is
  non-empty. Drop `sandboxPolicyEngine` only once every agent is at or above
  this floor.
- **Image floor:** the first release with compiled-in product images. Agents
  below it have no compiled-in image: they enforce only through a
  `sandboxPolicySharedImages` entry, and only with a custom-built
  `tracers.tar` that holds that image (no released agent image below this
  floor ships one). Drop `sharedImages`, the profiles ConfigMap and its mount
  only once every agent is at or above this floor.
- **Legacy-key floor:** the first release without the per-binding engine.
  Agents below it refuse to load a sandbox configuration without
  `sandboxPolicyImage` and a canonical, non-root `sandboxPolicyControlRoot`,
  and `cmd/main.go` makes that refusal Fatal. While any such agent may run,
  the chart must keep rendering both keys with valid values; this agent
  ignores them (one warning at start). Drop them only once every agent is at
  or above this floor.

In the chart, `nodeAgent.config.sandboxPolicy.sharedImages` (default empty)
is only for agents below the image floor; this agent ignores it. The chart
refuses a leftover `sharedQualification` key, whatever its value (also
`false`, `{}` or `""`), and the agent refuses
`sandboxPolicySharedProfileFile` whatever the engine, so such a configuration
fails start visibly instead of running another profile. A refused
kernel, a missing image, a manifest mismatch or a bad profile does not stop
the agent: it is reported as above, with the reason (it wraps
`ErrSharedNativeUnavailable`).

### Health

- A binding is reported protected only if the node is Ready **and** IG reports
  the binding protected at the route generation the agent committed
  (`SharedBindingStatus.Protected`): its receipts are attached, its route is
  published and not WithdrawPending, its generation is the committed one, no
  root-task adoption was refused and it has no fault.
- node-agent is a "report NotReady" host in the sense of IG's host contract:
  a Strict adoption refusal does not fail the container start. The binding
  stays unprotected and its policy is reported NotReady.
- A refused root-task adoption (IG `ErrSharedAdoptionRefused`, for example
  `AdoptionCloneRefused` when the container forks or execs while a restarted
  agent adopts it) is terminal for that container: IG withdraws its route for
  the cgroup's lifetime (under Strict, after holding it latched fail-closed
  until the cgroup is empty). The agent publishes nothing more for the
  binding and keeps nothing pending; a route IG later answers with
  `ErrSharedBindingWithdrawn` (also after an unconfirmed first publication)
  is terminal the same way. The reason follows the binding's current exec
  plan and the route IG latched, never IG's class alone: while the current
  plan, the binding's first published plan (IG freezes the route's class at
  the first publication) and the refused plan are all Audit-only (Audit mode,
  no Enforce exec rule) and IG did not refuse a Strict adoption, Ready is
  False with reason `ExecBindingTerminal` ("exec coverage ended for N
  running container(s) of this policy; it returns when they restart
  (kubectl rollout restart the workload)"). Otherwise (a Strict plan, also
  after an Audit to Strict edit) the binding is unconfirmed (the latched
  route fails closed), and the reason is `ExecBindingTerminal` too, Ready
  False, with the message "IG no longer accepts the exec policy of N
  running container(s) of this policy (adoption refused or route
  withdrawn): exec is not enforced as written, and a Strict route may fail closed
  (over-block), until they restart (kubectl rollout restart the workload)". N counts the
  policy's terminal containers on this node. Under Strict, IG's status
  faults that the refusal itself causes (the refused adoption, the route
  with nothing committed, a status fault wrapping the refusal) are part of
  the terminal cause; a node that is not Ready, a protocol fault or another
  fault is not. `ExecBindingTerminal` replaces
  `ProtectionUnconfirmed` only when every unconfirmed binding of the policy
  is unconfirmed by its terminal exec section alone; any other unconfirmed
  cause (another section, a pod binding, a fence error, a kept Audit or
  Strict route, a held census, an earlier unconfirmed state of the binding
  that nothing attested since, a root contract refusal under Strict) keeps
  `ProtectionUnconfirmed`. A refusal by IG's root contract checks
  (`AdoptionRootNotNamespaceRoot`,
  `AdoptionUserNamespaceNotHost`; see
  [Workload root contract](#workload-root-contract)) is terminal the same way.
  Under an Audit-only plan whose route IG latched as Audit it keeps the specific reason,
  `ExecContainerRootMoved` or `ExecUserNamespaceNotHost`, at the refusal and
  at every later refresh (in place of `ExecBindingTerminal`). An Audit to
  Strict edit that the [live switch](#live-exec-mode-switch-audit-to-strict)
  does not apply does not change the class of a route this agent published
  Audit: the fence child stays Audit (see the restart fence paragraph under
  [Operational facts](#operational-facts-and-what-is-unproven)), so after an
  Audit to Strict to Audit edit the binding keeps its Audit reason. While
  the Strict plan is refused it reports `ProtectionUnconfirmed`, because the
  withdrawn route fails attestation. Only a child that the fence
  strengthened is latched Strict (a live Strict binding is never weakened to
  Audit). That happens when the Strict plan came before any route of this
  agent existed, for example as the first plan after an agent restart. Such
  a binding then reports `ExecBindingTerminal` with the Strict message,
  even though the current plan is Audit-only. Under a Strict
  plan the binding reports `ExecBindingTerminal` with the Strict message
  (IG holds the route latched fail-closed while the container runs); the
  IG reason is in `status.error`. After an agent restart both report
  `ExecBindingTerminal` with the Strict message (the rebind below). Either way the refused container keeps its exec binding slot until
  it is removed (see the slot paragraph above). If such a binding is withdrawn and selected again
  while the container lives, IG refuses the rebind
  (`ErrSharedBindingWithdrawn`) at each refresh, and the binding reports
  `ExecBindingTerminal` with the Strict message (whatever its plan: no
  route of this agent vouches for it). Removing a running container's exec policy does not withdraw its
  route at once: the route is held allow-all for `sandboxPolicyExecHoldGrace`,
  and an exec policy of the same class added back within it is an in-place
  edit (see [Exec binding hold](#exec-binding-hold)). A container whose
  hold ended keeps its exec classified Off and nothing is published for it,
  so it reports `ExecHoldExpired` or `ExecHoldModeChange` instead. A policy that also binds another section
  (privilege, network, file) commits those in part; it reports
  `ExecBindingTerminal` when they bound and are confirmed, and
  `ProtectionUnconfirmed` when one of them is unconfirmed too. Exec cannot
  attach to a container that is already running, so adding an exec section
  to a running pod's policy, or re-creating a policy whose binding was
  withdrawn, ends this way. Action: restart the workload (`kubectl rollout
  restart` its Deployment, StatefulSet or DaemonSet). Coverage returns when
  the container restarts (a new cgroup binds afresh); the binding is
  removed when the container ends, and the reason clears with it. A change
  of the exec mode between Audit and Strict on a running container already
  needs a restart where the live switch does not apply (IG
  `ErrSharedClassChange`, reason `ExecModeSwitchRestartRequired`).
- **`ExecForkedBeforeBind`: a refusal that a restart repeats.** IG's first
  adoption pass refuses a cgroup that holds tasks besides the published
  init's thread group (IG `AdoptionIdentity`: "pass 1 found tasks that are
  not the init's"). Without the [NRI start gate](#nri-start-gate-exec-bound-before-the-container-starts)
  (the default) node-agent binds a container after it started, so a workload
  that forks at start (for example `command: ["/bin/sh", "-c"]` with
  `args: ["sleep 20; ..."]`) is refused, and so is one with more threads than
  IG's TASK quota, or one that was running when node-agent restarted. The
  binding is terminal as above (`ExecBindingTerminalError`, marked
  `ForkedBeforeBind`), but a restart repeats the refusal, so its policy
  reports Ready False with reason `ExecForkedBeforeBind` in place of
  `ExecBindingTerminal`, with the same precedence, in either mode:
  - Audit: "exec coverage ended for N container(s) of this policy: IG refused
    to adopt them because they had processes besides their init when
    node-agent bound them after start (...); a restart repeats this: enable
    the NRI start gate (sandboxPolicyStartGateEnabled, containerd 2.0 or
    later) so exec is bound before the container starts". Nothing is blocked.
  - Strict: "IG refused to adopt N container(s) of this policy because ...:
    exec is not enforced as written, their execs and forks fail closed (the
    container may crash-loop), and a restart repeats this: enable the NRI
    start gate ...". IG holds the route latched until the cgroup is empty, so
    the container's next fork or exec fails (`/bin/sh: Cannot fork`), and with
    the exec restart fence every restart fails at its entrypoint
    (`exec /bin/sh: operation not permitted`): the pod crash-loops.
  A policy whose terminal bindings are not all `ForkedBeforeBind` (one route
  withdrawn, another refused) reports `ExecBindingTerminal` with its restart
  advice. The reason is kept while the refused container's pod exists, also
  between the restarts of a crash-looping container, when the container has
  no binding and its policy would otherwise report Ready True ("No selected
  running containers"): node-agent records the refusal per pod UID,
  container name and policy (`Controller.forkRefusals`), and reports each
  record its refresh did not see as that policy's failure. A record is
  dropped when that container binds with no error, its policy is removed (or invalid,
  set to `off`, or loses its exec section), its policy no longer selects the
  container (its `containers` list or its selectors, matched against the
  pod's and the namespace's current labels), or its pod
  is gone (deleted; a new pod of the same name has another UID). A record
  made in a pass is never dropped in that pass. The pod and its namespace
  are read from the API (`PodPresent`), never from a cache, whose labels can
  lag the API either way: only a not-found pod or another UID drops the
  record as gone, and a selector mismatch drops it only on the labels that
  read returned; an error on either read keeps the record (the refusal's
  own labels may be older than the edit). All the API reads of one pass
  share one 2 s deadline (`forkRefusalPassTimeout`): once it expires, the
  rest fail at once and their records are kept. A kept record reports the
  message of its policy's current mode (the Strict message once the policy is
  Strict for exec, the Audit one once it is Audit), without waiting for the
  container's next bind. Known limit: the records are in memory, so
  after a node-agent restart a container that is between restarts reports
  what its live bindings say until it is refused again. A pod that ended but
  is not deleted (a failed Job pod) keeps its policy at this reason until it
  is deleted. Action: enable the start gate on nodes with containerd 2.0 or
  later. With the gate on, a Strict pod whose only Strict section is exec is
  admitted only while the exec restart fence is active and adopted, and
  refused without it (D2); its exec is then bound at `StartContainer`.
- **`ExecStrictEligible` (informational).** A policy (not `off`) edited
  from Audit to Strict whose running containers on this node still run
  their Audit route after the refresh gets this condition; it does not
  change Ready, like `ExecBindingHeld`. It comes from IG's census of each
  such binding ([Audit to Strict](#live-exec-mode-switch-audit-to-strict)),
  read once per binding per refresh, and only for a binding whose policy
  moved toward Strict: nothing is read for a policy that does not move.
  False (`AuditHistory`): at least one binding has Audit history; the
  message counts the bindings and sums the live tainted processes, the
  untracked tasks and whether the route has lasting Audit history (IG's
  sticky history), within 512 runes. Unknown (`CensusUnavailable`): a census could not be
  read, or read no history (an unstamped census with nothing else
  counted; gauge `unknown`, never ineligible). True (`NoAuditHistory`): every census read no history, and the
  switch did not commit for another cause (a drain, a refusal). It is
  never True on a failed census, nor for a container whose exec fence
  child is not bound to its Audit route: the agent binds it first
  (`ExecFenceManager.BindCommittedAudit`, after attesting the committed
  Audit route; a previous agent's Strict child becomes Audit) and reports
  Unknown with the cause while that fails. A binding whose last switch has
  an unknown outcome is Unknown too (gauge `unknown`), whatever was read
  before that switch. When IG's own census at the commit
  refuses the switch, its counts replace the read made before the
  publication (False, counted by the gauge as ineligible; an unstamped
  census with nothing else counted is Unknown, gauge `unknown`), also for a reconcile between
  refreshes: until the next refresh reads IG again, none reports the older
  clean read or tries the switch again. Sticky history is read again at
  every turn, like the live counts: IG counts the private procfs that runc or
  crun mounts for an exec as sticky and takes that count back a moment later,
  so a read in between says lasting history for that read only. Known limit:
  IG takes that count back with an optional fentry on `mount_too_revealing`.
  On a kernel where it cannot load, IG starts without it and logs one warning
  at start; the node stays Ready and no status names the missing program. The
  count then stays, so an Audit container that a runtime exec entry has
  entered with a private procfs cannot switch live to Strict until it
  restarts: each switch is refused, and the policy reports the refusal
  (reason `ExecModeSwitchRestartRequired` when nothing else is wrong).
  Nothing more is allowed. The reads run
  outside the controller lock (a start-gate bind takes it within its work
  deadline): at the start of each refresh, for the bindings the previous
  reconciles asked for, all within one budget of an IG operation timeout
  (5 s). The binding that has waited longest is read first: one that a
  round skipped or cut short for the budget is ahead of those that had
  their turn, so a census that hangs at every refresh delays the other
  bindings but never keeps them from being read. While a binding only waits
  for its turn (skipped or cut short, nothing else changed) its last read
  stands when that read was not eligible: lasting or live-only history, or a
  failed read. So its status, counter
  and gauge do not change from one refresh to the next because another
  binding's read hangs. Live history that ended meanwhile is therefore
  still reported, with the counts of that last read, until the binding's
  next turn (the switch waits for that read in any case). A last read that
  was eligible is never kept: Unknown until the next turn. A read is used
  only while the binding's identity (runtime, container ID, cgroup ID,
  mount namespace, PID, pod UID), its committed exec route and the policy
  are those it was read for; otherwise it is dropped. An exec edit, or a
  withdrawal and republish of the same plan, is another route; a commit of
  another section (network, for example) is not, so a policy with several
  sections also switches in the refresh that sees the edit. A dropped read
  uses up no turn, unless it spent the budget. A reconcile under the lock never reads IG: a binding with no
  usable read is Unknown for that pass ("not read yet", no switch counted),
  and the refresh then reads only the bindings that missed and reconciles
  once more, so a census is read once per binding per refresh. A reconcile
  between refreshes (a watch event) uses the read of the last refresh; IG
  checks the history again at the commit. A read past the budget (with no
  last read to keep, above), or one IG does not answer in time, is Unknown (`CensusUnavailable`, counted
  `unknown`) and read again at the next refresh. A policy with no such binding (none
  moved toward Strict, the switch committed, the node cannot switch, or
  the binding ended) has no condition, so an earlier True is dropped at the
  next status write. Every status written without a census of its own
  (a configuration or binding discovery failure, the agent stopping, a
  status rewrite, a new agent process) drops it too. The gauge
  `node_agent.sandbox_policy.exec_mode_switch.ineligible_bindings` has the
  label `census`: `ineligible` counts the bindings whose census read
  history at the last refresh, `unknown` those whose census could not be
  read (never counted as zero). Both keep their last counts through a
  refresh until it writes the new ones (a scrape in between never reads a
  false 0). A configuration or binding discovery failure reads no census:
  every binding the last refresh counted that is still live is reported
  `unknown` (`ineligible` 0), never a 0 over history that may remain. The
  agent stopping writes nothing (an OTel gauge has no delete; the series
  ends with the agent's exporter).
  The storage status has no per-binding field, so the condition is per
  policy.
- **Strict containers that ran before node-agent stopped.** Once node-agent
  has stopped (killed, or its DaemonSet deleted without an authorized fence
  retirement), the next node-agent run does not rebind a Strict container
  that was already running: a running container with children cannot be
  adopted (a refused root-task adoption, above). The exec restart fence's
  Strict fallback then refuses every exec in it with `EPERM`, allowed paths
  included; recreating the pod ends this. Its policy reports
  `ProtectionUnconfirmed`. Pods created after the restart are enforced per
  policy. If such a container's policy is now Audit and the node supports
  the [live exec mode switch](#live-exec-mode-switch-strict-to-audit), the
  reason is `ExecModeSwitchInterrupted` when that refusal is the policy's
  only unconfirmed cause. This fails closed: nothing in such a container runs unjudged. An
  authorized fence retirement (an uninstall) is different: it lifts the
  fence, and the container's execs then run without exec enforcement.
- Node Ready (`NodeEnforcer.Ready`) fails on startup or attach receipts, the
  reaper, the witnesses (credit at exit, exec capsule, birth park, facts), a
  fail-closed NotReady or Unknown window, a refused Strict namespace, and
  ftrace off or livepatch. Any of these makes every policy's Ready False with
  reason `SharedNodeNotReady`. Ready may be nil with zero bindings, but the node
  starts on the first binding; before that Ready is False
  (`SharedNodeNotStarted`). A node that holds nothing of the policy (no
  selected running container, no installed or adopted binding: the controller
  reports Ready=True `Reconciled` with no `ActiveRevision` or
  `AdoptedLastGood` condition) keeps that Ready=True on a product node, with
  "; shared node not started (it starts on the first exec binding)" added to
  the message. Such a node has nothing to enforce yet. A policy with any controller Ready=False reason
  keeps that reason, with "; shared node not started" added to the message. An
  example is a binding refused before the node started (`ExecPolicyTooLarge`).
  A controller Ready=Unknown (`WitnessUnknown`) is not kept. A failed start
  (`SharedNodeStartFailed`) and an attach capacity refusal
  (`SharedNodeAttachCapacity`) take precedence over a controller reason.
  While a node start is still retrying a native
  attach capacity refusal (IG's bounded attach retry), Ready is False
  (`SharedNodeAttachCapacity`, with the refusal); each refusal is also logged,
  at most once per 10 s with the count suppressed since. It returns to the
  reasons above when IG reports the refusal cleared or the start ends. This
  is status only: enforcement is unchanged. A failed node start is Ready False
  (`SharedNodeStartFailed`, with the error) and is retried after a backoff
  of 1 s doubling up to 1 min, not on every reconcile.
- **Strict lockout while the node is not Ready.** With the exec restart
  fence active, a node Ready failure (any reason above, a fail-closed
  NotReady window included) leaves no Strict container's protection
  confirmed. The controller refences each one (`ExecFence.Refence` on an
  unconfirmed exec route), and the fence's Strict fallback refuses every exec
  in it with `EPERM`, allowed paths included. New Strict pods on the node are
  refused the same way. The policies report Ready False
  (`SharedNodeNotReady`). Audit containers are never refenced and keep
  running. When the node is Ready again, the next reconcile hands each Strict
  container back to its policy. A fail-closed window ends 5 minutes after the
  last failure, so on a node with few execs one or two failures lock every
  Strict container on the node for about 5 minutes. A container that reaches
  its own limit (`QUOTA`, reason `ExecOwnLimit`) does not do this, nor does a
  refusal while the exec slot reaper is stalled (`ExecReaperStalled`; the node
  count is then `ExecShareRefusals`, below).
- An exec or fork of a task without birth lineage (a runtime entry such as
  `kubectl exec`) is IG's ENTRY class: it is not an engine fault, so it never
  moves the fail-closed rate (SUB-10297, needs the IG pin that carries the
  ENTRY fork class) and does not make the policies NotReady through that rate.
  Strict refuses it; Audit leaves it unevaluated. Other readiness rules still
  apply: an entrant without accepted birth lineage can still quarantine the
  owner (see the enforcement scope notes above), and those revisions then stay
  NotReady/protection-unconfirmed. ENTRY stays visible: the policies report
  Degraded `RuntimeEntry` for the 60 s window after one (never NotReady), with
  the count in the message. A managed task that lost its lineage would show
  there too.
- An owned exec that no policy program evaluated (ENTRY, or an engine fault
  before the policy, such as a failed open or reader begin) emits one fault
  event. IG fills its scope and route generation from the pass's route
  claim, so it routes like any other event (a stopped binding's buffered
  fault never reaches a new binding). It exports as a verdict (Strict:
  enforced deny; Audit: would-deny) with `exec_id` 0 and no task cookie, and
  reason `runtime_entry` for ENTRY (event error 4: a runtime entry refused by
  design) or `operational_error` for an engine fault (error 1). The argv
  commit check's fault has reason `argv_changed` or `argv_unverified` (see
  [Exec argv predicates](#exec-argv-predicates)). It carries
  the exec file's path as `TargetPath` when IG resolved one; a fault's path
  is best effort, so an invalid one (relative, unclean, wrong length) is
  dropped and the verdict is still exported. A decision event with an
  invalid path is still refused.
- An exec whose target path is unknown to the engine (a path over 255 bytes,
  a deleted file, a file outside the container root) is blocked on a Strict
  route when IG's evaluator cannot decide it without the path: a rule with a
  target-path predicate whose other conjuncts are not known false is UNKNOWN
  for that exec, IG reports the decision as UNKNOWN (event error 2,
  `uncertain` 1, no target path) and the Strict class fails closed. It
  exports as an enforced deny with reason `operational_error` and no rule.
  On an Audit route the exec runs and is only reported (an allow with reason
  `uncertain_facts`, not a would-deny, when no rule or default denies it).
  A section that denies by path has one: the path-only loader deny rule
  that node-agent adds (`node-agent-loader-deny`), or, when an authored
  allow rule names a loader and none is added, its own path deny rules
  whose other conjuncts are not known false. A sources policy with no
  exec section and no resolved exec rule has none: the compiler gives it
  only the placeholder rule, whose container predicate is known false (see `sourcePlaceholderRule` below; before IG #112 the
  shared product left it unknown, so such an exec was blocked). A sources
  policy with an exec section gets no placeholder; a `default: deny`
  section gets the loader deny above, so on a Strict route such an exec
  is still blocked. A policy whose rules have
  no target-path predicate (for example only `actor.uid` rules, or a default
  with no rules) decides such an exec by those rules or its default. The
  kernel e2e `TestSourcePlaceholderE2EKernel` pins the sources policy under
  Strict and Audit (the execs run, reported as allows with reason
  `section_default`), and a path-deny control under Strict (blocked).
- A binding whose commit receipt was inconsistent (another route generation
  than compiled, a zero or mismatched scope) stays unprotected until a later
  clean commit, and the node reports Degraded `BindingProtocolFault`.
  The same policy revision is not republished, so to recover, change the
  policy (a new revision is published and committed) or restart the agent.
- Degraded (`NodeEnforcer.Degraded`, never NotReady on its own, D2): a
  fail-closed Degraded window (`FailClosedDegraded`), a refused task without
  birth lineage in that window (`RuntimeEntry`), verdict event loss
  (`VerdictEventLoss`), the image ledger fault (`ImageLedger`), a recursion
  miss of the `proc_ns_file` fexit (`SetnsStashMissed`), and a refused
  adoption, a revision report, the overlay layout or a miss count that IG
  cannot read (`SharedNodeDegraded`). Each condition is judged on its own, so
  one never hides another. `SetnsStashMissed` needs a kernel
  booted with `preempt=full` or `voluntary`. Any container can cause it,
  with no privilege: `setns` calls `proc_ns_file` before it checks
  capabilities, so a refused `setns` counts too. It shows on every policy
  with exec rules on the node and stays until node-agent restarts. Enforcement is
  unchanged, but until then no running container on the node can switch
  from Audit to Strict (see the known limits of
  [that switch](#live-exec-mode-switch-audit-to-strict)).
- A Ready node never raises Ready: the controller's own Ready condition (True
  only when every binding was confirmed) is kept.
- This health applies only to the status of active (not Off) policies with exec rules (an exec section or profile sources); for those, an existing Degraded condition is kept and the shared engine's reasons are merged into it, and other policies' Ready and Degraded are untouched. Condition reasons are cut to 128 characters (whole reasons, then `More`) and messages to 512, with `truncated` set.
- An active policy without exec rules (for example http only, or no section) never reaches the shared engine: `SectionBackend.split` gives exec only the policies with an exec section or profile sources (`CompiledPolicy.carriesExec`), so such a policy publishes no exec policy, takes no exec route slot, and is not merged into the exec policy of a binding it shares with an exec policy (see [Several exec policies on one container](#several-exec-policies-on-one-container)). It skips the node Degraded overlay, and its Ready requires the node to be Ready only through the bindings it shares with an exec policy. When a Replace removes the binding's exec route and the exec cleanup fails, the section backend keeps the cleanup pending, and the binding is not confirmed until it succeeds. The cleanup is retried by the next Withdraw, or by the stop that the exec backend's Replace runs first on a retiring record (`FullBackend.Replace`); that Replace does not commit while the stop fails. A withdrawal of only the exec section (`SectionBackend.WithdrawExec`) that commits with a cleanup error is kept pending the same way; the controller's fence gate (`execWithdrawPending`, below; it also covers a binding left with no exec policy) and the exec hold's retry of an unconfirmed withdrawal still run too. See [Exec-only withdrawal states](#exec-only-withdrawal-states). With the exec restart fence active, when an invalid policy keeps a last-good plan without exec on a binding whose exec policy is gone, the exec route is withdrawn only through the exec fence's withdrawal steps, which refuse while the fence census is not Off: the route stays until the policy is valid again, and the binding's other sections still move. A failed or refused fence withdrawal keeps the binding unconfirmed, also through a replace that commits nothing, an exec plan that comes back but is held, and a heartbeat attestation. It is retried at the next replace, and clears once an exec plan commits (the fence hands the child over). When the binding is withdrawn instead, its withdrawal tombstone retries the fence's Off step, unless the container is gone from the census, which leaves no fence row to set Off: a tombstone drops its fence step once its container is gone, also one written while the container was live. A running container with a pending fence step (a pending gate step, or a tombstone's step) stays in discovery although no policy selects it any more (`holdKeeper`), until the step completes, so removing its last policy does not drop the step. While the census classifies the live container for an exec plan again (a replacement policy), a retry skips the step: the replacement's own fence handover decides the child once the tombstone clears, and the replacement then publishes. The step stays on the tombstone until it clears, so a replacement removed before it publishes leaves the step to the next retry. Once the tombstone has cleared, the step is kept for the container (`supersededOff`) until the replacement's exec plan commits: when a failed census or backend keeps the replacement from committing and it then goes away, the running container stays in discovery, its child is set Off, and its pod is not deactivated before that. The step is done once any managed fence withdrawal of the container succeeds, also the one before a replace of a binding left with no exec policy (an HTTP-only policy still selects it), and the pod is then deactivated as usual. A container whose policies only fail (an invalid policy, a profile read error) keeps the step. A tombstone whose backend withdrawal committed cleanly (no error, and confirmed) retries only the fence step, never a second backend withdrawal of the key. A tombstone written while the census held exec (`withdrawHoldingExec`) for a binding with a pending fence gate step is not such a tombstone, since the gate's exec withdrawal may have left a cleanup error: it retries the backend withdrawal, also after its container is gone, until the exec cleanup is clean; the retry also repeats the exec withdrawal, so the binding is confirmed only after a clean withdrawal. When the gate's exec withdrawal left a cleanup error, the section backend keeps it pending and refuses that held withdrawal, so the binding stays active and unconfirmed until a withdrawal made while the census no longer holds exec retries the cleanup. Every replace path takes this gate (`replaceExec`), the binding-error path (`withdrawDisabled`) included. Without the fence (the default), `SectionBackend.replace` withdraws the route at once. Behaviour change on upgrade: a policy with profile sources and no exec section now reaches exec, also when it has a privilege, network or file section (before, its imported execs were dropped). While its profiles resolve no exec rule (a profile with no exec entry yet), it publishes one placeholder rule (`sourcePlaceholderRule`, named `source-none`, or `source-none-<n>` when an authored rule of another section already has that name, since rule names are unique across the policy): the shared engine refuses a policy with no rule, and such a policy has no default action, so the rule changes no exec decision. The rule never matches an exec: it allows the path `/.kubescape-no-source-exec/` (a target path never ends in `/`, so no known path matches it, also a file written at `/.kubescape-no-source-exec`) for the container `kubescape.io/no-source-exec` (not a Kubernetes container name). The container conjunct also makes the rule known false when the target path is unknown, in IG's reference evaluator and on the shared product (IG #112 on), so the rule never makes an exec undecided: on a Strict sources-only route an exec whose target path is unknown runs (`TestSourcePlaceholderE2EKernel`). Before IG #112 the product left every container conjunct unknown, and a Strict route blocked such an exec as an operational error. Behaviour change on upgrade: before, the rule allowed `/.kubescape-no-source-exec`, so a file written there matched it (the exec was allowed either way). The compiled revision of every such policy changes; a new revision of a bound policy is republished in place (same route, class and policy ID, no withdrawal; `TestSourcePlaceholderRepublishedInPlace`). The policy keeps its exec route in its own class (Strict for `enforce`, Audit for `audit`) while its rule count changes: a profile regeneration is an in-place edit, never an exec hold or a withdrawal. Next to another exec policy on the same container, the two merge into the one exec policy the binding publishes (see [Several exec policies on one container](#several-exec-policies-on-one-container)); its placeholder rule is left out of the merged policy (`CompiledPolicy.ExecPlaceholder`, true only for the rule Compile generated: a profile rule that allows the same path is a real rule and is kept), and the merge status (`PlanExecMerge`, `execMergeStatus`) does not count it as a rule, so it names no left-out audit rule and no masking allow for it: next to another policy's default deny it would be an enforced allow of a path that policy denies, and an allow without `fromImage` that turns the executable-mapping gate off. A merged policy left with no rule gets the merge's class rule (see [Several exec policies on one container](#several-exec-policies-on-one-container)) so it stays publishable.
- `AgentStopping`: after the agent arms and attests the exec fence, it
  writes Ready False before withdrawing product routes. The fence is not
  an attestation of the product generation. Without positive fencing
  evidence the stop report uses `AgentStoppingUnconfirmed`. The
  `AgentStopping` message says only that the node's fence is armed: the
  fence holds exec only for containers of a committed census. The final
  status write is best-effort (bounded to 2.5 s); a failed arm prevents
  intentional teardown: the backends are retained, so their links enforce
  until the process exits (after an uninstall the pinned section sets are
  still removed), and the stop report is still written, as
  `AgentStoppingUnconfirmed`, so no earlier Ready status remains. A
  dormant fence, and an active one that runs without an adopted fence
  (below), write `AgentStopping`: enforcement is withdrawn until the agent
  restarts. With an orphaned graph (below) that message adds that the
  orphaned fence keeps denying exec in the Strict pods it holds, and the
  final status keeps `Degraded` `ExecFenceOrphaned`. The stop report covers
  every active policy with a section (`reportStopping` skips `off` ones
  and ones with no section), not only exec policies: an identity-only policy
  (also one whose identity section expands to no rule, such as an allow
  default alone) and a file-, network-, privilege- or HTTP-only policy also end
  with Ready False, with the same
  reason and message, and the status writers treat them as non-exec
  (`WithPolicyExec` false), so no exec fence condition is added. All
  stop writes share the one 2.5 s bound, and the exec policies are written
  first, so slow section writes cannot leave an exec policy Ready. An
  uninstall removes the section pins too. On a plain restart a pinned
  section can keep enforcing until the next agent adopts it; the stop
  report then claims less than the kernel enforces, never more.
- Exec fence not adopted (active fence). The refusal is classified once
  at start. The opened fence handle, if any, is closed without being armed;
  existing pins are retained and nothing claims that they protect anything.
  The product exec engine then runs without the fence, as with a dormant
  fence: no census, no native change guard, routes publish normally, and
  there is no restart protection.
  - `ExecFenceUnavailable` (`Degraded` True, Ready from the engine): nothing
    on the node can hold exec. The message names the cause (with this
    start's node-local provisioning outcome appended at the end, capped, see
    [Node-local fence provisioning](#node-local-fence-provisioning-active-fence);
    the outcome never changes the class): a retired graph
    (with the sticky `ExecFenceRetired` too), or no fence graph and no
    `fence-*` entry under `/sys/fs/bpf/kubescape/`, both on the host (read
    under the host root, `/host`) and in the container's own `/sys/fs/bpf`
    that the fence open uses (which alone proves nothing: it can be a private
    bpffs that node-agent mounted itself), either not provisioned
    or on an unsupported node (no fence object for the architecture, BPF
    LSM not active, or a host that is not on cgroup v2).
  - `ExecFenceOrphaned` (Ready False and `Degraded` True): a fence graph or
    another `fence-*` entry exists but cannot be adopted (enrollment
    mismatch, an enrollment from another boot, object skew, a leftover or
    pending set), also on a node that otherwise looks unsupported, or the
    `fence-*` entries cannot be read, or the container's `/sys/fs/bpf` is
    not the host bpffs or its `/run` not the host `/run` (then nothing was
    provisioned or opened; see
    [Node-local fence provisioning](#node-local-fence-provisioning-active-fence)). The engine runs, but an armed orphaned
    graph keeps every exec of the Strict pods of its census denied until the
    node reboots or the fence is retired, so exec policies stay NotReady.
    Only when this agent's own uninstall consumer retires the orphaned graph
    do the policies report as for a retired graph; a retirement from outside
    (break-glass) keeps `ExecFenceOrphaned` until the agent restarts.
  - Another live fence incarnation (an agent that has not stopped yet): the
    agent retries adoption with a backoff (1 s doubling to 8 s) for at most
    about 63 s, then exits so that kubelet restarts it. If the agent's
    start is canceled during that retry, the refusal is not classified and
    the start fails. A skewed graph is
    reported (`ExecFenceOrphaned`), never restart-looped. The retry comes
    before the product engine's own start (up to `FullStartupTimeout`,
    120 s), so the service's start can take about 63 s plus 120 s. That can
    pass the 150 s tracer-delay bound, which is not a start deadline: past
    it the agent only logs an error and starts the eBPF tracers, and still
    waits for the service's start; nothing is canceled or restarted there.
    Two node-agent DaemonSets with the fence active on one node (two releases) leave a permanent live
    incarnation: one of the agents restart-loops. That setup is not
    supported.
  - The fence class is decided once, at start. A fence graph that appears
    later in the same boot (for example once provisioning exists, or after an
    operator creates one) is adopted only at node-agent's next restart. Until
    then the node keeps the status it reported at start.


  This reverses two earlier rules for those cases only: "a fence-object load
  failure must refuse (NotReady), never run unfenced" and "an adoption
  refusal after a restart is treated as fenced". There is no other refusal
  status: an unclassified refusal reports as `ExecFenceOrphaned`.
- `ExecFenceObjectMismatch` (`Degraded` True, active fence only, reporting
  only): the chart's `fenceObjectSHA256` entry for this node's architecture
  (env `FENCE_OBJECT_SHA256_AMD64` or `FENCE_OBJECT_SHA256_ARM64`, read once
  at start; another architecture's entry is never used. The single
  `FENCE_OBJECT_SHA256` that older charts rendered is ignored, with a
  Warning when a chart renders it alone; the chart's version guard requires
  a node-agent that reads the per-architecture entries) is missing while the chart
  declares other architectures, is not 64 lowercase hex, or differs from the fence object
  this image embeds or from the one `fence-provision` reported. The chart's
  upgrade guard then did not protect this upgrade, and a graph created by
  another object cannot be adopted (`ExecFenceOrphaned` until a reboot);
  set this architecture's entry (`fenceObjectSHA256.amd64` or
  `fenceObjectSHA256.arm64`; the message names it) to the image's digest.
  Whenever node-agent's and
  `fence-provision`'s objects differ, the image itself is skewed (its two
  binaries embed different objects) and no chart value helps: the message
  says so and asks for an image whose binaries share one inspektor-gadget
  version, and, if the chart also differs from node-agent's object (or is
  malformed, which never hides the skew), then for that entry to be set to
  that image's digest. Otherwise the
  message gives the image's digest in full and the others as 12-character
  prefixes (a
  malformed value quoted and cut to 40 characters, escapes included), so it
  fits whole after `ExecFenceRetired`'s in the 512-character message; every
  digest is logged in full, once, at Warning. It never changes Ready, adoption,
  provisioning or the fence class, and merges with the other fence reasons,
  right after `ExecFenceRetired`, so the 128-character reason cut keeps it
  ahead of the engine's reasons. Unset or empty: no check. A dormant fence
  ignores the env. If this image's embedded object cannot be read, a Warning
  says so and only `fence-provision`'s reported digest is compared; the
  message then says the image's digest is unavailable and points at the
  digest documented for the release instead.
- Exec fence census not committed (active fence only, adopted): only exec
  is held, on every pod. No exec route is published or changed, exec keeps
  its last-good plan unconfirmed, and every active exec policy reports
  Ready False. A dormant fence has no fence manager, guard or coordinator:
  it never holds exec for a census and enforces exec as before the fence. The privilege, network and
  file sections still reconcile (bind, update and withdraw), and restart
  survival still settles them. A held route that still attests keeps its
  handover; only a route that fails read-only attestation is refenced.
- Exec fence census held for one pod: the census covers every correlated
  container on the node, but a pod is held on its own when one of its
  containers cannot be acquired (for example it exited since the snapshot),
  opened under a verified kubelet pod cgroup, or classified (an exec plan the
  fence cannot compile), or when its row cannot be published (a stale or
  foreign row, a failed lease check, a publication error). Every exec
  policy that may select a held pod reports Ready False; a held pod that no
  exec policy may select and that owns no binding is held silently. Every
  other pod's census commits. A binding of a held pod whose native custody
  names a fence child of this agent process (its route was published or
  handed over under a committed census of this process) is held as above,
  for that pod only. Any other binding of a held pod (a new pod, a route
  first published while held, or, after an agent restart, a route the
  previous agent handed over) still gets its product exec route, as without
  the fence: it is published, updated and withdrawn normally and enforces
  while node-agent runs. The fence decides which, from its custody receipt,
  not the controller's memory of the binding. Only the fence part is
  skipped: no classification, no handover, never Off, and its native custody
  names no fence child, so a native change or teardown refences nothing. The route need not wait for the census
  because the fence never relies on it: the fence hands over only a child of
  a committed census, so publishing the route cannot release a fenced
  child. Holding it instead would leave a pod that stays held (a static pod
  whose proof fails, a cgroup layout outside `kubepods`/`kubepods.slice`, a
  full table) without any exec enforcement while node-agent is up. What is
  missing is the restart protection: a new pod whose census is held (for
  example IG's `fence_cgroups` map, 4096 pods, or its 128-child cap is full,
  so the publication fails) stays unmarked, so during the next node-agent
  outage its exec is allowed. Its exec policies report
  `ProtectionUnconfirmed`, never plain `NotReady` or Ready, also when no
  other section of its binding commits. Once its census commits, its route
  is handed over like any other. A node-wide refusal publishes no exec route
  (above).
  What happens to a held pod's rows: the agent publishes no census for it
  (no new member, class, fallback or scope), never publishes a child Off,
  never deactivates its exec scope and hands nothing over. Two things still
  change its rows: garbage collection removes a child (or the whole row)
  whose cgroup is proven physically gone (`ExecFenceGCUnavailable` below),
  and a child is refenced (denied until handed over again) when its owned
  native route fails read-only attestation or before the native backend
  changes or stops that route. A live child of a held pod keeps the class
  and handover of its last committed census.
- Static (mirror) pods are fenced like any other pod. The runtime and the
  kubelet name a static pod's containers, sandbox and pod cgroup after the
  kubelet's own UID, not the mirror pod's API UID; the census correlates
  them through the mirror pod's `kubernetes.io/config.mirror` annotation
  (the kubelet's config hash, equal to its pod UID). The fence accepts that
  UID only when it is well-formed as the kubelet writes it (32 lowercase hex
  characters, or a canonical UID set in the manifest) and the container's
  verified cgroup has a kubelet pod cgroup of exactly that UID above it,
  under the same layouts and QoS parents as a normal pod; the API UID is then
  never accepted instead, so a pod cannot claim another pod's cgroup. The
  pod's row is keyed on the kubelet UID, the native backend checks the CRI
  sandbox against it too, and status and holds keep the API UID. A failed
  proof (no or a malformed annotation, a cgroup of another UID or of a normal
  pod) holds the pod. A runtime pod UID that is neither the API UID nor the
  annotation is a metadata contradiction and refuses the snapshot, as for any
  pod. Re-creating the mirror object (a new API UID for the same running
  static pod) keeps the pod's row and child identities, which are keyed on
  the kubelet UID, so the new binding can be handed over once the old
  binding's native route is withdrawn (its Strict child is refenced
  meanwhile). A pending container is settled only by a pod that claims its
  kubelet UID under the container's own namespace and name; a pod that
  claims it under another name leaves it pending. While no API pod claims a
  live container that runs in the kubelet pod cgroup of its runtime pod UID
  (a static pod whose mirror object is deleted or not yet re-created, or a
  pod object removed before its containers, including a force-deleted pod),
  the container is never settled, whatever its labels: the agent keeps that
  container's existing binding, so none of its sections (exec, privilege,
  network, file) is withdrawn and its exec child is not turned Off. This
  holds even when IG's own labels for it (the only labels at hand, possibly
  stale) select no policy: such a container is unclaimed. An unclaimed
  container never creates a binding; it counts as pending (every policy
  reports Ready False, reason `BindingPending`) only while it keeps a
  binding, so a mirror-less static pod that no policy selected does not make
  any policy NotReady. A container whose IG labels select a policy, or whose
  selection cannot be evaluated, is pending as usual. A pending or
  unclaimed container keeps only a binding of exactly its own runtime
  identity (runtime, container ID, cgroup ID and path, PID, mount
  namespace), so its Kubernetes metadata, forged or not, can neither keep
  nor deny another container's binding. That binding goes when the runtime
  reports the container gone, or when a re-created mirror pod correlates it
  again (the old binding then retires first, as above). A container missing
  from runtime discovery (see Reconciliation and failure behavior) has no
  runtime identity to compare: it keeps its existing binding on the API's
  word (runtime, container ID and runtime pod UID) until the API stops
  reporting it Running, with the pod's current labels. A kept binding also
  keeps correlating verdicts (logs and exports). While any container is
  pending, unclaimed or missing, the binding snapshot is not complete, so
  restart survival does not settle anywhere on the node: no adopted pin of
  any section or container is dropped by settling, also while every policy
  is Ready (an unclaimed container that keeps no binding). The one exception
  is the settle deadline: past it, an adopted binding whose policies are all
  gone from a complete policy listing is still dropped. The agent logs the
  hold with the number of pending, unclaimed and missing containers when it starts
  or a number changes (not again when a refresh error flaps): a warning when
  an unclaimed container holds it, an info line when only pending or missing
  containers do (usual on each container start and pod deletion). It says that adopted kernel bindings
  are kept, and names the adopted slots, only while a section has adopted
  slots not yet settled; otherwise it says that no adopted binding waits for
  the settle.
  Known behaviour (pre-existing, not changed by the exec fence work, a
  tracked follow-up): a static pod with no mirror object makes every policy
  on its node, exec policies included, Ready False with reason
  `BindingPending` for as long as it runs, whether or not a policy selects
  it, in two cases. When its namespace does not exist in the API (the usual
  reason kubelet cannot create the mirror object), its selection cannot be
  evaluated without namespace labels, so it is pending, not unclaimed. When
  it has no labels, IG stores its empty labels as none (`SetPodLabels`), so
  it has no candidate to evaluate and is pending as well.
  Static pods get no pod cgroup binding: the agent looks up a pod cgroup by
  the pod's API UID, and a static pod's cgroup is named after the kubelet
  UID, so none is found. The privilege, network and file sections, which
  bind pod cgroups ahead of a pod's containers, therefore do not cover a new
  static pod container from its start: they apply only once its own
  container binding commits (after the kubelet reports it Running and the
  next refresh). Exec has no pod cgroup binding for any pod, so this window
  is the same for exec as for every other pod.
- `AgentOutageExecs`: merge outage denials, unevaluated Audit execs and
  observation loss from retained fence counters into Degraded without
  raising Ready or replacing another reason. Counters are cumulative
  while their cgroup rows remain.
- `ExecFenceGCUnavailable`: physical-exit attestation failed. Retain
  affected rows rather than inferring exit from missing discovery. The
  sandbox-policy-enabled node-agent needs `CAP_DAC_READ_SEARCH` to open
  exact full kernfs handles for this proof. A cgroup namespace's rendered
  mount path is not itself authority; require the actual host root
  descriptor, a positive handle roundtrip, and `ESTALE` for the exact
  removed cgroup. Do not add this capability to unrelated workloads.
- `appliedGeneration`: the policy generation the node enforces now, the
  oldest one among its confirmed bindings for that policy. It lags
  `observedGeneration` while a rejected revision leaves the last-good
  bindings in place. It is absent when no binding is confirmed (none
  committed, or protection unconfirmed), in the `AgentStopping` report, when
  the shared engine is unavailable, not started or NotReady, and when an
  installed generation is newer than the observed one (admission rejects
  `appliedGeneration` above `observedGeneration`). Policies the stop report skips
  (no exec rules, or Off with a withdrawal that did not commit) keep their last
  report, `appliedGeneration` included, after a graceful stop.

### Exec-only withdrawal states

`SectionBackend.WithdrawExec` withdraws only the exec section of a binding. The controller calls it from three places: `withdrawManagedFence` (the fence's withdrawal steps: `PrepareWithdrawal`, then `Withdrawn`), `withdrawHeldExec` (the hold of a removed exec policy ends) and `retryHeldFence`. None of them leaves a withdrawal tombstone (`Controller.withdrawals`), and reconcile skips a binding whose cgroup has one (`bindingRetiring`); the tombstone's full `Withdraw` retries its own cleanup. So the controller record after the call is the binding's active record or none, plus the hold of a held route. `FullBackend.Withdraw` reports a commit only while the instance it stopped is kept and reports it detached, and then as unconfirmed. With the shared engine that row is not reached: the backend drops the instance right after a successful stop, so a failure after it (the binding lease's Close) is reported as not committed and unconfirmed, although the route is gone, and the record keeps the lease until `FullBackend.RetryRetired` closes it. Another exec backend can report a commit with a cleanup error as confirmed.

| WithdrawExec result | Fence step | Controller record after the call | Who retries | Attest and Ready |
|---|---|---|---|---|
| Refused (`PrepareWithdrawal` fails) | WithdrawExec not called; the child stays as it was | Unchanged; from `replaceExec`, active and unconfirmed (`execWithdrawPending`) | The caller, at the next reconcile | The exec route stays; the call's error fails the policies on the binding |
| Not committed | `Withdrawn` not called; the child stays sealed | Active and unconfirmed when the backend reports it so; a held route is not marked withdrawn | The caller, at the next reconcile; a `FullBackend` record with no attached route left (the instance stopped and its lease Close failed) is also retried by `FullBackend.RetryRetired`, also after the container exits | The exec section keeps its last-good plan; the call's error fails the policies on the binding |
| Committed, unconfirmed (a detached instance whose cleanup failed; not reached with the shared engine) | `Withdrawn` not called; the child stays sealed | Active and unconfirmed, or none; a held route keeps `fencePending` and `withdrawUnconfirmed` | The caller, at the next reconcile (`retryHeldFence` for a held route); the section backend keeps the cleanup pending (`execCleanup`), and its next Replace or Withdraw, or `RetryExecCleanups`, retries it too | `Attest` refuses while the cleanup is pending; unconfirmed |
| Committed, confirmed, cleanup error | `Withdrawn` sets the child Off | Active (other sections left) or none | The section backend: the binding's next Replace or Withdraw, and `RetryExecCleanups` at every reconcile for a binding that no caller touches again, until its cgroup is proven gone | Active: `Attest` refuses until the cleanup succeeds. None: no policy is Ready through this binding; the error is a reconcile failure |
| Confirmed | `Withdrawn` sets the child Off | Active (other sections left) or none | Nothing to retry | The next replace attests the plan without exec |

`RetryExecCleanups` keeps one entry per binding (`SectionBackend.execCleanups`) and retries it only while the binding's record still has the cleanup pending and no exec plan. It runs once per reconcile, after the binding calls (also on the binding-error path, `withdrawDisabled`), so a cleanup that a binding's Replace finished in the same reconcile is not reported. An entry for which another call ran since the last sweep (a WithdrawExec, or any Replace or Withdraw of the binding, held or not) is skipped once and reported as pending: a call that runs exec retries the cleanup itself, so it is not doubled, and a held call means exec must not change (the fence census is not Off: only the fence's withdrawal steps withdraw exec then), so a binding held across reconciles is reported, never withdrawn by the sweep, until the hold ends. The sweep also takes the reconcile's census state: while the census is not committed (node-wide, or for the binding's pod) an entry is reported as pending (exec held) and not retried, also when no call touched it this reconcile (an inherited route with no policy left gets no call). A held sweep uses up the skip of a call made in its reconcile, so the first sweep after the hold ends retries the cleanup. The binding-error path (`withdrawDisabled`) takes no census, so with the exec restart fence active it treats every binding's exec as held. A binding that no call touches any more (its policy removed) is retried from the next reconcile on. Once the container's cgroup is proven gone, the entry is dropped without a retry, and so is an exec-only record, so a cleanup that never succeeds does not fail every reconcile for the life of the node. The exec backend still owns its own records: at the end of every sweep `FullBackend.RetryRetired` retries the stop of each retiring record with no attached route left that still holds something, which keeps its reservation against `FullBackendMaxBindings` until the stop succeeds. With the shared engine that is a binding lease whose Close failed: after the instance stopped (a Withdraw, or a Replace that retires a record), or after a failed `Prepare` or engine start in a Replace that never committed, for which the controller keeps no record and no later call comes once the container exits. An instance that reports it is detached counts too. A retirement whose instance is still attached (its stop failed before the route detached) is never stopped here: the route is still live and its caller keeps it as last-good, also while exec is held, so only the caller's next call retries it. `RetryRetired` gets the sweep's held check and skips the record of a held binding: its stop runs the native change guard, which refences the fence child. It retries these records also after the section backend forgot the binding, and releases the reservation once the stop succeeds. After any failed stop of a record (by a Withdraw, a Replace or itself) it waits 10 seconds before its next retry of that record, doubling up to 5 minutes, so it does not repeat a Withdraw's stop in the same reconcile; a record that another call has locked is skipped. Its failures are reported to the backend's error callback, not as a reconcile failure. A WithdrawExec counts as an attempt also when it does not commit (a lock timeout): the sweep of the same reconcile skips that binding. The proof needs no start gate: the integration opens the binding's cgroup path under the host's cgroup v2 root (`SectionBackend.SetExecCleanupGone`; gone when the root is the root of a cgroup v2 hierarchy (inode 1), the path is missing or names another cgroup ID on cgroup v2, and a search of the whole hierarchy (`walkCgroupIDs`) finds no directory with the binding's cgroup ID, which the kernel never reuses (a missing path alone may be another name of a live cgroup; known limit: a cgroup renamed while the search runs can be missed, and no container runtime renames one); a failed search, a root that is not cgroup v2 or is a cgroup below the hierarchy root (a private cgroup namespace), a directory that is not cgroup v2, or any other error, is no proof), and with the start gate on its cgroup-ID check counts too (`SectionBackend.SetCgroupGone`). A container that only leaves the snapshot (no policy selects it and no hold keeps it), or a snapshot that cannot be read, is not proof: the cleanup keeps being retried and reported. A record with other sections stays: the controller's withdrawal of the gone binding retries the cleanup. Each error names the container. The retry calls the exec backend under the controller's lock, as every binding call does, bounded by the exec backend's operation timeout (`FullOperationTimeout`), once per pending live container per reconcile. The entry stays until the sweep sees the record's cleanup finished or an exec plan committed: a Replace with an exec plan that does not commit (its stop of the retiring record failed again) leaves it, so when that policy is then removed (the controller keeps no record of a binding whose Replace never committed) the sweep still retries the cleanup; while the policy stays, its Replace at every reconcile keeps the sweep from withdrawing what it publishes. The sweep never touches the controller's records, so it cannot retire a live binding or keep the fence child from reaching Off; the exec backend's stop of a retired record runs its native change guard as every stop does, and only for a binding that is not held.

### Operational facts and what is unproven

- An agent crash or restart leaves the product's in-kernel exec state to
  die with the agent's BPF objects. The exec restart fence covers the gap:
  pinned classified Strict children are denied while unattested; classified
  Audit children are not blocked by the fence. A child is classified from
  the exec plan its exec backend receives, with that plan's own revision:
  privilege, network and file sections are not part of it, so an enforced
  network-only policy does not make an Audit exec child Strict. The class
  comes only from the plan's compiled execution class (Audit or Strict); a
  child is Off only when its binding has no exec policy. Any other class
  value fails classification and holds the pod, never Off: the fence denies
  every fault in every mode, and Off is an allow. The engine's per-task
  categories, such as the untracked (ENTRY) class of a `kubectl exec`
  process, are not inputs, so such a process gets its container's Audit or
  Strict class. Siblings move
  separately after their committed generations are verified. A running
  container's exec class does not change while this agent runs its exec
  route, because IG freezes a route's class at its first publication
  (`ErrSharedClassChange`), unless the publication has a supported
  class-change intent (the live exec mode switches).
  **Audit to Strict.** On a node whose engine and fence can switch, an
  eligible container switches in place
  ([Live exec mode switch (Audit to Strict)](#live-exec-mode-switch-audit-to-strict)).
  Otherwise, if this agent's exec engine holds the binding's live
  Audit route, the fence keeps the child's last-good Audit class. The child
  is not refenced and not strengthened. The census still gets the Strict
  fallback that the Strict plan asks for: new children that are not yet
  classified fall back to Strict, and IG accepts an Audit child under a
  Strict fallback. The Strict publication is refused before any native
  command runs (`ErrExecKeepsAudit`), and the container keeps its
  last-good Audit exec route until it restarts. The policy reports Ready
  False with reason `ExecModeSwitchRestartRequired` ("Audit to Strict not
  applied to a running container: its live exec route cannot change class,
  so it keeps its last-good Audit exec policy until it restarts"). With
  several bindings the message counts the containers. The reason replaces
  the generic `NotReady`. It replaces `ProtectionUnconfirmed` only when the
  refusal is that reason's sole cause: a refused exec section is never
  confirmed, so the refusal alone makes the binding unconfirmed. Another
  unconfirmed binding of the policy, a faulted pod binding, or another
  section of the same binding that is unconfirmed keeps
  `ProtectionUnconfirmed`. The message keeps the text from before, with the
  refusal added.
  In some cases no Audit route is established: the kept route fails its
  attestation or health check in the same pass (for example, IG withdrew
  it), or this agent never committed one (a first publication that is
  pending or that IG refused). The status then claims no Audit coverage,
  and the message says that the container's exec protection is not
  confirmed until it restarts. A refused section,
  a failed kernel runtime check and a node-wide cause keep their reason.
  The refusal is added to their message. Without the fence, IG refuses the
  class change itself, the last-good Audit route stays, and the status is
  the same.
  The live Audit binding keeps its last-good Audit class. It never blocks,
  as before the edit, and the status never claims Strict. An Audit to
  Strict to Audit edit while the edit is refused publishes Audit as usual.
  The fence strengthens a child only when no route of this agent exists for
  it (`keepsAudit` in `pkg/sandboxpolicy/integration/exec_fence_linux.go`):
  a container that the start gate prepares before its first publication, a
  first publication that failed, or a child bound to a previous agent's
  route after a restart. There a Strict plan is a first publication, not a
  class change. The fence refences the child (denies it) first,
  republishes it Strict, and hands it over again once its Strict route is
  verified.
  A container whose first censuses were held has a route and
  no child yet: over a committed Audit route its first child is Audit too
  (`ExecFenceManager.committedAudit`), so a Strict edit switches it, or is
  refused for its Audit history, as for any live Audit child. The same
  holds for a child that was released (Off) and not republished yet, unless
  the agent knew before the release that IG withdrew the route
  (`ExecFenceCandidate.ExecWithdrawn`): that child is Strict again, every
  exec is denied and the status says so. If an
  Audit publication on that route has an unknown outcome, the child is
  Strict and bound to no route: the fence denies every exec until the
  container restarts, and the status says so. When IG accepts no exec
  publication for the container any more (`ExecBindingTerminalError`) and
  its child is Strict and unbound, the status says that too ("the exec
  restart fence denies every exec in them until they restart").
  When the child cannot be read at a refused Strict edit, the status claims
  no kept Audit policy ("the fence may deny every exec in them").
  **Strict to Audit.** A live child is never weakened from Strict to Audit
  by the census. On a node that supports the live exec mode switch the
  running container is switched in place instead (see
  [Live exec mode switch](#live-exec-mode-switch-strict-to-audit); the
  compiled-in product image supports it). Otherwise the Audit
  publication is refused and the policy reports Ready False until the
  container restarts, with reason `ExecModeSwitchUnsupported` in place of
  the generic `NotReady` (the message below is unchanged). Each refusal holds only exec: the binding's privilege, network
  and file sections still move to the new plan (a refused exec publication
  is handled like a held census for that binding). If this agent owns the
  binding's exec route and the fence attests the Strict child bound to a
  route of this agent's live incarnation, that route stays (message `Strict
  policy kept`; it is refenced if it fails attestation). Otherwise (after an
  agent restart the child is bound to the previous agent's route, which
  the new agent releases under an Audit plan once its own Audit route
  committed and attested, see the adoption-time release in the Audit to
  Strict Known limits; after a
  failed Strict publication of a child the fence strengthened, it is
  refenced while this agent still runs its Audit route, which happens only
  when the fence did not know the route's class or the outcome of its last
  Audit publication) nothing hands it over, and the fence denies every
  exec in the container until the container restarts; the status message
  says so; a kept route that fails attestation in the same pass is refenced
  and reported as denying every exec. The message covers every binding of
  the policy: with more than one refusal it counts the bindings whose Strict
  route is kept and the containers where the fence denies every exec. It is
  added to the message so far (the generic `Desired revision rejected` or
  `applied in part` message, pending containers, unconfirmed protection,
  cleanup, unavailable enforcement). A refused section, a failed kernel
  runtime check and an unreadable witness counter (`WitnessUnknown`) still
  replace the whole message with their own cause; the error field keeps the
  refusal. Each section moves on its own result:
  a failing network section does not refence a committed exec section, and
  removing a binding's exec policy withdraws only its exec section (the
  fence child goes Off only after that withdrawal is confirmed), never its
  other sections. Without an armed fence,
  enforcement is off between agent processes during a restart, for
  already-running pods too. A graceful stop writes Ready False before
  enforcement is withdrawn: with an adopted fence, `AgentStopping` (fence
  attested armed) or `AgentStoppingUnconfirmed`; a dormant fence, and an
  active one running without an adopted fence, write `AgentStopping`
  with the withdrawn message (enforcement withdrawn until the agent
  restarts, no restart protection). Only the `AgentStopping` message says
  whether a fence is armed; the reason alone proves nothing. The agent starts the service as
  soon as the container collection is initialized, before the
  `procfsScanInterval` wait (default 30 s) and the observability tracers' 2 s
  staggered start. The collection then holds the containers
  the runtime listed as running, enriched; if that listing fails, IG only
  warns and the collection starts without those containers. The procfs scan runs during the service's start;
  the eBPF tracers start only after it has returned, so a BPF load during that
  start does not overlap theirs (a later load, for example a node start on a
  policy created then, can). The trade-off: when the service's start takes
  longer than `procfsScanInterval`, the eBPF tracers (observability) start
  later, by at most `FullStartupTimeout` plus 30 s from the service's launch.
  Past that bound the agent logs an error, starts the eBPF tracers and
  finishes the container watcher's start, so `/readyz` answers and the pod
  can turn Ready before enforcement has started (as it always did before this
  order). The agent still waits for the service's start, logging an error,
  before it starts the generic watchers: a start that never returns leaves
  the agent Ready with enforcement not started. The agent catches SIGTERM and
  SIGINT from before the container watcher's start: a signal received during
  the start (that wait included) is held and handled once the agent's
  startup completes, through normal shutdown (arm and attest the fence,
  `AgentStopping`, then product withdrawal). If startup does not complete within the pod's termination
  grace period,
  the kubelet kills the agent and no `AgentStopping` is written. When a
  backend's close fails, the agent's shutdown stops there: it keeps the
  exec fence's descriptors (and the runtime) open on purpose, so the fence
  maps stay held by the live process while the backend may still hold
  links; the pinned fence objects remain either way. A start that
  fails is
  still fatal. If the container watcher fails after the service started, the
  service is closed before the agent exits; with FIM enabled the agent instead
  continues in FIM-only mode with the service running. If the container
  collection itself fails while sandbox policy is enabled, the agent exits
  even with FIM enabled: it does not continue in FIM-only mode without
  enforcement while the previous agent's last report stands. The restart gap
  has not been measured. A graceful stop is reported by `AgentStopping` (its
  message says either that the fence was attested armed or that enforcement
  is withdrawn) or `AgentStoppingUnconfirmed`; a crash restart was not exercised. A crash or SIGKILL cannot write anything, so the last report
  (possibly Ready True) stays. The agent writes a report when its content
  changes (within one refresh, about 5 s; within one minute when only the
  counts in a condition message change) and otherwise refreshes
  `lastReported` as a heartbeat every 5 minutes (`StatusHeartbeat`):
  consumers should treat a report whose `lastReported` is older than three
  heartbeats (15 min) as NotReady. So after a crash a report can show the last
  Ready True for up to 15 min; a graceful stop is reported at once
  (`AgentStopping`). A pass that starts the node (up to `FullStartupTimeout`,
  2 min) delays the first report. Until the restarted agent writes its first
  report, the previous report stays visible: Ready True while its
  `lastReported` is at most 15 min old, and NotReady after that. The restarted agent
  reports Ready True only after its bindings are protected again (node Ready
  and each binding confirmed).
- **Unproven:** SELinux enforcing; lockdown modes other than none; other BPF
  users beyond the synthetic coexistence tests; arm64 beyond AWS Graviton on
  AL2023 6.12 and 6.18. On those two arm64 kernels IG's product-load and fence
  kernel suites passed, and so did the section kernel suites
  (`sandboxpolicy_kernel`: the section canary, the privilege backend, the
  privilege, network and file verdict export and their restart survival) on
  the shipped section images; hook ordering and
  verdict semantics on any kernel no kernel suite ran on (admitted, but not
  proved). Taints other than livepatch (out-of-tree or unsigned modules) are
  allowed. The default build has no fact counters.
- Container predicates (`actor.container`, alone or with other actor
  predicates such as `actor.uid`) decide on the product, with no
  uncertainty: the conjunct is known true or known false, and the rule's
  action and the policy's default then apply as for any other predicate.
  For example, with a deny rule and an allow default, a match denies
  (Strict EPERM, Audit a recorded would-deny) and a miss allows (IG
  `TestSharedProductContainerAttached`, amd64 Linux 6.12.113 and 6.18.56).
  Product objects from before IG #112 found no container string, so every exec that such a rule reached was undecided: Strict denied
  it with error 2 (`operational_error`, uncertain), also when the container
  matched or did not match, and Audit reported it uncertain instead of a
  would-deny. This also applies to the never-matching rule that keeps a
  merged route Strict (`mergeClassContainer` in
  `pkg/sandboxpolicy/igbackend/fullcompile.go`), whose container conjunct is
  unknown on objects built before IG #112 and known false on objects built
  with IG #112 or later.
- Argv predicates (`target.argv.contains`, `target.argv.prefix`) are
  enforced on an image that advertises them (annotation
  `enforce-exec-shared-argv: "1"` on the digest-pinned product image, read at
  agent start); see [Exec argv predicates](#exec-argv-predicates). The
  AT_EXECVE_CHECK and RETIRING residuals (D3/D4) and the migration-out
  residual apply (see the IG README). IG binds one policy per binding:
  node-agent merges several exec policies of one container into one (see
  [Several exec policies on one container](#several-exec-policies-on-one-container)).
  The agent refuses three things before it binds: an argv predicate on an
  image without the annotation, exec policies it cannot merge
  (`ExecPolicyMergeUnsupported`) and an invalid program. So such a container
  never takes one of the node's two exec route slots: IG keeps a removed
  binding's slot until node teardown when it never published. Other failures
  between the bind and the first publish
  (for example an IG compile error, or a node that is not live) still keep the
  slot until node teardown.
- Because these checks run before the shared node starts, a refused container
  reports the plan error, not a node start or backoff error. A node whose only
  exec containers are refused never starts the shared node, so its health
  shows the shared node as not started.
- IG re-resolves the image name in the same read-only `tracers.tar`; the agent
  binds the manifest digest and IG binds the loaded object's sha256 to the
  pinned objects.

### Exec argv predicates

`target.argv.contains` matches when an argument equals one of the values,
`target.argv.prefix` when an argument starts with one. Every argument
counts, `argv[0]` included, at any position. The process that calls `execve`
sets every argument, `argv[0]` too, so use `target.path` for identity and
argv only to narrow what an allowed program may be asked to do.

IG judges argv in two steps (IG `gadgets/enforce_exec/fullruntime/README.md`,
"Argv facts"):

- At `bprm_check_security` the caller's argv is read, in a binding whose
  policy has an argv rule only: at most 64 arguments and 4,096 bytes,
  counting the NUL after each argument. An exec whose verdict depends on argv and whose argv
  is over the bound is denied under Strict and reported under Audit, with
  reason `argv_over_bound` when argv is the event's only unknown fact (with
  another unknown fact, the generic reason below). A read that fails, a compat (ia32, x32) exec and an
  exec the kernel starts leave argv unknown in the same way, with reason
  `operational_error` (Strict) or `uncertain_facts` (Audit); the event's
  `FactsUnknown` bits name the cause.
- After the point of no return the judged strings are compared with the
  kernel's copy that the program receives. This runs only when the decision
  used argv. When they differ, or the copy cannot be read, Strict sends
  SIGKILL to the task and Audit only reports it. IG counts a kill only when
  SIGKILL is pending on the task after the send. A pending SIGKILL is fatal
  before the task returns to user mode, so the new image does not run. In
  IG `TestSharedProductArgvAttached` (amd64 Linux 6.12.113 and 6.18.56;
  2000 raced execs per kernel of a static binary that writes a marker to
  stdout in its first few instructions), no killed task produced marker
  output. arm64 was load-tested only (6.18.54). A send that fails is not
  retried: that task runs on, and the failure makes the node NotReady with
  `ArgvCheckFault` (Health, below). The verdict has reason `argv_changed`
  or `argv_unverified`. After a successful kill the parent sees the child
  killed by SIGKILL, not an `EPERM` from `execve`.
- A script started by path (`#!`, binfmt_misc) runs a second, interpreter
  pass whose argv is unknown. Under Strict, such a script is denied when an
  argv rule could match it. Write a rule on the interpreter's path or the
  script's path without argv for it.
- Health: a Strict kill that failed, or an argv witness that cannot be read,
  makes the node NotReady (IG Ready) with Degraded reason `ArgvCheckFault`,
  and this lasts until the agent restarts. The node condition messages carry
  the argv counts only when the node is NotReady or Degraded, like the
  verdict-event and fact counts: a healthy node writes no message.

### Future work (not implemented)

1. **Startup deny self-test:** load, probe execs, check hook firing and
   ordering, then enable.
   - Pro: broad coverage.
   - Cons: proves only the exercised paths (races, binfmt_misc, ptrace and rare
     paths stay unproven); needs a test cgroup on production nodes; adds
     startup latency; a false pass is a silent bypass.
2. **Audit-first, promoted to Strict after a clean period.**
   - Pro: no outage risk; reuses the fail-closed witness thresholds.
   - Cons: missed hooks look clean; the clean period is arbitrary; no
     protection meanwhile; promotion needs an operator.
3. **Targeted BTF matching** of the functions and types the object depends on,
   beyond what CO-RE relocation checks.
   - Pro: survives unrelated backports.
   - Cons: types do not prove semantics or call order; the dependency set must
     be complete and maintained; a gap is a silent bypass.
4. **Bulk kernel-family qualification** (stock-kernel matrix,
   kubescape/inspektor-gadget#27).
   - Pro: today's proof strength.
   - Cons: about an hour of EC2 per kernel; needs a pipeline that tracks
     vendor updates; the evidence lags new AMIs.

The likely combination is (4) for evidence claims, with (3) and (1) only as a
pre-check, never as a Ready claim.

## Reconciliation and failure behavior

Configuration watch events are **refresh hints**, not trusted queued payloads.
Each refresh reads an authoritative all-resource snapshot. This prevents an old
queued update from resurrecting a deleted/recreated policy. Container discovery
is subscribed before the initial runtime snapshot. A five-second recovery pass
also refreshes pod/namespace labels and referenced profiles, repairs watch gaps,
retries cleanup and rebuilds every status report.

**Status writes.** A rebuilt report is written only when it differs from the
stored one, ignoring `lastReported`; an unchanged report is written again only
when its stored `lastReported` is 5 minutes old (the heartbeat). A change of a
condition's status or reason, a generation, `stale`, `tier`, `error` or any
other field is written in the same refresh. A change of only the numbers in a
condition message (counts that move with traffic, such as denies without a
verdict in the last minute) is written at most once a minute; the
`ActiveRevision` and `AdoptedLastGood` messages name generations, so any change
in them is written at once. The causes in
`error` are sorted, so a lasting failure of several bindings reads the same on
every refresh. So an idle node
changes a report's `resourceVersion` at most once per 5 minutes, which keeps
the load low for etcd and for a synchronizer that copies the reports.

Failed configuration lists keep a persistent NotReady barrier until a complete
relist succeeds. They do not authorize new bindings or removal of retained
last-good plans. Failed runtime snapshots also retain the previous authoritative
snapshot, report NotReady and are not interpreted as an empty container list. Discovery requirements are
policy-aware: an unselected, observer-filtered container does not block unrelated
bindings. An explicitly selected filtered container that discovery does not list
is missing (below), so the policies that select it are not Ready; it is not
exempted.

When a pod is deleted, the API can still report its container Running for a
moment after the runtime removed it. A selected container that the API reports
Running and runtime discovery does not list is missing. It does not fail the
snapshot: every other container is bound and updated in the same pass. Only the
policies that select the missing container report Ready False, normally with
reason `BindingPending` and the message `1 container(s) selected by this policy
are reported running by Kubernetes but missing from runtime discovery; other
selected containers are bound`; the other policies on the node keep their
status (one exec exception below). An existing binding of the container (same
runtime, container ID and runtime pod UID) is kept, not withdrawn, and a missing container never gets a new one.
Refreshing the kept binding of a container that is really gone can fail; that
failure's reason then applies to the same policies (for example
`ProtectionUnconfirmed`). With the exec fence active, such a kept container
holds the exec of its whole pod: every exec policy that selects the pod is not
Ready, also for a sibling container, and the pod's exec changes wait. Other
pods are not affected. There is no grace period: the state lasts until the
API stops reporting the container Running, or discovery lists it. While a
container is missing the snapshot is not complete, so restart survival does not
settle and no exec fence is deactivated on the node. A selected container whose
discovered identity is incomplete or contradicts the API still fails the whole
snapshot.

A live container can appear in runtime discovery before kubelet reports it
Running (the usual order when a container starts). Each refresh runs the policy
selectors on such a container. It uses the API pod's labels, and IG's own
Kubernetes metadata (pod labels, container name), and treats the container as
selected if either view selects it. Selection that cannot be evaluated (no IG
labels and no pod UID, or an unknown namespace) counts as selected. A selected
container that is not yet correlated is binding pending. Pending is non-fatal:
the snapshot still binds every correlated container (new ones are installed,
none is withdrawn because of the pending one), and every policy on the node
reports Ready False with reason `BindingPending`, for example `1 live
container(s) selected by policies on this node are not yet bound; other
selected containers are bound`. A binding kept for an unclaimed container
(see the static (mirror) pods item under Health) is reported apart, as kept,
not as not yet bound: `1 live container(s) on this node claimed by no pod
keep their existing binding (not newly bound)`. The message does not claim
the kept binding refreshed: when its update or attestation fails in the same
refresh, that failure's reason applies and the counts are appended to its
message, unless a reason with a fixed message replaces it (such as
`CleanupPending` or `ProtectionUnconfirmed`; the counts are then in `error`
only). `error` also carries the counts. The count is
node-wide and the condition appears on every policy on the node, including
policies that do not select the pending container. If another failure applies
to a policy, its reason is kept and the pending count is appended to the
message. For `CleanupPending`, `WithdrawalCleanupPending` and
`ProtectionUnconfirmed`, whose messages are fixed, the count appears in `error`
only. Ready True is never reported while a pending container exists; there is
no grace period.

Expect a brief `BindingPending` on each selected container start: the refresh
triggered by the container event usually lands between container creation and
kubelet reporting it Running. It clears on the next refresh after kubelet
reports Running (another event or the 5 s pass). A container that stays live
but never reaches Running (for example a hung exec PostStart hook) keeps every
policy on the node at `BindingPending` indefinitely, but does not block the
binding of any other container.

A refresh that sees an input change while it runs (a container added or
removed, a pod or namespace label change, a policy change) reports
`stale: true`, and the next refresh replays it. If Ready would have been True,
it reports Ready False with reason `InputsChanged` instead; a report that is
already not Ready (for example `BindingPending`) keeps its reason.
An execve inside a container (`EventTypeExecContainer`, the host
pseudo-container included) is not an input change: it changes no container,
label or policy, and busy nodes publish one every few hundred milliseconds,
which kept every refresh at `InputsChanged`.

A live container is not pending when:

- it has no Kubernetes metadata (host or non-Kubernetes discovery);
- kubelet already reports its runtime ID Running (API selection decides);
- it is terminating: kubelet reports its runtime ID exited (current or last
  termination state), its pod has a deletion timestamp or is Succeeded/Failed,
  or its pod UID is absent from the node pod list (discovery is read before the
  pod list, so the pod was deleted) and it does not run in the kubelet pod
  cgroup of that UID. A terminating container therefore causes no NotReady
  flapping. A container that does run in that pod cgroup is never settled
  this way (see the static (mirror) pods item under Health): it is
  pending, or unclaimed and keeps only its existing binding.

The first policy is activated only after native startup acknowledges all operators
and exact-identity checks pass. Subsequent revisions swap frozen program data in
the same owner; they do not restart maps, links or committed role state. Publication
closes exec admission and drains transactions, so concurrent exec attempts can
fail during this bounded maintenance window. A drain timeout retains the old
program and reports NotReady. Existing-owner publication, re-attestation and stop
operations have a five-second bound; first admission allows two minutes for the
bounded image-index walk and native load. Earlier caller deadlines still apply. Successful policy UID epochs survive revisions and
removal/re-addition within the same owner lifetime.
Precommit failure retains last-good enforcement **only when its live lease and
native readiness can still be confirmed**. Unchanged and retained plans are
re-attested; uncertain protection reports NotReady and is excluded from confirmed
active counts, rather than being described as healthy last-good enforcement.
Postcommit cleanup failure
records the actual new revision and reports NotReady. Cleanup retries do not
restart the new generation. Withdrawal records removal separately from cleanup;
replacement waits until conflicting cleanup finishes. Shutdown is retryable and
does not release the runtime before owned cleanup succeeds.

The full backend retains at most 1,024 owned identities, further constrained by
the shared engine's route slots. Per binding the compiler bounds eight policies,
256 rules, 1,024 patterns, 256 predicate values and 16,384 IR entries. Paths may
contain at most 255 encoded bytes; argv capture is bounded to 64 arguments and
4,096 bytes, counting the NUL after each argument (an exec over the bound is
judged as in [Exec argv predicates](#exec-argv-predicates)). Oversized or
unrepresentable candidates are rejected as a whole.
Kernel admission is described in
[Shared engine: supported kernels](#shared-engine-supported-kernels).

ContainerProfile import currently requires a completed profile with full
coverage, an unambiguous selected container and literal paths. Exact argv-length,
argument-wildcard and environment constraints cannot be represented faithfully by
the CRD exec vocabulary and are refused rather than broadened.

With several policies on one container, only an enforced rule changes another
policy's exec default deny (merge contract rules 4 and 5). When no enforced rule
matches, each policy without a matching rule applies its default deny: an audit
deny or an audit allow never lifts another policy's default deny, it only reports.
So an enforced default deny still blocks, and an audit default deny stays a
would-deny. An enforced allow from any policy still beats another policy's default
deny. When a default deny decided the outcome (no matching deny rule has its mode),
the exec verdict has reason `section_default` and names that policy if exactly one
default decided it; the audit rules stay in its matches. The IG fork evaluator
applies the same rules since kubescape/inspektor-gadget#57, which the IG pin
includes.

#### Several exec policies on one container

IG's shared engine binds one exec policy per container. node-agent merges the
exec policies that select one container into one policy before it publishes
(`sandboxpolicy.PlanExecMerge`, `igbackend.mergeFull`). A plan of one policy is
published unchanged.

- Rules: the union of every policy's rules, each in its effective mode (its own
  mode, else its policy's mode). On one exec a deny beats an allow (rule 2). Each
  policy keeps its own `node-agent-loader-deny`. Every rule field is copied.
- Allow lists are a union, not an intersection: when policy A allows only X and
  policy B allows only Y, both X and Y run, because an enforced allow beats
  another policy's default deny (rule 4).
- Default: `deny` if any policy's default is `deny`, else `allow` if any is
  `allow`, else none. Its mode is the strictest mode of the policies with that
  default.
- Class: the route is Strict when any policy is `enforce` or has an `enforce`
  rule, as for one policy. When no merged rule and no default carries that
  mode, the merge adds one enforce rule that never matches (origin
  `node-agent/merge`, rule `node-agent-merge-class`), so the route still
  denies when it cannot decide. It decides no exec: it is a deny for the
  container `kubescape.io/no-merge-class` (not a Kubernetes container name)
  and the path `/.kubescape-no-merge-exec/` (a target path never ends in
  `/`, so no known path matches it). The container conjunct also makes it
  known false when the target path is unknown, in IG's reference evaluator
  and on the shared product (IG #112 on; before it, such an exec was
  blocked on the Strict route as an operational error), so the rule never
  makes an exec undecided. It has
  no `fromImage`: it keeps the executable-mapping gate (which judges allow
  rules) and never makes the merged policy need a sealed image set. The same rule, in
  the route's class, is added when every rule is left out (the engine refuses
  a policy with no rule).
- Rules 4 and 5 across policies (an audit rule never lifts another policy's
  default deny) cannot be written in one policy. To keep them enforced, the audit
  rules of a policy (authored, imported and its audit loader deny) are left out
  when another policy has an `enforce` default deny. An exec that only those
  rules match is then decided by that default deny, as before. Only their
  reports are lost: those matches and would-denies are not recorded.
- The merged policy never blocks an exec that the multi-policy rules allow,
  with one exception: when two or more policies have an `enforce` default deny
  and each of them has audit rules, an exec that only audit rules of every one of
  them match is denied (the multi-policy rules allow it). It fails closed. A
  differential test (`TestMergeFullMatchesMultiPolicyEvaluator`) checks the
  merged policy against IG's multi-policy evaluator on random policy sets.
- An audit allow rule kept next to another policy's `audit` default deny is
  reported allowed, where the multi-policy rules report that default's
  would-deny. Reports only.
- Verdicts name the policy and rule that decided them: the merged rule names
  are made unique (`name~N`), and the verdict decoder maps each one back to its
  policy and authored name. A verdict decided by the merged default names the
  policy whose default it is when exactly one policy's default has the
  verdict's mode.
- Route ID: the merged policy is published under the binding's route ID, the
  ID of its first exec publication (the smallest UID of a first merged
  publication), kept for the binding's life. Removing the policy whose UID it is
  keeps the ID; verdicts are attributed by policy identity, never by route ID.
- Adding or removing a policy republishes the merged policy in place, a new
  revision of the same route: there is no withdrawal, so the remaining policy is
  enforced with no gap. Removing the last exec policy holds the route as for one
  policy (exec hold).
- Class changes go through the live switch and the exec fence as for one
  policy. The raise takes merged plans: adding a Strict policy next to a
  running Audit route (one or more Audit policies, same root role) is the live
  Audit to Strict switch of the merged plan (`auditToStrict`,
  `strictExecTarget`), with its census, fence strengthen and rollback. It
  commits a Strict route in place and both policies are Ready. While it waits
  or is refused (Audit history in the census, a drain, IG's census at the
  commit), the Audit route stays: the Strict policy is not Ready with the
  switch reason (`ExecModeSwitchRestartRequired`, `ExecModeSwitchDraining`,
  `ExecModeSwitching`), and each Audit policy that the kept route runs at its
  current generation keeps its own status (`keptAuditPolicies`). A pending
  rollback (the fence child Strict), an unknown outcome or any other failure
  fails every policy of the binding, as for one policy. The weaken stays one
  policy to one policy (`strictToAudit`): an Audit and a Strict policy merge
  into a Strict route, and removing the Strict one leaves an Audit plan, which
  is not switched in place: the route and its fence child keep the last-good
  merged Strict revision (both policies' rules) until the container restarts,
  and the Audit policy reports the refusal (not Ready).
- Status: a policy whose exec section is merged exactly stays Ready. A policy
  whose audit rules are left out, or whose reports change, is Degraded with
  reason `ExecPolicyMerged`; the message names the policy and rules, and
  `status.degraded` has one entry per policy and set of left-out rules
  (`namespace/name/rule,...`, at most 16 names and 256 characters, the rest
  counted as "and N more"; `requested: audit`, `effective: enforce`, since the
  other policy's enforce default deny decides those execs). Two routes that
  leave out the same rules of a policy write one entry (the status CRD keys
  the list by rule). The fail-closed case above says "blocks
  more than written" and names the policies and their audit rules.
- Refused (`ExecPolicyMergeUnsupported`, not Ready): different root roles, more than one
  policy that uses roles (the engine keeps one role state per binding), or an
  audit rule that sets a role and would be left out. A merged policy larger than
  the largest shared policy object is refused with `ExecPolicyTooLarge`. The
  refusal comes before anything is published. On a container's first bind it
  then runs without exec enforcement from these policies; on an update (a
  policy added or edited next to a running route) the last-good exec route
  stays enforced and the status says it is retained.
- The executable-mapping gate is on when the merged policy is image-only (its
  default is `deny` and every allow rule it keeps is `fromImage`). Left-out
  audit rules and source placeholders are not in the merged policy, so they
  do not count. An image-only policy merged with one whose kept rules allow
  other files has no gate, and its status says so; the status reads the same
  kept rules (`ExecMerge.keptAllowsFromImage`).

When an exec section denies by path (a deny rule with paths, or `default: deny`),
the compiler adds the deny rule `node-agent-loader-deny` (origin `node-agent/loader`,
the strongest mode of those denies) on `/**/ld-*.so*`, the glibc and musl dynamic
loaders; otherwise `ld.so <program>` runs a denied program through an image-allowed
loader. It applies to every actor, also when the denies it protects are scoped by actor
or argv. So `ldd` stops working, and so do launchers that exec the loader explicitly:
AppImage, some Nix and Bazel wrappers, and scripts that run `ld.so --library-path`.

An allow rule whose path names a loader file keeps loaders runnable for the whole policy,
for every actor, even when the allow is scoped to one actor: then no rule is added. A
path names a loader when its file name starts with a literal `ld-` and matches a known
amd64 or arm64 loader name (`ld-linux-*`, `ld-musl-*`, `ld-2.31.so`). A library glob such
as `/usr/lib/**/*.so*` does not name a loader, and neither does another name such as
`ld-2.28.so` or `ld-linux.so.2`: the loader deny stays. The directory is ignored, so an app
that ships its own loader (`/opt/app/ld-linux-x86-64.so.2`) also keeps the image's loaders
runnable. This also applies to allow rules from a path class or a ContainerProfile source:
a profile that recorded an `ldd` run turns the loader deny off. The status reports this in
the `ExecLoaderAllowed` condition (reason `LoaderAllowRule`), with the rule, its origin and
the path that caused it.

**Upgrade note for existing exec policies.** Before upgrading from a version
without the generated loader deny, review both namespaced and cluster policies:

```sh
kubectl get sandboxpolicies -A -o yaml
kubectl get clustersandboxpolicies -o yaml
```

For each section that will gain the rule, leave room for one more rule
(at most 255 resolved rules before insertion) and about 20 more encoded
cells in the product image's 256-cell policy object. Count imported
ContainerProfile rules and expand path classes for each selected container.
A short rule list can still fill the object through paths or other predicates.

For policies near either limit, test the new agent on a staging node with
matching workloads, classes and profiles before rolling it out. Inspect
`kubectl get sandboxpolicynodestatuses -A -o yaml` for the desired generation
and its Ready condition. If the compiled object is too large, the exec policy is
not installed and the error gives the required and available cells. A previous
exec revision of the container, if any, stays enforced. The refresh retries the
policy, but it cannot bind until the policy is reduced. A policy
with only exec rules reports Ready=False with reason `ExecPolicyTooLarge`; a
policy whose other sections still install reports `ProtectionUnconfirmed`. Reduce redundant rules or predicates
and verify the revised policy in staging. An existing API object can survive
the upgrade even when a new binding cannot install its exec policy.

The loader rule closes the bypass only where a copied program cannot run. Under
`default: allow`, a path deny is not a hard boundary: `cp /usr/bin/id /tmp/x && /tmp/x`,
or a copy of the loader, still runs from any writable directory where exec is allowed.
Use `default: deny` with `allow fromImage`, or a read-only root filesystem with `noexec`
volumes, when the deny must hold.

### Executable mappings

The exec verdict sees only the program that starts. Code can also run through a
mapping, with no exec: `LD_PRELOAD`, `dlopen` (Python `ctypes`) and the loader started by
hand map a library or a program into a running process. node-agent turns on IG's
executable-mapping gate only for an image-only exec section: its `default` is `deny` and
every `allow` rule's target has `fromImage: true`. A deny-all section (`default: deny`
with no `allow` rule) also counts as image-only, so it gets the gate: it is the strictest
case. The policy author opts in by writing such a section; there is no other switch. The gate goes in the same publish as the policy
(`SharedBindingPolicy.ExecMap`). Every other exec section (`default: allow`, or an
`allow` rule without `fromImage: true`) is published without the gate: mappings are not
judged, no mapping verdict is reported and no condition is set. A section that changes to
or from image-only gets or loses the gate at the next publish of its exec plan. The gate
judges each executable file mapping (`mmap` with `PROT_EXEC`, an `mprotect` that adds
`PROT_EXEC`) only by whether the file is from the container image, never by path:

- From the image: allowed.
- Not from the image, or unknown: a Strict (`enforce`) section denies the mapping
  (`EACCES`); an Audit section allows it and reports a would-deny verdict.
- Anonymous memory is allowed: a JIT (`MAP_ANONYMOUS`), a memfd, shared anonymous memory,
  SysV shared memory and `/dev/zero`, including a JIT that maps its code twice (one
  writable view, one executable view). So is a private file mapping that the process
  wrote and then made executable.
- Where the exec verdict can let a program that is not from the image run (an Audit
  section, or a rule in `audit` mode), that program may map its own file (text
  relocations work); its other non-image libraries are judged as above.

Each denied or would-deny mapping is an exec verdict with `MappingHook` (`mmap_file` or
`file_mprotect`), the reason (`mapping_not_from_image` or `mapping_unknown`; IG also
defines `mapping_anonymous` and `mapping_written` for a gate that denies anonymous memory,
which node-agent does not turn on, and `mapping_other` stands for a reason node-agent does
not know) and, for `mmap_file`, the file path as
information. The verdicts come from their own kernel ring, so a `dlopen` loop in Audit
does not push out exec verdicts in the kernel. In node-agent they also have their own
bounded export queue (1,024 entries, its own loss counter in the telemetry loss report),
delivered to the same receivers: a long loop can fill that queue and drop mapping
verdicts, never exec verdicts.

Without an image index for the binding (no containerd snapshot, an unsupported root
filesystem, or a kernel whose overlay probe failed), IG refuses the gate. node-agent then
publishes the image-only exec section without it, and mappings are not judged. (IG also
refuses a section whose rules use `fromImage` without an index, so in practice this
applies only to a deny-all section: it is the only realistic way to reach this state.) The status reports this in
the `ExecMappingsNotEnforceable` condition (reason `NoImageIndex`, "mappings:
NotEnforceable (no image index)") with the number of bindings. The policy stays Ready. IG
keeps a binding's image set for the container's life (a revision does not build it
again), so the binding stays without the gate until its container starts again.
node-agent still asks for the gate on every publish of an image-only exec plan. A
transient failure to build the index (for example a containerd error) also ends in this
state. When a status has more conditions than the CRD allows (8),
`ExecMappingsNotEnforceable` is cut after `ExecRootMismatch` and before
`ExecLoaderAllowed`.

Known limits:

- Libraries that a device hook injects from the host are not from the image. For example,
  the NVIDIA container toolkit bind-mounts `libcuda.so` and `libnvidia-ml.so`. A Strict
  GPU workload cannot load them.
- Native code installed at run time is not from the image: `pip install` of a native
  wheel, a native addon built in a writable `node_modules`, a Java library that unpacks a
  `.so` to `/tmp`. Strict denies it.
- A file on a tmpfs that the workload can see (`/dev/shm`, POSIX `shm_open`) is a file,
  not anonymous memory: Strict denies it as executable code.
- Code that the workload copies or writes into memory itself runs: that is the anonymous
  class. The gate stops loading a file that is not from the image, not running code.
- Run new workloads in Audit first: the would-deny verdicts show these cases.

### Exec binding hold

IG's withdrawal of an exec route is terminal for the container's cgroup, so a
running container whose exec policy is removed and then added back would stay
without exec enforcement until it restarts. To cover a delete and re-create,
node-agent holds the route for a grace period instead of withdrawing it.

- **Setting.** `sandboxPolicyExecHoldGrace` (duration, default `5m`). `0`
  turns the hold off: the route is withdrawn at once, as before.
- **When a hold starts.** A valid configuration leaves a running container's
  binding with no exec policy while its committed plan has exactly one exec
  policy: the policy is deleted, its exec section is removed, it is set to
  `off`, or its selector stops matching. Discovery keeps such a container
  although no policy selects it any more (`holdKeeper`); its runtime identity
  is still checked, so an ended container retires. Discovery without the
  fence census selects a running container from its API metadata before its
  runtime identity is known: that test matches a held or held-to-be binding
  by pod UID, container name and kind; a test with the runtime identity
  matches only the full binding, so a restarted container is not kept. A binding whose
  protection is unconfirmed or whose cleanup is pending is not held (there is
  no healthy route to keep), and an invalid configuration keeps the
  last-good plan as before.
- **Route identity.** IG fixes a route's policy ID and root role at its first
  publication: a revision that changes either is terminal (G019). The policy
  ID node-agent publishes is the route's native ID
  (`CompiledPolicy.NativeID`): the Kubernetes UID of the first exec policy
  the route published, kept for the binding's life. The held policy and any
  later policy on the route (a re-created policy has a new UID) publish
  under it. Verdicts are still attributed to the current plan's policy
  (`FullVerdictDecoder` maps by plan, not by the published ID). Routes that
  never change policy publish their UID, as before. A re-created policy with
  another root role is refused by IG (terminal) as before.
- **What runs during the hold.** One allow-all exec policy (`default: allow`
  and one `allow` rule for the path `/.kubescape-exec-hold`: IG refuses a
  shared policy with no rule, and an allow rule under an allow default
  changes no decision) with a synthetic identity (kind `ExecBindingHold`),
  published under the route's native ID, the root role
  of the policy it replaces, in the class of that plan: Strict unless it was
  Audit-only (`ExecPlanAuditOnly`). The exec fence census classifies this
  held plan, so the fence child keeps its class and is not deactivated. The
  other sections of the binding follow the remaining policies as usual. The
  held policy is no policy's binding: no status counts it as protection.
  Every exec during the hold is allowed by the policy in force (allow-all):
  none is would-deny, so none taints the route. Under an Audit hold IG's
  census still counts an `ENTRY` (`kubectl exec`) while it runs, an unevaluated birth and
  a root or mount operation.
  A restore or switch after the hold does not judge again what ran under
  it: a process started during the hold that the restored policy would
  deny keeps running until the container restarts.
- **Costs.** A Strict hold still fails closed: an exec it cannot evaluate (a
  fault, a missing fact) gets `EPERM`, also in a pod that no longer has a
  policy. The held route keeps its binding slot on the shared node (see
  `ExecBindingCapacityExhausted`), and execs in the container keep paying the
  evaluation cost until the hold ends.
- **Same class back before the deadline.** An exec policy of the same class
  that selects the container again (a re-created policy, a re-added exec
  section) is published on the live route as an in-place edit, under the
  route's native ID. The hold ends once the exec section commits that
  publication (a failing network or file section does not keep it held, with
  or without the exec fence),
  and the policy reports Ready as for any edit. An exec publication that
  does not commit keeps the hold and its deadline.
- **Strict hold, Audit policy back before the deadline.** On a node that
  supports the [live exec mode switch](#live-exec-mode-switch-strict-to-audit),
  a held Strict route whose exec policy comes back as one Audit policy with
  the same root role is switched in place, like a same-class restore: the
  hold ends once the exec section commits the Audit publication. While
  another policy that selects the container fails (it may be Strict), the
  switch waits: the hold keeps its allow-all route, the exec policies
  report the wait in `status.error`, and the switch happens once every
  selected policy is valid, if that is before the deadline; otherwise the
  hold ends as below. Without the capability it ends as below
  (`ExecHoldModeChange`). A held Audit route whose policy comes back as one
  Strict policy with the same root role, on a node that can switch it
  ([Audit to Strict](#live-exec-mode-switch-audit-to-strict)), is switched
  in place when IG's census reads it eligible; the hold ends once the
  Strict publication commits. When the census reads Audit history the
  allow-all Audit hold stays and the switch is retried at each refresh
  (Ready False, `ExecModeSwitchRestartRequired` with the counts, "held
  allow-all"). When the census reads no history (a timeout or another read
  error, or an unstamped census with nothing else counted) the hold stays
  and the switch is retried the same way, but the reason is
  `ExecModeSwitching`, with no history claimed and no restart asked for.
  At the deadline the hold ends as `ExecHoldExpired`.
  Without the capability it ends as below (`ExecHoldModeChange`).
  Like a same-class Strict restore, the switch to Strict does not judge the
  execs that ran under the allow-all hold (see "What runs during the
  hold").
- **Hold ended with an exec policy present.** A policy back in the other
  class (IG refuses a class change on a live route, except the switch
  above), or one back after the deadline, is never classified or published on the route. The census
  classifies the binding Off (no plan); the fence keeps the child's
  last-good class until the withdrawal commits, so nothing is strengthened.
  The Off candidate keeps the pod's scope and Strict fallback from the
  policies that select the pod (the one that came back included), so the
  pod is not deactivated and a new child not yet classified still falls
  back to Strict when one of them may be Strict. The held route is then
  withdrawn (the fence child sealed first, set Off once the native
  withdrawal is confirmed). A withdrawal that does not commit is retried at
  the next refresh. When the native withdrawal committed but setting the
  child Off failed, only that fence step is retried at each refresh until it
  succeeds; when the native withdrawal committed but was not confirmed, the
  exec section is withdrawn again at each refresh, and the child is set Off
  only after a confirmed one. Until then the pod is not deactivated. The
  other sections are applied meanwhile. An exec-only binding owns nothing
  once its held route is withdrawn: it is not withdrawn again.
- **After a hold ended.** The deadline is checked at each refresh (every 5
  seconds), so with no exec policy present the route is withdrawn within one
  refresh after it, as without the hold. Once the held route is withdrawn,
  exec is terminal for the container: its census candidate stays Off and no
  exec plan is published for it, whatever selects it later, until it ends.
  An exec policy that selects it reports Ready False with reason
  `ExecHoldModeChange` (it came back in the other class) or `ExecHoldExpired`
  (the hold had ended), "restart the workload", at every refresh. The
  binding's other sections are still applied. A hold that ended because its
  policy came back is removed, so a later removal can start a new hold. The
  records are removed when the container's binding goes away.
- **Status.** Every policy that is not `off` and still selects the container
  (for example the policy whose exec section was removed) gets the
  informational condition `ExecBindingHeld` (reason `ExecPolicyRemoved`) once
  the held revision committed. Its message lists each held container with its
  class and the end time of its hold. The condition does not change Ready. A
  deleted policy has no status: if no other policy selects the container, the
  hold is visible only in the node-agent log (one Info line when it starts
  and one when it ends).
- **Known limits.** A hold and a route's native ID live in node-agent's
  memory: they are not kept across a node-agent restart (an exec route of a
  running container is not rebound after a restart anyway; see
  [Health](#health)). The held class comes from the plan node-agent last
  committed. A refused Audit to Strict edit leaves the binding unconfirmed,
  so it is not held. After an Audit to Strict to Audit edit, the Audit hold
  is refused like any Strict to Audit edit (`ErrExecFenceKeepsStrict`) only
  when the fence strengthened the child (no route of this agent when the
  Strict plan came). A hold that starts while a switch's fence step is
  pending is published with the switch intent, so the fence step goes on. While binding discovery fails, holds are
  not decided: a held route stays held (the held policy is not a deleted
  policy), also past its deadline, until a snapshot succeeds; the next
  refresh with bindings ends it as above.
  A restore in place after a hold (same class, or Audit to Strict) does
  not judge the execs that ran under the allow-all hold again: processes
  they started keep running, also when the restored policy would deny
  them, until the container restarts (by design, as for the same-class
  Strict restore; DESIGN 6.2).

### Live exec mode switch (Strict to Audit)

A running container's exec route keeps the class of its first publication
(IG freezes it). With the live exec mode switch, an edit that moves a
running container from Strict to Audit is applied in place, without a
restart and without a gap: everything that already ran was checked under
Strict, and Audit only removes denials. Audit to Strict has its own rules,
in [Live exec mode switch (Audit to Strict)](#live-exec-mode-switch-audit-to-strict).

- **Availability.** The switch needs a product object whose exec engine can
  change the class of a live route (IG's class-change capability) and an
  exec restart fence that can weaken a child after the commit (restartfence
  `CommitClassWeaken`). The compiled-in product image
  (`enforce-exec-shared:g19pkg128`, built from IG `6cd74946`) carries the
  image annotation `enforce-exec-shared-class-change: "1"`, and the engine
  asks the started node (`NodeEnforcer.SupportsClassChange`). Until the
  node starts, the engine answers with the annotation it read from the
  image's config at agent start: after an agent restart the fence refuses
  the publication of an interrupted switch under any plan but an adopted
  Audit one, so a binding may never start the node, and the status still
  reports `ExecModeSwitchInterrupted`. A node whose
  product engine does not start, or an adopted
  fence that cannot weaken a child has no switch: every Strict to Audit
  edit of a running container is refused as before and reports
  `ExecModeSwitchUnsupported`. Without an adopted fence (no exec restart
  fence, or one not adopted) the switch runs on the engine alone: no child
  carries a Strict handover, so there is nothing to weaken after the
  commit.
- **Rules may change in the same switch.** The new Audit policy can have
  other rules than the old Strict one (P1 Strict to P2 Audit in one edit).
  Everything that ran was judged by the policy in force when it ran; the
  switch judges nothing again. This is the owner's decision for both
  directions (the same holds for a Strict to Strict rule revision today).
- **When.** The controller sets the switch intent (`Plan.ExecClassChange`,
  `markClassChange`) on a binding whose committed exec plan is one Strict
  policy and whose new exec plan is one Audit policy with the same root
  role (IG refuses a root role change on a live route). The published
  policy ID is the route's native ID, so the same object, a re-created
  policy and a replacing policy are covered. A moment with two exec
  policies on the binding still needs a restart: delete the old policy
  first, then create the new one within the hold.
- **Order.** The census keeps the child's last-good Strict class and its
  handover; the fence marks the binding switching only for this agent's
  live Strict route. `BeforeReplace` admits the Audit publication, and the
  native update skips the refence other updates do
  (`BeforeNativeClassChange`): while the agent runs, its route decides;
  after an outage the fence denies (Strict, not handed over). Any other
  native change of a switching binding still refences. The exec engine asks
  IG for the class change at the route's next generation. After the commit,
  `VerifyAndMove` attests the exact Audit revision at that generation (an
  exec plan revision covers the policy and rule modes), then weakens the
  child to Audit bound to it (`CommitClassWeaken`) instead of `MoveChild`.
  The class the exec engine froze becomes Audit, so a later Strict edit is
  an Audit to Strict switch (below).
- **Draining.** IG refuses a class change while execs of the old revision
  are still in flight past its drain timeout. Nothing is published, the
  last-good Strict route stays, and the policy reports Ready False with
  reason `ExecModeSwitchDraining`. The switch is retried at each refresh,
  also when the policy's other sections (network, file, privilege)
  committed the Audit revision in the same refresh: the exec class and
  route come only from the exec section's own commit.
  For a held binding (its Strict policy was deleted and the allow-all
  exec hold runs) the Draining and Switching messages name the held
  allow-all route instead ("no exec policy is enforced while held") and
  claim no Strict enforcement. A binding whose protection is unconfirmed
  while its switch waits (a refenced child, a partial commit, a held
  census) gets the same messages without the Strict claim ("this
  binding's exec protection is unconfirmed").
  node-agent sets IG's drain timeout (`SharedRevisionDrainTimeout`, 3 s per
  attempt) below the bound of a live route's update (`FullOperationTimeout`,
  5 s); IG's default (10 s) would let that bound end the wait first, with a
  context error and a publication left pending instead of the drain
  refusal. A refresh holds the controller's lock while it publishes, so
  each container that does not drain adds up to about 3 s to that refresh.
  Every definite retryable refusal before the commit (a drain refusal, no
  free policy object, a RETRY command result) of an update of a live
  route, not only a switch, leaves nothing pending (IG discarded the
  staged object) and the last-good route stays; the next refresh publishes
  again, with no resume. A switch keeps the child's Strict handover
  throughout. Any other update refences the child before it publishes (as
  before this feature), so an update that does not commit (refused,
  unknown or pending) reports the binding `ProtectionUnconfirmed` (Ready
  False): the fence denies every exec of the container until a later
  commit hands the child back. A first publication refused this way stays
  pending and is resumed, so the binding is kept (stopping it would make
  IG refuse the cgroup's rebind). The executable-mapping gate's
  image-index refusal keeps its own retry.
- **Not committed.** IG reads the route back after a lost reply, a
  failed undo or a cancelled context. A revision it proves not committed
  (the route reads back as the previous one, or a publish command never
  reached the kernel; `fullruntime.ErrSharedRevisionNotCommitted`) is a
  definite refusal: IG released the staged object, nothing stays pending,
  the last-good route stays, and the route is not treated as possibly
  Audit (`TestSharedRevisionNotCommittedIsDefinite`). A reply that the
  program returned stands even after the context ended, so it is never an
  unknown outcome. This includes a revision stopped by the end of its
  context before the publish (while it waits for the slot's lock or for
  another stage, or during its own stage), or while it waits for a drain,
  if IG then reads the route back as the previous one. After a timeout the
  backend's check of the route gets its own time limit, so the binding stays
  confirmed (`TestSharedRevisionEndedByTimeoutKeepsLastGood`, and the refresh
  cut short in `TestExecSwitchDrainE2EKernel`). It is unconfirmed when that
  check ends after its limit, or when a withdrawal, the backend's close, or the
  caller's cancel or deadline comes before the check ends
  (`TestSharedLastGoodCheckEnds`). IG's route inspection takes no context, so
  a check that already runs is not cut short: a withdrawal waits for it, and
  its late result is refused. IG does not mark
  a stage that fails for another reason, a route it cannot read back, or a
  slot whose earlier revision is still undecided: node-agent treats such an
  error as one IG does not classify (next item), so the policy stops claiming
  the last-good Strict route although the kernel may still enforce it. A
  drain timeout is `ErrSharedRevisionDraining`, also a definite refusal.
- **Unknown outcome.** A switch publication whose outcome IG could not
  decide (`fullruntime.ErrSharedPublishUnknown`: the read-back failed or
  matched neither case; or an error IG does not classify) stays
  pending, with no claim of a Strict route: IG may already run Audit. IG
  reports the slot Degraded (`PublishUnconfirmed`, in the node's Degraded
  condition) until the route is withdrawn or recycled, and makes the
  session terminal after `ErrSharedPublishUnknown`, so that outcome is
  never finalized: the engine marks it `ErrPublicationLatched`, and the
  policy reports `ExecModeSwitchRestartRequired` at once (below), never
  "finalized at the next refresh" or "edit the policy back to Audit", in
  the message or in `status.error` (the backend's pending error is
  `PublicationLatchedError`, still `ErrPublicationPending` to callers)
  (`TestInvariants` "switch/unknown, latched"). The next refresh's resume
  is refused as `ErrSharedBindingWithdrawn` and the binding ends
  (`ExecBindingTerminalError`, unconfirmed unless the route's frozen
  class and both plans are Audit); the fence keeps the route as possibly
  Audit (its custody, and so its `maybeAudit`, lasts until the binding is
  withdrawn), so the child is not refenced. The ended binding's Check
  still runs: it fails while the kernel route differs from the last-good
  one, and the policy is never Ready. The controller keeps the switch
  state (ended) and reports `ExecModeSwitchRestartRequired` (or
  `ProtectionUnconfirmed`) with "the exec route may be Audit and
  protection is unconfirmed until the container restarts". Its message
  never claims the retained last-good bindings: only that clause is
  replaced, so the other facts (applied in part, pending counts) stay
  (`TestExecEndedUnknownReplacesOnlyRetainingClause`). The kernel may run the undecided revision
  until the container ends, so the engine keeps its route staging and the
  backend its verdict provenance (`FullVerdictCatalog.Retain`), also when
  a newer revision superseded it: its verdicts are still attributed
  (`TestSharedSwitchUndecidableRevisionEndsBinding`, `TestInvariants`
  "switch/unknown, then terminal"). A Strict edit after that is refused by
  the fence and still reports the ended binding, restart required
  ("switch/unknown, then terminal, then a Strict edit"). Otherwise, only
  for an error IG does not classify (reported `ExecModeSwitching` with the
  unknown outcome), the next refresh
  resumes it, or aborts it for a newer switch revision, through the
  class-change guard, so the child keeps its Strict handover. A resume refused
  before its commit does not resolve the earlier outcome: it stays unknown
  and pending. The fence treats the route as possibly Audit until a commit
  tells its class; an abort does not (IG cannot tell whether the dropped
  publication committed). Meanwhile a Strict edit is refused as over a
  committed Audit route (no refence), and the policy reports
  `ExecModeSwitching` with the unknown outcome, with no claim of a
  last-good Audit or Strict route: IG may run either. The pending
  publication is not finalized (that would apply the Audit edit just
  undone): for an error IG does not classify an edit back to Audit
  resumes it; after `ErrSharedPublishUnknown` only a container restart
  ends it. An Audit plan that commits
  makes the class known (Audit, so Strict still needs a restart, as for
  any Audit route); a container restart ends it. Until then the controller
  keeps the switch intent, as for a pending weaken step, also when the
  selection no longer qualifies for a new switch (a second Audit exec
  policy, a changed root role), and every refusal of that binding reports
  the unknown outcome, never the last-good Strict route. The fence refuses
  any other native update of the route meanwhile (also on the native-only
  path of a held census), with no refence: a class-change publication it
  did not prepare as a switch, or an update without the intent. A
  publication whose class-change guard refenced the child is sent without
  the intent (IG then refuses the class change), and a pending one is not
  resumed. The controller's own refence (an unconfirmed exec result, a
  failed attestation) is refused the same way: a switch that committed but
  whose check failed keeps its intent and retries the weaken, and a known
  commit without the intent ends the switch state. If IG commits but
  node-agent sees a protocol fault (its generation or catalog check), the
  fence still learns the route's class before the fault is returned (the
  committed class, or a possible Audit for a generation mismatch), so no
  refence follows; the binding stays unconfirmed for the record's life,
  and nothing stays pending. The publication table next to
  `publishLocked` (`pkg/sandboxpolicy/igbackend/sharedengine.go`) lists
  every outcome and context.
- **Fence step pending.** If the weaken step fails after the commit, the
  child stays Strict and bound to this agent's route: stricter than the
  Audit route, so only an agent outage denies. It is not refenced. The
  policy stays Ready (the Audit route enforces and attested), its message
  adds "exec restart fence still Strict for N container(s) until its weaken
  step succeeds" with the fence's error in parentheses, and
  `appliedGeneration` is left out while any binding of the policy has the
  step pending. Ready requires a successful attestation of the committed
  route: if the attestation fails, the child is not refenced either (the
  route may already run Audit, and a Strict child bound to no route would
  deny every exec under an Audit policy), but the binding reports
  `ProtectionUnconfirmed` (Ready False) and the step is retried at the
  next refresh. This holds only while the
  fence row shows the child Strict and bound to this agent's route: a
  child refenced by an older cause (a Strict update that failed before the
  switch) is bound to no route, so every exec is denied. That failure, or an unreadable row, reports Ready
  False with reason `ProtectionUnconfirmed` instead. Only a policy whose
  exec section is on that route is held back: a policy without an exec
  section on the same container (network or file only) reports its
  generation and no fence note. The intent is kept, so each refresh retries
  the step; the route already runs the Audit revision, so nothing is
  published again.
  The intent stays while the step is pending even when the selection would
  not start a new switch (a second Audit exec policy, a failed policy, the
  capability gone), as long as the exec plan is Audit only: the route has
  already switched. A later revision that fails then reports its own cause,
  never a switch reason or a kept Strict route. The fence learns the
  route's class from the backend at each commit (`NativeCommitted`), before
  any fence step after it can fail, so the following holds whatever stopped
  the weaken (it failed, the fence changed during the attestation, the
  prepared binding no longer matched): an edit back to Strict in this state
  is the Audit to Strict refusal (`ExecModeSwitchRestartRequired`), the
  route stays Audit, and the child stays Strict and bound, not refenced.
- **Agent restart.** The switch's state is in memory only. The reason below
  holds also when the policy's other sections committed in the same
  refresh (the binding is unconfirmed only by the kept Strict child). An agent
  restart before the weaken leaves the fence Strict with no route of this
  agent: the fence denies every exec in the container. A policy that is
  now Audit for such a container no longer needs a container restart: the
  new agent adopts the child and releases it after its own Audit route
  commits and IG attests it (the adoption-time release in the Audit to
  Strict Known limits; `ExecModeSwitching` until the release, the release
  wording until the republish). On a node that supports the switch, a
  policy with no exec section for such a container reports
  `ExecModeSwitchInterrupted` ("exec restart fence is
  still Strict for this container and this agent cannot change it; restart
  the container to apply Audit"). The agent cannot tell an interrupted
  switch from an edit made while it was down, and the message claims
  neither. After the weaken the child is Audit, and a restart ends as for
  any Audit container (`ProtectionUnconfirmed`, not rebound). A fence
  refusal while this agent's own Strict route is bound and serves (its
  custody cannot switch yet, for example a held census), or with an unknown
  fence state (the fence could not be read), is `ExecModeSwitching` with
  the refusal as cause, not Interrupted.
- **Reasons and precedence.** Highest first: `ExecModeSwitchInterrupted`,
  `ExecModeSwitchRestartRequired`, `ExecModeSwitchDraining`,
  `ExecModeSwitchUnsupported`, `ExecModeSwitching` (a switch that did not
  commit for another cause, for example IG's retryable refusal "no free
  policy object"; the cause is named in the message and the switch is
  retried at each refresh). A switch reason replaces
  the generic `NotReady` and a lower switch reason.
  `ExecModeSwitchInterrupted` also replaces `ProtectionUnconfirmed` when
  every unconfirmed binding of the policy is one the fence keeps Strict,
  and so does `ExecModeSwitching` when each is an Audit route over an
  adopted Strict child (`ExecFenceAdoptedError`). A
  node-wide cause, a refused section, the kernel runtime check, an
  unreadable witness and any other unconfirmed binding keep their reason.
- **Metrics.** `node_agent.sandbox_policy.exec_mode_switch.total` (labels
  `direction`: `strict_to_audit` or `to_strict`; `result`: `committed`,
  `weaken_pending`, `draining`, `failed`, `interrupted`, `unknown`,
  `unsupported`, and for `to_strict` also `tainted`) counts
  outcomes; a refusal is counted at each refresh that refuses it (once per
  binding, also when the refresh reconciles twice after a census read, and
  also for a held Audit binding whose Strict policy came back), and
  `weaken_pending` once per switch, only when the fence weaken is the one
  step left (not for a failed check or attestation). A binding that ended
  (`ExecBindingTerminalError`) ends its switch with no result.
  `node_agent.sandbox_policy.exec_mode_switch.drain_seconds` records how
  long each committed or draining switch publication took: the exec
  backend call only (timed inside `SectionBackend` for a mixed policy),
  without the other sections' work and without the fence and attestation
  steps.
- **IG refusals.** Matched with `errors.Is` on IG's sentinels.
  `ErrSharedRevisionDraining` (the route still busy with execs or forks
  past the drain timeout, or a retiring record still held) is
  `ExecModeSwitchDraining`. Any other `ErrSharedRetryableRefusal` is
  `ExecModeSwitching` (counted `failed`). Both keep the last-good Strict
  route. IG's taint census refusal (`ErrSharedClassChangeTainted`) comes
  only from an Audit to Strict switch (below).
- **Known limits.**
  - Drain liveness: an exec that never finishes (blocked on FUSE, stopped
    under ptrace) keeps the route busy, so that container never switches.
    It stays Strict and reports `ExecModeSwitchDraining` at each refresh
    until the exec ends or the container restarts.
  - An exec that started uncovered (for example in a task moved into the
    container's cgroup during the exec) froze the Strict class without
    holding the route. The switch does not wait for it, and its later
    interpreter passes are denied after the flip (fail-closed, one exec).
  - Audit to Strict: see its own known limits below.
  - The kernel side is tested with attached tests on x86 only (AL2023 6.12
    and 6.18 kernels). There are no arm64 attached tests yet.
  - Agent outage while a weaken is pending (owner decision, DESIGN Q4,
    fail-closed): the policy stays Ready with the weaken note while the
    child is Strict and bound to this agent's Audit route (R3's one
    exception). If the agent stops or crashes in that state, or between
    the commit and the weaken, the fence denies every exec of the
    container until a new agent releases the child under the Audit plan
    (the adoption-time release below; `ExecModeSwitchInterrupted` above
    for a plan without exec).
  - Drain wait under the controller lock (owner decision): a refresh
    holds the controller's lock while it publishes, so each container
    whose old revision does not drain adds up to 3 s
    (`SharedRevisionDrainTimeout`) to that refresh, for every policy.

#### Live switch invariants

Every state of a live switch keeps these rules. The publication table next
to `publishLocked` (`pkg/sandboxpolicy/igbackend/sharedengine.go`) lists
the states; `TestInvariants` (controller) and `TestPublicationInvariants`
(engine) check each rule on every state they can drive.

- **R1.** The fence never strips a Strict child's handover (a refence)
  for a publication or a fence step while the route may be Audit:
  committed Audit, a weaken pending, or an Audit publication of unknown
  outcome. The native update is refused instead. A withdrawal of the
  exec route (its teardown) is outside this rule: it removes the route
  the handover points to, and the exec hold governs that case. Why: a
  Strict child bound to no route denies every exec, which under an Audit
  route is an Audit binding that blocks.
- **R2.** A publication asks IG for a class change (`AllowClassChange`)
  only when the fence's class-change guard kept the child's handover for
  that same publication, and the guard keeps it only when the fence row
  shows the child bound to this agent's live incarnation at that moment.
  A child refenced earlier (a refused or unknown Strict update, a failed
  attestation) is not switched: the publication is refused as keeps-Strict
  with the deny-all reason (no handover), and nothing is refenced
  (TestFenceInvariantR2). Why: IG would otherwise switch the route to
  Audit next to a refenced child, the deny-all of R1.
- **R3.** Ready is True only after a successful attestation of the exec
  route that actually committed. The one exception is a pending weaken
  whose child is Strict and bound to this agent's attested Audit route
  (known limit: an agent outage in that state denies every exec until the
  container restarts, DESIGN Q4). The weaken note claims "the Audit exec
  policy is enforced" only in that Ready state, on current evidence: when
  the final Ready (after every override: NotEnforceable, an adopted link,
  FailClosedRate, an unreadable witness) is not True, or a binding with the
  weaken pending is unconfirmed now (its handover may be gone), the note
  keeps the pending weaken and its cause without the claim. The note is
  composed after those overrides, so none drops it: the message before it
  comes first and is cut only as far as the note needs (an override's long
  error), and the status error carries every weaken cause on every path
  (R7). Why: Ready, and the claim, must
  not survive a failed verification.
- **R4.** The status claims Strict enforcement only for a Strict route
  that is confirmed. One predicate (`strictConfirmed`) decides it for
  every message that can say so (`strictClaimPhrases`: the switching and
  draining messages, the owned keeps-Strict refusal, the Unsupported
  text). It requires a keeps-Strict refusal that is owned and known (the
  fence read the row and attests the child bound), no route that may be
  Audit (a switch committed before its weaken, an unknown outcome, a
  keeps-Audit refusal), no hold, and protection not unconfirmed now or
  since an earlier refresh. Otherwise each message takes its unconfirmed
  variant. At the fence, a read error in the census holds the census
  (it does not drop a switch as "not bound"), and a keeps-Strict refusal
  while the route may be Audit is unknown, never owned. Why: a Strict
  claim over a route that may audit, allow all, or deny all tells the
  operator the wrong risk.
- **R5.** The exec class of a binding comes only from the exec section's
  own commit (`installed.committedExec`, and the fence's native custody
  class from `NativeCommitted`), never from the whole binding's plan, and
  so does every exec-route claim in a policy's status (the weaken note,
  the mapping gate): it is made only for the policies exec committed.
  Why: another section can commit the new plan while exec keeps its old
  route, and the switch must still be retried.
- **R6.** A definite or retryable refusal leaves IG's route, the engine's
  live generation and its pending publication as they were before the
  attempt (a revision IG proves not committed included); an unknown
  outcome stays pending until a commit resolves it or the binding ends.
  The one exception is a first publication refused with a retryable
  refusal (a drain included) or still stale after every attempt, which
  stays pending so the binding is kept (IG refuses the cgroup's rebind):
  the binding is ProtectionUnconfirmed with that cause, and each refresh
  resumes it (`SharedPublishAttempts` attempts). A first publication
  refused otherwise (compile or admission error, a provenance mismatch)
  leaves nothing pending; the backend stops the binding, and the
  container's next bind is terminal (`ExecBindingTerminalError`). After a
  protocol fault on an update IG committed, nothing stays pending in the
  engine or the verdict catalog, so later publications still stage (the
  catalog commits the publication's provenance only when IG's generation
  matches; after a mismatch it commits none). After one on a first
  publication, the publication stays pending and the record is kept, never
  stopped: the binding is unconfirmed until the container restarts. Why: a
  refusal publishes nothing, and an unknown outcome may already run.
- **R7.** The status keeps the most serious claim: a deny-all refusal
  (keeps-Strict over no route, keeps-Audit), then the restart-required
  reason, then the cause. The message stays within 512 runes. The refusals
  come first, the deny-all one before the restart-required one, so a cut
  lands on what follows them. Then each switch message and the weaken note,
  whole or with its cause cut to the room left (at least 32 runes); one
  that does not fit is dropped and counted in a closing "+N more (see the
  status error)". The status error carries every switch and weaken cause,
  so a dropped cause stays readable there (TestInvariantR7SwitchCauses
  drives every combination). Known limits: the status error is bounded too
  (2048 runes), so with many long causes its last entries can be cut; and
  the two longest refusals together (several containers each) exceed 512
  runes, so the restart-required one is cut after the whole deny-all one.
  The status has no per-binding field for causes. Why: the bound cuts from
  the end, and a silent pending step hides lost protection.

Owner decisions on these rules:

- R1: a withdrawal (teardown) of the exec route is outside R1; the exec
  hold governs it.
- R6: a first publication refused as retryable, or still stale after every
  attempt, stays pending (the binding is kept; IG refuses a rebind). A
  first publication IG committed with a protocol fault also stays pending:
  the record is never stopped (that would withdraw the route) and the
  binding is unconfirmed until the container restarts.
- R7: the status error is capped at 2048 runes, so with many long causes
  its last entries can be cut; the two longest refusals do not fit 512
  runes together, and the deny-all one is kept whole.

Known limit (R3): a binding that ended (IG withdrew its route) while the
weaken was pending cannot be weakened, because the fence step attests the
live route first. The policy reports it ("before the exec restart fence
weakened the child"), never Ready or "enforced", until the container
restarts; an agent restart before then denies every exec in it.

### Live exec mode switch (Audit to Strict)

An edit that moves a running Audit container to Strict is applied in place
when nothing that ran under Audit can still act in it: IG's census of the
route reads no Audit history. Strict adds denials, so an exec that an Audit
policy let run unchecked (or reported as would-deny) must not keep running
under a Strict claim; such a container keeps its Audit route and needs a
restart. Execs that ran under an exec binding hold are not of this kind:
the hold is allow-all, they were allowed by the policy in force, and a
switch after a hold does not judge them again (see
[Exec binding hold](#exec-binding-hold), Known limits).

- **Availability.** The same product object as Strict to Audit (IG's
  class-change capability), a backend that reads IG's census
  (`ExecStrictEligibilityReader`, `BindingSession.ClassChangeEligibility`),
  and, with an adopted exec restart fence, a fence that can strengthen a
  live child in place and roll it back (restartfence `StrengthenChild` and
  `CommitClassWeaken`). Without any of them the edit keeps the refusal
  under [Operational facts](#operational-facts-and-what-is-unproven)
  (`ExecModeSwitchRestartRequired`, "cannot change class"), and no census
  is read.
- **When.** The same selection as Strict to Audit, mirrored: the committed
  exec plan is Audit, the new one is Strict with the same root role, no
  switch state of unknown outcome, and no pending rollback. Unlike Strict to
  Audit, either plan can be several merged exec policies (a Strict policy
  added next to a running Audit one; see
  [Several exec policies on one container](#several-exec-policies-on-one-container)).
  A new root role still needs a restart.
- **Eligibility first.** Before the fence census the controller reads IG's
  census of the route (`markStrictward`). The counts: live processes that
  Audit let run unchecked or reported as would-deny (IG's tainted,
  quarantined and unreadable tasks), untracked tasks, and whether the route
  has lasting Audit history (IG's sticky history: a root or mount change, a
  mapping-gate would-deny or an unevaluated birth under Audit since
  adoption, for the container's life), plus an unstamped census. An
  unstamped census (IG could not read the route's history:
  `fullruntime.ErrSharedClassChangeUnstamped`, in practice a missed `setns`,
  see the known limits) claims no lasting history and is unknown for its
  read only: it is never kept as the container's history, and a later
  clean census lets the switch run. IG's own census at the publication
  returns the same error: when IG also proves the revision not committed,
  that refusal is
  `ExecModeSwitching` ("the route's Audit history could not be read",
  counted `failed`), retried at the next refresh like any refused switch,
  never `ExecModeSwitchRestartRequired` and never a history claim. The
  census read before the publication (`markStrictward`, and a held
  binding's in `holdExec`) maps an unstamped census with nothing else
  counted the same way: the plain binding keeps its last-good Audit route
  ("could not be read", not counted as a restart), the held binding keeps
  its allow-all hold (not eligible this refresh), both
  `ExecModeSwitching`, retried at the next refresh. A census read error
  (an IG timeout, the spent switch budget, no committed route to census)
  is mapped the same way on every path (`censusUnread`): the plain
  binding, the held binding in `holdExec` and `markStrictward`, and a
  binding with a pending rollback, whose rollback state carries the
  "could not be read" cause instead of a second, last-good Audit part. The
  could-not-be-read state names the route the binding has (the held
  allow-all hold, an unconfirmed route, or the last-good Audit route).
  Only a stamped census whose
  counts agree with IG's verdict claims lasting history. Any of them keeps the last-good Audit
  route: no intent, nothing strengthened, Ready False with reason
  `ExecModeSwitchRestartRequired` and the counts ("Audit to Strict not
  applied: the container has Audit history (...); restart the container to
  apply Strict"), retried at each refresh (`to_strict`/`tainted`). The
  binding keeps its last-good Audit route, so its other claims are those of
  the keeps-Audit refusal.
- **Order.** Eligible: the plan carries the intent (`Plan.ExecClassChange`).
  The fence census keeps the child's Audit class and its handover (no
  refence, no `EPERM` window). Right before the publication the
  class-change guard (`BeforeNativeClassChange`) strengthens the child to
  Strict in place (`StrengthenChild`, handover kept). The exec engine asks
  IG for the class change; IG runs its census again at the commit. After
  the commit `VerifyAndMove` attests the Strict revision and moves the
  child to its generation (`MoveChild`). A child not bound to this agent's
  route is not strengthened: the publication is refused as keeps-Audit.
- **Refused after the strengthen.** IG's census refusal at the commit
  (`ErrSharedClassChangeTainted`, on a fresh publication a definite
  refusal: `ExecModeSwitchTaintedError`, nothing pending), a drain
  refusal, or any other definite refusal leaves the Audit route. On a
  resume of a publication whose outcome is unknown, the same refusal
  leaves that earlier publication pending (it may have committed Strict):
  it is reported pending (`ErrPublicationPending`) and handled as an
  unknown outcome below (no rollback, no `tainted` count). Any refusal
  of a later publication while an earlier outcome is unknown (FullBackend
  aborted the superseded one, which may have committed Strict) keeps the
  outcome unknown the same way. The kernel's refusal (IG's taint token
  moved after its census, or the cell was stale) carries the census that
  passed: it is marked (`ExecStrictCensus.KernelMoved`), counted
  ineligible, and the status says the kernel saw new Audit activity
  during the switch instead of listing zero counts. The controller rolls the
  child back (`RollbackClassStrengthen`): the fence attests the committed
  Audit generation (`AttestCommittedAuditGeneration`, outside its lock)
  and binds the child Audit to it (`CommitClassWeaken`). The status is
  `ExecModeSwitchRestartRequired` with IG's counts (tainted),
  `ExecModeSwitchDraining`, or `ExecModeSwitching` with the cause, each
  "last-good Audit exec policy enforced, retried at the next refresh". A
  rollback that fails keeps the child Strict over the Audit route
  (fail-closed: while the child is bound only an agent outage denies, and
  an unbound one denies every exec now) and is retried at each refresh,
  also after a later edit, until it succeeds. One that can never succeed
  (IG withdrew the route) is retried with a backoff, or the child is
  released ("Rollback retry" below). Meanwhile the
  status says so ("the exec restart fence keeps this container Strict
  until the switch's rollback step succeeds") and claims no Audit
  coverage, and Ready is False.
- **Unknown outcome.** A publication IG could not decide is not rolled
  back (the route may run Strict, and the child is Strict), and the status
  claims neither class (`to_strict`/`unknown`, counted once). A latched
  outcome (`ErrPublicationLatched`: IG made the session terminal) is never
  finalized: the policy reports `ExecModeSwitchRestartRequired` with "the
  exec route may be Audit and protection is unconfirmed until the
  container restarts". Any other pending outcome (`ErrPublicationPending`)
  keeps the switch intent: the policy reports `ExecModeSwitching` ("the
  publication's outcome is unknown ..., resumed at the next refresh"), and
  the next refresh with the same Strict plan resumes it through the
  class-change guard (the child stays Strict and bound, no refence, no new
  census). A plan that is no longer that Strict policy (an edit back to
  Audit) carries no intent: the fence keeps the strengthened child Strict
  and refuses it, and the policy reports `ExecModeSwitching` ("the edit is
  not applied until it is resolved: edit the policy back to Strict to
  finalize the switch, or restart the container"), never Ready. If IG
  latched or withdrew the binding meanwhile (`ErrPublicationLatched`,
  `ExecBindingTerminalError`), nothing can resume or finalize it: the
  switch ends and the policy reports `ExecModeSwitchRestartRequired`, as
  for a latched outcome.
- **Rollback retry.** Every pending rollback that can still attest (not
  ended, not released, no switch outcome unknown) is retried once at the
  start of each refresh, in one pass before any class-change census (a
  held binding's included), so the refresh publishes over the child as it
  is and a slow census never keeps a deny-all child for another refresh.
  An ended rollback is retried (with its backoff) or released when its
  binding is prepared. The rollback right after the refresh's own refused
  publication undoes that refresh's strengthen. Rollbacks run under the
  controller lock, which a start-gate bind takes within its work deadline
  (the NRI request timeout, 2 s by default, minus a 250 ms reply margin):
  all rollbacks of one reconcile, the retries and the own ones, share a
  cap of 500 ms of rollback time (`execRollbackLockCap`; their summed
  durations, not the wall clock of the publications between them), each
  at most 250 ms, so a reconcile's rollbacks never hold the lock past the
  bind's deadline (the census reads no longer run under it). Past the cap
  the fence is still asked, with a
  context already ended: a child it never strengthened (the publication
  was refused before `BeforeNativeClassChange`) needs no rollback and
  keeps its kept-Audit claim; a strengthened one stays pending, reported
  with the rollback wording, and the next refresh's retry runs it first,
  before any census. The fence's mark that it strengthened a child goes
  with the strengthen: a rollback that reads the child no longer Strict, a
  committed switch whose move failed (refenced, its route Strict) and a
  committed Strict to Audit weaken all clear it, so an ended custody of
  such a route is not `ErrExecFenceRouteGone`.
  Whether the child is unbound (every exec denied now) changes only when
  the fence read the child (`ErrExecFenceChildUnbound`,
  `ErrExecFenceChildBound`); a failure that did not read it keeps the
  last known state. Only a child this agent strengthened is rolled back: a
  publication that never reached the strengthen (exec held by the fence
  census in that refresh) asks no rollback and counts no switch outcome.
  The rollback stays pending, and the status keeps the rollback wording,
  while the census held the pod (no prepared binding to read) and while
  the child is Strict and bound to another owner. A strengthened child
  that was refenced since (Strict and unbound: every exec of the container
  is denied now) is rolled back too: after the Audit route's attestation,
  `CommitClassWeaken` binds and weakens it in one row update; until that
  succeeds the status says every exec is denied now.
- **Held bindings.** See [Exec binding hold](#exec-binding-hold): an
  eligible held Audit binding whose policy comes back Strict switches in
  place; an ineligible one keeps the allow-all hold until its deadline
  (`ExecHoldExpired`). While the rollback of an earlier attempt is pending,
  the fence's Strict child serves the container, not the allow-all route:
  the status states the rollback (every exec denied now, when the child is
  unbound) instead of the hold. At the deadline the hold's withdrawal sets
  that child Off too, as for any ended hold. A switch from a held route whose outcome is unknown
  is resumed with the Strict plan at the next refresh, with no census and
  also past the deadline (the publication is in flight), for at most one
  more grace (`ExecHoldGrace`). Still unknown then, the switch ends
  unknown (`ExecModeSwitchRestartRequired`, the route may be Audit or
  Strict: no claim either way) and the hold expires and is withdrawn,
  never left allow-all. The switch does
  not judge again the execs that ran under the allow-all hold.
- **Start gate.** See
  [The exec bind at StartContainer](#the-exec-bind-at-startcontainer): no
  class change runs in the NRI handler.
- **Status precedence** is the Strict to Audit one. The status never claims
  Strict while the route may be Audit, and never claims Audit coverage that
  the route or the fence does not give (`TestInvariants` "to strict/...").
- **Known limits.**
  - IG's census has one window: a task moved into an Audit container
    between the census and the commit is not seen (accepted by the IG
    owner).
  - A new root role needs a container restart, as for Strict to Audit.
  - IG withdraws the binding (`ExecBindingTerminalError`), or the
    route's native custody ends (`ErrExecFenceRouteGone`), after the
    switch strengthened the child: the withdrawn route cannot attest
    Audit, so the rollback fails. An unbound Strict child denies every
    exec; for one still bound to this agent the fence defers to IG, whose
    withdrawn route allows every exec unevaluated. The switch state stays (`execSwitch.rollbackEnded`, retried with a
    backoff that doubles from 10 s up to 5 minutes) and the policy
    reports `ExecModeSwitchRestartRequired` ("every exec in it is denied
    now, or none is checked ... restart the container") while the policy
    stays Strict. An edit back to Audit releases the child (below). The
    withdrawal is also read when the rollback's attestation fails
    (`FullBackend.AttestCommittedAuditGeneration`), because the fence or an
    unread census can refuse every publication that would report it. This
    is defence in depth: with the pinned IG, no path found in its source
    withdraws a committed route by itself while this agent runs (only this
    agent's own removal does, or a refused first publication, whose child
    was never bound).
  - An agent outage while a rollback is pending (the child Strict, bound
    to this agent's Audit route) denies every exec of the container until
    it restarts (fail-closed).
  - A strengthened child refenced while its rollback is pending (a held
    exec section whose route failed attestation) denies every exec of the
    container now, until the rollback's next attestation succeeds or the
    container restarts; the status says so and names the restart.
  - **Release of a Strict child after a revert to Audit.** A Strict
    child whose rollback can never attest a committed Audit route
    (refenced, or its route gone) is released when the binding's plan is
    Audit again, or has no exec, and no selected policy has the exec class
    Strict (enforce, or Audit with an exec rule overridden to enforce): a
    Strict policy that waits over an Audit hold (the plan is the hold's
    allow-all Audit one) never releases it. The pinned restartfence has no operation
    that sets a child Audit without an attested generation
    (`CommitClassWeaken` refuses generation 0), so
    `ExecFenceManager.ReleaseStrictChild` refences the child and commits
    it Off (`CommitPolicyWithdrawal`); the next census republishes it in
    the plan's class (an Off child takes the census class). This is not
    the general withdrawal, which still needs an authoritative Off
    classification. It is authorized only when all of these hold:
    - the child is one this agent strengthened, for this exact container
      incarnation (`fenceBindingID`);
    - the last census classified it Audit or without exec;
    - the route is a committed Audit route, or gone;
    - the controller found no Audit to Strict outcome unknown (R1: the
      route may be Strict, so the child stays Strict);
    - every selected policy was read.

    Between the release and the republish the child is Off and enforces
    nothing, which is what an Audit plan gives (Audit never blocks). The
    child counts as republished when a census shows it in its class: Audit
    for an Audit plan, Off for a plan with no exec. Until then the policy
    is Ready=False with
    "released; Audit exec policy pending republish", and Audit is never
    claimed before. A failed release keeps the child Strict and the
    deny-all wording ("every exec in it is denied now ... restart the
    container"), as does a plan that is still Strict. Its cause is the
    last release error alone (never one more per refresh), and its retries
    back off like an ended rollback's (doubling up to 5 minutes); a later
    release drops that error from the status.
  - A released child that meets a plan other than Audit or no exec (the
    policy edited back to Strict) with this agent's Audit route gone, is
    republished by the census in that class, with no exec route of this
    agent bound, so every exec in the container may be denied. It is
    never reported as released again (`execSwitch.releaseLost`):
    Ready=False, `ExecModeSwitchRestartRequired`, "restart the
    container". A child that a census already republished Audit, while
    this agent holds its committed Audit route
    (`ExecFenceManager.ReleasedChildKeepsAudit`), is not released any
    more, also when the policy is Strict again before the next refresh:
    it switches like any other Audit child (or stays Audit when it is
    unbound), and is rolled back like any other when IG refuses the
    commit. A released child is
    never rolled back: the fence no
    longer holds the child it strengthened, so a rollback answering
    "nothing to roll back" is not taken as rolled back. The state still
    clears when a census shows the child in an Audit or no-exec plan's
    class.
  - No rollback (`CommitClassWeaken`) and no release while a switch to
    Strict has an unknown outcome, also for a rollback pending from an
    earlier attempt: IG may still commit Strict on the route (R1). The
    rollback waits, stated with the unknown wording, and also when IG
    withdraws the binding (ended unknown, restart required).
  - A pending rollback survives a known Audit commit without the intent
    (the commit does not end it; the child is still Strict).
  - Status head: an Audit to Strict state that keeps no confirmed
    last-good Audit route (a pending or ended rollback, a released child,
    an unknown outcome) replaces "retaining existing last-good bindings"
    with "not every last-good binding is retained (an exec route may be
    Strict, Audit or withdrawn, see below)". The predicate is the one
    that disowns kept-route refusals (`keepsNoLastGood`).
  - A pending rollback, or a switch that ended unknown, is stated on every
    path of the binding's refresh, also one that publishes nothing (a held
    withdrawal, the policy cap, a fence withdrawal error).
  - Agent restart with a Strict child left behind (owner decision,
    adoption-time release). If the agent stops or crashes while the fence
    keeps a child Strict that the new agent cannot attribute to a
    strengthen of its own (after the strengthen and before the commit or
    the rollback, a rollback that failed, or a Strict to Audit switch
    killed before its weaken), the child stays Strict, bound to the dead
    agent's route or to none, and denies every exec. The rollback state is
    in memory only. A new agent adopts such a child at its first census of
    the binding (`ExecFenceManager.adopted`: Strict, not bound to the live
    incarnation, under an armed fence, with no custody of a child or
    strengthen record of this agent; a route published native-only while
    the pod's first censuses were held names no child, so the child is
    still adopted once a census commits; the census already matches the container
    incarnation, `fenceBindingID` and the child ID, and holds the pod on a
    mismatch). Under an Audit plan the fence admits the Audit publication
    over the kept Strict child (`beforeReplace`; still fail-closed: every
    exec refused), and after the commit `VerifyAndMove` releases it, never
    moves it, once IG attests the committed route Audit with nothing
    pending (`AttestCommittedAuditGeneration` under the lease) and this
    agent's custody of the route is a known Audit commit (not maybe-Audit):
    refence, then `CommitPolicyWithdrawal` Off, and the next census
    republishes it Audit. The fence does not know whether the child was
    Strict for a switch or for an earlier Strict policy, and need not: with
    the plan Audit and IG's committed route attested Audit, a Strict child
    is wrong either way. Until the release the status is Ready False,
    `ExecModeSwitching` ("every exec in it is denied until the release
    after the Audit commit; retried at each refresh"), also while the Audit
    publication is pending or refused (no attestation, refence or release
    runs then, R1) or committed and failing its health check; a failed
    attestation or release keeps the child Strict
    and is retried at each refresh. After the release the status is the
    release wording ("released; Audit exec policy pending republish") until
    the census republished the child. A Strict plan keeps the child (a
    Strict publication hands it over as before), unless this agent's known
    Audit route already committed over it: then every exec stays denied
    until that route attests, `BindCommittedAudit` binds the child to it as
    Audit in one row update, and the container switches to Strict, or stays
    Audit for its history (restart required). A plan with no exec
    withdraws it (Off). When IG refuses the container's exec binding for
    good (it withdrew the cgroup before), no Audit commit can release the
    child: Ready=False, "every exec in it is denied until the container
    restarts". A child met first by a held census under a Strict plan,
    then edited to Audit before that route took it over, is not adopted or
    released either (this agent's route is Strict, so no Audit commit
    would release it): every exec is denied until the container restarts, and the
    status says so. Each child state, plan and route, with the first census
    committed or held, is in `TestExecFenceReleaseTable`. Kernel evidence:
    `TestExecFenceSwitchKernel` phases `strengthen-kill`,
    `after-strengthen-kill`, `adopted-edit`, `kill` and `after-kill`
    (`fenceAdoptedReleasePhase`: exec runs again with no container
    restart).
  - A `kubectl exec` (or `crictl exec`) session in an Audit container
    blocks the switch while it runs (one untracked task). With runc or crun
    it leaves no lasting history, so the switch goes through after it exits
    (`TestExecHoldControllerE2EKernel` case `switch-untracked`, runc). The
    runtime's own private procfs mount is the one exception to look for: if
    IG's census at the commit falls between the mount and the moment IG takes
    its count back, that attempt is refused; the Audit route stays and the
    next refresh tries again.
    Three kinds of entry still leave lasting history, and the switch is
    then refused until the container restarts: an exec into a pod with
    `hostUsers: false` (exec enforcement refuses such pods anyway), a tool
    that joins the mount namespace through a pidfd (`nsenter --target` from
    util-linux 2.40), and an exec that itself changes a root or mount.
  - IG's census counts the tasks in the container's own cgroup. A task that
    moved to a child or another cgroup under Audit, or was started in one,
    is not counted: with no other history the switch commits, and that task
    keeps running whatever Audit let it run.
  - On a kernel booted with `preempt=full` or `voluntary`, IG can miss a
    `setns`, and any container can cause that with no privilege. IG then
    cannot vouch for any container's history: the node reports
    `SetnsStashMissed`, and every Audit to Strict switch on it is refused
    (`ExecModeSwitching`, "could not be read") until node-agent restarts.
    The containers keep their Audit route, so an edit to Strict does not
    enforce on them meanwhile; a container that restarts gets Strict.
  - A switch or restore after an exec binding hold does not judge again the
    execs that ran under the allow-all hold: a process the Strict policy
    would deny, started during the hold, keeps running until the container
    restarts (by design, DESIGN 6.2; as for the same-class Strict restore).
  - Kernel side: attached tests on x86 only (AL2023 6.12 and 6.18).

## Node-agent restart (privilege, network and file sections)

The node gadgets of the privilege, network and file sections keep enforcing when
node-agent exits (clean shutdown, SIGKILL or OOM). Each section runs one
long-lived instance per node on one shared state: its maps are pinned by name
with a versioned prefix (`sbx1_priv_`, `sbx2_net_`, `sbx1_file_`). node-agent's
`/sys/fs/bpf` is private to its container, so each node owner also pins the
state maps and the program links of its run under the host bpffs
(`/sys/fs/bpf/kubescape-sandbox/<section>/<run>/`, reached through the host root
mount), with a manifest of the published slots (policies, revision digest,
generation). Without a host bpffs, restart survival is off and a warning is
logged.

**One node-agent per node at a time.** Restart survival assumes that the
previous node-agent on the node has exited before the new one starts: the
DaemonSet must update with `maxSurge: 0` (the default). The start gate relies
on this too. When it cannot read the previous run's pinned sets, it refuses
the containers of pods that are Unselected, not start-gated or exempt. With
the NRI start gate on, it narrows that refusal to pods older than node-agent's
own container: a pod cgroup created after that container cannot carry a mark
of the previous run. With overlapping node-agents, the old one could still
mark newer pods, so do not set `maxSurge` above 0.

The narrowing applies only when node-agent read its own cgroup ID (the
watermark) at start and the pod's cgroup ID is strictly greater than it. In
these cases the pod is still refused:

- the watermark could not be read, or reads as the root cgroup (node-agent
  then logs "node-agent's own cgroup ID not read");
- the pod's cgroup ID is not resolved;
- the pod's cgroup ID is equal to or lower than the watermark, that is the pod
  is older than node-agent's container.

So after a node-agent restart in which the previous run's pinned sets cannot be
read, refusals of pods that predate the restart are expected; a refusal of a
pod created after the restart points at an unread watermark.

An inherited Strict pending mark is retired when this run proves the pod needs
no Strict mark for that section. It is also retired when the pod's cgroup is
gone, or when this run has committed an entry of equal or stricter class for
that cgroup in its running instance (with the start gate on, only after
Synchronize completed); that entry then supplies the protection. While any policy in a pod's scope fails to
compile (an errored namespaced or cluster policy, a class error or a compile
error), the pod's plan proves nothing, so retirement by classification stays
blocked. An errored cluster policy is in every pod's scope: until it is fixed,
no inherited mark of a live pod on the node is retired by classification. This
only over-enforces; fix the policy to let them go.

- **Restore.** At start each owner validates the pinned sets (manifest, section,
  boot, links and maps of the set) and restores the state maps of a valid set
  before its first instance starts. A set is removed at start only for a proven
  cause: another boot, an unfinished set (`_tmp`), a missing manifest, a pin the
  manifest does not list, or an ID, tag or layout mismatch. A set that cannot be
  read (an I/O error) is kept as an old set, not restored, until the section
  settles; so is an old set whose bindings map cannot be read. Their policies
  are not known, so every policy of the section reports them
  (`AdoptedLastGood` `Unknown`, `AdoptedLinkMissing`). A failed boot ID read turns restart survival
  off for this run and keeps every pin: the next run with a good boot ID
  decides.
- **Adopt.** The new instance re-opens the state and adopts what it finds: the
  published slots, their class (Strict or Audit) and the kernel bindings that no
  container of this run has taken over yet. Those keep enforcing what the
  previous run enforced; a container that binds takes its binding over. The run
  pins its own set; the old links go once the new instance is ready.
- **Settle.** Each section settles on its own, after a refresh with a complete
  binding snapshot where the controller built every binding's full plan (no
  policy error, no retiring binding, every pod cgroup found) and the section's
  own bindings and pod bindings all committed: a failing binding of another
  section or a failed status write does not hold it back. It drops the adopted bindings no container took over, frees the adopted
  slots this run does not use, and removes the old sets. If a section does not
  settle within two minutes, each adopted binding is decided from the current
  plan of its cgroup: it is dropped when that plan is now Audit (Audit never
  blocks), and kept when it is Strict or not known yet, for example while the
  binding snapshot keeps failing (fail closed). A binding whose cgroup has no
  plan of the section is dropped once a complete binding snapshot was seen (its
  policy was removed, or its container is gone); before that it is kept. While
  any stays, the section is degraded. A reload of a gadget before settle keeps
  the adopted state.
- **A failed restore.** When the state is not restored (another image, an
  unreadable set), the new instance starts fresh and the old sets keep
  enforcing until the section settles. Before that, each cgroup leaves an old
  set on its own (node-agent deletes its entry from the set's pinned bindings
  map): at once when it has a committed binding of this run or an Audit plan,
  and, past the deadline, when it has no plan and either a complete snapshot
  was seen or its policies are all gone from a complete policy listing. A set
  with no entry left is removed. So a Strict container whose new bind keeps
  failing stays enforced by the old links, and the other cgroups of the same
  set are not held by it (Audit never blocks). A set whose bindings cannot be
  read stays whole. On the restored path, the sets of an older run (another
  state) follow the same rule, also before the deadline and while the
  instance is not ready. A cgroup that leaves an old set is still judged by
  that set's entry of a bound parent (its pod cgroup, a subtree binding)
  until that entry is covered too: at once with an Audit pod plan; when the
  pod has no pod plan, past the deadline once a complete snapshot was seen or
  its policies are gone from the listing (fail closed until then). A pod
  entry whose Strict bind stays pending keeps judging its containers until
  the section settles. When the
  cgroup's wanted plan is Strict, only a committed Strict binding covers it.
  Status reports the old sets as adopted, from their pinned bindings and
  manifests. A gadget that fails 3 first starts on a restored state (not for
  attach capacity) gives that state up the same way: the next start is fresh,
  and the old sets follow this rule. The deadline keeps an adopted binding by
  the last plan the controller asked for, bound or not; a section that the
  plan stops using is withdrawn, also when its last bind failed, so it forgets
  that plan.
- **Removed policies.** Adopted bindings whose policies are all gone have no
  policy status to report them. The node reports them: the gauge
  `node_agent.sandbox_policy.adopted_without_policy` (attribute `section`)
  counts them, and a warning is logged when the count changes. Past the
  deadline they go once a complete policy listing no longer names any of their
  policies (by UID, or by namespace and name: a policy created again under
  the same name keeps them), without waiting for the whole node to converge (a broken policy
  elsewhere does not hold them); a failed listing removes nothing. A section
  left with no plan and no instance settles the same way. A policy that is
  still listed but no longer uses the section, or is off, still waits for a
  converged refresh or a complete snapshot.
- **Status.** While adopted bindings still enforce a policy, its node status has
  an `AdoptedLastGood` condition with the section, slot, revision, generation,
  digest and number of adopted bindings: the revision that actually runs. Past
  the deadline its reason is `SettleDeadlinePassed`, and so is the reason of the
  policy's `Degraded` condition (`True`), except after fail-closed checks (`FailClosedRecent` stays the reason and the deadline is added to its message); a `VerdictsSuppressed` or `WitnessUnknown` message is kept in the deadline message. Each status read checks the links of the previous run's pinned
  sets again (by link and program ID, at most every 5 s); a link that no
  longer runs its program makes the condition and Ready `Unknown`
  (`AdoptedLinkMissing`). In the restored path the old sets that ran on the
  restored maps are removed as soon as the new instance is pinned; from then
  on `AdoptedLinkMissing` covers nothing, and the running instance's own link
  check (`Attached`) protects the adopted bindings. The `RestartSurvival`
  condition is `True` (`Pinned`) only when every section the policy uses
  survives a restart; `Unknown` (`PinPending`) while a section is not pinned
  yet; `False` when the last pin failed (`PinFailed`), when nothing survives
  (`NotPinned`), or when some sections do not (`PartlyPinned`: exec is never
  pinned). A policy with ContainerProfile sources counts as using exec, also
  without an exec section.
- **Restore checks.** A pinned state is restored only into the gadget image
  that pinned it (the manifest records the image digest) and only when its
  state maps carry the section's current prefix; otherwise the first start
  begins fresh, the old links keep judging until Settle, and the old layout's
  state pins are removed. Sets are ordered by the run that pinned them (the
  manifest's start time, from the boot clock, so a wall clock step cannot
  reorder them; a start later than the boot clock now, from a development
  build that wrote the wall clock, sorts as the oldest). Each old set keeps a link per hook; over 6 old sets
  (unreadable ones count too), the oldest sets go, but only a set whose
  cgroups a newer set all binds. Other sets stay, and if a hook then fills
  up, the new instance's attach is refused (`AttachCapacity`, fail closed).
  The newest readable set is never removed. The manifest's identity fields are written once; its slot list
  is rewritten after each publication, so the manifest map is not frozen.
- **A section that loses its last policy.** When no policy uses a section any
  more, it starts no instance; its old sets are reported (from their pinned
  bindings) until the first converged refresh, which removes them and resets
  the restored state.
- **Capacity.** While the adopted links and a new instance overlap, each hook
  carries two links of the section (within the budget of 8 per family per
  hook). A new instance refused with `E2BIG` is a typed `AttachCapacity`
  NotReady with backoff; it never drops the adopted state.
- **Cleanup.** With the feature off, or a section image unset, node-agent
  removes the pinned sets (and the section's `sbx1_priv_*`, `sbx2_net_*` or
  `sbx1_file_*` state map pins) at
  start. A section whose image is set but which is unavailable (a failed host
  check) keeps its pinned sets: their links may still enforce, and its status
  says they are kept. At shutdown, node-agent removes them when its DaemonSet
  is gone or being deleted (an uninstall): no next node-agent would take them
  over. The sandbox closes first on SIGTERM, and the pins go as soon as the
  refresh loop stops, before the status writes and the gadget close (also
  when the loop does not stop within the shutdown time; a set that loop
  still pins after that stays until the node reboots); the running links
  stay held by the process until it exits. node-agent watches its own DaemonSet while it
  runs, and decides at the start of shutdown, before its RBAC can be removed:
  one fresh read (2 s at most), else the watched state. A DaemonSet recreated
  under the same name (another UID) keeps them. A DaemonSet rename, or a
  delete and recreate, counts as an uninstall for the old pods: they remove
  the pins, and the new pods report `RestartSurvival` `False` (each status
  read checks the set directories again). A rolling update, an eviction
  or a crash keeps the DaemonSet, so the pins stay. When neither the read nor
  the watch knows, the pins stay (fail closed).
- **Cleanup with the NRI start gate enabled.** The rules above apply on a
  node that has not run the start gate since it booted (the default). They
  change while `sandboxPolicyStartGateEnabled` is set (see
  [Enabling the start gate](#enabling-the-start-gate)), and also while the
  node holds the **start gate record**: the directory
  `/sys/fs/bpf/kubescape-sandbox/start-gate-ran` on the host's bpffs.
  node-agent writes it before the gate can mark anything, so it is there whenever a
  Strict pending mark may have been pinned. Like the pinned sets, it outlives
  node-agent's restarts, crashes and uninstalls, and it goes on a reboot.
  Only the authorized lift below removes it, after it verified that no
  section set is left. So turning the key, or the whole feature, off after
  the gate ran keeps the rules below until that lift or a reboot. A record
  that cannot be read (any error other than "does not exist") counts as
  present. Without a host bpffs nothing is pinned, and the rules above
  apply. While the rules below apply, the privilege, network and file
  sections' pinned sets may hold a Strict pending mark, so only an
  authorized uninstall removes them. The HTTP gateway redirect's pins are not a section
  (the start gate never covers HTTP): they are removed as before, on the
  feature off and on every uninstall.
  - With the feature off (the key is then off too, so only the record
    applies), node-agent keeps the section sets at start and logs "restart
    pins kept".
  - A section whose image is unset keeps them too. Its status is still
    `<Section>NotConfigured`, and the start gate treats the section like an
    unavailable one whose sets were kept: it cannot clear a previous run's
    Strict mark for a cgroup at or below the watermark.
  - A deleted DaemonSet removes them at shutdown only after the lift below.
    Without it node-agent reports "sandbox uninstall without an authorized
    fence retirement: the sections' pinned sets are kept until the node
    reboots".
  - **The lift.** With the exec restart fence active and
    `nodeAgent.sandboxPolicy.fenceRetirement` on, the `FenceRetirement`
    consumer lifts the sections after it retires the fence (or finds no
    graph), before it writes this node's `Retired` or `NoGraph` entry:
    1. It sets each section's stop-pinning latch, so no set or manifest is
       pinned or rewritten after it. No new section instance starts either
       (its loader would pin the state maps again): the running instance
       keeps enforcing, and a policy change or a recovery that needs a new
       instance fails with `ErrPinningStopped` and is reported as failed,
       never as applied. Start-gate pod marks are
       refused (they would not outlive node-agent), so the gate refuses the
       pods that need one. `RestartSurvival` reports the section not
       pinned.
    2. It removes the sets under `/sys/fs/bpf/kubescape-sandbox/<section>/`
       and the sections' state map pins.
    3. It checks that none of them is left. The gateway redirect's pins go
       at shutdown, with the rest.

    A failure at any step, or no host bpffs, writes `Failed`
    (`SectionLiftFailed`) and is retried every 10 s. The entry is never
    `Retired` or `NoGraph` while the lift fails, so the pre-delete hook
    waits and then times out. The fence stays retired, and the section sets
    stay.
  - A request that fails its checks (`Refused`) lifts nothing. With the
    fence dormant no consumer runs, so nothing lifts: the sets stay until
    the node reboots.
  - **When an uninstall kept the section sets** (the report above, or a
    `Failed` `SectionLiftFailed` entry that never cleared), their links keep
    enforcing the last policies with no owner. To remove them, either
    reboot the node (bpffs does not survive a reboot), or, once no
    node-agent runs on the node, remove them as root on the node:
    `rm -r /sys/fs/bpf/kubescape-sandbox/privilege
    /sys/fs/bpf/kubescape-sandbox/network /sys/fs/bpf/kubescape-sandbox/file`,
    and any `sbx1_priv_*`, `sbx1_net_*`, `sbx2_net_*` or `sbx1_file_*` pins in
    `/sys/fs/bpf` (break-glass step 5). Remove whole directories: removing
    only some pins leaves links attached.
  - **Registration.** The start gate registers with NRI only while
    node-agent holds its lifetime lock: an exclusive `flock` on
    `/run/kubescape/sandbox-agent.lock`. The container's `/run` must be the
    host `/run` itself, the same directory (device and inode) as the host
    root mount's `/run`; a `/run` bound from a subdirectory is refused. It is
    taken on the first registration attempt that can take it and held until
    the process exits, so a second node-agent on the node does not register
    while the first runs.
  - After a lift, registration is refused: the release is being
    uninstalled, and a mark would not outlive node-agent.

Not covered:

- A pod that starts while node-agent is down is not enforced until node-agent
  is back and binds it. A restarted container of an existing pod is covered
  through the pinned pod cgroup bindings. With the start gate enabled and
  the runtime's `required_plugins` naming it (containerd 2.2 or later), the
  runtime refuses container creates until the gate registers, so such a
  pod's containers start only once the gate can judge them (see
  [Real-runtime run](#real-runtime-run-a-restart-with-required_plugins)).
- Another loader of the same gadget on the node (a surge pod, `ig run`) shares
  the pinned state. This assumes one node-agent per node at a time, as a
  DaemonSet runs it.
- A node-agent killed (SIGKILL) during an uninstall before it decided cannot
  remove its pins: they stay until the node reboots or a node-agent with the
  feature off starts (with the start gate built, until the node reboots or
  an authorized lift).
- Verdicts produced while node-agent is down are lost. After a restart, the
  old sets' programs still write their verdicts to ring buffers that no
  process reads: node-agent counts those denies (from each old set's counter
  map, by ID) as lost verdicts, so the policy shows `Degraded`
  (`VerdictsSuppressed`), and the note names the old sets' share. The count
  starts at node-agent's first read of each set: denies before it (while
  node-agent was down) are not counted. An old set whose counters cannot be
  read, or that is not validated, makes the lost-verdict count unknown
  (`VerdictLossUnknown`), never zero.
- The pinned sets kept for an unavailable section (a failed host check) are
  not pruned while the section stays unavailable: there is no owner to remove
  Audit or removed-policy cgroups from them. They keep the last enforced
  policy until the section is available again, or the node reboots.
- The exec section (the Inspektor Gadget engine) is not pinned.

## NRI start gate: exec bound before the container starts

The NRI start gate is in release builds and is off by default;
everything below applies only when it is enabled. With it off, node-agent is
unchanged: no plugin, no exec bind at start, no prestart registry, and the
exec lease source refuses a task that is not Running, as before.

### Enabling the start gate

Set `sandboxPolicyStartGateEnabled: true` (default `false`). It requires
`sandboxPolicyEnabled`: the configuration is refused at start without it.
With the key unset, node-agent never creates the plugin or dials NRI, the
status lists no start-gate state. The sections' pinned sets follow the
cleanup rules of a node without the gate only while no start gate record
remains from an earlier run with the key set; with one, they follow
"Cleanup with the NRI start gate enabled" until an authorized fence
retirement removes it, or the node reboots. With the key set, node-agent
enables the gate once, before the sandbox service starts. If that fails (for
example, `/host/proc` is not a procfs of node-agent's PID namespace),
node-agent logs "enabling the sandbox start gate" at Error level and runs
without the gate: it never registers with NRI, and the status claims no
start-gate protection. node-agent first runs the checks that cannot pass
later on the same node (a privilege, network or file section, and the
`/host/proc` check above); a node that fails them gets no record. Then,
before anything that can mark a pod, it writes the node's start gate record;
if it cannot (no host bpffs, or the write fails), it does not enable the
gate. The key turns on the cleanup rules of
"Cleanup with the NRI start gate enabled" in
[Node-agent restart](#node-agent-restart-privilege-network-and-file-sections)
from the start, whether or not the gate then starts; the record keeps them
on: turning the key off later does not turn them off until an authorized
fence retirement lifts the sections, or the node reboots.

**Runtime support: containerd 2.0 or later.** The gate's NRI `Configure`
needs the runtime's plugin request timeout, which the runtime sends only when
it is built with containerd/nri v0.7.0 or later. containerd 1.7 is not
supported: upstream 1.7.25 and earlier, and distribution builds that link an
older NRI (for example Debian's `1.7.24~ds1`), send none. The gate then refuses
every connection ("start gate: runtime containerd <version> request timeout 0s
leaves no work budget") and stays `Unavailable` (fail closed). With a startup taint set
(`sandboxPolicyStartGateStartupTaint`), it is then never removed, so the node
takes no new pods that lack a matching toleration. Upstream containerd 1.7.26 and later are built with a newer NRI,
but are not tested and remain unsupported. The runtime's `required_plugins`
needs containerd 2.2 or later (below).

**Rollout note: running Strict pods.** When the gate is enabled, its first
NRI `Synchronize` marks the pods already running on the node that a Strict
policy selects. A container of such a pod without an exact binding (one the
controller has not bound to its own entry) was unjudged before: its execs
and the sections' checks ran without a Strict verdict. With the gate, the
pod's Strict pending mark covers it, and what Strict denies fails with
`EPERM`, until an entry of equal or stricter class is committed for it.
Before enabling the gate on a node, check that its Strict policies bind
every container they select, or move those policies to Audit first.

### The exec bind at StartContainer

containerd creates a container's task, calls the NRI `StartContainer` hook
with the init's host PID, and only then starts the task. At `StartContainer`
the cgroup holds one process, `runc init`, so IG's root-task adoption (one
thread group, the init's) succeeds. A bind after the start loses that race as
soon as the entrypoint forks (`AdoptionIdentity`). With the gate, for a
Selected pod with exec rules, `StartContainer`:

1. confirms the pod's sections as before (no new mark);
2. builds the container's binding from the NRI payload (container ID, init
   PID), the pod informer (labels, namespace labels, container kind) and
   `/proc` (the init's cgroup, which must be a child of the pod cgroup, its
   cgroup ID and its mount namespace), reading the init's start time before
   and after, so a reused PID is refused;
3. records it in the prestart registry and binds it through the controller
   for this container only (no full reconcile, no status write); the
   controller lock is taken with the work deadline, because a refresh holds
   it across API lists;
4. with the exec restart fence active and adopted, commits this container's
   classification into its pod's fence census first (`PreparePod`: no reset
   of the other pods, and the pod's other rows are kept);
5. publishes the exec route; with the fence, the handover
   (`VerifyAndMove`) attests the committed native generation and moves the
   fence child to it;
6. attests the exec route again, read-only (IG's protected-generation
   check, no image re-scan);
7. replies only after all of that: Activate committed the exec route (the
   exec section committed the plan and IG adopted the init), the handover
   and the attestation passed. A nil error alone is never confirmation.
8. when the confirmed route is Audit (`ExecBindResult.ExecAudit`), classifies
   the pod again: if a policy edit or a pod or namespace label change
   moved this container's exec class from Audit to Strict meanwhile
   (`PodClassification.ContainerExecStrict` false at admission, true now:
   an exec policy selecting the container in enforce mode, or with an exec
   rule or default overridden to enforce),
   the start is refused, the container's exec binding is removed (it never
   starts, so no refresh switches or reports it) and the pod's gate state is
   faulted. The kubelet retries, and the new container starts Strict. Only
   where kubelet retries the start: an ephemeral container (`kubectl
   debug`) or a container whose restart policy is `Never` (its own
   `restartPolicy` when set, which overrides the pod's, else the pod's; a
   sidecar init container is `Always`; a container-level `Never` counts
   even with `restartPolicyRules`, since a refused start has no exit code
   a rule is sure to match) would fail for good, so it is admitted on its Audit
   route with an error report and left to the live switch
   (`PodClassification.StartRetried`). A change of another
   section (an enforce network policy that makes the pod gate-Strict) or of
   a sibling container's exec policy does not refuse the start. A
   classification that is Unknown at this point (an informer miss, the
   deadline) admits the container on its Audit route with an alert and an
   error report: an Audit exec binding never blocks a start (OD-4(b)). The
   alert is `UnknownPod` (or `BrokenPolicy`), and the error report ("admitted
   on its Audit exec route") goes to the agent's diagnostic log. If the
   configuration did move to Strict, such a container stays Audit until a
   live switch to Strict succeeds: the next refresh's switch moves it
   when it is eligible. Audit history blocks that switch until the
   container restarts when it is lasting, for example a root or mount
   change (see the switch's known limits). No class
   change runs in the NRI handler.

A container of the pod that no exec policy selects (for example an init
container under `containers: ["*"]`, or a sidecar outside the policy's
container list) has nothing to bind and is admitted. The decision comes from
the controller's own policy selection, with every policy in scope valid; an
invalid policy in scope is an unknown selection and refuses a Strict pod.
With the fence, such a container is still put into the pod's census, as Off,
before it starts: a container missing from the census of a pod with exec
scope falls under the pod's Strict fallback, which the fence denies.

Any missed step fails closed: a census that does not commit publishes
nothing; a publication, handover or attestation that fails leaves the
container without a confirmed exec route. Its fence child stays, or is put
back, under the fence (an attestation that fails after the publication
refences it), which denies the exec of a Strict child. The outcome then
depends on the pod (see Outcomes below): a Strict container's start is
refused, and an Audit container is started, recorded and reported
(`NotStartGated`). If the attestation fails and the refence fails too,
neither the route nor the fence is established: the binding is marked
protection-unconfirmed, the bind returns an error naming both failures, and
nothing reports the container protected. A Strict container is then refused
like any failed bind, so it never runs in that state; an Audit container is
started as `NotStartGated`, and the next refresh attests the binding again.

Every step is bounded by the gate's work deadline (the runtime's NRI request
timeout, 2 s by default, minus a 250 ms reply margin). The shared exec node is
started when node-agent starts, before the plugin registers, so the first
bind does not pay its BPF load (several seconds).

**A section instance start never holds a handler.** A privilege, network or
file section starts its node instance (gadget init, LSM attaches, publish)
under the section's lock: the first one when the first policy of that section
arrives, and again to replace an instance that is not ready. That took 1.6 to
2.6 s on the VMs measured, longer than the work budget. While a start holds
the lock, these handler steps do not wait for it:
- the pod mark (`RunPodSandbox`, and the marks of `Synchronize`), the create
  bind and the unmark answer at once with `section instance starting; retry`
  (`sandboxpolicy.ErrSectionStarting`) and write nothing: a refused unmark
  keeps the mark, which keeps denying. The read-back is `Faulted` with that
  reason;
- the handler refuses the pod with that reason, in milliseconds, so it does
  not wait for its work deadline and does not overrun the runtime's timeout.
  A refused mark reads "not marked: strict section file: mark failed: file:
  section instance starting; retry"; a refused create bind begins with
  "refused: not confirmed: start gate: the bind was not tried: section
  instance starting; retry" and goes on with one line per section that
  answered so. An Audit pod is refused too (D3(a));
- the kubelet retries the create, and the retry after the start is marked
  and bound as usual;
- a `Synchronize` whose marks meet a start fails at once (D10(a): the plugin
  does not register) where it could wait for the start before. The plugin
  reconnects after 1 s (doubling up to 30 s), and with `required_plugins` the
  runtime refuses creates until it has registered (fail closed).

The handler's read of a previous run's pending marks (`AdoptedPending`, asked
for Unselected, exempt and no-section containers too) answers without the
section's lock once restart survival has settled (no previous run's mark can
remain), so a start does not refuse those containers. Before it settles, right
after a node-agent restart, the read errs at once with that reason during a
start, and every such container on the node is refused until the start ends.

Known limit: on a node without restart survival (no host bpffs pin root),
restart survival never settles, so that lock-free answer is never enabled.
There, pods that no policy selects and exempt pods are refused with
`ErrSectionStarting` for the length of each section's instance cold start,
though the answer under the lock would admit them. This fails closed and is
retriable: the kubelet retries the sandbox or container, and the retry after
the start is admitted.

The exec bind at `StartContainer` (`Controller.BindStarting`) takes the
controller lock with its work deadline; while any section's instance start
holds that section's lock, it gives up at once with the same reason instead
(a Reconcile, or a section `Replace`, that holds the controller lock may be
waiting for the start), and the container is refused as for any failed bind.

A refresh's pod bind holds the gate's write lock from its pod cgroup lookup to
the end of the bind, and that bind may wait for a start. A mark, create-bind
or unmark job that finds the write lock wanted or held refuses at once with
"start gate: a refresh's pod bind holds the gate's write lock: section
instance starting; retry" while a section's instance start is running, and
otherwise waits for the refresh as before (bounded by the handler's work
deadline). A release is never refused: the handler waits for it as before,
but once 100 ms have passed it stops waiting while a section's instance
start is running and answers "release queued, not awaited". The release
still runs: the sandbox is already tombstoned and released, and the
pod's jobs run in order, so a later mark of the pod runs after it. A mark,
create-bind or unmark job that is still queued behind another job of its pod
(such as that release) 100 ms after its handler began waiting, while a
section's instance start is running, is taken off the queue without running
and refused with "start gate: queued behind another job of the pod during a
start, not run: section instance starting; retry", so it does not wait for
its work deadline either.

Nothing is admitted on any of these refusals: a pod that was not marked or
bound is refused, as for any failed mark, and a refused job calls no backend.
A call that finds the section's lock held by anything other than a start
waits for it as before. Logs:
- each handler wait ("sandbox start gate wait": the job, how long it waited,
  why it stopped, and its `stage`, still queued or running its backend call)
  at debug level, or at info from 500 ms;
- each start ("instance start held the section lock": how long, and how many
  pod gate calls it refused) at info from 500 ms or with a refusal;
- each refresh's hold of the write lock ("refresh held the write lock": how
  long, how many jobs it refused, and the total) at info from 100 ms or with
  a refusal. How long an ordinary refresh holds it is not measured yet; this
  log measures it.

**Outcomes.**

| Pod | Bind confirmed | Bind refused, failed or past the deadline |
|---|---|---|
| Strict | started | start refused (the container fails to start) |
| Audit | started | started, reported; start-gate state `NotStartGated` with the reason (for example `ExecBindingCapacityExhausted`, owner OD-4(b), or an IG terminal refusal) |

The bind is made for the classification the container was admitted on: the
same policy configuration (a digest of each policy and class object's kind,
namespace, name, UID, generation and spec, the cluster CIDRs and the
configuration error; status writes and a refresh that relists an unchanged
configuration do not change it), the same pod and namespace labels, and no
Strict selection the classification did not count. A relist that failed
after the classification counts as a move (the digest covers the error), so
the fresh classification is Unknown and refused. If any of these moved,
nothing is published, the container's start-time registration is dropped,
and the container is admitted again on a fresh classification (for example, a
pod that became Strict with exec rules is then refused without the active
fence). If it moves again during the same start, one final classification
goes through the same admission steps, its sections' read-back included (an
unavailable section is refused, Audit too), without a third bind: Unknown, or
Strict with exec rules, is refused; Audit with exec rules is started without a
start-time binding, recorded and reported like a failed Audit bind, with any
pending section named; a pod that no longer has exec rules, or is no longer
selected, is admitted as any other start. Such an Audit container has no
start-time registration left, so its exec route comes only once the API
reports the container Running, and its status claims no protection until
then. With the exec restart fence, an Audit container started without its
start-time binding (a failed bind, or a bind stale twice) first gets its own
census row, its exact classification (Audit, or Off when no exec policy
selects it), and nothing is published. The pod's fence fallback can be Strict
while the gate admits the pod as Audit (an Audit policy with ContainerProfile
sources is possibly Strict for the fence), and a container the census does not
list falls under that fallback, so without the row its exec would be denied
once a sibling prepared the pod. If the row cannot be written, the container
still starts (Audit never blocks its start; refusing it would block more, and
weakening the pod's fallback would fail open for its Strict siblings), and the
report and the status say that its exec may be denied by the fallback until it
is bound after start. Known fail-closed window: a container's Off
classification (its pod had no exec scope) is kept until the next full
refresh, even if a configuration change in between gives the pod exec scope;
if the container is then an Audit container whose start-time bind is refused
before its census row is rewritten, its exec is denied by the pod's fallback
until that refresh. A failed Audit exec bind is recorded
for that container: the pod stays listed `NotStartGated`, naming it, until
that container (or a later instance of its name, after a restart) binds or
fails again, that instance is removed, or the pod goes away or becomes
Unselected. Another container's start does not clear it, nor does the
removal of an earlier instance of the same name (the record is per container
ID).

A Strict pod with exec rules is admitted only while the exec restart fence is
active and adopted (owner OD-2(a)); otherwise every handler refuses it with
"requires the exec restart fence". A Strict pod whose only Strict section is exec
(no privilege, network or file section, and every gate-Strict policy of the pod
is Strict for exec) is admitted while the fence is active and adopted, and
refused without it (D2). It gets no pod mark: each container's exec route is
bound at `StartContainer` (only a confirmed bind starts it; the pod is listed
`NotStartGated` until every such container created so far has bound or been
removed, counted per container ID: an earlier instance's removal does not
clear its restarted replacement) and the fence covers it across a node-agent
restart; before `StartContainer` the container runs nothing. Owner decision,
2026-12-27: this reverses the earlier ruling that refused such a pod (D1)
with or without the fence. A Strict pod with no section a pod mark holds whose
strictness is not in exec (for example an enforce identity section that
expands to nothing, next to an Audit exec policy; `StrictNotExec`) stays
refused (D1). Pre-existing tasks are never adopted (owner OD-3(a)).

The next full refresh classifies the container again with every other one:
the prestart registry feeds its census until the API reports the container
Running. Each bind logs, at debug level, how long the census, the
publication and the attestation took, and the elapsed time, whether it
succeeds or fails. A bind that does not answer by the deadline has no step
timings at that point: it is logged at the deadline as timed out, with the
elapsed time only, and again with its step timings (marked late) if and when
it answers.

**Exec evidence at Created.** The exec lease (`ContainerdFullSource`) accepts
a Created task only for a binding in the prestart registry with exactly the
same identity; the task's PID must be the NRI init PID, and every other
container, snapshot, image and root check is unchanged. The image origins are
built at Created (the rootfs is mounted then). The lease ignores the task's
status in its evidence digest, so it survives the init's exec into the
entrypoint; every later check accepts Created or Running and refuses any other
state.

**The prestart registry.** Until the API reports the container Running, the
refresh's snapshot takes the binding from the registry and treats it as
correlated, so a reconcile never withdraws it as pending. If the container
collection or the API contradicts the identity it was registered with (another
PID, cgroup, mount namespace, pod or container, or an exit reported for
another pod or container), only that container is affected: it stays in the
snapshot at its registered identity and in the registry, it is never withdrawn
and never reported protected, and no policy reports Ready while it lasts (the
status names it). Every other binding of the snapshot is reconciled as usual.
An entry leaves the registry when the API reports its container Running (and
discovery agrees with its identity) or exited (by its own pod and container,
and no discovery record contradicts it), on NRI `RemoveContainer` or
`RemovePodSandbox`, or when its cgroup is gone (the path is missing or names
another cgroup). Until a refresh indexes the container, its exec and section
verdicts are attributed through the registry, with the same identity check.

**Rollout facts.**

- With the start-time bind, a Strict exec policy also judges the container's
  **entrypoint** exec. Before, the entrypoint ran before the binding. A Strict
  policy that does not allow the entrypoint makes the container fail to start
  with EPERM. Check that every Strict exec policy allows its containers'
  entrypoints (and their `command`/`args` interpreters) before enabling it.
- runc builds that exec a memfd copy of runc before the entrypoint (runc 1.2+
  "dmz") may have that exec judged as well. Under Strict that refuses the
  start (fail-closed). This is inferred and not yet verified on a VM; the VM
  qualification records the runc version.
- Only containerd with the runc v2 shim and the overlayfs snapshotter is
  supported; another runtime is refused under Strict and reported under Audit.

**Exempt pods.** The gate exempts exactly the pods the runtime lets run
without it. Set `sandboxPolicyStartGateExemptionAnnotation` to the runtime's
NRI default validator `tolerate_missing_plugins_annotation` (containerd:
`[plugins.'io.containerd.nri.v1.nri'.default_validator]`). The two must be
equal: neither has a default, and the plugin cannot read the runtime's
setting. Empty (the default): no pod is exempt. It is read only with
`sandboxPolicyStartGateEnabled` set. The gate refuses, and does not register,
a value whose `<key>/pod` form is not a valid annotation key (a Kubernetes
qualified name): that check comes before the start gate record is written, so
a bad key writes no record (a record from an earlier run stays, and the lift
rules stay gated), and the gate is reported `Unavailable` with the error. The
key must therefore be a DNS subdomain. The
container form `<key>/container.<name>` can be set only for a container name
of 53 characters or fewer, because the part after the slash (`container.` and
the name) is capped at 63. A longer-named container can be exempted only by a
pod form. The API server rejects its container form. With no such annotation,
the gate, like the validator, falls through to `<key>/pod` and `<key>`. Node-agent logs the effective key at Info when
the gate is enabled ("sandbox start gate enabled", `exemptionAnnotation`, or
`none`). Compare it with the runtime's setting.

**Do not set the key until both of these are in place:**

- an admission restriction on who may set the annotation (N1 §3, bypass
  controls), covering workload templates as well as pods;
- a chart that renders this key and the runtime's validator setting from one
  value.

Until then, any pod that carries the annotation is exempt. A pod that a
Strict policy selects, if it carries the annotation, starts with no pre-start
mark. At most it is alerted (`ExemptButSelected`, see below), and its
containers run unjudged until the post-start refresh binds the pod.

The gate reads the annotation from the NRI pod payload as the validator does:
`<key>/container.<name>`, then `<key>/pod`, then `<key>`, and the first one
present decides.

- A true value exempts the pod (the pod forms) or that container only (the
  container form). A false value exempts nothing; the gate does not fall
  through to a later form.
- A value that is not a boolean is refused, as the validator refuses it.
- An exempt pod is classified Unselected even when a policy selects it. It
  gets no mark and no start-gate state. The gate alerts
  `ExemptButSelected` only when a configuration snapshot is available and
  the pod is in the informer cache with a matching UID, so a missing alert
  does not prove that no policy selects the pod.
- A container-form exemption in a pod that is Strict for the gate is refused:
  the pod mark would judge that container.
- An exempt container is still refused while the pod holds a Strict mark,
  from this run or the previous one.
- A pod-level decision (the sandbox, and the reclassification of a pod the
  refresh has not bound) counts the pod as exempt only when no container form
  overrides the pod form with anything but true. A pod with `<key>/pod: true`
  and `<key>/container.app: false` is classified as if it carried no
  exemption: it is marked, and its mark stays while a policy selects it. Its
  other containers are then refused under a Strict mark, as container-form
  exemptions are. The mark goes when no policy selects the pod.

Anyone who can set the annotation also bypasses the runtime's own
required-plugin check. Restrict it to the bootstrap inventory (node-agent,
the CNI, kube-proxy, CoreDNS, CSI node plugins and static pods) by admission.

### Start gate connection: status, node label and metrics

All of this applies only while the start gate is enabled (owner NRI-Q1): the
build always has the gate, and `sandboxPolicyStartGateEnabled` turns it on
(see [Enabling the start gate](#enabling-the-start-gate)). With the key unset
the gate is off, and status and metrics are as before (see the stale label
below). With the key set, a failed enable is not "off": it is reported
`Unavailable` (below). The plugin keeps a connection state (`startgate.Plugin.Connection`,
`startgate.ConnTracker`):

| State | When |
|---|---|
| `Connected` | the runtime registered the plugin (a `Synchronize` completed on the current connection) and the connection is open. A registration made after the grace expired counts only once it has stayed open for `startgate.StableConnection` (30 s) |
| `Connecting` | not connected, within `startgate.ConnectGrace` (30 s) of `Run`'s start or of the loss of the last stable registration |
| `Unavailable` | no stable connection for 30 s or more: no NRI socket (a runtime without NRI, or NRI turned off), a refused dial or registration, a connection lost past the grace, a connection that keeps registering and dropping (each registration shorter than 30 s keeps the grace running, so a flapping gate reaches `Unavailable` and stays there until a registration holds for 30 s), or an `EnableNRIStartGate` that failed |

The grace runs from `Run`'s start, not from the plugin's creation, so a slow
start (informer sync, the shared exec node's eager start) does not make the
gate `Unavailable` before it dialled. Before `Run`, the gate is `Connecting`
for `startgate.RunStartBound` (2 min) plus the grace, then `Unavailable`.
Every state keeps the last connection, registration or `Synchronize` error. A
`Synchronize` that completes after its connection closed does not count.

If `EnableNRIStartGate` fails with the key set (any step after the key check:
an exemption annotation key that is not a qualified name, no section with the
pod informers, the host `/proc` mount not being node-agent's PID namespace, a
start gate record that cannot be written, or the enable itself), node-agent
runs without the gate, and the gate is
reported `Unavailable` with the enable error: the condition, the Strict
demotion, the state metric and the `unavailable` label below. It never looks
like a node with the gate off.

**One unmarkable Strict pod blocks registration node-wide (owner D10(a)).**
`Synchronize` registers the gate only when it classified every running
sandbox and marked every Selected one (`startgate.Plugin.Synchronize`). If it
cannot mark one running Strict pod, for example because the pod's section is
unavailable while that section's pinned sets are kept, the whole
`Synchronize` fails ("Synchronize failed for N of M pod sandboxes (D10a, not
registering)") and the gate does not register. The plugin reconnects with a
backoff (1 s, doubling up to 30 s), and containerd runs `Synchronize` again on
each connection. Each attempt fails the same way until that pod is gone or its
section is available again. Meanwhile, with the plugin in containerd's
`required_plugins`, containerd refuses every container create on the node
(`required plugin "10-kubescape-start-gate" not present`). This fails
closed, and it is node-wide: one such pod stops container creation on the
whole node. The gate goes `Connecting`, then `Unavailable`. The specific
reason is in containerd's journal ("failed to synchronize plugin: ...") and
in the gate's last error: after a refused `Configure` or `Synchronize`, the
connection close that follows (for example "ttrpc: server closed") does not
replace the refusal as the last error (`startgate.ConnTracker.Closed`).

Observed example (the real-runtime run below, before its harness reported
pod status): after a node-agent restart, a Strict pod that was already
running, with privilege and exec sections, and whose API status was not
Running yet, was not bound by the restarted agent's refresh ("not yet
correlated with a running node pod"). Every `Synchronize` then failed on it
with "privilege pod rc/slot-sg1: the pod cgroup's entry does not protect it
as its plan asks, and a pending mark never replaces it", and the gate did
not register for the 90 s the run waited. That pod holds registration, and
with `required_plugins` every container create on the node, until the
kubelet reports it Running and a refresh binds it.

**A refused pod with no container does not block registration (FU-N4-1).**
containerd's `required_plugins` check guards container creates only, not pod
sandboxes. While the plugin is away (a node-agent restart, for example),
kubelet can therefore create the sandbox of a pod the gate refuses at create
time: a Strict pod with exec rules while the exec restart fence is not active
(D2), or a refused Strict shape (D1). Such a sandbox runs only its pause
process, because its container creates were refused. If `Synchronize`
failed on it, the gate would never register again, and the node would refuse
every create until the pod is deleted. So `Synchronize` does not fail on a
sandbox it refuses for D1 or D2 when the runtime lists no container in it
and the gate proves that the sandbox runs nothing but its pause process.
The runtime's list alone does not prove that: containerd lists neither
exited containers nor containers in the Unknown state, and an Unknown
container's task may still run. The proof is a census of the host's cgroup
v2 tree: `cgroup.procs` of the sandbox's pod cgroup and of every cgroup
below it must list the pause process and no other process that the pod's
other listed sandboxes do not account for (see "Census attribution" below).
Any read error, an unresolved pod cgroup, a cgroups path that does not
resolve, or any other process leaves the sandbox unproven, and
`Synchronize` fails on it as before (D10(a)), with the census's reason. A
sandbox with pause PID 0 is not alive (`PauseAlive`), so with no listed
container it takes the dead-sandbox path below, not this one. A pod admitted earlier whose containers
have all exited passes the census and is treated as a refused sandbox.
`Synchronize` records the proven sandbox as refused instead (only when it
registers), lists the pod `Faulted` with the reason, and reports it once
("refused sandbox with no container recorded, its containers stay
refused"). Every later `CreateContainer` and `StartContainer` in that
sandbox is refused with the recorded reason ("its sandbox was refused at
Synchronize (delete the pod to retry)"). That holds even if the pod would be
admitted now, for example after the fence became active or the pod became
exempt: the gate does not judge what such a sandbox holds, so it fails
closed. While the record exists, the pod stays `Faulted` with the record's
reason, whatever a later `Synchronize` classifies and whatever a handler of
another sandbox of the pod writes or drops since (`Plugin.Status` lists
every recorded pod that way). A record outlives its sandbox when the
runtime removed it while the plugin was away: the pod is then listed
`Faulted` until a registering `Synchronize` no longer lists the sandbox and
drops the record. That is the record's own state, so the listing is
honest. The cgroup of the sandbox is not proven at
any `Synchronize`. Deleting the pod clears the record; the new sandbox is
judged at `RunPodSandbox` as usual. A late `Synchronize` of an older
connection, after a newer one committed, fails: it records, prunes and
proves nothing, because the newer `Synchronize` judged every sandbox it listed itself, and the
newer one's commit is authoritative. The records are reconciled with the
proof when `Synchronize` commits, under the same lock that rejects a stale
`Synchronize`: the cgroup of every record that exists then is removed from
the cgroups that `Synchronize` proves. So no proof is published next to a
record of the same cgroup. These cases still fail `Synchronize` (D10(a)):
- a refused pod that has a running container;
- a refused pod whose sandbox is not proven to run only its pause process
  (a container in the Unknown state, for example);
- a sandbox with no live pause process and no listed container that is not
  proven to run no task (below);
- an Unknown pod;
- a pod whose mark failed.

**A dead sandbox is skipped only once proven empty or gone (owner F1,
FU-N4-1).** A sandbox the runtime lists with no live pause process (pause
PID 0 counts as not alive) and no listed container is treated as dead: it joins the gate as
Unselected, whatever its class, with a `DeadSandbox` alert, its cgroup is not
proven, and it does not fail `Synchronize`. It is treated so only when the
gate proves that it runs no task, because the runtime's list omits Unknown
containers, whose task may still run. The proof does not use the pause
process (it is gone). The pod cgroup is the one the gate knows for the
sandbox from its join, otherwise the one the payload's `CgroupParent` names.
That pod cgroup must be gone (its parent, on cgroup v2, has no such entry),
or it and every cgroup below it must list no process in `cgroup.procs`
(read with `openat2` beneath the host cgroup root, no symlinks) but the
ones the pod's other listed sandboxes account for (census attribution,
below). A pod cgroup that cannot be derived, a missing parent, a file
system that is not cgroup v2, any read error, a cgroups path that does not
resolve, or any other process in the census leaves the sandbox unproven. An unproven sandbox is neither skipped nor classified:
`Synchronize` fails (D10(a)) with a reason that names the sandbox and the
census error.

**Census attribution (FU-N4-1).** The sandboxes of a pod share its pod
cgroup. After a node reboot or a pause death, the pod has its old sandbox
(NotReady, pause PID 0, its exited containers not listed: dead) and a new
one that runs in the same pod cgroup. The kubelet does not remove the old
sandbox while an exited container still names it (`evictSandboxes`), and
container GC keeps one dead container per pod and container name, so the
old sandbox can stay until the pod is deleted. So both censuses (a dead
sandbox's, and a refused sandbox's with no container) account for the
tasks of the pod's other listed sandboxes, from the same `Synchronize`
listing:
- the cgroup of every listed container of a listed sandbox of the same pod
  UID, and every cgroup below it;
- the pause cgroup of every other listed sandbox of that pod UID whose
  pause process is alive (PID not 0), and every cgroup below it.

Attribution is by cgroup only: no PID is allowed by number, so a live
sibling's pause PID found in any other cgroup is not accounted for. The
one PID check is the refused sandbox's own pause process
(`OnlyPauseTasks`).

A cgroup is taken from the OCI `linux.cgroupsPath` that NRI passes as
`CgroupsPath`, which containerd's CRI builds (`getCgroupsPath`), resolved
as runc resolves it: under the systemd driver
`<slice>:cri-containerd:<id>` is the slice's systemd expansion followed by
`cri-containerd-<id>.scope`; under cgroupfs `<parent>/<id>` is that path.
`<id>` must be the container's or sandbox's own ID. Anything else (an empty
or garbled path, another form, prefix or name, a slice that does not
expand) does not resolve. Only containerd's CRI prefix `cri-containerd`
is known: a runtime that builds another form (CRI-O's `crio`, or a
custom prefix) never resolves, so on such a node every census with a
listed container or live sibling fails closed (D10(a)). A resolved
cgroup that is not strictly below the pod cgroup the census walks is
refused too: either leaves the sandbox unproven (D10(a)). A task is attributed by the cgroup path the census read
it at, under the same `openat2` root. Any other task fails the census: a
task in the pod cgroup itself, in the cgroup of an unlisted (exited or
Unknown) container, of the dead sandbox's own or any other sandbox's, or
in a dead sibling's pause cgroup. A sandbox or container that starts
after the listing is not accounted for either: that `Synchronize` fails
(D10(a)), and the next registration's listing names it.

**Census limits (FU-N4-1).** Each limit below either fails closed or lies
outside the gate's threat model. None is relaxed:
- The walk reads `cgroup.procs` one cgroup at a time. A task that moves
  during the walk from a cgroup not yet read into one already read is not
  seen. No task moves within a pod cgroup in normal operation. A task
  enters a cgroup of the pod only by a fork within its own cgroup, or as
  part of a sandbox or container that starts after the listing, which the
  census does not account for (D10(a)). So the walk is not repeated: a
  second walk would also fail live pods whose tasks fork or exit between
  the walks.
- A task that a host-privileged process (or a privileged container writing
  to another cgroup's `cgroup.procs`) moved out of the pod cgroup is not
  seen. That is the trust boundary of D1's container-in-pod-cgroup shape
  too, and host root defeats the gate anyway.
- A zombie that `cgroup.procs` still lists counts as a task: a spurious
  D10(a) at worst, which `Run`'s backoff retries. Zombies are not filtered
  through `/proc`, since that would add a race and admit more.
- A dead sandbox's pod cgroup, when the gate knows no cgroup ID for it, is
  the path its `CgroupParent` names, with no inode check. The name holds
  the pod UID, which is never reused, and a missing parent proves nothing.
- The allowed cgroups of listed containers and live sibling sandboxes are
  matched by path within one walk, not by inode (NRI passes no cgroup IDs
  for them). The walk resolves them beneath the inode-checked pod cgroup
  with no symlinks. Defeating that takes a cgroup rename or a task move by
  host root or a privileged container.
- A tree more than 32 levels below the pod cgroup fails the census
  (D10(a)).

**Status.** The start-gate status writer adds, to every policy's node report
that is not `Off`:

- while `Connecting`: condition `StartGateUnavailable` `Unknown`, reason
  `StartGateConnecting`, naming the runtime and the last error with the
  time it was recorded (`last error (at <UTC time>): ...`); Ready and
  Degraded are unchanged, Strict included. NRI itself admits containers while
  no plugin is connected, unless the runtime's `required_plugins` names the
  gate, so pods created during these at most 30 s start ungated while a Strict
  policy may still report Ready;
- while `Unavailable`: condition `StartGateUnavailable` `True`, naming the
  runtime, the last error (cut at 120 characters, with its time) and the
  gaps of a node
  without the gate: an early fork or in-place restart is refused adoption (`ExecForkedBeforeBind`; Strict then
  denies the container's execs, Audit misses them), pods created while
  node-agent is down run unenforced until bound, and the runtime's
  `required_plugins` cannot require the gate. Slot loss on a refused adoption
  is not named: the pinned IG carries its fix (kubescape/inspektor-gadget#49).
  A policy that is Strict for the gate (as the gate classifies pods: enforce,
  except an http-only one, or Audit with an enforce override; a policy that
  failed to decode counts as Strict) is also `Degraded` (reason
  `StartGateUnavailable`) and never Ready: a Ready `True` or `Unknown` becomes
  `False` with that reason, a Ready already `False` keeps its own reason, and
  a stop report keeps its `AgentStopping` Ready. An Audit policy gets only the
  condition. The Strict demotion is node-wide: it does not wait for a pod to be
  selected, since the next pod created would start without the gate.
- with the gate off (not built, or `sandboxPolicyStartGateEnabled` unset, the
  default): a policy that is Strict for exec (enforce with exec rules, or an
  exec rule or default overridden to enforce; a report whose caller did not
  say counts as Strict) is `Degraded` with reason `ExecBoundAfterStart`,
  whose message names the start gate: exec is bound after each container
  starts, so a container that forks before its bind is refused and its execs
  fail closed (it may crash-loop). Ready is unchanged. An Audit exec policy,
  a policy with no Strict exec and an Off policy get nothing. A gate that is
  configured but failed to enable is not off: it reports `Unavailable` above,
  and never `ExecBoundAfterStart`. Owner decision 3 on SUB-10285; the gate
  stays off by default.

**Pods created or started ungated (`UngatedStart`).** A pod whose container the
runtime created while the gate was not connected stays visible after the
gate reconnects. The `Connecting` window above is one case. Another is any
handler (`RunPodSandbox`, `CreateContainer` or `StartContainer`) that
overran the runtime's request timeout: containerd then closes the plugin
and creates and starts the container without it (NRI treats the timeout
as fatal for the plugin, not for the request). The pod whose request
overran is exactly such a pod, and `Synchronize` enforces it again only
after the reconnect. At a registering
`Synchronize`, every listed container of a Selected pod that the gate marks
counts as created or started ungated when two things hold (a container
the runtime lists as created but not started counts too, until the kubelet
removes it):
- this plugin instance did not decide it: a container the runtime lists as
  created needs its `CreateContainer` (or `StartContainer`) decided, and any
  other (running, or of an unknown state) its `StartContainer`. A create
  decided in time says nothing of a start the runtime made after the
  connection was lost. A decision counts only when the plugin can tell
  the answer was not lost: the container was admitted, on the connection
  that delivered the request (not a newer one the plugin made since), and
  the decision was recorded at least 250 ms (`ReturnMargin`) before the
  runtime's request timeout (the runtime's timer starts first) and at
  least `ReturnMargin` before the plugin saw that connection's loss (when
  it starts handling the loss, not when that handling ends). The
  last rule covers a reply still in flight when the runtime closes the
  plugin for another request's overrun: the runtime drops it, and the
  plugin sees the close only after. A handler that stopped waiting, answered late, lost its
  connection, or refused a container that runs anyway decided nothing, and
  a `StartContainer` that did not count voids its `CreateContainer`'s
  decision (the runtime then started the container without the start's
  checks); that void reaches only a decision of the start's own connection
  or an older one, never a newer connection's. The one case left undetected is a reply dropped by such a
  close that the plugin notices more than `ReturnMargin` after recording
  it;
- the runtime created it after the plugin instance started (NRI's
  `CreatedAt`). A container with no creation time (0) is not judged: it is
  never listed `UngatedStart`, and nothing claims it gated either; its
  pod keeps whatever state its decisions gave it.

This state needs a runtime that fills NRI's `CreatedAt`: containerd v2.3 or
later (checked in the v2.3.4, v2.3.6, v2.3.7 and v2.4.1–v2.4.3 sources;
v2.2.10 and earlier, and 1.7, never set it). On an older containerd no
container has a creation time, so `UngatedStart` is never reported:
listing them all would name every running container of every marked pod
after each node-agent start.

Such a pod is listed in `StartGatePods` with state `UngatedStart`, naming
the first two containers by name (no IDs), then "+N more". That state
outranks every other state, `Faulted` included, because the container runs
whatever a decision (a late handler's included) answered, and the pod is
never reported as confirmed while it lasts. Only a `Synchronize` refusal
record (FU-N4-1) outranks it. The pod's last decision's state (for example
a late handler's `Faulted`) is kept in the reason as "last decision",
without that decision's own reason. That reason comes back once the state
clears, unless a newer decision for the pod was recorded meanwhile (a
create or start through the gate): the pod then shows that newer
decision's state and reason, or is not listed if it confirmed the pod. The
reason is also lost if the pod's stored entry was evicted meanwhile (the
status map keeps at most 4096 pods and evicts the oldest, counted in the
eviction notice): the pod stays `UngatedStart`, without the "last
decision" suffix, and nothing comes back when the state clears.

The `StartGatePods` message is bounded (512 runes in all). Its writer
(`startGateEntries`) names as many pods as fit, up to 20, with every entry
longer than one common length cut to exactly that length, then counts the
rest as "and N more". The common length is at least 48 runes when two pods
or more are named; one pod is named whenever any cut form of it fits. A cut
entry keeps its State: the reason is cut first (`ns/name: State (rea…`),
and a `namespace/name` too long for the length is cut in its middle
(`ns/na…me: State`). So a long entry, an `UngatedStart` one or one with a
long namespace and name included, never hides every pod. It can still move
pods into the count: when two or more pods are named, each entry gets at
least 48 runes, so a tight budget names fewer pods than would fit whole,
and the rest are counted in "and N more".

On VMs with containerd closing the plugin on injected per-request closes,
before this state existed the reconnect listed such a pod in only 3 of 18
cases (as that late `Faulted`); in the others the handler had run before
the pod informer knew the pod (`UnknownPod`) and nothing was listed.

The state clears for a container when any of these happens:
- a container of the same name is created or started through the gate (the
  kubelet re-creates it, or starts a container created while away);
- the container is removed;
- a registering `Synchronize` no longer lists it (it exited).

It clears for the whole pod when its last sandbox goes, or when it becomes
Unselected, as a handler of the connection whose `Synchronize` recorded it
(or a newer one) sees it: a handler of a request an older connection
delivered does not clear it, however late it runs. A later `Synchronize`
that finds the pod still Selected but no longer marked (no section a pod
mark holds now, or refused) keeps it: nothing but the events above clears
it. A stale `Synchronize` changes none of it. A container created
before this node-agent process started is not judged: that is the
documented gap of pods created while node-agent is down.

The runtime is NRI `Configure`'s name and version while connected, otherwise
the Node's `status.nodeInfo.containerRuntimeVersion` (read when node-agent
starts), for example `containerd://2.2.0`.

**Node label.** node-agent sets `sandbox.kubescape.io/start-gate` on its own
Node with a merge patch of that key only (never an update of the Node):
`ready` once the gate is `Connected` in this agent run, `unavailable` once it
is `Unavailable`. `Connecting` never changes it, so a node-agent restart or a
brief disconnect inside the grace leaves the label as the previous run set it
(owner NRI-Q2: the label means "the runtime supports the gate"). A failed patch
is reported through `OnError`, never fatal. A changed wanted value is
patched at once. Retrying the same value waits 1 min; for `ready` the pause
doubles while the retries keep failing, up to 10 min, while an `unavailable`
retry always waits 1 min (Strict placement reads the label). A successful
patch, or a change of the wanted value, starts the pause over. A value this
run set is patched again every 10 min while it is wanted (not while
`Connecting`, except a pending retry of a failed patch, as above), so a
label that another writer changed or removed is put
back; the merge patch of an unchanged value changes nothing. At shutdown
(the run context ended) nothing is patched or reported. The patch needs
`patch` on `nodes` in node-agent's ClusterRole: the test chart (`tests/chart`)
has it, the kubescape-operator chart needs the separate kubescape/helm-charts
change; without it every gate-enabled node reports a Forbidden error at each
retry (every 1 min for `unavailable`, backing off to 10 min for `ready`) and
the label is not set. Strict workloads can
require the label with a node affinity; node-agent adds no admission check.

Stale label: the label is not removed when the gate stops. When the sandbox
policy service starts with the gate off (`sandboxPolicyStartGateEnabled`
unset; a failed enable with the key set is `Unavailable`, not off) and the
Node carries the label, node-agent removes it, best effort (a Forbidden patch is logged at
debug level, as a gate-off install may lack the rule). It stays when the
sandbox policy feature is off, after an uninstall, and while a node-agent
without this code runs; remove it by hand with
`kubectl label node <node> sandbox.kubescape.io/start-gate-`.

**Startup taint** (opt-in, `sandboxPolicyStartGateStartupTaint`, empty by
default; it needs `sandboxPolicyEnabled`, and the value must be a valid taint
key; the recommended key is `sandbox.kubescape.io/start-gate-not-ready`,
with effect `NoSchedule`). Provisioning puts a `NoSchedule` taint with that key on a new node, so
no pod without a toleration is scheduled there before the gate is ready.
node-agent (which must tolerate the taint) removes it from its own Node:

- with the gate on: on the gate's first `Connected` in this process, never
  on `Connecting`. While the gate is `Unavailable` the taint stays (fail
  closed), and each entry into `Unavailable` is reported through `OnError`
  with the taint key, the runtime and the last error. If a removal is still
  in flight then, the label is patched at once and the report waits for the
  removal to end (none if it removed the taint or the gate left
  `Unavailable`). Once removed, the taint
  is not put back by this process (no re-taint, also not on a reboot);
- with the gate off (or a build without it) and the key set: at the sandbox
  policy service's start, so a disabled gate never strands a node. node-agent
  logs a warning ("startup taint configured with the start gate off:
  removing it") and retries until the taint is removed or it stops.

The removal reads the Node and sends a JSON patch that `test`s the taints it
read and replaces them without the taints of that key with effect
`NoSchedule` (`removeNodeTaint`); every other taint, also one with the same
key and another effect, is kept, and a concurrent change of the taints fails
the patch instead of being overwritten. It needs `get` and `patch` on
`nodes`, as the start gate label does (no `update`). A failure (a conflict,
Forbidden, the network) is reported, never fatal, and retried after 1 s,
doubling up to 1 min; nothing is retried or reported after shutdown. A taint
already absent counts as removed. With the gate on, the removal runs on its
own goroutine, one at a time, so a slow one (up to its 10 s bound) does not
delay the gate's state metrics and label. Shutdown (`Service.Close`), once
the service loop has stopped, waits for the reporting goroutines (the label,
the taint removal) to end, a call in flight within its 10 s bound, but not
past its own deadline: an overrun is reported and shutdown goes on.

The taint covers new scheduling only. A rebooted node keeps its bound pods,
and the kubelet may restart them before node-agent runs; only the runtime's
`required_plugins` (containerd 2.2 or later, naming the gate) refuses those
creates until the gate registers. The taint is not re-added on reboot.

**Start order and storage.** With `sandboxPolicyEnabled`, node-agent does not
wait for kubescape storage before it starts the sandbox policy service, so
the gate registers and the startup taint is removed (on `Connected`, or at
start with the gate off) while storage is still unavailable. Storage itself
may wait on them: Pending on the startup taint, or refused by a runtime whose
`required_plugins` names the gate. The gate's decision reads no storage.
With the gate on, a `Strict` pod whose policy has a ContainerProfile source
is refused at the gate (D1), whatever storage's state. With the gate off
(the default) nothing refuses it. Other sources resolve only at the
container's binding.

Known window: after a node-agent start (a restart included), until storage
is first ready (the storage wait, at most about 9 min), a container that a
policy with a ContainerProfile source selects, and that may hold a plan a
previous run pinned, gets no new plan from this process: it keeps those
pins rather than a plan without the sourced policy. Status reports every
policy that selects it as failed on it, `Strict` (Enforce) policies
included. A container may hold such pins if it was running when the
sandbox policy service started, or if it was seen later but its process
started before the service did (a namespace filter re-admitting a running
container). node-agent compares the process start from the host's
`/proc/<pid>/stat` (field 22, starttime, time since boot) with the boot
clock (`CLOCK_BOOTTIME`) read when the service started, so a wall-clock step
does not change the result; if the read fails, the container is treated as
possibly holding pins. Any other container gets its plan at once without the
sourced policies, so its source-free policies, `Strict` included, apply
immediately, and the sourced ones are reported failed. A
refresh once storage is ready installs the full plan. A later storage
outage: a container this process already bound keeps the policy's last
compiled rules, a new one gets its plan without the sourced policy, and the
failure is reported.

The storage wait (61 probes, each bounded to 4 s, with 5 s between them: at
most about 9 min) runs alongside; node-agent waits for it before the dynamic
watcher starts. If it gives up, node-agent closes the sandbox policy service
(as on a container watcher failure), flushes its telemetry, and exits with
code 1. A shutdown signal during the wait goes straight to the normal
shutdown. The seccomp profile watcher and the dynamic watcher start once
storage is ready, and the container profile
queue holds its items until then (a retry would spend their retry budget;
while it holds, items past its size bound are evicted oldest first, as when
storage fails);
the other components that use storage (SBOMs, the profile cache) run with
their storage calls failing, as during a storage restart. Exiting when the
wait gives up deregisters the gate until node-agent restarts: with
`required_plugins`, the node refuses creates in that gap (fail closed). With
the feature off, node-agent waits for storage before anything starts, as
before.

Provisioning options (check your provider's and autoscaler's documentation
for your version):

- kubelet: `--register-with-taints=<key>=:NoSchedule`;
- EKS managed node groups: a node group taint with effect `NO_SCHEDULE`;
- Karpenter: list the taint under the NodePool's `startupTaints`, so
  Karpenter expects it to go away and does not provision more nodes for pods
  that do not tolerate it;
- cluster-autoscaler: use a key with the prefix
  `startup-taint.cluster-autoscaler.kubernetes.io/`, which it treats as a
  startup taint when it simulates scheduling.

If the agent never connects, the taint stays and the node takes no new
workloads that do not tolerate it. **Uninstall order:** first stop
provisioning from adding the taint (node templates, node groups, NodePools),
then remove it from the existing nodes (with the gate off and the key still
set, node-agent removes it at start; or by hand with
`kubectl taint node <node> <key>:NoSchedule-`), and only then uninstall
node-agent. Uninstalled first, the node templates keep tainting new nodes
that nothing untaints.

**Metrics** (read every second):

| Metric | Labels | Meaning |
|---|---|---|
| `node_agent.sandbox_policy.start_gate.state` | `state`: `Connected`, `Connecting`, `Unavailable` | 1 for the current state, 0 for the others |
| `node_agent.sandbox_policy.start_gate.disconnects.total` | none | Registered NRI connections the gate lost |

### Real-runtime run: a restart with `required_plugins`

`TestStartGateRestartE2EKernel` (see
[sandbox-policy-kernel-e2e.md](sandbox-policy-kernel-e2e.md#nri-start-gate-across-a-node-agent-restart-teststartgaterestarte2ekernel))
runs the gate on real containerd with NRI. It ran on an AL2023 VM
(6.12.113, x86, 4 vCPU, containerd 2.3.7, runc 1.4.3, IG `a35c76099fea`).
The agent was the real `Service` (shared exec engine, privilege section,
active exec restart fence, the gate) with fake Kubernetes clients, so it is
not the full node-agent. The policy was enforce: exec default allow with
`/tmp/x/true` denied, plus a privilege section, without which a Strict exec
policy is refused (D1). The pods were CRI pods under a kubelet pod cgroup,
created with crictl (`pods.sh`), which retried a refused container create
every 0.5 s, as the kubelet retries it.

- **With `required_plugins` naming the gate** (the default validator
  enabled, `required_plugins = ['10-kubescape-start-gate']`): the agent was
  stopped (SIGTERM). A selected pod's sandbox was then created (Ready), and
  each container create was refused with `validator "00-default-validator"
  rejected container adjustment, reason: validation error: required plugin
  "10-kubescape-start-gate" not present`: 40 refusals in the 21 s before
  the gate registered. The restarted agent's first `Synchronize` failed (no
  classification snapshot yet) and the gate registered on the retry 1 s
  later, 6.1 s after the agent started. The next retried create went
  through, and the container ran 0.4 s after the registration. The container's first exec of the denied path
  failed with rc 126 and an enforced deny verdict (rule `deny-x`,
  `matching_rule`); the allowed path ran. A pod created while the gate was
  connected gave the same result.
- **Without `required_plugins`** (containerd's default): with the agent
  stopped, the pod started in 0.5 s and the denied path ran (rc 0, no
  verdict). That is the gap stated above. In this run the restarted agent
  then bound the running container (its init had no live child), and the
  same exec was denied 15 s after the gate registered. A container whose
  entrypoint had forked by then is refused adoption instead
  (`ExecForkedBeforeBind`, see the gaps of a node without the gate).
- **Latency for pods that no policy selects**: `crictl create` plus `start`
  of a pod in a namespace with no policy, 30 runs per mode after one warm-up
  pod, the readiness wait not counted. Two runs, median / p95 in ms:

  | Mode | Run 1 | Run 2 |
  |---|---|---|
  | no agent | 74 / 145 | 66 / 129 |
  | agent, gate off | 98 / 165 | 67 / 124 |
  | agent, gate on, `required_plugins` | 83 / 131 | 66 / 124 |

  The create step alone had a median of 15 to 16 ms in every mode; the
  spread is in the start step and varies between runs more than between
  modes. `crictl runp` had a median of 90 to 104 ms in every mode. No
  latency from the gate was measurable at this resolution on this VM.

After #1457 (exec-only Strict gating, pending and settle) was merged, all
three cases were run again at the same IG pin, with the same results:
40 refusals, the gate registered 6.1 s after the agent started (after the
same "no classification snapshot yet" retry), and the first exec was
refused (rc 126, enforced). Without `required_plugins` the pod started
during the outage in 0.5 s and the denied path ran. Latency, create plus
start median / p95: 61 / 115 ms with no agent, 65 / 106 ms with the gate
off, 63 / 123 ms with the gate on.

Not covered by this run: EKS nodes (kubelet, the node-agent DaemonSet and
chart), arm64, and pods that a Strict policy selects whose entrypoint forks
during the outage.

## Node-local fence provisioning (active fence)

The active fence adopts only an existing fence graph that is enrolled
for the current boot; the serving binary never creates one. Before it opens
the fence, node-agent runs IG's node-local provisioner
(`/usr/bin/fence-provision`, a fixed path) as a child process, from the same image and built from the same IG module
version, so both embed the same fence object. The creation code lives only
in that command. The child runs in node-agent's container (its privileges,
SELinux context, host `/run` and host bpffs at `/sys/fs/bpf`), so the
graph's creator context is the agent's.

Each start with the fence active:

1. Checks that the container sees the host's fence state:
   - its `/sys/fs/bpf`, where the child creates and the open finds the
     graph, is the host bpffs: `/host/sys/fs/bpf` is bpffs and both have the
     same `st_dev`;
   - its `/run`, where IG keeps the per-boot record (below), is the host
     `/run`: `/run` and `/host/run` have the same `st_dev` and `st_ino` (a
     tmpfs has no type to check, so the test is the same directory: the
     same filesystem alone would also pass a directory of the host `/run`
     mounted as the container's `/run`).

   If either fails (the host had no bpffs at `/sys/fs/bpf` when the
   container started, so node-agent's validator mounted a private one
   there; a custom mount set gives the container its own `/run`; or the
   check itself fails), it neither runs the provisioner nor opens the
   fence: a graph in a private bpffs dies with the container and protects
   nothing across a restart, and a record in a private `/run` is lost at
   every restart, so each later start would find an unrecorded graph and end
   orphaned. Exec policies then report Ready False `ExecFenceOrphaned` (fail
   closed, never a claim of restart protection), with a message naming the
   bpffs or `/run`, until node-agent restarts with the host bpffs mounted
   at its `/sys/fs/bpf` and the host `/run` at its `/run`.
2. Decides whether to allow a retired-tombstone reclaim (below), once per
   start, before the first run of the command.
3. Runs `fence-provision -node=<node> -namespace=<ns> -release=<release>
   [-reclaim-retired]` with a 70 s bound (the command bounds its own run to
   60 s), retried only for a transient result (below). The command checks
   root, the boot ID, the record directory, the node (fence object for the
   architecture, BPF LSM active, cgroup v2), creates the bpffs parent `/sys/fs/bpf/kubescape` if missing, and then,
   under the parent's lock, creates a pristine graph and its per-boot record
   (`created`), finds this boot's recorded graph (`no-op`), or refuses with
   a reason. It never changes an armed or registered graph. IG's restart
   fence README ("Node-local provisioning") has the full decision table.
4. Logs each run's outcome (Info for `created`/`no-op`, Warning otherwise,
   with the attempt number, reason, detail, boot, birth, object digest,
   whether `-reclaim-retired` was passed or why not, and for a transient
   result whether it is retried or why not). A command whose embedded fence
   object differs from node-agent's is logged as an object skew. When the
   chart declares a `fenceObjectSHA256` entry for this architecture
   (`FENCE_OBJECT_SHA256_<ARCH>`), it is also checked against both
   objects (`ExecFenceObjectMismatch`, reporting only).
5. Opens the fence (`OpenDesignated`) whatever the last run's outcome. **A refusal,
   a crash, a non-zero exit, unreadable output or a timeout never blocks or
   restarts node-agent.** The open and the presence probes decide the
   status, exactly as without provisioning; the outcome's summary (at most
   200 characters) is only appended at the end of the `ExecFenceUnavailable`
   or `ExecFenceOrphaned` message, after its guidance:

| Provisioning | Open | Exec-policy status |
|---|---|---|
| `created` / `no-op` | adopted | as an adopted fence (restart protection) |
| refused `unsupported-arch`, `bpf-lsm-inactive`, `cgroup-v1`, with no `fence-*` entry and bpffs verified | refused | Ready from the engine, `Degraded` `ExecFenceUnavailable` (unsupported node) |
| refused `unsupported-*`, but a `fence-*` entry is left | refused | Ready False `ExecFenceOrphaned` (an unsupported outcome never skips the presence check) |
| refused `retired` (a tombstone, no reclaim) | `ErrRetired` | Ready from the engine, `Degraded` `ExecFenceRetired,ExecFenceUnavailable` |
| not run: the container's `/sys/fs/bpf` is not the host bpffs (for example no bpffs mounted at the host's `/sys/fs/bpf`) | not opened | Ready False `ExecFenceOrphaned` |
| refused `graph-parent` (the parent cannot be created or verified on bpffs) | refused | Ready False `ExecFenceOrphaned` |
| refused `pending-set`, `graph-without-record`, `unadoptable-graph` (for example a fence object change after an upgrade), `foreign-entry`, `record-mismatch`, `stale-record` | refused | Ready False `ExecFenceOrphaned`; reboot (or break-glass) to clear |
| refused `canceled` (the command's own 60 s bound ended its run; a canceled reclaim resumes at the next run), or any other refusal not listed above | as it finds the node | by the open and the probes alone, as below; never adopted because of the outcome, never an unsupported node |
| the command failed (missing, timed out, crashed, exited non-zero, including exit 3 when it could not print its outcome, no or unreadable outcome) | as it finds the node | by the open and the probes alone: `ExecFenceUnavailable` (not provisioned) on a node without any `fence-*` entry, else `ExecFenceOrphaned` |
| `created` but the open refuses | refused | Ready False `ExecFenceOrphaned` |
| not run: the container's `/run` is not the host `/run` (for example a custom mount set without the host `/run`) | not opened | Ready False `ExecFenceOrphaned` |

**Retries.** Only a transient result is run again: the command failed
(could not start, crashed, timed out, exited non-zero, including exit 3, or
printed no or an unreadable outcome) or it refused `canceled`. A success
(`created`, `no-op`) and every other refusal (`unsupported-*`, `retired`,
`stale-record`, `unadoptable-graph`, `pending-set`, `graph-without-record`,
`foreign-entry`, `record-mismatch`, `graph-parent`, and any reason not
listed as transient) are final after one run. There are at most 3 runs,
with a 1 s pause before the second and 2 s before the third, all within one
85 s provisioning budget that starts before the reclaim decision (the
startup-cost worst case below). A run after the first starts only if its
own whole bound (70 s plus the 5 s output wait) still ends within that
budget, so no run's bound is shortened and the worst case is not
lengthened. In practice a quick failure (a crash, a non-zero exit) is
retried within a few seconds, while a timeout or a `canceled` refusal
(after the command's own 60 s bound) leaves no room for another run. Every
run passes the same flags: the reclaim decision (a)-(c) below is made once,
before the first run, and never re-read between runs. The status shows the
last run's summary, with "after N attempts" when there was more than one.

**The class is fixed per process.** The fence class (adopted, or the
fallback status in the table) is decided once, at the start, from the last
run's outcome and the open. Whatever still fails after the retries stays at
its start status (for example Ready with `Degraded` `ExecFenceUnavailable`,
or Ready False `ExecFenceOrphaned`) until the next node-agent restart: there
is no later retry within the process. Restart node-agent on the node (for
example `kubectl delete pod` of the agent) once the cause is fixed.

**The record.** IG writes this boot's enrollment as
`/run/kubescape/fence-enrollment-v1/enrollment-<boot_id>.json` (format 3,
0400, never replaced) on the host's `/run` (tmpfs, so it does not survive a
reboot, like the bpffs pins), plus `outcome-<boot_id>.json` with the last
outcome, and `reclaimed-<boot_id>-<birth>.json` evidence (graph identity and
counters) before any reclaim. The designated open reads this boot's record
(and, only without one, the fleet-wide qualification enrollment; a node with
both is refused). The directory and the record must be owned by root and not
group- or other-writable. This is defense in depth, not a boundary against a
root process on the node: node-agent itself has the host `/run` writable.

**Retired-tombstone reclaim.** An uninstall retirement (or break-glass
step 2) leaves the retired graph pinned as a tombstone; it denies nothing.
The provisioner removes it and creates a fresh graph only with
`-reclaim-retired`, which node-agent passes only when **all** of these hold
(any API error, including an unreachable API server, means the flag is not
passed):

- (a) **No `FenceRetirement` request exists for this namespace and
  release**: a GET of the request `<namespace>.<release>` returns NotFound
  (also when the `FenceRetirement` CRD is missing: then no request can
  exist, and Helm deletes the CRD only after the DaemonSet).
- (b) node-agent's own DaemonSet (the controller of its pod, with the same
  UID) exists and has no `deletionTimestamp`.
- (c) node-agent runs the retirement consumer for its release (the chart
  renders `FENCE_RETIREMENT_NAME` and `FENCE_RELEASE_NAME`, the request name
  is `<namespace>.<release>`, and the fence is active).
  The consumer retires any graph the agent adopted whenever a valid request
  for its release exists, even one whose status already lists this node as
  done (it never reads the request's status), so a request created after
  (a) still retires the fresh graph.

The tombstone exists so that a start racing an uninstall cannot install a
replacement: an agent that adopts a fresh graph and is then deleted leaves
it armed with no owner. Without the flag the tombstone stays: the node runs
the engine without the fence (`ExecFenceRetired,ExecFenceUnavailable`) until
a reboot, or break-glass removal. A retired reclaim writes the evidence and the marker
`/run/kubescape/fence-enrollment-v1/retired-reclaim-<boot_id>` before it
removes anything, then removes the record, then the graph. The marker
persists for the rest of the boot (only a reboot clears it, with `/run`):
while it exists, every later create or reclaim that boot (no graph at all,
a never-registered graph, or a pending set left by an interrupted reclaim)
is refused `retired` unless `-reclaim-retired` is passed again. So on that
node a fresh graph is created again this boot only at a start whose
conditions (a)-(c) hold; otherwise, with no graph left, the node reports
`ExecFenceUnavailable` until a reboot. Without the marker, a never-registered
graph or pending set (for example one left by a provisioner that crashed
before writing the record) is reclaimed without the flag, only with IG's
proof (last issued incarnation 0, no live owner, empty census); otherwise it
is refused and the node needs a reboot.

A `FenceRetirement` request left behind, for example by an uninstall that
failed after its pre-delete hook succeeded while the CRD was kept, fails (a)
for every later install of the same release: their agents keep a retired
tombstone at `ExecFenceRetired,ExecFenceUnavailable` until a reboot. Once no
uninstall of that release is in progress any more, delete the stale request
(`kubectl delete fenceretirements.kubescape.io <namespace>.<release>`; it is
cluster-scoped) to allow the reclaim at each agent's next start (for
example `kubectl delete pod` of the agent on the node).

**Startup cost.** Provisioning runs once per node-agent start (at most 3
runs of the command, see "Retries"), at the beginning of the sandbox policy
service's start, before the fence open (and its live-incarnation retry) and
the product engine's start. It normally takes well under a second; a retried
quick failure adds its 1 s or 2 s pause. Its worst case is 85 s, retries
included: the reclaim decision's API reads (10 s), the command (70 s; it
bounds itself to 60 s) and the wait for its output after it was killed
(5 s); a further run starts only when its whole 75 s still fits in that
budget. Then come the live-incarnation
retry (about 63 s) and the engine's start (`FullStartupTimeout`, 120 s), so
the service's start can take about 268 s. The agent's readiness (`/readyz`,
which the chart's startupProbe polls for up to 30 × 10 s = 300 s) does not
wait for all of it: the agent is ready once its eBPF tracers have started,
and they wait for the service's start for at most the 150 s tracer-delay
bound, which is not a start deadline (see the live-incarnation item under
"Health"); past it the service's start goes on after Ready. Provisioning
therefore does not lengthen the startupProbe's worst case, which stays the
agent's setup before its container collection is ready, plus at most 150 s,
plus the tracers' own start. After a reboot
nothing holds exec until node-agent starts (after the chart's startup
jitter) and provisions: that pre-Ready window is out of scope here (design
stage 2/3).

## Emergency removal of exec enforcement on a node (break-glass)

Use this only when all SandboxPolicy enforcement on one node must be turned
off and an authorized uninstall cannot do it. Examples are a node whose
Strict pods stay denied because node-agent is gone or broken, and an
incident. The procedure removes all exec restart protection on that node. It
is a manual **host-root** action: no CRD, Helm value, agent endpoint or pod
can start it. A privileged pod with host mounts, such as
`kubectl debug node/...`, is the same host-root capability, not a product
path. Where SELinux enforces, the root shell's context must also be allowed
to write the fence's BPF maps and to unlink bpffs pins; being allowed to
unlink does not imply being allowed to retire (IG README). The kernel-side effect of each step and the exact `bpftool` commands
are in IG's restart fence README
([`gadgets/enforce_exec/restartfence/README.md`](https://github.com/kubescape/inspektor-gadget/blob/main/gadgets/enforce_exec/restartfence/README.md),
"Emergency removal (break-glass)"). The cross-repository links resolve once
the respective changes merge. It applies to a fence attached by an active
node-agent; a dormant one never attaches it, but still reports a leftover
graph (`ExecFenceOrphaned`, or `ExecFenceRetired` for a proven retired
one). The `exec-fence-build` CI job builds the image,
smoke-runs and tests `fence-provision` at the IG version `go.mod` pins,
runs the decoder contract test, and vets and tests the build without
`fence_retirement_helper`; the Go unit tests run with
`fence_retirement_helper`.

**Known limitation:** after break-glass, or after an uninstall
retirement, the node runs without exec restart protection until node-local
provisioning creates a fresh graph and records it for the boot (see
[Node-local fence provisioning](#node-local-fence-provisioning-active-fence)
and "Re-enabling"): at the next node-agent start once every `fence-*` entry
and this boot's record are gone, after a reboot, or, for a retired
tombstone, at a start whose reclaim conditions hold. Meanwhile node-agent
enforces exec policies without the fence, only while it runs: they report
`Degraded` `ExecFenceUnavailable` (and `ExecFenceRetired` on a retired
graph), or Ready False `ExecFenceOrphaned` while a graph that cannot be
adopted is left. A fence provisioned later in the same boot is adopted only
at the agent's next restart.

**Authorized uninstall (active fence).** The chart's pre-delete hook
creates a `FenceRetirement` request (R). node-agent checks R (name, release,
namespace UID, its DaemonSet UID, release revision) and retires its fence
through IG's owner path. Right before the write, under its manager lock and
IG's graph lock, it re-reads R (same UID, not being deleted, same spec). That
GET has its own 10 s bound, so a slow API server cannot stall the census and
status reads behind those locks; a timeout, or an answer after it, refuses
(`Failed`, nothing is lifted). A successful hook leaves R in place until the
CRD is deleted. If the uninstall stops after the hook, a node-agent pod
that starts later (for example on a new node) still finds a valid R and
retires its fence at start; its exec-policy statuses show it (`Degraded`
`ExecFenceRetired`).

None of the following turns enforcement off:

- **Stopping, deleting or crash-looping node-agent.** This includes
  `kubectl delete daemonset`, `kubectl delete namespace`, and a Helm
  uninstall without the authorized pre-delete hook. The chart ships that
  hook behind `nodeAgent.sandboxPolicy.fenceRetirement.enabled`, which
  renders only with `fenceBuild: true` (declaring that `nodeAgent.image`
  carries the exec restart fence) and a digest-pinned image
  (`nodeAgent.image.tag` of the form `<tag>@sha256:<digest>`). A graceful stop
  arms the exec fence before it withdraws routes. A crash leaves the fence
  armed by its exit hook. Either way, every exec in a Strict pod of the
  committed census stays denied, with no time limit. On an uninstall,
  node-agent removes only the section sets (below; with the start gate
  built, only after the authorized lift in "Node-agent restart"), never the
  fence.
  A container of a committed-census pod that starts or restarts while
  node-agent is down is not a listed fence child, so it gets its pod's
  fallback class, which is Strict when any child of the pod is Strict. It
  cannot exec its entrypoint and crash-loops until node-agent is back and
  hands it over: in a mixed pod this includes an Audit or Off container.
  This is the intended fail-closed trade-off, and the one exception to
  "Audit never blocks".
- **Turning the fence off (dormant).** A dormant node-agent never opens
  the fence, so an armed fence stays with no owner: every exec of a Strict
  child stays denied, and a restarted Audit or Off container of a mixed pod
  crash-loops. Exec policies report Ready False `ExecFenceOrphaned` (not a
  false Ready), but nothing removes the fence. The way back is an
  authorized uninstall with the fence active first (or break-glass, below);
  only then turn it off. The retired graph that uninstall leaves stays
  pinned until a reboot; a dormant agent proves it retired and reports
  `ExecFenceRetired` with `Ready` kept, not `ExecFenceOrphaned`.
- **Starting node-agent with `sandboxPolicy` disabled.** It removes
  `kubescape-sandbox` and its `sbx1_priv_*`, `sbx2_net_*` and `sbx1_file_*`
  state map pins (with the start gate
  built, only the gateway redirect's pins; the section sets stay), but never
  the fence under `/sys/fs/bpf/kubescape/`.
- **Removing only some pins, or renaming a pin directory.** The links stay
  attached and keep denying (see the IG README).
- **Retiring the fence while node-agent runs.** The running agent does not
  stop or re-arm anything. Each status write reads the fence and, once a
  read shows the graph retired, adds `Degraded` `ExecFenceRetired` (sticky
  for the process, also when later reads fail); `Ready` is not changed by
  it. Stop the agent first.

### Keep node-agent off the node

Do this first. A running agent holds the fence's link descriptors, and its
privilege, network and file sections keep enforcing and re-pinning.

- **Label exclusion (prepare it at install time).** Add the `DoesNotExist`
  entry inside the **same** `matchExpressions` term as `kubernetes.io/os`.
  Separate `nodeSelectorTerms` are ORed, so a second term would not exclude
  anything. Setting `nodeAgent.affinity` replaces the chart's default
  affinity, so keep the OS entry:

  ```yaml
  nodeAgent:
    affinity:
      nodeAffinity:
        requiredDuringSchedulingIgnoredDuringExecution:
          nodeSelectorTerms:
            - matchExpressions:
                - key: kubernetes.io/os
                  operator: In
                  values: [linux]
                - key: <break-glass-label>
                  operator: DoesNotExist
  ```

  Then `kubectl label node <node> <break-glass-label>=true` makes the
  DaemonSet controller delete the agent pod on that node.
- **Adding the entry later** (Helm upgrade or `kubectl patch daemonset`)
  changes the pod template. The agent then restarts on **every** node, and
  each restart arms that node's fence until the bindings are handed over
  again. Label the node before you change the template. A patch keeps the
  DaemonSet, so the agent does not treat it as an uninstall.
- **Autoscaler mode:** nodes of the default group ignore `nodeAgent.affinity`
  and get an operator-managed affinity instead (`_node-agent.tpl`). Use the
  taint below for those nodes.
- **Last resort:** a `NoExecute` taint that node-agent does not tolerate. It
  evicts every pod on the node that lacks a toleration, which amounts to a
  drain.

Then check that no node-agent pod is scheduled on the node
(`kubectl get pods -A -o wide --field-selector spec.nodeName=<node>`) and
that no agent process is left on the host. Without a reboot, a leftover
holder of a fence or section link descriptor also shows up later: after the
pins are removed, its recorded link ID still resolves (IG README, step 7).

### Procedure

**Recommended (production default): reboot.**

1. Keep node-agent off the node.
2. Record the state (IG README, step 2).
3. Reboot. bpffs pins do not survive a reboot, so the fence graph and every
   section set are gone.
4. Delete this node's status objects (see "Status and audit" below).
5. Verify as in IG README, "Recommended: reboot": the boot ID differs from
   the one recorded in step 2, there is no `fence-*` entry under
   `/sys/fs/bpf/kubescape`, `bpftool prog show` lists no `fence_*` program,
   and the section pins are gone. Do not compare BPF object IDs from before
   the reboot: IDs restart with every boot and can be reused.

**Alternative when a reboot is impossible.** As root on the host, with
node-agent kept off:

1. Record the state (IG README, step 2).
2. Retire every fence graph under `/sys/fs/bpf/kubescape/` (IG README, step
   3).
3. Check that a formerly denied exec in a Strict pod succeeds.
4. Run `rm -r` on every `fence-*` entry there, even one whose retirement
   failed. Keep the parent directory. Also remove this boot's node-local
   record, `/run/kubescape/fence-enrollment-v1/enrollment-<boot_id>.json`
   (`<boot_id>` from `/proc/sys/kernel/random/boot_id`): without it, the
   next node-agent start provisions a fresh graph (protection returns once
   node-agent is back); with it, provisioning refuses (`stale-record`) until
   a reboot. Keep the `outcome-*`, `reclaimed-*` and `retired-reclaim-*`
   files there for the audit. If a `retired-reclaim-<boot_id>` file exists
   (a retired reclaim ran this boot; the marker persists until a reboot),
   IG refuses every later create or reclaim this boot (`retired`) unless
   node-agent passes `-reclaim-retired` again: the next start provisions only when the reclaim
   conditions (a)-(c) hold (not, for example, when the chart renders no
   `FENCE_RETIREMENT_NAME` for the agent, or while the API server is
   unreachable; see
   [Node-local fence provisioning](#node-local-fence-provisioning-active-fence),
   "Retired-tombstone reclaim"); otherwise the node stays without the fence
   (`ExecFenceUnavailable`) until a reboot. Do not remove that marker to get
   around it.
5. Remove the section sets with `rm -r /sys/fs/bpf/kubescape-sandbox`. Also
   remove any `sbx1_*` and `sbx2_*` pins if present: node-agent creates them in its own
   container's `/sys/fs/bpf`, which is the host bpffs only when that is what
   is mounted there.
6. Delete this node's status objects (below). This step is mandatory.
7. Verify that no `fence_*` program or link is left (IG README, step 7,
   including its fallback for a graph whose retirement failed, its note on
   map IDs held by unrelated processes, and what to check, or reboot, when no
   holder can be found), and that no link of the
   privilege, network or file gadgets is left: every link, program and map
   ID recorded in step 1 for the section pins must no longer resolve. These
   ID checks are valid only on this no-reboot path. Section links detach only once their pins are gone and no
   process holds their descriptors.

The product exec engine is not pinned. It stops with the agent process.

### Status and audit

- **Mandatory:** delete this node's `SandboxPolicyNodeStatus` objects. A
  graceful stop's last report (`AgentStopping`) can say that the node's exec
  restart fence is armed (or, without an adopted fence, that enforcement is
  withdrawn). Nothing rewrites it while node-agent is off the
  node, so it would stay wrong. After a crash, the last report can even read
  Ready True.

  ```sh
  kubectl get sandboxpolicynodestatuses -A -o json \
    | jq -r --arg n "<node>" '.items[] | select(.spec.nodeRef.name == $n) | "\(.metadata.namespace) \(.metadata.name)"' \
    | while read -r ns name; do kubectl -n "$ns" delete sandboxpolicynodestatus "$name"; done
  ```

- Never edit a status to claim protection. Record who removed enforcement,
  when, why, on which node and boot, and keep the before and after output.
  The procedure writes no log of its own.

### Re-enabling

When node-agent returns with the fence active, it first runs node-local
provisioning (see
[Node-local fence provisioning](#node-local-fence-provisioning-active-fence)):
with no `fence-*` entry and no record for this boot it creates and records a
fresh graph, which the agent then adopts, and protection is back. After a
retired reclaim earlier in this boot (the
`/run/kubescape/fence-enrollment-v1/retired-reclaim-<boot_id>` marker, which
persists until a reboot), every create or reclaim needs `-reclaim-retired`
again, so it creates one only at a start whose reclaim conditions (a)-(c)
hold; otherwise it refuses `retired` and the node stays at
`ExecFenceUnavailable` until a reboot. Removing
only the pins is not enough: a record of this boot without its graph makes
the provisioner refuse (`stale-record`), so remove this boot's record too
(`/run/kubescape/fence-enrollment-v1/enrollment-<boot_id>.json`, step 4 of
the alternative procedure). The serving agent itself never creates a fence
graph. When provisioning refuses (its outcome is logged and added to the
status message), the agent does not adopt each of the following:

- an absent graph (no `fence-*` entry at all, seen both on the host bpffs
  under the host root, `/host/sys/fs/bpf/kubescape`, and in the container's
  own `/sys/fs/bpf/kubescape`, which can be a private bpffs: in each view the
  deepest existing ancestor of that path must be bpffs, else absence is
  unproven and the graph is treated as orphaned, below): it runs the product exec
  engine without the fence, Ready from the engine, `Degraded`
  `ExecFenceUnavailable` (not provisioned);
- a retired graph: the same, plus `ExecFenceRetired`;
- a graph whose enrollment anchor names another boot (bpffs pins do not
  survive a reboot, so the graph itself is from this boot), or a leftover
  `fence-*` entry, or a host bpffs that cannot be verified (not mounted on
  the host, or not visible under `/host`): it runs the
  product exec engine too, but exec policies report Ready False
  `ExecFenceOrphaned`, since an armed leftover graph may still deny exec in
  Strict pods. Reboot (or retire and remove it, above) to clear it.

Exec policies are then enforced only while node-agent runs; there is no
restart protection. This is the known limitation above. A reboot always
clears it: the graph and the record are gone, and the next start
provisions.

## Role-entry authoring

Treat `setRole` on an allow rule as an **authorization grant**, not just an event
label. An omitted or empty actor, or a wildcard-only actor constraint, can grant
the role broadly to matching successful execs. The current compiler accepts
such broad grants; an empty actor object is not a mitigation or a validation
workaround.

Constrain entry using a meaningful trusted actor, the intended target and the
policy-local authorization boundary. Review how the launcher's trusted role
history was established; missing history is not authority, and an executable
path or image origin alone does not establish trust in its inputs. A constrained
native Go IR example and its assumptions are documented in IG's
[role-entry authoring and isolation guidance](https://github.com/kubescape/inspektor-gadget/blob/8224dd6e694ad43b83ca1dc85de8d2b954d5f98e/gadgets/enforce_exec/fullruntime/README.md#role-entry-authoring-and-isolation).
That example is not CRD YAML or a complete deployment policy.

Roles are **not hostile-code isolation boundaries**. Untrusted code may invoke a
trusted launcher as a confused deputy or delegate work through IPC, shared files
or services. Review that reachable authority, including pod-shared resources,
rather than assuming a role label prevents delegation.

## Runtime evidence input limits

The containerd evidence path refuses oversized metadata before its relevant
content read or JSON decode. These are supported-input limits, not a total heap,
process-memory or IG `CompileBytes` bound:

- Raw container and sandbox OCI specs: **1 MiB each** before JSON decoding;
  existing encoded-spec size checks still apply. CRI extensions retain their
  existing **1 MiB each** predecode limit.
- Image indexes, manifests and configs: **16 MiB per blob and 16 MiB aggregate**
  per evidence observation. The actual content-store reader size is checked,
  not merely the descriptor's claimed size. Repeated reads and inspected inline
  descriptor data count again; an invalid inline attempt followed by a store
  read charges both. Admitted failed reads are not refunded.
- Descriptor traversal retains containerd's **10,000 references**, including
  duplicates. Existing limits of **128 image diff IDs** and **128 snapshot
  ancestors** remain in force.

The raw-spec and streamed/aggregate metadata ceilings are stricter input-domain
restrictions: whitespace-heavy specs or large multi-platform metadata may now be
refused even if their eventual selected representation was previously accepted.
Nested inline data is allocated while decoding its size-admitted parent; its
later byte check does not claim to prevent that earlier allocation. Decoder
copies, RPC buffers and provider-owned asynchronous state are not covered by a
16 MiB heap claim.

Excess is unsupported evidence and fails closed. On re-attestation it follows the
existing sticky evidence-failure path, not the retryable transport-unavailable
exception. This does not remove or weaken any image, mount, identity or native
readiness check, and does not expand the supported runtime/kernel matrix.

## Public event hooks

Register receivers in `ThirdPartyTracers.ThirdPartyEventReceivers` under
`utils.ExecAuthorizationEventType`. The public `VerdictExporter` accepts
`EnrichedEventReceiver`, `EventReceiver`, or `sandboxpolicy.VerdictReceiver`.
Optional process-tree enrichment uses the existing `TaskBasedEnricher` interface.
Private OTel export is intentionally not implemented here.
For local tests, `sandboxPolicyDebugExport: true` (default false) registers a
`DebugReceiver` that logs each exported authorization, exec and section, as one
`sandbox authorization export` JSON line.

`ExecAuthorizationEventType` (`execAuthorization`) is an internal receiver-dispatch
key, not an OTEL event name. Construct snapshots with `NewExecVerdictEvent`.
An exporter may reuse the ordinary exec wire family with an explicit authorization
phase, but that mapping must not route authorization through ordinary exec
observation processing or imply syscall success.

`ExecVerdictEvent` implements `EnrichEvent`, **not** `ExecEvent`: an LSM denial is not
process creation. The payload preserves policy/revision, verdict, effective mode,
`WouldDeny`, and available rule/origin metadata. Unknown argv, UID, image origin
and actor path remain absent for legacy events. Legacy time is receipt time.
Exact binding correlation rejects stale pod/PID/mount-namespace metadata. An
ambiguous matching rule does not receive invented single-rule provenance.

Telemetry is bounded and best effort: a 1,024-entry service queue, explicit drop,
receiver-error and enrichment-error counters, exposed by `Service.ExporterStats()`. Slow/failing receivers cannot alter
kernel decisions. Void third-party receiver calls must return promptly; cancellation
cannot forcibly interrupt arbitrary user callbacks. Events are independent of
trace_exec's successful-exec filters and do not mutate the process tree as an exec.

On a graceful stop the exporter outlives enforcement: `Service.Close` stops the
reconciliation loop, arms the fence, reports `AgentStopping`, and
withdraws the product routes first,
and only then stops the exporters: the exec exporter, the mapping exporter and
the section exporter (`VerdictExporter.Stop`, `SectionExporter.Stop`), all three at
once within one drain bound. Verdicts reported during withdrawal are still queued. Stopping refuses new verdicts at once
(counted as dropped) and delivers those already queued to the receivers for at
most `VerdictDrainTimeout` (2 s), within `Close`'s context; only verdicts still
queued at that deadline are counted as dropped, and `Close` then continues
(reporting the drain timeout to `OnError` when the deadline lost a verdict or
the exporter was still delivering at the deadline, never for a clean drain) and releases the runtime. A receiver
that never returns holds `Close` for at most that drain bound; the verdict
inside that receiver is counted only if the call ever returns. If `Close`
returns early with an error (its context ends while waiting for the
reconciliation loop, or withdrawal fails), the exporter keeps delivering until
a later `Close`. Hand-off to the queue stays nonblocking, so the drain
never delays enforcement or withdrawal. If the service never started the
exporter, `Close` counts any queued verdicts as dropped without waiting.
Cancelling `VerdictExporter.Run`'s own context (no `Stop`) likewise delivers
queued verdicts for at most `VerdictDrainTimeout` (2 s).

### Verdict telemetry metrics

Every 15 s the service exports its verdict counters through the agent's
metrics manager (OTel; with `OTEL_METRICS_EXPORTER=prometheus` each `.` becomes
`_`, so `node_agent.sandbox_policy.decode_errors.total` is scraped as
`node_agent_sandbox_policy_decode_errors_total`). They are observability only:
enforcement, fail-closed behavior and Ready/Degraded never read them.

| Metric | Labels | Meaning |
|---|---|---|
| `node_agent.sandbox_policy.exporter.events.total` | `result`: `enqueued`, `delivered`, `dropped`, `receiver_error`, `enrichment_error` | `Service.ExporterStats()`. `dropped` counts every verdict the exporter discards, which is exactly: one reported to a full queue, on an already-cancelled context, or after the exporter stopped; one still queued when the exporter is stopped before `Run` started; one still queued at the drain deadline; one whose pending enrichment is cut off by its context ending; and one with no receiver registered under `ExecAuthorizationEventType`. A failed receiver call (an error, a panic or an unsupported receiver type) counts as `receiver_error` instead. `delivered` counts receiver invocations, not kernel decisions. |
| `node_agent.sandbox_policy.kernel.events.total` | `result`: `submitted`, `lost`, `observation_error` | Kernel verdict-ring counters: the shared node's counters with the shared engine, else `Service.KernelEventStats()` owned plus retired totals. `lost` is a failed ring reservation. |
| `node_agent.sandbox_policy.section_exporter.events.total` | `result`: as `exporter.events.total` | `Service.SectionExporterStats()`: the privilege, network and file verdict queue. |
| `node_agent.sandbox_policy.section_kernel.events.total` | `section`: `privilege`, `network`, `file`; `result`: `denied`, `submitted`, `dropped`, `rate_limited`, `section_error`, `summary_overflow` | `Service.SectionVerdictStats()`, live plus retired instances. `dropped` (ring buffer full) and `rate_limited` are denies with no event. `summary_overflow` is the part of them with no summary record (summary map full). |
| `node_agent.sandbox_policy.decode_errors.total` | none | Verdict events dropped because they could not be read from the datasource or decoded against their generation's catalogue (`igbackend.ErrVerdictDecode`). Each one is also reported to `OnError`. |
| `node_agent.sandbox_policy.kernel.stats_complete` | none | 1 when every kernel counter was readable; 0 when some were not (an unreadable shared-node counter, or an unavailable owned or retired instance), so the kernel totals are a lower bound, or the kernel read was cut short (totals unknown for that pass). With the shared engine and no node started it is 1 (no kernel events exist). |

The counters are exported as growth above each counter's highest seen value:
a total that falls (an unreadable instance, a restarted shared node) adds
nothing, and only its growth past that value is counted later. For an engine
without a shared-node health source (per-instance counters), the wait for the
binding records' locks is bounded to 1 s
(best effort: a shared-engine `Health()` read and a per-instance counter read
are not interrupted); a read cut short exports no kernel counters for that pass
and sets `stats_complete` to 0. Every 15 s the counter pass briefly holds the
binding registry and record locks, so a binding change can wait for one pass:
enforcement is only delayed, never weakened.

When `dropped`, `receiver_error`, `enrichment_error`, decode errors, `lost`,
`observation_error`, or a section's `dropped` or `rate_limited` grow, the
service reports one `OnError` diagnostic
("sandbox verdict telemetry loss ...") with the growth since the last one, at
most once a minute. The kernel counters do not cover early native owner/gate
refusals (see below).

### Adding a second enforcement gadget

`ExecVerdictEvent` and the current `Verdict` payload are exec-specific; their
existing names do not define a generic contract for open, connect or syscall
authorization. When adding the second gadget:

1. Define a distinct operation-specific event and authorization dispatch key.
   Keep exec target/argv, open path/flags, connect destination and syscall facts
   in their own typed payloads, rather than adding unrelated optional fields to
   `ExecVerdictEvent` or making authorization implement observation interfaces.
2. Compare the two concrete payloads and extract only genuinely shared decision,
   mode, policy/revision/match, completeness and captured-binding metadata.
   Preserve absence, immutable snapshots and identity validation. Do not assume
   exec's binding requirements or provenance fields apply unchanged to another
   hook; validate that contract before sharing it. No shared abstraction is added
   preemptively by this exec-only implementation.
3. Preserve separate authorization dispatch through the public receiver hooks.
   At the exporter boundary, extend the corresponding existing operation's wire
   family with explicit authorization versus observation semantics and policy
   metadata. Update its backend contract/tests; do not carry exec-specific
   attribute names into another operation or silently imply operation success.
4. Reuse bounded telemetry/loss handling only where semantics match. Reporting
   failures must not alter enforcement decisions. Test each operation's unknown
   fields, deny/audit/allow cases and receiver isolation, plus mixed-operation
   dispatch and snapshot ownership for any shared metadata extracted.
5. Treat cross-producer occurrence correlation as a separate contract. A common
   metadata struct or wire family does not make two records the same attempt;
   do not suppress observations using PID/path/time heuristics.

### Privilege, network and file authorizations

The node-wide section gadgets follow these steps. Each has its own event and
dispatch key: `PrivilegeVerdictEvent` (`privilegeAuthorization`),
`NetworkVerdictEvent` (`networkAuthorization`) and `FileVerdictEvent`
(`fileAuthorization`). They share `SectionVerdict` (decision, mode, `WouldDeny`,
rule, origins, policy set and matches, actor PID and comm); the operation facts
are in `PrivilegeTarget`, `NetworkTarget` and `FileTarget`. None of them
implements an observation interface: a denied connect is not a connection.

- The gadgets report denies only (enforced, or audit with `WouldDeny`).
- The network section judges egress (`socket_connect`, `socket_sendmsg`: the
  destination) and listen (`socket_listen`, `socket_accept` on the listening
  socket, and `socket_bind` of any inet socket on an explicit port: the
  local address and port, never the peer). A TCP client that binds an
  explicit local port is judged by the listen rules. A CRD rule with
  `direction: listen` and the `listen` default are enforced in enforce mode
  and recorded in audit mode, so they make the policy neither NotReady nor
  NotEnforced. UDP: a bind to an explicit port is judged; a socket on an
  ephemeral port, or bound before the policy, still receives. In a network
  verdict of a listen hook, `NetworkTarget.LocalAddr` and `LocalPort` hold the
  local address and port and `Addr` and `Port` (the destination) are empty.
  The rules for families, protocols and the any address, and the limits, are
  in the network gadget's README (`pkg/ebpf/gadgets/enforce_network/README.md`).
- A privilege rule with the flag `CLONE_NEWNS`, deny or allow, also covers the
  empty mount namespace of Linux 7.1: `UNSHARE_EMPTY_MNTNS` in `unshare` and
  `CLONE_EMPTY_MNTNS` in `clone3`. The event shows `CLONE_NEWNS`.
- One verdict is one kernel check, not one syscall. A syscall the kernel
  checks twice gives two identical verdicts: an audited `setns` into a mount
  namespace checks CAP_SYS_ADMIN twice. Neither the gadget nor the exporter
  merges them; a consumer may merge identical verdicts of one task that
  arrive together.
- The binding comes from the event's cgroup: a container, or for privilege a
  pod cgroup (pod fields only). An unknown cgroup leaves it absent.
- The policy set comes from the slot table of the gadget instance that judged
  the call (the event's `generation` and `slot`), so a reload cannot attribute a
  verdict to the next revision. A rule names its policy. A section default
  names one only when the slot has one policy. The kernel keeps only the
  deciding rule, so `MatchesComplete` is false when the slot has more policies.
- Each policy in the set carries the revision that a container bind of that
  slot compiled. Pod plans and prepared plans have no revision, so they never
  replace a known one in the slot table; a slot that no container has bound
  yet reports an empty revision.
- Origins: presence comes from the gadget's origin id, so an explicit `""`
  stays `[""]` and no origin is `[]`. A default verdict carries the default
  origins of every policy that agrees with the merged default (per slot, and
  per access kind for file).
- Unknown today: executable path, parent PID, UID and network destination
  class.
- `SectionExporter` has its own bounded queue (1,024 entries) and worker, so
  a section deny burst never drops an exec verdict; both deliver to the same
  receivers. Section events are not enriched. Queue loss is in
  `Service.SectionExporterStats()`. Denies the kernel could not report (ring
  buffer full, rate limited) are in each gadget's verdict counters, exposed
  by `Service.SectionVerdictStats()`.

## Kernel tests in CI

The workflow `.github/workflows/enforcement-kernel-tests.yaml` (job
"enforcement kernel tests (amd64 6.12)" and "(amd64 6.18)") runs the kernel
test suites of the privilege, network and file gadgets: the build tags
`privilege_kernel`, `network_kernel` and `file_kernel` of
`pkg/ebpf/gadgets/enforce_*/runtime`. It runs on pull requests that change
`pkg/ebpf/gadgets/enforce_*`, `pkg/ebpf/gadgets/common`, `scripts/kernel-tests`
or the workflow, and by hand (`workflow_dispatch`). It is informational: it
is not a required check yet.

Each kernel is a `ghcr.io/inspektor-gadget/ci-kernels` image pinned by
digest, booted with vimto (v0.4.0), one VM per suite. `scripts/kernel-tests/build.sh`
builds the three gadget images, exports them, compiles the test binaries
(`go test -c`) and the static file test helpers
(`file-helper.c` and `memread.c` in
`pkg/ebpf/gadgets/enforce_file/runtime/testdata/`).
`scripts/kernel-tests/vm-run.sh` runs one suite in the VM:

- It mounts cgroup v2 and a tmpfs on `/dev/shm`, then moves into a mount
  namespace whose root is a bind mount of the VM root. vimto runs the command
  in a chroot, where the kernel refuses `CLONE_NEWUSER`, which the root
  barrier self-test needs.
- The VM has no container runtime. `scripts/kernel-tests/bin/docker` stands in
  for the docker CLI the tests call (`run -d`, `exec`, `cp`, `inspect`,
  `rm -f`). A container is a cgroup under `/sys/fs/cgroup/kernel-test/` and a
  process in its own pid and mount namespaces. Its root is an overlay of the
  VM root with a tmpfs upper layer (`inspect` reports it as `overlay2`), with
  `/etc/hostname` bind-mounted from that tmpfs and its own `/dev/shm`, as
  Docker does. It has Docker's default capability bounding set plus the
  `--cap-add` names of `run`. `exec` enters the namespaces first and then the
  cgroup, as runc does, and runs the command with Docker's default `PATH`,
  not the caller's.
- A container that does not start stops the suite before its tests run,
  and the cleanup gets only the IDs of started containers. The fake
  `docker rm` refuses an ID that is not 64 hex digits before it removes
  anything. `scripts/kernel-tests/test.sh` checks both without a VM; the job
  runs it before the build.
- The network suite uses its local cgroup mode (`NETWORK_LOCAL_CGROUPS=1`),
  with a `sit0` default route for the egress probes.
- The file suite runs twice: the bound container with `CAP_SYS_ADMIN` and
  `CAP_SYS_PTRACE` (mounts and the barrier syscalls need them), and the
  security attributes case alone with Docker's default capabilities (it needs
  a container without `CAP_SYS_ADMIN`). That run fails unless the case passes, so
  a renamed or removed case cannot leave it green.

The VM's root file system is the runner's (vimto shares it read-only), so
the commands the tests run in a container are the runner's. The job runs on
`ubuntu-latest`. The file suites do not read the message of a denied
command: the coreutils differ between runners (the uutils of Ubuntu 26.04
print EPERM as "Permission denied", as GNU coreutils print EACCES). A deny
is a command that fails while the gadget makes an enforced deny verdict of
a path the command names, or a pathless deny (a fault, the root barrier, an
unresolved path) where the test then checks that verdict (`judgeDenied` in `pkg/ebpf/gadgets/enforce_file/runtime/denied_test.go`,
checked by `TestJudgeDenied` in the unit tests). The program clears the path
of a verdict when another task on the CPU overwrote its path scratch, so a
named command whose only denies have no path is run again, up to 3 times;
the commands the tests deny are safe to repeat. The job runs vimto with
stdin from `/dev/null`: with the runner's stdin pipe, vimto never starts
the command.

The job sets `CI`, so a test whose fixture or kernel feature is missing fails
instead of skipping (`skipOrFail` in each suite). The tests the VM cannot run
are excluded by name in `vm-run.sh`:

| Suite | Excluded | Reason |
| --- | --- | --- |
| file | `TestGadgetWithInspektorGadgetAlone/exec_and_healthcheck_under_write_default_deny` | Needs Docker's healthcheck runner. |
| network | `TestGadgetWithInspektorGadgetAlone/docker_run_under_default_deny` | Needs a container runtime that starts a container in a bound parent cgroup. |
| privilege | `TestTaskAllocCoexistence` | Needs a container whose `/bin/sh` is busybox. |
| privilege | `TestRuntimeHooksJudgedWithoutExemption`, `TestRuntimeHooksAreNotArmed`, `TestExactStrictParentDeniesDescendants`, `TestWrongRuntimeNamespaceStillJudgesWorkload` | Need runc and a busybox root file system (`PRIVILEGE_ROOTFS`). |

The tests of `exec_coexist_kernel`, `sandboxpolicy_kernel`,
`root_barrier_kernel` and `verdict_kernel` do not run in this job.

To run a suite locally, from the repository root, with root through sudo, Go,
ig, qemu and vimto:

```sh
scripts/kernel-tests/build.sh "$PWD/.kernel-tests" local
sudo vimto -kernel ghcr.io/inspektor-gadget/ci-kernels@sha256:8f479c8e5e5e4cb5c55fc5586a54cc64fb8f0d4f914d4503cd1121f4fa28fb5e \
  -memory 4096M exec -- "$PWD/scripts/kernel-tests/vm-run.sh" "$PWD/.kernel-tests" local file
```

The suite is `file`, `file-default-caps`, `network` or `privilege`. Test
flags after the suite are passed to the test binary (for example
`-test.run TestName`). `build.sh` tags the images `local` in the local ig
store. Set `CI=true` and add `--preserve-env=CI` to sudo to run as the job
does. On amd64 runners each kernel takes about 12 minutes (build about 2 to
5 minutes, network about 1, file about 2, privilege about 4).

## Identity section

The `identity` section has no gadget. When node-agent parses a policy, it moves
each identity rule into the same policy's `file` or `network` section, with the
rule's own name, action, mode and origin:

- `path` / `pathClass` becomes a file rule with `access: [read]`;
- `imds: true` becomes an egress rule on the `imds` destination class;
- `envRead: true` becomes a file read rule on `/**/environ` with the file
  gadget's `otherProcess` and `processMemory` flags. The rule judges all four
  ways to read another process's environment:
  - an open of another process's procfs `environ` file, under any proc mount;
  - an open of `/proc/<pid>/mem`;
  - `process_vm_readv` (and `process_vm_writev`);
  - ptrace attach and seize, and a child's `PTRACE_TRACEME`.

  `pidfd_getfd` is judged under the same rule. The memory reads and
  `pidfd_getfd` are judged at the kernel's ptrace access check in an attach
  mode (`ptrace_access_check`). `PTRACE_TRACEME` is judged at
  `ptrace_traceme`: it makes the parent the tracer, whose `PTRACE_PEEKDATA`
  asks no ptrace access check, so the caller's binding judges it as a read of
  the caller's memory by the parent. A process can still read its own environ and
  memory. Every other process is judged, a child too: under an enforce
  envRead deny, tracing a child (`strace cmd` seizes it, `gdb ./prog` has it
  call `PTRACE_TRACEME`) is denied like attaching to a running process
  (`gdb -p`). To trace there, use a policy without that deny, or audit mode. Reads in read mode only (`ps`, `top`,
  `/proc/<pid>/stat`, `cmdline`) are not judged. An `except` of an envRead
  rule lifts its whole target, the memory reads included. Audit records each
  way as a verdict (hook `file_open`, `ptrace` with the target's host pid in
  `TargetPID`, or `ptrace_traceme` with the parent's) and blocks none. The
  file gadget loads both memory programs on every kernel and attaches them
  only when both hooks have the argument counts the programs handle. When
  both hooks exist but one has more arguments, both programs still load:
  the file gadget starts without attaching them and keeps enforcing
  everything else, the environ opens included. When a hook is missing or
  has fewer arguments, the programs do not load, so the file gadget does not
  start: no file rule is enforced, the environ opens included, and the
  policy is not ready (Ready=False with the start error). Every kernel the
  gadget accepts (6.12 and later) has both hooks with the expected
  arguments. In either case each envRead rule with no effective `except`
  gets a `FileNotEnforced` note that names envRead memory access. Such a
  rule in an enforce deny is also degraded (reason
  `envread-memory-unavailable`), and the policy is not ready
  (`NotEnforceable`). A rule that an effective
  `except` lifts judges no memory read on any kernel, so it gets neither. An audit envRead rule keeps recording the environ
  opens.

A missing `file` or `network` section is added with an allow default, which does
not change the merged result. The paths of identity allow rules are subtracted
from the classes of identity deny rules, as `except` entries, so a provisioned
service-account token in `credentialStore` stays readable under every path alias.
Explicit deny paths are not subtracted (deny wins). `false` targets are
reported in the `IdentityNotEnforced` condition.

A `deny` default becomes deny rules in the file and network sections, at the
default's mode (`defaultMode`, else the policy mode) and origin
(`defaultOrigin`). The file and network section defaults stay as written:
- `default/identity-paths`: a read deny on the identity classes
  `credentialStore`, `sshKeys` and `cloudConfig` (`identityPathClasses`; the
  class catalog has no category marking, so a new identity class is added
  there), with their shared and policy additions. The paths of the identity
  allow rules are subtracted as `except` entries, as for class denies. The
  container's service account token
  (`/var/run/secrets/kubernetes.io/serviceaccount/token`, in
  `credentialStore`) is always subtracted too, with the aliases of an except
  entry (`/run/...` and the atomic-writer `..<timestamp>` path). An explicit
  identity deny of the token still denies it.
- `default/identity-imds`: an egress deny on `imds`, unless an identity
  `imds: true` allow rule exists.
- `default/identity-envread`: the envRead deny (all four ways, see above),
  unless an identity `envRead: true` allow rule exists.

A name that is taken gets a `~N` suffix. The policy's readiness comes from
those rules alone: an enforce deny default is Ready when the file and network
translators can enforce its rules (a class that does not resolve is
`ClassUnresolved`; a node that cannot judge memory reads is degraded with
reason `envread-memory-unavailable`), and an audit one runs in audit with no
degraded entry. A policy with only an identity deny default now has file and
network sections, so it starts the file and network gadgets.

A file `write` also covers a change of a file's access or modification time
(`touch`, `utimensat`, `futimens`) and of its extended attributes, set or
removed; a file capability (`security.capability`) and a POSIX ACL, set or
removed, are `chmod`. So a write deny on agent configuration in the
container's root file system also refuses `touch` and `setfattr` there, and the
verdict names it. On a volume (or a tmpfs) a time or extended attribute change
is not judged: its path cannot be resolved there, and failing closed would
break `touch`, `tar` and `cp -p` on every volume. Writes through `open` are
judged there as everywhere.

A file deny of `delete` or `chmod` without `rename` is reported in
`FileNotEnforced` (unless the rename default denies in enforce, after any
degrade): a rename can move a file out of the rule's paths first.

An enforce file deny that the file gadget cannot judge in full also makes the
policy not ready (`NotEnforceable`). A deny with `fsType`, `fromImage: false`,
or `fromImage` on a node whose overlay layout the gadget cannot read keeps its
paths without that predicate, so it over-blocks (reason `over-blocks`). A
`fromImage: true` deny with no path on such a node keeps no predicate at all:
it denies its access kinds on every file (`/**`), and `NotEnforceable` then
means the deny is wider than written, not that it is missing. A glob
the gadget cannot express is dropped, and the deny keeps its other globs. The
gadget does not judge `execMap`: an enforce deny of it (an `execMap`-only
rule, the `execMap` part of a rule, or an `execMap` default deny) makes the
policy not ready (`NotEnforceable`). A rule with other access kinds too has a
degraded entry (those kinds run). A rule or default that is only `execMap`
runs nothing (no verdict) and has no degraded entry: the status CRD requires an
effective mode there and accepts only `audit`, `enforce` and `tripwire`, which
would all claim coverage (any other value fails every status write of the
policy). It is listed in `FileNotEnforced`. An audit deny that the gadget
cannot judge is only reported in `FileNotEnforced`.

Path aliases: a deny rule matches every name the kernel can show for a file
(`/var/run` is `/run`, merged `/usr`, kubelet's `..<timestamp>` directory); its
excepts keep `/run` and `/usr` but match only the timestamp directory
(`..2*`); an allow rule matches only the timestamp directory, and identity's
provisioned allows also `/run`. See the file gadget
README.

## Verification boundary

Unit/race tests cover selection, reload bookkeeping, import refusal, status,
identity checks, queued-event ordering and public hook delivery. These are not
proof of kernel capabilities. Isolated IG tests have passed on Linux
7.0.0-31-generic x86_64 with BPF LSM enabled, including the 128th path, mixed modes,
strict scope, replacement/churn and reporting saturation; three repeat runs also
passed. They prove the expanded **legacy** backend, not the outstanding full
predicate integration. No arm64 or general-kernel support is claimed.

The separate advanced IG image has also passed isolated tests for staged argv from the new exec mm, actor/ancestor paths, effective
UID, stdin pipe facts, and overlay backing membership. Its native runtime tests
cover immutable-map admission and rollback. Supplied image-membership indexes in
those tests are **not proof of trusted container image discovery**. A separate
role-lifecycle spike proves fork/vfork inheritance, successful-exec-only commits,
script retries, nonleader exec and cleanup, not production role bootstrap or
revision publication.

Separate filesystem fixtures now prove tmpfs, deleted, overlay and authoritative
memfd classification, including an actual hugetlb-memfd exec denial. Untracked
pre-existing memfd remains unknown; a known positive filesystem alternative can
still match an OR list. Allocation exhaustion does not deny unrelated file
creation. The combined production image passed all 29 current live-exec cases, including
six filesystem cases; tracker attachment is probed before binding admission.

This is not broad distribution, compiler or runtime compatibility. Refusal or isolated component tests alone are
not sufficient completion evidence.

Node-agent pins a public IG pseudo-version (`go.mod`). The repository's merge
guard intentionally blocks this stacked dependency until IG #15 merges; re-pin
to its merged main revision before merging the consumer change. Do not bypass
that guard.

The native backend subscribes the advanced generation-specific event decoder.
Its `PolicySet` records the applied policies, and `Matches` records only
kernel-reported matching rules. Ambiguous multi-policy decisions do not invent a
single rule or policy attribution. `MatchesComplete=false` marks partial results
on operational faults. `Revision` remains the aggregate plan revision; policy
revisions are explicit in `PolicySet` and `Matches`. Fields absent from the kernel
event remain absent, including argv, UID and actor/image facts. Export queues and
receiver copies isolate the added slices from producer/receiver mutation.

## Workload root contract

Trusted image evidence requires a stable container root: every path fact is
judged against the root the binding records. node-agent admits an exec binding
only when all of these hold, at Prepare and at every lease check IG makes while
it binds the container (admission only; see the Audit note below):

- **Capabilities:** every OCI capability set of the container holds only
  containerd's default capabilities (`CAP_CHOWN`, `CAP_DAC_OVERRIDE`,
  `CAP_FSETID`, `CAP_FOWNER`, `CAP_MKNOD`, `CAP_NET_RAW`, `CAP_SETGID`,
  `CAP_SETUID`, `CAP_SETFCAP`, `CAP_SETPCAP`, `CAP_NET_BIND_SERVICE`,
  `CAP_SYS_CHROOT`, `CAP_KILL`, `CAP_AUDIT_WRITE`); any capability outside
  that list is refused. The live `/proc/<pid>/status` sets of the container
  init (bounding, effective, permitted, inheritable, ambient) are checked for
  `CAP_SYS_ADMIN` (mount, new mount and user-namespace powers) and
  `CAP_CHECKPOINT_RESTORE` (`PR_SET_MM_EXE_FILE` rewrites the executable the
  actor fact reads) only: either is always refused. The OCI bounding set
  already bounds the live sets. Reason: `ExecCapabilityUnsupported`.
- **User namespace:** the init must be in the host's initial user namespace
  (same nsfs device and inode as PID 1's `ns/user` in the host proc). A pod
  with `hostUsers: false`, or a workload that created its own user namespace
  before binding, is refused. Reason: `ExecUserNamespaceNotHost`. Any read
  error refuses the binding too. Privilege and network bindings do not need it.
  It is checked at Prepare and at every lease Check IG makes while binding;
  IG's adoption finish checks the user namespace again, which closes the
  window after the last lease Check. A revision Update of a bound container
  does not re-check it: after adoption a Strict container cannot change its
  user namespace (the root barrier denies it), and an Audit container that
  does gets UNKNOWN path facts (below).
- **Container root:** the init's root must be the root of its mount namespace:
  the overlay root mount with root and mount point `/` in its mountinfo, equal
  to the containerd snapshot, and unchanged since the lease was taken. A chroot
  or pivot_root is refused. Reason: `ExecContainerRootMoved`.
- **Container root:** additionally, the pinned `/proc/<pid>/root` must itself
  be a mount root (`STATX_ATTR_MOUNT_ROOT`; a kernel that does not report it
  refuses), so an init that toggles its root cannot have the pin taken in a
  subdirectory while mountinfo is read at the real root.
- **Seccomp:** any profile is accepted (RuntimeDefault, Localhost,
  Unconfined, allow-by-default), except one that notifies a user-space
  supervisor (`SCMP_ACT_NOTIFY` or a `listenerPath`): the supervisor runs
  outside the container and can mount or chroot for it. Reason:
  `ExecSeccompNotifyUnsupported`. An init that unshares a user and mount
  namespace before IG adopts it is refused by IG's adoption
  (`AdoptionUserNamespaceNotHost`: `ExecUserNamespaceNotHost` under Audit,
  `ProtectionUnconfirmed` under Strict; see [Health](#health)). IG releases
  that binding's slot once the container is removed
  (kubescape/inspektor-gadget#52), so such a workload holds at most its own
  slot and cannot exhaust the node's exec slots.

Why the root contract holds without a specific seccomp profile:

- In the host user namespace and without `CAP_SYS_ADMIN`, the workload cannot
  mount or build its own mount namespace. A user namespace it creates later
  (allowed under Unconfined) gives it no power over the binding's mount
  namespace, and creating a mount namespace in it changes the init's mount
  namespace, which the lease and IG's adoption both compare.
- With `CAP_SYS_CHROOT` the init can chroot. Before binding, the lease refuses
  it (the kernel omits the root mount from a chrooted task's mountinfo). In the
  window between node-agent's last observation and IG's adoption, IG's
  adoption refuses an init whose root is not its mount namespace root when it
  records the binding's root anchor. After adoption, the kernel root barrier
  denies chroot, pivot_root, mount and namespace changes to Strict bindings.
- **This contract requires the IG adoption root check. It must ship with the
  IG pin that carries it, never before.** The code enforces it:
  `fulllease_linux.go` references `fullruntime.AdoptionRootRefused`, which
  only IG builds with the rule have, so an older IG pin does not compile.
  `go.mod` pins the kubescape/inspektor-gadget#47 merge commit (after #56), and the
  product image is built from that commit. Without the rule,
  an init that chroots
  between the last lease check and adoption makes IG record the chrooted
  root, and every Strict path rule is then judged against attacker-chosen
  paths.

Each policy reports its exec bindings' root anchor in an `ExecRootMismatch`
condition (a report, never a fault: Ready and Degraded are unchanged), when a
binding's anchor is not recorded (reason `RootNotAnchored`) or exec passes ran
outside the anchored root (reason `RootMismatch`). A terminal binding (IG
refused its adoption or withdrew its route) is not counted: under an Audit-only
plan its Ready reason already names it; under Strict the reason is in
`status.error` (Ready is `ProtectionUnconfirmed`). The count comes from IG's
per-binding `RootMismatches`: it counts evaluation passes, not execs, and also
counts passes whose root read raced a root change of another task sharing the
fs struct (a seqcount change), so it is evidence of root activity, not an exec
count. When a status has more conditions than the CRD allows (8), `ExecRootMismatch`
is cut before `ExecLoaderAllowed`, so it never pushes out the loader-allow notice.

Audit bindings are not covered by the root barrier. After an Audit binding was
adopted, a task that chroots (`CAP_SYS_CHROOT` is in the default set) or, under
Unconfined, enters a new user and mount namespace gets UNKNOWN path facts: its
execs are reported uncertain (counted as root mismatches), not falsely matched.
This holds for the init too. The lease checks that refuse a moved root
(`ExecContainerRootMoved`), a changed mount namespace or a non-host user
namespace run only at admission: at Prepare and while IG binds the container.
A revision update of a bound container does not re-check the lease, so the
policy's later revisions keep publishing to that binding, and its passes
outside the anchored root stay reported as uncertain in `ExecRootMismatch`. In
Strict the barrier denies these calls.

### Exec own-limit and account-leak reports

Each exec binding has its own per-container TASK and WORK share (QUOTA). When a
binding is at a full share now (IG reports the refusal as active within a 60 s
window), the policy reports it per the binding's committed exec class, not the
policy's own mode: a plan where every policy is Audit runs the exec unchecked, so
that binding is **Ready `False`** with reason `ExecTaskLimit` or `ExecWorkLimit`
and the message "new processes and threads run without being checked"; a plan
with any Strict policy refuses the exec (fail closed), so the binding stays
**Ready `True`** and reports the full share in the existing `Degraded` condition
with the same reason (added to the reason list when `Degraded` is already
`True` for another cause, for example `VerdictsSuppressed,ExecTaskLimit`). An
Audit binding with a TASK refusal stays **Ready `False`** with `ExecTaskLimit`
past the 60 s window while tasks whose exec checks could not be verified (started
over the share or by a runtime exec) still run (IG `SharedBindingStatus.OverLimitHeld`, also
when the refusal count is unreadable; carried as `ExecLimitLeak.OverLimitHeld`).
The message then starts with "N tasks still running whose exec checks could not be
verified (each thread counts)" (`OverLimitRunning`, summed over the held
bindings), or "tasks still running whose exec checks could not be verified
(count unknown)" when IG could not count them (`OverLimitKnown` false); an
unknown count is never shown as 0, and with some counts unknown it reads "at
least N tasks still running whose exec checks could not be verified (each
thread counts; count unknown on M binding(s))". The count comes before the
container names, so the 512-character message bound never cuts it, also with
the longest names. N counts tasks, not processes:
IG counts each thread of the container's cgroup once, so one process with 3
such threads counts 3, and it also counts the tasks it cannot attribute to a
check, for example a task that moved into the cgroup from another bound
container. The hold clears, and Ready returns to `True`, only on an IG poll
that reads all three at once: the count is 0, the refusal count is readable,
and its 60 s window has run out. A 0 count with an unreadable refusal count,
or inside the window, keeps the hold. Strict
is unchanged: IG holds no Strict binding. A Strict process refused at its container's own limit stays refused
until it exits, and its later refusals keep the reason active, also after the
share has emptied (the use can then read "0 of 32"). The text names the lead container (namespace/pod/container)
and its current use and share ("90 of 512" — the use may be below the share
during the window); with several bindings at the limit, the use is labelled as
the lead's ("ns/p/c uses 90 of 512, and N more"). When the TASK share is full and
some of the used slots are exited processes the container's own parent did not
reap, the text adds "N of the used slots belong to exited processes that the
container's own parent did not reap", or with several bindings "N used slots
across these M bindings belong to ...", the total across them.
The count includes exited processes past the binding's share of the kernel's
exit records: the kernel cannot return their slots at exit, so they keep them
until their parent reaps them. IG counts them on every 5 s leak tick
(`SharedBindingStatus.Unreaped`, and the node's held accounts below) and keeps
the leak check due while any are held.
When IG cannot read the refusal count (the scope's anchor is unreadable), no new
own-limit is asserted: only the existing root-anchor text is reported, except
that an Audit binding already held past its TASK limit keeps `ExecTaskLimit`
and its count (the hold is not cleared by an unreadable refusal count). A policy
with no binding at a limit is unaffected: a healthy neighbour stays Ready.

The kernel returns a dead process's TASK slot at its exit, so a container's
share does not fill while node-agent is paused or starved (a container forking
190 processes a second sees no refused fork while node-agent is stopped for
3 s). The node-agent reaper remains the recovery path for the slots the kernel
could not return at once. The reaper records a heartbeat, and IG checks it at
each refusal: a refusal made while the reaper had not run for 200 ms is counted
as stalled, also when all of node-agent was stopped and is counted only once it
resumes. A binding with such refusals within the 60 s window is never reported
as its own limit, because the stall may be the cause: reason
`ExecReaperStalled`, with "N exec binding(s) refused new processes while the
node agent's exec slot reaper was stalled on <container>: the stall may be the
cause, so this is not reported as the container's own limit". When an Audit
binding of the policy is held past its TASK limit (the stalled one or another),
the Audit message starts with its count, before that text, in the same three forms as
for `ExecTaskLimit` ("N tasks still running whose exec checks could not be
verified (each thread counts)", "... (count unknown)" or "at least N ...").
The
classes are as for an own limit: Strict stays **Ready `True`** with it in
`Degraded`, and Audit is **Ready `False`**. The reason reports refusals within
the last 60 s, not an ongoing block: the reaper may have resumed since, and the
kernel returns slots during a stall too. The Strict message says so ("refusals
within the last 60 s; the reaper may have resumed since, and a process refused
then stays refused until it exits"). Known limit: while the reaper is
stalled, every refusal is counted as stalled, also one whose share was really
full of live processes: such a binding is reported as `ExecReaperStalled`, not
as `ExecTaskLimit`, until 60 s after its last stalled refusal.

A binding whose account leak check found a TASK or WORK charge with no live owner
is **Ready `False`** (reason `ExecSlotLeak`) in both classes, with "N exec
account charge(s) have no live owner on <container>"; a due check that could not
read reports the same reason with "could not be checked on <container>". IG
also reports a check that could not read once three polls in a row cannot count
the exited processes that keep their slots (above); one failed read keeps the
last count, and an unknown count is never shown as 0. This applies also to a
shared image without the class-change capability, where the account leak check
does not run otherwise: such an image reaches `ExecSlotLeak` only this way. A leak
wins over a full share. These reasons
set only the Ready and the Degraded condition; the fence, the start gate and a
protection fault already decide Ready before them and are never masked.

At the node, QUOTA (a container's own share is full or contended) and
UNSUPPORTED (a fork IG does not support) refusals are taken out of the
fail-closed rate, so like a task
without birth lineage they make the node **Degraded, never NotReady**, for the
60 s window. The node QUOTA count and the binding counts are read in
different polls, so the count never carries a stall claim: it is reported as
"N in 60s" with one of two reasons. It is `ExecOwnLimit` only when the
attribution is certain: no live binding is stalled, no earlier stall is held
(below), and every live binding's refusal counts are readable. Otherwise it is
the neutral `ExecShareRefusals` ("not attributed: a container's own limit or an
exec slot reaper stall"). While a live binding reports refusals made with the
reaper stalled, the node also reports `ExecReaperStalled`; that line names
those bindings and says nothing about the count. An earlier stall is held
from the moment a status read finds that a binding instance reported stalled
went, turned unreadable, cleared its own 60 s flag or was replaced by a
restarted container of the same name (instances are told apart by their
scope, not their name), or that a binding's stalled refusal count rose since
the previous read (or is nonzero on an instance not read before), also while
its stall flag, which IG reports from a cache apart from the counts, is
still clear. It is also held from every binding's departure: once its
route is removed its final counts cannot be read, and a read before the
removal can miss a later refusal. Known cost: after any container with an exec
binding goes, `ExecOwnLimit` stays off for up to one 60 s window, and the count
is `ExecShareRefusals`. It ends when the node's QUOTA window, as of its last sample,
starts after that moment, or when a sample taken at or after it holds no QUOTA
refusal; an older empty sample does not end it. Without a sample, it is kept.
The node keeps one stalled count per live binding instance and drops it when
the binding goes. The node also reports every held account (IG
`NodeEnforcer.HeldLeaks`) as Degraded, a gone container's withdrawn route
included: a charge with no live owner or an unreadable check is `ExecSlotLeak`,
while exited-but-unreaped slots are reported apart under `ExecTaskLimit` (not a
leak). The container is named while its binding is live and the name is
remembered until the slot is recycled, otherwise the line names the slot; a
failed read of the held accounts keeps the known names and says so.

[Exec root contract: kernel e2e](sandbox-policy-kernel-e2e.md) runs these
cases on real CRI pods on a disposable guest.

The barrier covers changes of the root and namespaces only. It does not cover
file descriptors supplied from outside, such as a directory fd received over
`SCM_RIGHTS` or leaked by the runtime, which can reach paths outside the root
without changing it.

## Container admission details

CRI shared-memory admission authenticates sandbox metadata and its runtime-owned
OCI spec, then compares actual source/destination inode/device and whole TMPFS
mount roots. The protected host source retains nosuid/nodev/noexec. Some runc
binds drop these flags on the application mount (runc 1.4, Ubuntu 26.04). That
case requires **a live bounding set without `CAP_SYS_ADMIN` and
`CAP_CHECKPOINT_RESTORE`, the host user namespace pin, and exactly the canonical
restrictive OCI device-policy baseline with no authored allows**: a set-ID or
file-capability binary there gains at most the bounding set (already the
container's), and a device node made with `CAP_MKNOD` opens only what the device
cgroup allows. Trusted runc still permits OCI default safe devices; this is not a
literal deny-every-device claim. Ordinary TMPFS execution is enforced by the gadget, not assumed impossible.

Read-only cgroup mounts must be actual cgroup v2 with readonly/nosuid/nodev/noexec
properties. Other mounts, capabilities, device-policy variants or runtime layouts
are refused, not exempted. Shared-memory metadata churn can invalidate the bounded
double-scan evidence; this conservative stable-snapshot boundary is not proof for
arbitrary active-IPC workloads. Runtime helpers remain subject to strict scope.

`Service.KernelEventStats(ctx)` exposes owned and retired kernel submitted,
ring-reservation-loss and observation-error counters. Retired totals survive
withdrawal; unavailable-instance counts and returned errors must be checked
before interpreting zero loss. These are separate from userspace
`ExporterStats()`. Early native gate refusals can occur before verdict
emission and are not counted as ring loss, so neither API promises complete
coverage of every operational denial.

Unreliable container snapshots use nonpublishing `Attest` for retained plans,
never `Replace`/`Resume`. Unsupported attestation reports protection unconfirmed.
Configuration-list failures freeze policy mutation and suppress confirmed-active
claims. Superseded uncommitted candidates must abort before another revision is
considered; already committed revisions cannot be rolled back.
