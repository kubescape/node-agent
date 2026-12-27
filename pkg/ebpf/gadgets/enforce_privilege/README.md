# enforce_privilege

Container privilege enforcement with BPF LSM, no seccomp. It enforces a
privilege policy: namespace creation and joining, mounts, `pivot_root`/`chroot`,
capabilities, ptrace, kernel modules, `bpf`, `perf_event_open`, keys,
`io_uring_setup`, `userfaultfd`, `mknod`, `setuid`/`setgid` and `capset`.

The gadget is built on the [common enforcement library](../common/README.md).
It depends only on Inspektor Gadget and that library. One instance runs per
node:

- A **slot** is one combination of policy documents; containers with the same
  combination share it. Limits per node: 1024 containers, 64 slots, 512 policy
  map entries per slot, 16384 in total.
- Binding or unbinding a container is a live write to the `sbx1_priv_bindings`
  map. The state maps are pinned by name (`../common/pin.h`, prefix
  `sbx1_priv_`), so the next load re-opens them.
- The policy map is keyed by storage index (`../common/slots.h`): each slot
  has two buffers. The runtime publishes each slot of its compiled policy when
  the instance starts (`Publications`, META entry last). A publication into a
  running instance writes the inactive buffer and flips the slot in one map
  write; the old buffer is deleted after a quarantine. Programs cannot write
  the map (`BPF_F_RDONLY_PROG`); a published buffer is never changed.
- An owner can create a slot before a container starts, so the container binds
  with a live write.

`policy/` parses and compiles policy documents; `runtime/` is the native
operator an owner drives with `runtime.WithConfig` and `runtime.GetBindings`.

Requires cgroup v2, kernel BTF and BPF LSM enabled (`bpf` in
`/sys/kernel/security/lsm`) and Linux 6.12 or later (the supported kernels;
the owner does not check the version). The `userns_create` hook was added in
6.1, and `io_uring_setup` reaches `inode_init_security_anon` from 5.16.
Build the image with `make build` (it sets `IG_SOURCE_PATH`, see the library
README).

## Policy

A policy document (YAML or JSON), parsed with `policy.Parse`. Full example:
[examples/policy.yaml](examples/policy.yaml).

```yaml
version: 1
name: example                # qualifies rule names in events
policy:
  mode: enforce              # audit | enforce | off
  privilege:
    default: allow           # default for syscall and mountFsType targets
    rules:
      - name: no-new-namespaces
        target: {syscall: [unshare, clone, clone3, setns], flags: [CLONE_NEWUSER, CLONE_NEWNS]}
        action: deny
      - name: no-proc-mount
        target: {mountFsType: [proc, sysfs]}
        action: deny
      - name: watch-sys-admin
        target: {capability: [SYS_ADMIN]}
        action: deny
        mode: audit          # a rule may override the document mode
```

- A rule targets exactly one kind: `syscall` (optionally with `flags` for
  `unshare`, `setns`, `clone`, `clone3`; required for `clone` and `clone3`,
  because a plain fork is never judged), `capability` (short names such as
  `SYS_ADMIN`) or `mountFsType`.
- In `unshare`, `CLONE_NEWNS` also covers `UNSHARE_EMPTY_MNTNS` (Linux 7.1, a
  new empty mount namespace): a deny, an allow and the default apply to it as to
  `CLONE_NEWNS`, and its event shows `CLONE_NEWNS`. In `clone3`, `CLONE_NEWNS`
  covers `CLONE_EMPTY_MNTNS`. An older kernel refuses both flags.
- Resolution: an explicit deny beats an allow, an allow beats the default,
  independent of rule order. Each rule has its own mode. Each namespace flag of
  a call resolves on its own.
- Capability checks have no default; only explicit capability rules apply.
- `mountFsType` judges the creation of a new filesystem instance (a new
  superblock, from `mount(2)` or the new mount API). Bind mounts and remounts
  of an existing one are judged only by the `mount` syscall rule.
- A `default: deny` also denies `setuid`/`setgid` (package managers drop
  privileges), implicit kernel module loads (judged as `init_module`, for
  example an `iptables` match module) and new superblocks of any filesystem
  type. Allow what the workload needs.
- **Several documents in one slot** combine so that the most limiting result
  wins: the union of rules (explicit deny > allow > default, each rule with its
  own name, origin and mode); a default is deny if any document denies, with the
  strictest mode among the documents that agree; a monitoring (audit) deny rule
  never weakens another document's enforce deny, including its enforce default
  deny; an explicit allow still beats another document's default deny. The
  rule and its test vectors are shared with other sections:
  [merge contract](../common/merge/CONTRACT.md).

## How it decides

- **Arming.** Only armed tasks are judged. A task is armed when it executes a
  program outside the container runtime's mount namespace; children inherit the
  mark. So runc's own setup (namespaces, mounts, `pivot_root`, `setns` for
  `exec`) is never blocked, and `docker run` / `docker exec` keep working.
  OCI `createContainer` and `startContainer` hooks are not armed only under
  an owner-admitted binding flag, `Binding.RuntimeHelpers` (needs `Subtree`):
  the owner sets it on a parent cgroup bound before its containers start,
  never on a container binding. Under that flag a task is not armed at exec
  when its parent is unarmed, outside the runtime mount namespace, and in the
  same mount namespace and cgroup (runc init forks the hooks inside the
  container). Each exempted exec is counted (`Bindings.ArmingWitness`,
  `ExemptExecs`). Without the flag there is no helper exemption, as in
  enforce_exec's Strict profile.
  When a container is bound, the owner also arms the tasks that already run in
  it (pidfd writes to `armed_tasks`). The runtime mount namespace is the
  `host-mntns-id` gadget parameter; the owner sets it to the mount namespace of
  PID 1 as it sees it (in kind, the node container's). When it is 0, the
  program uses the global init task's.
- **Lost arming.** The kernel can fail to allocate a task's mark (memory
  pressure). When an armed task forks and the child's mark fails, a Strict
  binding (its slot has any enforce entry) refuses the fork (`-EPERM`): an
  unmarked child would escape every rule. Audit never blocks, even on a fault:
  an Audit binding, or an unbound cgroup, allows the fork. When that fork is a
  clone into another cgroup (`CLONE_INTO_CGROUP`), the child can start in a
  Strict cgroup, so it counts a node fault (`Bindings.ArmingWitness`,
  `NodeFaults`) that the owner reports against every Strict binding. A new thread of an armed group leader is
  covered through the leader, so it is never refused. An unarmed parent (for
  example a runtime helper) is out of scope, not a failure. Every failed mark that
  leaves a task unarmed is counted in `counters` slot 4. A failed mark of a new
  thread is not counted: the thread is covered through its leader, and it is
  marked at its own exec. Moving a container to another slot arms its
  running tasks again.
- **Slot faults.** A failed mark in a Strict binding (a refused fork or exec,
  or a mark missing at the exec commit, which cannot be refused) is also
  counted per slot in
  `arming_faults`. The owner reads it with `Bindings.SlotFaults`: a nonzero
  count means the slot's protection is not confirmed. A new publication of a
  slot starts at zero; `Bindings.Heal` arms the slot's running tasks again and
  restarts the count, without a reload. Audit-only faults do not count there.
- **Missing slot policy.** A bound cgroup whose slot has no META entry is a
  structural fault, not an unbound task. A Strict binding then denies every
  judged check (`-EPERM`) and counts a slot fault in `arming_faults`; an
  Audit binding allows. Both count in `counters` slot 4. The binding carries its class
  (`BINDING_STRICT`), so the class is known without the policy. The owner sets
  it from the slot's META mode.
- **Fault verdicts.** A structural fault of an armed task, and a lost mark in
  a Strict binding, also send a verdict with hook `fault` (`fault_raw`:
  `structural` or `tracking`), the slot and the slot's generation (0 when the
  slot has no policy). It is an enforce verdict when the hook denies (a
  refused fork, or an exec refused in `bprm_check_security`) and an audit
  verdict when it allows (an Audit binding, or a mark missing at the exec
  commit, which cannot be refused). A lost mark in an Audit binding sends
  none. The controller exports
  it with reason `operational_error`, as the file section does.
- **Scope.** A binding covers its exact cgroup, as in enforce_exec. A binding
  with `Subtree` (`BINDING_SUBTREE`) also covers its descendant cgroups at any
  depth; the owner sets it only for a parent cgroup bound before its containers
  start, and reports it. With `SkipArming` a container is then judged from its
  first exec; the tasks already in the parent are not armed, also not at a
  slot move or in a new instance, because a runtime helper can be there during
  its setup. A subtree binding must be at cgroup level 31 or less
  (the controller refuses a deeper one; levels are counted in the owner's
  cgroup namespace, the kernel counts from the host root). The task's own
  binding wins, then the nearest parent that is a subtree binding or a Strict
  binding. A task in a child cgroup of a Strict exact binding (a workload that
  moved itself there) is outside the binding's scope but is not left
  unjudged: every judged check denies, as a structural fault with a slot
  fault.
- **Capabilities.** A `capable()` call is judged when the task uses its own
  credentials and the call is not a no-audit probe. Overridden credentials
  are judged only when they are in the credential record
  (`common/creds.h`): the credentials that a task of a binding prepares
  (`cred_prepare`: fork, exec, `capset`, `setuid`, `access` and the like;
  `cred_alloc_blank`: `KEYCTL_SESSION_TO_PARENT`),
  the credentials an io_uring request of such a task applies
  (`uring_override_creds`: a personality, also one registered before the
  bind), and, at each bind and heal, the credentials of every task of the
  binding (a `SEC("syscall")` walk over its `cgroup.threads`; it records
  `real_cred`, never an override in progress). `cred_free`
  deletes them. So an io_uring request is judged in an io-wq or SQPOLL worker
  and from task_work, under the submitter's credentials or a personality,
  after a `capset` too. Overridden credentials are judged outside io_uring
  too: `access()` and `faccessat()` override to credentials whose effective
  set is the permitted set, so a deny of `DAC_OVERRIDE` also refuses
  `access(W_OK)` that only those credentials pass; a coredump is judged the
  same way, and so is a nested overlayfs mount that the container made after
  its bind and since the last purge of the record (its mounter credentials
  are then recorded; for an earlier mount they are not, and its inner calls
  are skipped like those of the root overlay). Overlayfs copy-up
  of the container root overrides to the mounter's credentials, which the
  container runtime prepared: they are not recorded and stay skipped. The
  copies of them that overlayfs prepares in the container's task (the SELinux
  copy-up hook, overlay's create) are not recorded either: `cred_prepare`
  records a credential only when it is prepared from the task's own
  credentials (`real_cred`) or from recorded ones. Recorded, those copies made
  a `DAC_OVERRIDE` or `DAC_READ_SEARCH` deny fail a copy-up where SELinux runs
  (`EACCES` on a write in an image directory) and a create over a whiteout on
  any node. A copy made under another override has that override's
  capabilities and serves that kernel operation only: a task commits
  credentials only while it runs on its own (`commit_creds` requires
  `cred == real_cred`), and a child that fork gives a copy runs on it as its
  own `real_cred`, which is judged whether recorded or not.
  - **Quota.** The record has 524288 entries, allocated on use. One binding
    may hold 32768 (`Config.CredQuota`). Past 75% full, a binding may hold
    only its share of the last 25% (that quarter divided by the active
    bindings): the bindings under that share together fit in the last
    quarter, so bindings that fill their quotas cannot take every entry. Over its
    quota or its share, or when the record is full, a Strict binding refuses
    the preparation (the hook returns `EPERM`; `prepare_creds()` and
    `cred_alloc_blank()` turn the failure into NULL, so the syscall, a fork
    and a keyctl session-to-parent fail with the kernel's `ENOMEM`; an
    io_uring request under a personality, refused at `uring_override_creds`,
    fails with `EPERM`) and counts a slot fault; Audit counts it as
    unevaluated. A task outside every binding records nothing.
    `CredRecordHealth` fails from 90% full. A freed credential leaves the
    record after an RCU grace period, so a burst counts until then: on 8-CPU
    x86-64 test nodes 16000 fork+exec in one second held about 6000
    entries, and a loop of 40000 `capset` calls held almost all 40000 until
    it ended; both were gone 100 to 400 ms later. The counters are signed
    and read clamped at 0. An unbound binding's counter stays until its
    entries are freed, so a rebind keeps counting them; at start, the owner
    also drains the counters of cgroups no longer in the bindings map (a
    retired instance's). A purge resets the per-CPU total.
  - **Cost** (same nodes, `kernel.bpf_stats_enabled`): `cred_prepare` about
    300 ns per recorded credential (900 ns during the 8-CPU fork storm),
    `cred_free` 260 to 530 ns, `uring_override_creds` about 55 ns. A fork and
    exec in a bound container records two credentials.
  - **Start.** When no other instance's `cred_free` runs, the pinned record is
    purged (it may hold freed addresses) and each bind records again. Then a
    probe thread commits two credentials: both must enter the record, and the
    first, freed by the second commit, must leave it within 5 s. `cred_free` runs only when an LSM with a cred blob is active
    (SELinux, AppArmor or Landlock); without one the instance
    refuses to start. The walk and the probe use thread IDs of the initial
    PID namespace, so the owner must run there (`hostPID`); otherwise the instance refuses to start.
  - **io_uring rings at a Strict bind.** A credential prepared before the
    bind that no task holds at the bind can still reach a judged check: a
    request queued before the bind (it keeps its submitter's credentials),
    or an SQPOLL ring set up with `IORING_SETUP_ATTACH_WQ` before the bind
    (its thread overrides to those credentials with no LSM hook). The walk
    reads each task's io_uring context, so a new Strict binding whose tasks
    hold io_uring rings is refused (`enforcement.ErrIoUringHeld`; the policy
    reports `NotReady`, reason `IoUringHeld`). The refresh retries the bind,
    so the container gets its Strict binding once its rings are closed (a
    workload that opens its rings at start opens them again after a restart).
    A walked SQPOLL thread counts as a ring (its creator may have exited; it
    lives as long as its rings), and so does an exiting task whose io-wq
    still runs (its exit empties the io_uring context first, then runs the
    queued work). An io-wq worker alone does not: io-wq is per task, and on
    6.12 its last worker lives until the task exits, after the rings are
    closed. A binding that is already Strict keeps it when a policy change
    moves it, since its rings were opened under recorded credentials. The
    owner marks a Strict entry as checked (`BINDING_RING_CHECKED`) only after
    the check passed, so an adopted Strict entry keeps it only with that mark
    and when the record was not purged (a replacement or a restart next to a
    live instance); a failed write leaves the mark out, and the entry is
    checked again.
    An Audit binding with rings binds; the owner reports it (`IoUringHeld`
    on the binding, which the policy shows as `Degraded`; one log line per
    change). After a purge at start, an adopted Strict binding whose tasks
    hold rings is unconfirmed (its slot health fails, so the policy reports
    `ProtectionUnconfirmed`, and its entry loses the mark) until a walk (a
    bind, or the heal the owner runs while the slot is unhealthy) finds no
    ring; so is any binding that a failure leaves as an unchecked Strict
    entry, and every walked binding that a class change makes Strict (an
    adopted entry made Strict loses the mark, so its bind walks it before it
    is trusted). A refused bind keeps the entry it had; the refusal says
    whether that entry is Strict or Audit (not enforced). A refresh that binds
    the same value again while rings are held keeps the entry unconfirmed
    and commits, as the heal does. A `SkipArming` binding is never walked, so
    never checked: the container tasks under it are checked through their own
    container bindings, and the parent cgroup itself normally holds no task (a
    bind that walks nothing keeps an earlier mark). Entries
    written before this mark existed have none, so the first replacement
    after such an upgrade checks every Strict binding again. During such a
    replacement the old instance also still writes its own binding count
    (`len(active)+len(adopted)`), which can be lower: the share is larger
    then, and a Strict binding still fails closed on a full record.
  - `cred_alloc_blank` records too: `KEYCTL_SESSION_TO_PARENT` gives the
    parent blank credentials that never pass `cred_prepare`. When the parent
    is outside the binding (the runtime's shim), the entry is never used.
  - The program needs `CONFIG_IO_URING` (its `uring_override_creds` hook).
- **Syscalls without their own hook** (`unshare` without a user namespace,
  `setns`, `open_tree`, `fsopen`, `fsmount`, `fspick`, `mount_setattr`) are
  judged at their `CAP_SYS_ADMIN` check by syscall number. The number is the
  low 32 bits of the register, as in the kernel's own dispatch, so a call with
  upper bits set is judged as the syscall that runs. For a 32-bit
  (compat) task the number is not mapped, so these checks fail closed: every
  candidate syscall rule applies. The same holds for `mknod`: for a compat
  task every `inode_mknod` call is judged as `mknod`, including a unix socket
  `bind(2)`, so a `mknod` deny or a default deny also refuses that bind.
- **Deny** returns `-EPERM` from the LSM hook, before the side effect.

## Known limits

- **Parent bindings.** A subtree parent binding also judges the armed tasks
  of its child cgroups that have no binding of their own, for example an
  infrastructure (pause) process. OCI hooks are not armed under
  `RuntimeHelpers` (see the next item). A new instance does not arm the tasks
  that run only under a parent binding; they are judged again when their own
  cgroup is bound or at their next exec.
- **Runtime helpers are trusted under `RuntimeHelpers`.** In a binding with the
  flag, a task forked by an unarmed task inside the container (an OCI hook, or
  a process a hook leaves behind) is not judged, and neither are its children.
  A workload task whose exec mark failed (memory pressure) is also an unarmed
  parent. The mark is prepared in `bprm_check_security`, where the exec can
  still fail: a Strict binding refuses the exec (`-EPERM`, a slot fault); an
  Audit binding runs it and counts an unevaluated judgement, and its exec'd
  children are then exempt too. `ExemptExecs` makes every exemption visible. Only the runtime or a host root process can
  create such a task. This was verified with runc, which execs the workload
  and `exec` commands from runc init itself; a runtime that forks them from a
  helper inside the container would leave them unjudged. A binding (or
  owner restart) between `runc create` and `runc start` arms runc init, and
  the startContainer hooks it then runs are judged.

- **Lost mark at exec.** The mark is prepared in `bprm_check_security`, where
  a Strict binding refuses the exec when the preparation fails (above). The
  commit hook (`bprm_committed_creds`) only sets the mark and cannot fail the
  exec: it finds no mark only after a preparation that failed outside a Strict
  binding, and that task stays unarmed until its next exec. A Strict binding
  that still meets a missing mark there counts a tracking fault (see above). A
  later check cannot tell such a task apart from the runtime's own setup, so the
  gadget does not retry it; a new instance arms it again. A thread whose own
  mark failed at fork is covered through its group leader; its exec makes it
  the leader, so the preparation gives it its own mark.
- **Fault injection.** The `arming-fail-fork-marks` parameter makes every child
  mark fail at fork, `arming-fail-exec-marks` every exec mark, and
  `policy-fail-headers` makes every slot miss its META entry (each a nonzero
  value). They exist for tests (`runtime/runtime_kernel_test.go`). Unless
  `Config.FaultInjection` admits them (only kernel tests set it), the owner
  forces them to 0 as native constants, which the eBPF operator applies after
  the parameters and before the load; it also reads the loaded constants and
  refuses an instance with one set.
- **Kernels older than 6.12** are not supported. The owner does not refuse
  them: the gadget may load there.
- **Leaving the bound cgroup.** A task that can write to a cgroup outside its
  binding's subtree (its `cgroup.procs`, or `clone3` with `CLONE_INTO_CGROUP`)
  runs there without this binding's policy. A child cgroup of a Strict binding
  denies (see Scope); a cgroup elsewhere needs write access to the host cgroup
  tree, which a normal container does not have. A `CLONE_INTO_CGROUP` clone is
  refused only when the child's mark fails in a Strict binding. Each hook
  resolves the binding and its class from the task's current cgroup, and each
  section keeps its own binding map; one shared identity table that latches
  the class at exec, as enforce_exec does, is tracked as issue #1106.
- **Containers that move into their own child cgroup.** docker:dind moves its
  processes into a child cgroup at start, and systemd images move PID 1 into
  `init.scope`. Under a Strict exact binding every judged check of those tasks
  is denied (see Scope), so such a container does not run. It needs an
  explicit `Subtree` binding.
- **Node faults stay counted.** `NodeFaults` only grows in one instance, so
  one lost `CLONE_INTO_CGROUP` mark marks every Strict binding unconfirmed.
  The owner recovers with a new instance, which starts at zero and arms the
  running tasks again.
- **No-audit capability checks** (`CAP_OPT_NOAUDIT`) are excluded from
  capability enforcement. Most are kernel probes (for example the overcommit
  check), and judging them would deny normal work in every bound container. Some
  also grant access (in current kernels, writing the pid namespace's `pid_max`),
  so `capability` rules do not cover every `CAP_SYS_ADMIN` use.

## Attach capacity

The gadget attaches one BPF LSM link on each of its hooks (`runtime.Programs`).
One trampoline holds 38 links (`BPF_MAX_TRAMP_LINKS` on x86-64),
shared by fentry, fexit and LSM programs on the same function; the kernel
refuses the next link with `E2BIG`. Budget per hook: at most 8 links per
enforcement family, and 8 left free for third parties. The privilege family uses
1 link per hook in its long-lived instance, and 2 only while a replacement
instance overlaps the old one (an image or layout change, or a restart that
adopts the pinned links). `task_alloc` is shared with the other sections and
the root barrier, so each section counts its own link there.
`TestTaskAllocWithSharedExec` (`runtime/exec_coexist_kernel_test.go`, build tags
`privilege_kernel exec_coexist_kernel`) runs this gadget next to enforce_exec's
shared node (IG's product image, started as the agent starts it) on one cgroup,
in both attach orders, Strict and Audit on each side: a fork that this gadget
denies leaves no exec TASK or WORK credit and no unsettled birth. An attach refused
with `E2BIG` is reported as `enforcement.AttachCapacityError` naming the hook;
the failed start closes every link it attached. `Bindings.Attached` checks on
each call that every program still has its live link (by link and program ID).

## Using it outside this repository

- The gadget and `../common` depend only on Inspektor Gadget, the libraries it
  uses, and the `enforce_exec` types of the Inspektor Gadget fork. A guard test
  (`common/enforcement/portability_test.go`) keeps it that way.
- A Go program drives it: `runtime.WithConfig` with a compiled policy, then
  `runtime.GetBindings` to bind containers (see `runtime/runtime_kernel_test.go`).
  There is no `ig` command for it yet; `ig run` alone fails because the policy
  comes from the owner, not from gadget parameters.
- To move it into Inspektor Gadget: rewrite the import paths, drop the
  per-gadget `Makefile` (its `REPO_ROOT` is this repository's depth) and add the
  gadget to the central gadget list, which already sets `IG_SOURCE_PATH`.

## Kernel tests

The `privilege_kernel` tests in `runtime/` load this gadget into a kernel and need
root. CI runs them in VMs on Linux 6.12 and 6.18; how, what they exclude and
how to run them locally: [scripts/kernel-tests](../../../../scripts/kernel-tests/vm-run.sh) (`vm-run.sh` and `build.sh`).

## Maps and events

| Map | Content |
|---|---|
| `sbx1_priv_policy` | pinned read-only hash (32768 entries, two buffers per slot): `{storage, kind, id, qual, name}` → `{rank, rule_id, origin_id}`; each publication's META entry holds generation and mode (`privilege_policy.h`) |
| `sbx1_priv_bindings`, `sbx1_priv_slot_state`, `sbx1_priv_armed_tasks`, `sbx1_priv_arming_faults`, `sbx1_priv_arming_witness` (pinned), `counters` | from the common library; a binding value is `{slot, flags}` (`BINDING_SUBTREE`, `BINDING_STRICT`, `BINDING_RUNTIME_HELPERS`) |

The `verdict` datasource shares `generation`, `cgroup`, `deny`, `mode` and
`host_pid` with enforce_exec and adds `rule_id`, `origin_id`, `is_default`,
`comm`, `hook`, `syscall`, `flags`, `capability`, `fstype` and `slot`. When a
document's default deny strengthens another document's audit rule on the same
key, the event names the rule `default` with `is_default` false. Rule and origin
names are in the owner's compiled policy (`RuleNames`, `Origins`). Origin id 0
means no origin; an explicit empty origin has its own id. A default verdict
(rule `default`) takes its origins from `DefaultOrigins[slot]`: the default
origins of the documents that agree with the slot's merged default. Reporting is
limited to 100 events per CPU per second; enforcement is never throttled.

A verdict is one kernel check, not one syscall. A syscall that checks the same
capability twice gives two identical verdicts in audit mode, because audit lets
the first check pass: `setns` checks `CAP_SYS_ADMIN` against the namespace's
user namespace and against the caller's, so an audited `setns` gives two. In
enforce mode the first deny stops the syscall, so it gives one. The `counters`
count checks the same way. A verdict has no syscall id. A consumer that wants
about one event per syscall can merge identical verdicts of one task that
arrive together, but this is approximate: two identical syscalls close together
merge too.

