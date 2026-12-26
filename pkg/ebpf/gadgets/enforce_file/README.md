# enforce_file

Container file access enforcement with BPF LSM. It enforces path rules for six
access kinds: `read`, `write`, `create`, `delete`, `rename` and `chmod`, with
per-access defaults (for example "reads are open, writes go to a workspace
only"), deny exceptions, and a rule kind for files of the container image.

The gadget is built on the [common enforcement library](../common/README.md).
It depends only on Inspektor Gadget and that library. One instance runs per
node, with the same model as enforce_privilege and enforce_network:

- A **slot** is one combination of policy documents; containers with the same
  combination share it. Binding or unbinding a container is a live write to the
  `sbx1_file_bindings` map. The state maps are pinned by name
  (`../common/pin.h`, prefix `sbx1_file_`), so the next load re-opens them. A binding covers its exact cgroup; a subtree binding (a
  parent cgroup bound before its containers start) also covers its descendant
  cgroups. A task that moves into a child cgroup of a Strict exact binding is
  outside its scope: a structural fault, denied (see "Faults").
- One long-lived instance serves every file policy on the node. A new or
  edited policy is published into a free slot of the running instance (the
  slot's inactive buffer, then one state flip), and its containers move by a
  live bind. No new instance is needed.
- Only **armed** tasks are judged (`../common/arming.h`): a task is armed when
  it executes a program outside the container runtime's mount namespace, and a
  child inherits the mark. So the runtime's own work in the container cgroup
  (runc init writes `/proc/self/oom_score_adj`, creates `/dev` nodes, and so on)
  is not judged, and an exec into the container or a healthcheck works under a
  write default deny.

`policy/` parses and compiles policy documents; `runtime/` is the native
operator an owner drives with `runtime.WithConfig` and `runtime.GetBindings`.

Requires BPF LSM enabled (`bpf` in `/sys/kernel/security/lsm`),
`CONFIG_SECURITY_PATH` (the `path_*` hooks; every kernel with AppArmor or
Landlock has it), cgroup v2, kernel BTF and Linux 6.12 or later (the
supported kernels). The owner refuses a kernel older than 6.12 (see the
`inode_setxattr` note under known limits). No kfunc is needed. Build the image with `make build` (it sets `IG_SOURCE_PATH`, see the
library README).

## Hooks

| Access kind | Hook | Path |
|---|---|---|
| read | `file_open` with `FMODE_READ` | `bpf_d_path(&file->f_path)` |
| write | `file_open` with `FMODE_WRITE` or `O_TRUNC`; `path_truncate`; the new name of `path_symlink`, `path_link` and `path_rename` (see below); `inode_setattr` (a change of the access or modification time: `utime`, `utimes`, `utimensat`, `futimens`); `inode_setxattr` and `inode_removexattr` (every extended attribute but `security.capability`) | `bpf_d_path`; inode hooks: dentry walk |
| create | `path_mknod` (open with `O_CREAT`, mknod, mkfifo, AF_UNIX bind), `path_mkdir`, `path_symlink`, `path_link` (new name), `path_rename` (new name that does not exist) | `path_mknod`: dentry walk; others: `bpf_d_path(dir)` + name |
| delete | `path_unlink`, `path_rmdir`, `path_rename` (new name that replaces a file; both names of `RENAME_EXCHANGE`) | `bpf_d_path(dir)` + name |
| rename | `path_rename` (both names), `path_link` (old name) | `bpf_d_path(dir)` + name; link old name: dentry walk |
| chmod | `path_chmod`, `path_chown`, `inode_setxattr` and `inode_removexattr` (`security.capability`), `inode_set_acl` and `inode_remove_acl` (POSIX ACLs) | `bpf_d_path`; inode hooks: dentry walk |
| read (`processMemory` rules only) | `ptrace_access_check` in an attach mode (another process's memory) and `ptrace_traceme` (the parent becomes the tracer), see `processMemory` below | none: the target process |

- A read-write open judges both kinds; the most limiting verdict wins. A new
  name that replaces a file by rename is judged as rename, write and delete.
  A new name that does not exist yet (rename, hard link, symbolic link) is
  judged as create and write: the name gets the file's content, so a
  write-only deny on `/etc/ld.so.preload` also stops
  `mv /tmp/x /etc/ld.so.preload`, `ln -s /tmp/x /etc/ld.so.preload` and an
  `O_TMPFILE` file linked there. A behaviour change: under a write default
  deny, every `ln -s` needs a write allow for its new name, as a new file
  does.
- A file capability (`setcap`) or a POSIX ACL (`setfacl`) changes what a
  file allows without `path_chmod`, so both are judged as `chmod`. The inode
  hooks have a dentry and no mount: a dentry on the file system of the task's
  root mount is walked up to that root (the container path). overlayfs repeats
  the change on its upper file system's inode, and copies a file's attributes
  up the same way, with the credentials of its mounter: that inner call is not
  judged (the overlay call was). It is skipped only when the dentry is on the
  root overlay's upper super block and the overridden credentials are not in
  the credential record (`common/creds.h`): the runtime prepared them (copies
  that overlayfs prepares from them are not recorded either). A
  request under the workload's own credentials (an io_uring personality) is
  judged, also on a volume on the upper layer's file system. A dentry on
  another file system (a volume) is an unresolved path.
- The gadget keeps the credential record of `common/creds.h`
  (`cred_prepare`, `cred_alloc_blank`, `uring_override_creds`, `cred_free`,
  and the
  `ig_file_cred_walk` program at bind and heal). It needs `CONFIG_IO_URING`
  and an active LSM with a cred blob (the start probe refuses otherwise). A
  new Strict binding whose tasks hold io_uring rings is refused, as for the
  privilege gadget (see its README).
- From Linux 6.11 (upstream commit 61df7b828204) the kernel checks
  `CAP_SYS_ADMIN` for a `security.*` extended attribute before the
  `inode_setxattr` hooks, so `inode_setxattr` returns 0 when it allows.
- A deny of another BPF LSM program on the same hook stays a deny: the
  kernel runs the newest program first and no later program after a nonzero
  return (kernel tests `TestGadgetEarlierBPFDeny`, 6.8 and 6.12, and
  `TestGadgetProcessMemoryEarlierBPFDeny` for `ptrace_access_check` and
  `ptrace_traceme`, 6.12 and 6.18). Each `int`
  hook also returns a negative `ret` (the earlier verdict) before it judges.
- A create is denied at `path_mknod`, before the file exists: a deny at
  `file_open` would leave an empty file. `bpf_d_path` is not allowed in
  `path_mknod`, and the old name of a hard link has no `struct path`; both
  build the path by walking the dentries and mounts up to the task's root, the
  way `d_path` does.
- **Move sources** (the old name of a rename or a hard link, and both names of
  `RENAME_EXCHANGE`) are judged as `rename`, `read` and `write` with the full
  decision (rules, except, fromImage, defaults, merge rule 5); the most
  limiting wins. A second name gives the file's content to whoever can use
  that name, so a file that cannot be read or written under its name cannot
  get another one (`ln /etc/passwd /tmp/p` under a write default deny with
  rename allowed is denied). Both names of `RENAME_EXCHANGE` are also judged
  as `write` and `delete`, like a replaced new name.
- Move sources are also judged against the **guard**: the parent directories
  written in the patterns of deny rules that judge `read` or `write`
  (`/root/.aws/**` guards `/root`; `/home/*/.aws/**` guards `/home/*` and
  `/home`; `/etc/shadow` guards `/etc`; never `/`). So the directory of a
  protected file cannot be renamed away. A rule of other access kinds (a
  `chmod` deny on `/etc/**`, a `delete` deny on every path) neither judges nor
  guards a move: `sed -i` and editors' atomic saves keep working.
- New names (of a rename, a hard link or a symbolic link, and both names of
  `RENAME_EXCHANGE`) are judged against the **new-name guard**: the parent
  directories written in the patterns of deny rules that judge `write` or
  `create`. With `[write, create]` denied on `/root/.aws/config`,
  `mv /tmp/dir /root/.aws` (a directory that brings its own `config`) and
  `ln -s /tmp/dir /root/.aws` are denied; `mkdir /root/.aws` is not (the
  files created in it are judged).
- overlayfs opens the backing file of every overlay file a second time, and
  copy-up opens more files, in the same task. Those opens use a private mount
  (`mnt_ns == MNT_NS_INTERNAL`) and are not judged; a deny there would break
  copy-up.
- `mmap` with `PROT_EXEC` (execMap) is not enforced.

Paths are the paths the container sees (`d_path` resolves against the task's
root). They are the **resolved** paths: a symbolic link in the name a program
opens does not appear. A pattern for `/var/run/x` does not match a file whose
path is `/run/x` (`/var/run` links to `/run` in Debian-based images), and a
file of an orchestrator secret, config map or projected volume is
`dir/..<timestamp>/file`. The owner adds such names to its patterns; the
gadget matches literally. A deny rule gets every alias: `/run/x` for
`/var/run/x`, the merged `/usr` forms, and `/dir/..*/file`. Its excepts get
the `/run` and `/usr` forms but only `/dir/..2*/file`, since an except widens
like an allow. An allow rule gets only `/dir/..2*/file` (the timestamp directory: it starts
with the year; the glob has no character class, and `..data` is a link, so it
never appears in a resolved path), so an allow widens as little as it can.
The allow rules of provisioned identity files (the service-account token)
also get `/run/x`, as the except entries they lift from the identity denies
do. A user's allow of `/var/run/x` does not match `/run/x`: name the resolved
path. A task whose root is not the root of
its mount (a chroot to a directory) gives paths relative to that directory:
every judged path of that task counts as unresolved. In an enforcing slot the
root barrier denies the chroot itself.

## Policy

```yaml
version: 1
name: ns/name               # qualifies rule names in events
policy:
  mode: enforce             # audit | enforce | off
  file:
    defaults:               # every access kind is required
      read:   {action: allow}
      write:  {action: deny, mode: enforce, origin: example/confined-writes}
      create: {action: deny}
      delete: {action: deny}
      rename: {action: deny}
      chmod:  {action: deny}
    rules:
      - name: workspace
        action: allow
        access: [write, create, delete, rename]   # none listed: all six
        paths: ["/workspace/**", "/tmp/**"]
      - name: no-agent-config
        action: deny
        mode: enforce
        access: [write, create, delete, rename]
        paths: ["**/.claude/**"]
        except: ["/workspace/.claude/settings.local.json"]   # deny rules only
      - {name: no-image-tamper, action: deny, access: [write, delete, rename, chmod], fromImage: true}
```

A rule or default without `mode` takes the policy mode. A rule without `paths`
judges every path and needs `fromImage`. `except` lifts that deny rule for the
listed paths; other rules and the defaults still apply there. See
`examples/policy.yaml`. Limits: 128 rules and 64 KiB per document.

`fromImage: true` limits a rule to overlay files with a lower-layer origin:
the overlay entry of the inode has a lower stack (`ovl_entry.__numlower > 0`).
A copy-up (a write, `chmod`, `touch`, `setxattr`) keeps the origin, so the
file stays an image file; a file created in the container is not one.
`struct ovl_inode` is private to overlayfs: the program reads `oe` one pointer
after the end of the overlay inode's `struct inode`, and `__numlower` at the
start of `struct ovl_entry` (the layout of 6.5 and later; checked on 6.8 and
6.12). The owner reads the layout from the kernel's BTF
(`runtime.FromImageUnavailable`) and sets `FILE_SLOT_FROM_IMAGE` on the slots
only when it holds. Without it no file is an image file: a `fromImage` deny
is not enforced and the owner must report that.

`otherProcess: true` limits a rule to files of the `/proc/<pid>` directory
(and `/proc/<pid>/task/<tid>`) of another process, judged at `file_open`
only. The program reads `pid` of procfs's `struct proc_inode` (in the
kernel's BTF), takes the task that holds it, and compares its `tgid` with the
opening task's. So `/proc/self/environ`, `/proc/<own pid>/environ` and the
process's own threads do not match, whatever the PID namespace. A pid whose
process exited counts as another process. The check reads the inode, so
`paths: ["/**/environ"]` with `otherProcess` stops a process from reading
another process's environment under any proc mount point (tested on 6.8 and
6.17). The check runs after the binding lookup, so unbound tasks do not pay
for it. Such a rule needs no guard, and its rank applies to an unresolved
path only when the file belongs to another process (`unresolved_other`).

`processMemory: true` (with `otherProcess`, `access: [read]` and no
`except`) also judges reading another process's memory under the rule, at
`ptrace_access_check`: the kernel's ptrace access check in an attach mode
(`PTRACE_MODE_ATTACH`). These ask for it: an open of `/proc/<pid>/mem`,
`process_vm_readv` and `process_vm_writev`, ptrace attach and seize, and
`pidfd_getfd`. The slot
keeps the most limiting such rule (`file_slot.memory`); the rule's paths and
the file defaults do not apply to it. Another process is any other thread
group, as for `otherProcess` at `file_open`: a child too, so under an
enforce deny an attach or seize to a child (`strace cmd`) is denied like
`gdb -p`. To trace there, use a policy without that deny, or audit mode. Not judged: a check in
read mode only (`/proc/<pid>/stat`, `cmdline`, `status` and
`ls -l /proc/<pid>/fd`, so `ps` and `top` work) and the caller's own thread
group (the kernel allows it before the hook).

`PTRACE_TRACEME` is judged too, at `ptrace_traceme` (`ig_file_traceme`): it
makes the caller's parent its tracer, and the tracer's later
`PTRACE_PEEKDATA` and register reads ask no `ptrace_access_check`. So the
caller's binding judges it with the same rules, as a read of the caller's
memory by its parent: under an enforce deny `gdb ./prog` is denied when the
program asks to be traced, and the child's `PTRACE_TRACEME` fails with
`EPERM`.

A verdict event has access `read` and an empty path. Hook `ptrace` has the
target's host `target_tgid`; hook `ptrace_traceme` is the caller's, with the
parent's host pid in `target_tgid`. An open of `/proc/<pid>/mem` that the
gadget denies fails with `EACCES` (procfs maps the error), the other ways
with `EPERM`. A Strict structural fault (no policy in the slot, a task
outside the scope) denies, as at every hook; an Audit one allows and
reports. The two hooks are one optional unit, but only for the attach:
`gadget_program_disabled` (Inspektor Gadget) skips the attach, and the
programs are still loaded. When `runtime.ProcessMemoryUnavailable` reports a
mismatch, the gadget sets it for `ig_file_ptrace` and `ig_file_traceme`.
- Both hooks exist and one has more arguments than the program handles: both
  programs load, the gadget starts without attaching them, every other hook
  keeps enforcing, and the owner reports the processMemory rules as not
  enforced.
- A hook is missing (`bpf_lsm_ptrace_access_check` or
  `bpf_lsm_ptrace_traceme`) or has fewer arguments: the program does not
  load (no attach target, or the read of `ret` is past the hook's
  arguments), so the whole gadget does not start and no file rule is
  enforced; the start error reaches the owner and the policy status.

Both hooks have the expected arguments in every kernel the gadget accepts
(6.12 and later). `TestGadgetProcessMemoryHookUnavailable` covers the first
case only (the mismatch is forced; the programs load). Kernel tests `TestGadgetProcessMemory`,
`TestGadgetProcessMemoryStrictFault`, `TestGadgetProcessMemoryHookUnavailable`
and `TestGadgetProcessMemoryEarlierBPFDeny` (6.12 and 6.18).

## Patterns

A pattern is an absolute path glob, or one that starts with `**`. Segments are
separated by `/`:

| Segment | Matches |
|---|---|
| `name` | one component, exactly |
| `*` | one whole component |
| `**` | zero or more components (`/a/**` also matches `/a`) |
| `pre*suf` | one component that starts with `pre` and ends with `suf` (each at most 16 bytes): `cron*`, `*.sock`, `rc*.d` |

`**x` is the same as `**/*x` (`/run/containerd/**.sock`); consecutive `**`
collapse. Rejected: `?`, `[...]`, more than one `*` in a segment, empty, `.`
and `..` segments, relative paths.

## How it decides

For each judged access, per slot:

1. Match the path once: a shift-and automaton over path components. Each
   pattern owns one bit per segment; one hash lookup per component
   (`file_literals`), plus the slot's glob table and the `*`/`**` masks. The
   result is the set of patterns that match.
2. Rank every rule of the access kind whose paths match (and whose except
   paths do not, and whose `fromImage` holds): deny enforce > deny audit >
   allow. No rule matches: the access kind's default.
3. Several documents in a slot merge per access kind by the shared contract
   (`../common/merge/CONTRACT.md`): the merged default of an access kind is
   deny if any document's default is deny; when every matching rule denies,
   the enforce default deny of each document without a matching rule still
   applies. `policy/contract_test.go` runs the shared vectors (key = path,
   qualifier = access kind).
4. A path that cannot be resolved (a `d_path` error, longer than 4096 bytes,
   deeper than 64 components in the walk) takes the most limiting rule or
   default of the access kind (rule `unresolved-path`): fail closed.

Only `deny` with mode `enforce` returns `-EPERM`; a deny in audit mode is
reported and allowed.

## Faults

- **Structural.** A bound cgroup whose slot has no policy (generation 0), a
  task outside a Strict exact binding's scope, or a missing scratch buffer. A
  Strict binding denies the armed task (`-EPERM`) and counts a slot fault in
  `arming_faults`; an Audit binding allows. Both count in `counters` slot 4 and
  send a file verdict with hook `fault`, rule `fault`, reason
  `operational_error` and `access` `structural`.
- **Tracking.** A lost arming mark. The exec mark is prepared in
  `bprm_check_security` (`ig_file_exec_check`), where the exec can still
  fail; `bprm_committed_creds` (`ig_file_exec`) only sets it. In a Strict
  binding a fork whose child mark fails, and an exec whose mark storage cannot
  be allocated, are refused (`-EPERM`); both count a slot fault and send a
  `fault` verdict with `access` `tracking`. Audit never blocks: outside a
  Strict binding the fork and the exec are allowed (an Audit binding counts an
  unevaluated judgement), and a `CLONE_INTO_CGROUP` fork counts a node fault
  (`arming_witness`), which the owner reports against every Strict binding.
- **Runtime helpers.** Only a binding with `BINDING_RUNTIME_HELPERS` (the
  owner sets it on a parent cgroup bound before its containers start) leaves
  OCI hooks unarmed; container bindings have no helper exemption. Exempted
  execs are counted (`arming_witness`).
- **Fault injection.** The `arming-fail-fork-marks` parameter makes every
  child mark fail at fork, and `arming-fail-exec-marks` every exec mark (each
  a nonzero value). They exist for tests (`runtime/runtime_kernel_test.go`).
  Unless `Config.FaultInjection` admits them (only kernel tests set it), the
  owner forces them to 0 as native constants before the load, and it refuses
  an instance whose loaded constants still have one set.

A nonzero slot fault count makes the binding's protection unconfirmed in the
policy status.

Reporting counters, per slot, for the owner's fail-closed rate: every check
of an armed task in a bound slot, every fork of an armed task in a bound
cgroup (counted before the child's mark can fail), and every exec of a bound
task that needs a mark count an attempt in `arming_attempts`. A judgement an
Audit binding loses (a structural fault, a lost child mark, or a lost exec
mark) counts in `arming_unevaluated`; a Strict binding's loss is a slot fault
in `arming_faults`.

## Root barrier

The path a rule names is only meaningful while the task keeps its root and
its mount tree. The gadget includes the shared root barrier
(`../common/root_barrier.h`): every armed task of a **Strict** binding (its
slot has at least one enforce deny, `file_slot.mode` 2), in the bound cgroup or
outside its exact scope, cannot `chroot`, `pivot_root`, create a user
namespace, create or join a mount namespace (an empty one of Linux 7.1
included), or change the mount tree. Those
calls fail with `-EPERM`, are counted in `root_barrier_counters`, and each
sends a file verdict: hook `root_barrier`, rule `root-barrier`, reason
`root_barrier`, the operation in `access`. A Strict file section denies these
operations whatever the privilege section says, so a privilege rule that only
audits a mount does not make that mount pass in such a container; the file
verdict shows why. Thread creation and `setns` into other namespace types
stay allowed. A bound slot with no policy is a barrier fault: denied under
Strict, allowed under Audit, both counted in `root_barrier_faults`.

`ig_file_alloc` carries the barrier's `task_alloc` body first
(`ROOT_BARRIER_NO_TASK_ALLOC_PROGRAM`), so the barrier denies a clone before the
arming mark is allocated; the attestation names that program
(`runtime.BarrierHooks`).

Tasks of an audit slot are never covered: audit stays non-blocking. Unarmed
tasks (the container runtime's own setup) are not covered either.

The owner attests the barrier at Ready (`rootbarrier.Verify`: BPF LSM active,
every hook signature as expected, a live LSM link per program, and a self-test
that real calls are denied). When the attestation fails, Ready refuses the
instance if an initial binding is on an enforcing slot; otherwise the instance
starts, `GetBarrier(gc).Err()` reports the failure, and the node owner refuses
bindings to enforcing slots and reports them as not healthy. Audit-only
bindings never depend on the barrier.

Component hashes are FNV-1a 64 with the offset basis replaced by a random seed
per slot, picked by the compiler (with no collision between the slot's
literals). The Go simulator in `policy/` runs the same step function, and
`policy/harness_test.go` compiles `file_policy.h` natively and checks that the
C matcher and decision give the same results.

The barrier's predicate faults (`root_barrier_faults`: Strict faults denied,
Audit faults allowed) feed the owner's fail rate as notices of every file
slot: any fault makes the file policies `Degraded` for 60 s. They have no
attempts of their own, so they never count toward NotReady; an unreadable
fault map is unknown, never zero.

## Attach capacity

The gadget attaches one BPF LSM link on each of its hooks, the root barrier's
included (`runtime.Programs`; `ig_file_alloc` carries the barrier's
`task_alloc` body, so `task_alloc` has one file link). One trampoline holds 38
links (`BPF_MAX_TRAMP_LINKS` on x86-64), shared by fentry, fexit
and LSM programs on the same function; the kernel refuses the next link with
`E2BIG`. Budget per hook: at most 8 links per enforcement family, and 8 left
free for third parties. The file family uses 1 link per hook in its long-lived
instance, and 2 only while a replacement instance overlaps the old one.
`task_alloc`, `bprm_check_security` and `bprm_committed_creds` are shared with
the other sections, and the barrier hooks with every section that includes the
barrier, so each section counts its own link there. An attach refused with
`E2BIG` is reported as `enforcement.AttachCapacityError` naming the hook (the
node engine wraps the start error); the failed start closes every link it
attached. `Bindings.Attached` checks on each call that every program still has
its live link (by link and program ID).

Transactional attach: not used (decision of review 5). The IG fork's
transactional attach (`nativeattach`) runs only for a gadget admitted by the
native resource validator, and that admission refuses maps pinned by name,
which every enforcement section uses (`../common/pin.h`). So the gadget
attaches its programs one by one, in map iteration order, and a start that
fails closes the links it attached. Until they are closed, the attached
programs judge with the section's state: they can only add a deny, never
remove one. No kernel test forces a failure in the middle of an attach.

## Limits

Per node: 1024 containers, 64 slots, 16384 literal components. Per slot: 32
documents, 64 rules, 256 pattern segments, 16 distinct glob segments. The
compiler refuses a combination over a limit. Patterns that repeat (in several
rules or documents) use their segments once; the guard of a pattern needs no
segments of its own.

Cost per `open` (median of 5 x 1M open+close of a 5-level path, one 51-rule
policy, shared lab VMs, so about ±100 ns): the program loaded, container not
bound: +185 ns (6.12) / +305 ns (6.8, the first program on `file_open` there);
bound: +280 ns (6.12) / +305 ns (6.8) more.

An unbound task pays one hash lookup per cgroup level (its own cgroup and
each parent, for the child-cgroup coverage). `file_open` skips overlayfs'
backing open before that lookup, so an overlay open walks once, not twice.
Program time per unbound open (`kernel.bpf_stats_enabled`, which adds its
own overhead): about 75 ns at cgroup level 2 (Docker) and 100 ns at level 4
(a container under three parent slices, as an orchestrator places it), on
6.8 and 6.12; a lookup of the own cgroup only would be about 70 ns.

## Known limits

- A Strict file section denies mounts, `chroot`, `pivot_root` and new user or
  mount namespaces even when the privilege rule for that call only audits it
  (see Root barrier). The deny is a file verdict `root-barrier`, not a
  privilege verdict.
- Hard links and bind mounts that exist before the policy binds keep a second
  name for a file; a path rule sees only the name used.
- The guard covers the parents written in a pattern, not the parents of a
  floating `**/` part: renaming a directory that contains `.claude/` is not
  guarded by `**/.claude/**`; a parent between `**` and the next literal is not
  guarded either.
- `/proc/<pid>/root/...` of another container gives the same path string; the
  opener's policy judges that path.
- An audit slot is not covered by the root barrier (see "Root barrier"), so
  its tasks can still change their path view. A chroot to a directory makes
  every path of such a task unresolved; a chroot to the root of a mount (for
  example a volume) is not detected, and a bind mount made after binding
  gives a file a second name. Audit verdicts of such a task can therefore miss
  an access. In an enforcing slot the barrier stops such changes after
  binding; a chroot, mount or mount namespace that already exists when the
  container is bound (or that was made while it was in an audit slot) stays.
- The dentry walk (`path_mknod`, hard link old name, inode hooks) does not take
  the kernel's rename and mount sequence locks: a concurrent rename can give a
  torn path.
- A file capability or a POSIX ACL on a volume file is an unresolved path:
  under a policy with a `chmod` deny rule, `setcap`, `setfacl` and copies that
  keep them (`cp -a`, `tar --xattrs`) fail there. A time change or another
  extended attribute of a volume file (or a tmpfs file) is not judged: its
  path cannot be resolved from the dentry, and failing closed would refuse
  `touch`, `tar`, `cp -p` and `rsync -a` on every volume under any narrow
  `write` deny rule. Writes to the same file through `open` are judged.
- `inode_setattr` judges only time changes: a truncate, a mode or owner
  change have their own hooks, and the kernel's clearing of set-id bits on a
  write is not a change the task asked for. A time change by the kernel
  itself (an access time update on read, a modification time update on
  write) does not go through this hook.
- Kernel issue, not caused or closed by this gadget: on a kernel before Linux
  6.11 (upstream 61df7b828204) with BPF LSM active, the BPF LSM default of
  `inode_setxattr` and `inode_removexattr` is 0, so the kernel skips its
  `CAP_SYS_ADMIN` check of `security.*` attributes for every task (verified
  on Ubuntu 6.8: a user without capabilities sets `security.test` with no BPF
  program loaded). Such kernels are not supported (Linux 6.12 or later), and
  the gadget does not try to restore that check there.
- On images where `/bin`, `/sbin`, `/lib` and `/lib64` are not links into
  `/usr` (for example Alpine), a deny rule on `/lib/**` also covers
  `/usr/lib/**`: the owner's policy translator adds the merged `/usr` forms to
  every deny rule and its excepts, because it does not know the image layout.
- A Secret or ConfigMap key with a directory (`items: path: a/b/file`) is
  resolved under a `..<timestamp>` directory higher up
  (`/dir/..<timestamp>/a/b/file`). The owner's policy translator adds the
  `..<timestamp>` form only before the last path segment, so a rule on
  `/dir/a/b/file` does not match that file.
- A `mknod` or `mkdir` new name is not judged against the new-name guard.
- An open on a kernel-internal mount is not judged: overlayfs' opens of the
  backing file, and a reopen through `/proc/self/fd` of a pipe, a socket or a
  shmem file. So a memfd reopened for write is not judged. Judging these
  mounts would deny a reopen of a pipe (`> /dev/stdout`) under a write
  default deny.
- `fromImage` needs the overlay layout of Linux 6.5 and later (see
  "Policy"); on another layout it is off.
- A file that replaces an image file by rename (a new inode) is not an image
  file.
- A file opened through `/proc/self/fd/N` after it was deleted is judged with
  the path `d_path` gives (`... (deleted)`).
- Matching hashes path components. The seed is random per slot, but FNV-1a is
  not a keyed cryptographic hash.
- The path buffer is per CPU. If a hook is preempted and another task uses the
  buffer on the same CPU, the hook detects it and judges the path again; a
  second clash counts as an unresolved path (fail closed).
- execMap (`mmap`/`mprotect` with `PROT_EXEC`), file system type and actor
  conditions are not enforced.

## Kernel tests

The `file_kernel` tests in `runtime/` load this gadget into a kernel and need
root. CI runs them in VMs on Linux 6.12 and 6.18; how, what they exclude and
how to run them locally: [scripts/kernel-tests](../../../../scripts/kernel-tests/vm-run.sh) (`vm-run.sh` and `build.sh`).

## Maps and events

| Map | Content |
|---|---|
| `sbx1_file_file_slots` | pinned array, storage index → generation, hash seed, mode, flags (`FILE_SLOT_FROM_IMAGE`), segment masks (`first`, `star`, `wild`, `accept`, `init`), merged default and enforce-deny documents per access kind, unresolved ranks, glob table, up to 64 rules `{match, except, guard bits, access mask, rank, document, flags, rule_id, origin_id}` |
| `sbx1_file_file_literals` | pinned hash, `{storage index, component hash}` → the segment bits the component matches |
| `sbx1_file_bindings`, `sbx1_file_slot_state`, `sbx1_file_armed_tasks`, `sbx1_file_arming_faults`, `sbx1_file_arming_attempts`, `sbx1_file_arming_unevaluated`, `sbx1_file_arming_witness` (pinned), `counters` | from the common library |

The `verdict` datasource shares `generation`, `cgroup`, `deny` and `mode` with
the other enforcement gadgets and adds `host_pid`, `rule_id`, `origin_id`,
`is_default`, `slot`, `comm`, `hook` (the program that judged), `access` (the
access kind that decided; `FILE_ACCESS_MOVE_SOURCE` and
`FILE_ACCESS_NEW_NAME` for the guards),
`from_image` and `path` (the path that decided, cut at 511 bytes; empty when
unresolved). Only denies are reported (mode 1 = audit, the access was
allowed). Rule and origin names are in the owner's compiled policy
(`RuleNames`: 1 is `default`, 2 is `unresolved-path`; `Origins`). Origin id 0
means no origin; an explicit empty origin has its own id. A default verdict
(rule `default`) carries the origin of one deciding document; all the default
origins of the documents that agree with the merged default of an access kind
are in `DefaultOrigins[slot][access]`. Reporting is
limited to 100 events per CPU per second; enforcement is never throttled.
