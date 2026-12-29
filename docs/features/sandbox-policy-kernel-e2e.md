# Exec root contract: kernel e2e on a disposable guest

The exec root contract ([Workload root contract](sandbox-policy.md#workload-root-contract))
and IG's adoption refusals are proven on real containerd CRI pods by three
opt-in tests in `pkg/sandboxpolicy/igbackend`, the exec binding hold by a fourth, and the live exec mode switch on the restart fence by a fifth (`pkg/sandboxpolicy/integration`). The NRI start gate across a node-agent restart is proven by `TestStartGateRestartE2EKernel` (`pkg/sandboxpolicy/integration`, its own section below). The live exec mode switch (Strict -> Audit, release A) and its cleanup have five more: four in `igbackend` and one in `integration` (table below). Binding before the container starts (the start gate's timing) has one more in `igbackend`. They run as root, load BPF LSM
programs and create pods: use a throwaway VM, never a shared host.

| Test | Proves |
| --- | --- |
| `TestExecRootContractE2EKernel` | one container through `FullBackend` + the shared product engine: commit and enforcement, or the expected refusal |
| `TestExecRefusalControllerE2EKernel` | a refused container through the controller: Ready reason across refreshes, `status.error`, its slot |
| `TestExecSlotRecycleE2EKernel` | refused adoptions (`fork`: `AdoptionIdentity`, `userns`: `AdoptionUserNamespaceNotHost`) free their slot once removed |
| `TestExecForkAtStartE2EKernel` | SUB-10285: a container whose init forks at once (`fork-serve`) is refused adoption (`AdoptionIdentity`) when bound after it started, and bound Strict and enforced (deny verdict, rc 126) when an NRI `StartContainer` handler binds it before the task starts, as the start gate does |
| `TestExecFenceSwitchKernel` (package `integration`) | the live exec mode switch on the real exec restart fence: `CommitClassWeaken` after the Audit commit, and an agent killed between the commit and the weaken |
| `TestExecHoldControllerE2EKernel` | the exec binding hold through the controller: a same-class re-create publishes in place under the route's native ID, a held route whose policy comes back in the other class switches in place (Strict to Audit, and Audit to Strict with no live Audit history), an expired hold withdraws with no EPERM window; and the live exec mode switch (cases `switch` and `switch-<source>`, one per source of Audit history) |
| `TestExecSwitchDrainE2EKernel` | a Strict -> Audit switch while a task is blocked inside its exec (ptrace exec stop, or a held FUSE read): refused with `ExecModeSwitchDraining` (Ready False), last-good Strict still enforced; the next refresh after the release commits |
| `TestExecSwitchForkAfterFlipE2EKernel` | K2: a child and a grandchild forked under Strict exec the denied path in place after the switch: allowed, would-deny verdicts of the new generation, and IG's birth park counts both as cross-generation admissions |
| `TestExecSwitchSoakE2EKernel` | steady births (400/s) across repeated Strict -> Audit switches, and with `IG_EXEC_E2E_SOAK_STRICT=1` back to Strict in place: no unexplained refusal, no fail-closed witness movement, both generations' verdicts decode, no binding left and every IG binding slot bindable again after each cycle |
| `TestExecMultiPolicyE2EKernel` | SUB-10872: one exec policy binds alone, then a second one (Strict) is added: both bind as one merged route, both enforced, verdicts name the deciding policy and rule; with `IG_EXEC_E2E_MODE=audit` for the first policy, adding the Strict one is the live Audit to Strict switch of the merged plan. Removing the Strict one republishes the other in place with no gap (births loops); in audit mode that removal is refused and the last-good merged route stays. A third policy merges under the route's ID. Passed in both modes on 6.12.113 (containerd, product image of IG `99c2cf810d12`) |
| `TestExecMergeClassRuleE2EKernel` | SUB-10872: a merged route whose only enforce rule is the merge's class rule (an enforce default-allow policy with an audit rule, and an audit default-deny policy) binds on the product, both policies Ready, and the class rule decides nothing: the audited path runs with its would-deny, the allowed one runs. Passed on 6.12.113 (IG `99c2cf810d12`) |
| `TestSourcePlaceholderE2EKernel` | SUB-10908, SUB-10917: execs whose target path is unknown (a path over 255 bytes, a deleted file). A sources-only policy with no resolved exec rule (the placeholder) decides them without the path: they run, Strict and Audit, and are reported as allows with reason `section_default` and the route's exec class (2 Strict, 1 Audit). The control, a default-allow exec section with a path deny rule, is UNKNOWN without the path: on its Strict route they are blocked (rc 126) and reported as enforced denies with reason `operational_error`. The policy stays Ready. Passed on 6.12.113 (IG `a35c76099fea`); fails on IG `e1681ad3a136`, where the sources-only policy was blocked under Strict and reported `uncertain_facts` under Audit |
| `TestExecRetryRetiredE2EKernel` | #1287 against the real shared engine: a retiring lease-only record whose lease Close fails once is skipped while held and before its backoff, then retried and released by `RetryExecCleanups` |
| `TestExecCleanupGoneRealCgroupfs` (package `integration`) | #1287's exec cleanup gone proof on the host's cgroup v2 hierarchy: live, missing path with a live ID, removed, and path reused by a new cgroup ID |
| `TestStartGateRestartE2EKernel` (package `integration`) | SUB-10192: the NRI start gate on real containerd across a node-agent restart. With `required_plugins` naming the gate, a selected pod's container create is refused while the agent is down and starts once it is back, and its first exec of the denied path is refused (rc 126) with an enforced deny verdict. Without it the pod starts ungated (the documented gap). The create and start time of unselected pods with the gate on and off |

Measured on Debian 13 (6.12, containerd 1.7, runc 1.1) and Ubuntu 26.04
(7.0, containerd 2.2, runc 1.4).

With IG `85aeacac` and the live Audit to Strict switch (SUB-10616), every test
in the table passed on AL2023 6.12.113 and 6.18.56 (x86): the root contract and
controller refusal cases and three slot recycle rounds in both modes, and the
soak for 10 minutes (Strict to Audit switches only).

With IG `6cd74946` these passed on the same two kernels: both
`TestExecSwitchDrainE2EKernel` cases with the refresh cut short, the root
contract, hold controller, fork after flip, retired retry and
`TestExecFenceSwitchKernel` cases, one slot recycle round (Strict) and the
soak for 2 minutes. `TestExecRefusalControllerE2EKernel` was not run again.

With the same IG on four EKS AL2023 nodes (6.12.120 and 6.18.65, amd64 and
arm64), three rounds of the tests above and a 2 minute soak with
`IG_EXEC_E2E_SOAK_STRICT=1` passed on every node. The 1 hour soak passed on
both arm64 nodes. On amd64 it passed on 6.12.113 and 6.18.56 in a local 4 vCPU
VM, one run each, after the soak stopped keeping every cycle's verdicts; it was
not run again on EKS amd64.

## Guest

1. A VM (4 vCPU, 8 GB) with `bpf` in `/sys/kernel/security/lsm`. If missing,
   append it to the kernel command line (`lsm=<current list>,bpf`, for example
   in `/etc/default/grub.d/99-bpf-lsm.cfg`, then `update-grub`) and reboot.
2. containerd, runc and crictl, CRI on the default socket:

   ```sh
   apt-get install -y containerd runc containernetworking-plugins
   containerd config default > /etc/containerd/config.toml && systemctl restart containerd
   # crictl from kubernetes-sigs/cri-tools releases into /usr/local/bin
   printf 'runtime-endpoint: unix:///run/containerd/containerd.sock\nimage-endpoint: unix:///run/containerd/containerd.sock\n' > /etc/crictl.yaml
   crictl pull docker.io/library/busybox:1.36
   ```

   `pods.sh` needs `python3`; its pods use host networking (no CNI).

On a Kubernetes node with containerd's systemd cgroup driver (an EKS AL2023
node), stop the kubelet while the tests run (it removes pods it does not know)
and set `CGROUP_DRIVER=systemd` for `pods.sh`.

## Inputs (built on the workstation)

- The test binary: `go test -c -o igbackend.test ./pkg/sandboxpolicy/igbackend/`.
- The product image as an OCI layout, built from the IG commit of the
  `go.mod` replace (needs git, docker and go):
  `make "$HOME/.cache/node-agent/product-images/$(make -s ig-product-commit).tar"`.
  Unpack it on the guest: `mkdir product-layout && tar -C product-layout -xf <commit>.tar`.
- `pkg/sandboxpolicy/igbackend/testdata/kernel-e2e/pods.sh`: creates and
  removes the pods (kinds `serve` (with the switch tests' `hold`, `fuse`,
  `k2`, `births` and `stop` commands), `blind`, `fork`, `fork-serve`, `userns`, `chroot`,
  `userns-pre`, `chroot-pre`; see its header). `create` returns once the
  init reached its starting state (its control FIFO, or its final `sleep`),
  and removes the pod if it does not within 60 s; `remove` matches the exact
  pod name and fails on any CRI error.

Copy the three to the guest. Common environment:

```sh
export IG_EXEC_E2E=1 IG_EXEC_E2E_LAYOUT=/root/product-layout \
  IG_EXEC_E2E_IMAGE=enforce-exec-shared:g19pkg512 \
  IG_EXEC_E2E_DIGEST=sha256:<manifest> \
  IG_EXEC_E2E_PODS=/root/pods.sh
```

`IG_EXEC_E2E_DIGEST` is the product image's manifest for the guest's
architecture in the layout (IG's `cmd/productimages` prints it and writes it
to its `-json` file). The tests fail if it is not the layout's manifest for
the guest's architecture (`igbackend.SharedImageManifest`).

## Runs

`IG_EXEC_E2E_MODE` is `enforce` (Strict) or `audit`. Run each case in both
modes and remove its pod after it (`pods.sh remove <name>`).

### Root contract (`TestExecRootContractE2EKernel`)

```sh
CID=$(./pods.sh create p0 serve)
IG_IMAGE_EVIDENCE_CONTAINER_ID=$CID IG_EXEC_E2E_MODE=enforce IG_EXEC_E2E_EXPECT=enforce \
  ./igbackend.test -test.run '^TestExecRootContractE2EKernel$' -test.v -test.count=1
```

| Pod kind | `IG_EXEC_E2E_RACE_AT` | `IG_EXEC_E2E_EXPECT` |
| --- | --- | --- |
| `serve` (also with `SECCOMP='{"profile_type":1}'`, Unconfined) | | `enforce` |
| `chroot-pre` | | `refused:ExecContainerRootMoved` |
| `userns-pre` | | `refused:ExecUserNamespaceNotHost` |
| `userns` | 2 | `refused:ExecUserNamespaceNotHost` (IG's adoption) |
| `chroot` | 2 | `refused:ExecContainerRootMoved` (IG's adoption) |
| `blind` | | `root-blind` |

`enforce` then moves a privileged helper into the pod's cgroup, as a runtime
exec entry would be, and calls setns and unshare on a mount namespace, each
with the plain x86-64 syscall number and with bit 32 set (the kernel ignores
the upper half; amd64 only: an arm64 run skips these four calls). Strict: all four fail with EPERM. Audit: all four succeed.

`root-blind` binds the pod, then has a child leave the anchored root after
adoption: `mnt` (unshare a user and mount namespace) and `chroot` (into
`/w/fake`), each running the denied path there. The `blind` pod is
Unconfined (seccomp and AppArmor), so only the root barrier can refuse.
Strict: each call fails with EPERM (`Operation not permitted`), the child
never gets in, and no pass is uncertain or counted in `RootMismatches`.
Audit: the child gets in, its execs are reported uncertain
(`uncertain_facts`, may-deny) and each command raises `RootMismatches`.

`IG_EXEC_E2E_RACE_AT` is the lease Check after which the init is sent `race`:
the last one before IG's adoption (2 per bind on both guests; the controller
`baseline` run below logs it as `lease_checks`).

### Several exec policies (`TestExecMultiPolicyE2EKernel`)

```sh
IG_EXEC_E2E_MODE=enforce ./igbackend.test -test.run '^TestExecMultiPolicyE2EKernel$' -test.v -test.count=1
IG_EXEC_E2E_MODE=audit   ./igbackend.test -test.run '^TestExecMultiPolicyE2EKernel$' -test.v -test.count=1
```

The test creates and removes its pod (`slot-multi`). `IG_EXEC_E2E_MODE` is the mode of
policy b, which binds first; policies a and c are `enforce`. In audit mode, adding a
is retried as `switchToStrict` while the census refusal can clear.

Results on 6.12.113 (containerd, product image of IG `99c2cf810d12`), both pass:

| Mode | Adding a to b | Removing a (births across it) | Adding c |
| --- | --- | --- | --- |
| `enforce` | in place, both Ready; x denied by b/b-deny-x, y by a/a-deny-y | b republished in place, Ready; 1723 births: 0 x births ran (16 refused, 16 deny verdicts of b); 892 y births failed, each a deny verdict of a/a-deny-y before the removal committed (892 verdicts), the rest ran | both Ready; y denied by c/c-deny-y |
| `audit` | live Audit to Strict switch on the first refresh, both Ready; x would-deny by b, y denied by a | refused (Strict to Audit of a merged route), b not Ready; the last-good route still denies y as a: all 1788 y births failed, 1788 deny verdicts of a/a-deny-y; 0 x births refused, 16 ran, 16 would-deny verdicts of b | both Ready; y denied by c/c-deny-y |

The births counts are asserted: each failed y birth (`births` "allowed path
failures") must be a deny verdict of a/a-deny-y and each x birth a verdict of
b/b-deny-x (a deny in enforce mode, a would-deny in audit mode), with equal
counts and no verdict of another policy or rule; in enforce mode y must run
again after the removal, in audit mode no x birth is refused.

### Merge class rule (`TestExecMergeClassRuleE2EKernel`)

```sh
./igbackend.test -test.run '^TestExecMergeClassRuleE2EKernel$' -test.v -test.count=1
```

The test creates and removes its pod (`slot-class`); `IG_EXEC_E2E_MODE` is not read.

### Unknown target path (`TestSourcePlaceholderE2EKernel`)

```sh
./igbackend.test -test.run '^TestSourcePlaceholderE2EKernel$' -test.v -test.count=1
```

Three cases, each with its own pod (`slot-unknown-<case>`) and policy:
`strict-sources`, `strict-exec` (the default-allow control) and
`audit-sources`. The pods use the `pods.sh` command `unknown`;
`IG_EXEC_E2E_MODE` is not read.

### Controller refusal (`TestExecRefusalControllerE2EKernel`)

```sh
CID=$(./pods.sh create r1 userns)
IG_IMAGE_EVIDENCE_CONTAINER_ID=$CID IG_EXEC_E2E_POD_NAME=slot-r1 IG_EXEC_E2E_POD_UID=uid-slot-r1 \
  IG_EXEC_E2E_MODE=enforce IG_EXEC_E2E_CTRL_REASON=ExecUserNamespaceNotHost IG_EXEC_E2E_RACE_AT=2 \
  ./igbackend.test -test.run '^TestExecRefusalControllerE2EKernel$' -test.v -test.count=1
```

| Pod kind | `IG_EXEC_E2E_RACE_AT` | `IG_EXEC_E2E_CTRL_REASON` | Ready (Audit / Strict) | Slot while it runs |
| --- | --- | --- | --- | --- |
| `serve` | | `baseline` | True | held (bound) |
| `userns-pre` | | `ExecUserNamespaceNotHost` | `ExecUserNamespaceNotHost` / same | none |
| `chroot-pre` | | `ExecContainerRootMoved` | `ExecContainerRootMoved` / same | none |
| `userns` | 2 | `ExecUserNamespaceNotHost` | `ExecUserNamespaceNotHost` / `ProtectionUnconfirmed` | held until removed |
| `chroot` | 2 | `ExecContainerRootMoved` | `ExecContainerRootMoved` / `ProtectionUnconfirmed` | held until removed |

The test asserts the table: an IG refusal names IG's reason
(`AdoptionUserNamespaceNotHost`, `AdoptionRootNotNamespaceRoot`) in
`status.error`. The slot column is checked with binds. The test creates one
fresh `serve` pod more than the free slots: the profile's `Bindings` (32 in
the product) after a node-agent refusal, `Bindings - 1` while an IG refusal
holds its slot. It records each container's last exec `Replace` error. While
the refused pod runs, every fresh pod but one must be protected, and exactly
one must be refused with `ErrSharedBindingCapacity` (no other error), and
each refresh must report Ready False. After
the refused pod is removed, every fresh pod must bind and be protected after
an IG refusal (its slot was released), and still all but one after a
node-agent refusal (it held no slot). After an IG refusal, recovery also
requires a refresh that returns no error. So the test fails if an IG refusal's
slot is freed while the pod runs, if it is not freed within 120 s of the
removal, or if a node-agent refusal takes a slot. With 32 slots, a run
creates 32 fresh pods after an IG refusal (31 free slots and one more) and 33
after a node-agent refusal (32 and one more).

### Slot recycle (`TestExecSlotRecycleE2EKernel`)

```sh
IG_EXEC_E2E_MODE=enforce IG_EXEC_E2E_ROUNDS=3 \
  ./igbackend.test -test.run '^TestExecSlotRecycleE2EKernel$' -test.v -test.count=1 -test.timeout 40m
```

`IG_EXEC_E2E_SLOTS` (1 to 32, default unset: the image's 32) loads the node
with that many binding slots, through IG's `ProfileWithBindings`, as
`sandboxPolicyExecBindingSlots` does. The run then fills `n - 1` slots, and the
refused pod's capacity refusal must be `ExecBindingCapacityExhausted` with
"of n held by IG" in its message (a `CAPACITY` line). A value IG refuses fails
the test. For example `IG_EXEC_E2E_SLOTS=4` binds the refused pod and 3 fresh
pods, refuses the 5th, and binds it once the refused pod's slot is released.

Each round refuses a `fork` and a `userns` pod (each must name its IG adoption
reason). While the refused pod runs, the test binds fresh `serve` pods into
every other slot (`Bindings - 1`, 31 in the product at the default 32 slots). IG releases a refused
slot once its TASK account drained (IG `fullruntime` README, "Refused
adoptions"): under Strict once the cgroup is empty, under Audit at once for
`fork` (no task was marked) and once the marked init exits for `userns`. So
one more pod must be refused with `ErrSharedBindingCapacity` (the refused
pod holds its slot), except under Audit for `fork`, where it must bind (the
slot was released at once). The test then removes the refused pod and waits
for its slot to leave IG's status. A pod that was left out must then bind
(retried for 30 s): the slot was released. Then it withdraws and removes
every fresh pod. A bind that is refused
for capacity is retried for 30 s, except the one bind that must be refused,
because a slot withdrawn just before can still be recycling. Each refusal
creates 32 fresh pods.

With IG `99c2cf81` (32 bindings), both slot checks passed on AL2023 6.12.113
and 6.18.56 (x86): the controller refusal with an IG refusal (`userns`, race
at 2) and a node-agent refusal (`userns-pre`) in both modes, and three slot
recycle rounds in both modes. Both tests failed with IG changed to free a
refused adoption's slot at the refusal, and with IG changed to never free
it. arm64 was not run: no arm64 guest with containerd is available (arm64
CI runs under TCG and only loads the programs).

### Fork at start (`TestExecForkAtStartE2EKernel`)

```sh
./igbackend.test -test.run '^TestExecForkAtStartE2EKernel$' -test.v -test.count=1 -test.timeout 12m
```

Strict only (`IG_EXEC_E2E_MODE` is not read). Needs containerd 2 with NRI on
`/var/run/nri/nri.sock` and no other NRI plugin that refuses starts. Both pods
are `fork-serve`: the init starts a background `sleep`, then serves its FIFO.
The first pod is bound after it started (the start gate off): IG's first
adoption pass finds the `sleep` and refuses (`AdoptionIdentity`). This bind
also starts the shared engine, which an NRI handler has no time for
(containerd's NRI request timeout is 2 s). The test then registers an NRI
plugin (index 90) whose `StartContainer` handler binds the second pod while
its task is Created (`ContainerdFullSource.SetPrestart`, the NRI init PID), as
the start gate's `BindStarting` does, within 1.8 s; a failed bind refuses the
start. After the start the cgroup holds two tasks, `/tmp/x/true` is refused
(rc 126) with an enforced deny verdict and `/tmp/y/true` runs. Passed on
6.12.113 (kt guest, containerd 2.3.7, IG `a35c76099fea`): the bind at
`StartContainer` took 62 ms.

### Exec binding hold (`TestExecHoldControllerE2EKernel`)

```sh
CID=$(./pods.sh create h1 serve)
IG_IMAGE_EVIDENCE_CONTAINER_ID=$CID IG_EXEC_E2E_POD_NAME=slot-h1 IG_EXEC_E2E_POD_UID=uid-slot-h1 \
  IG_EXEC_E2E_MODE=enforce IG_EXEC_E2E_HOLD_CASE=same \
  ./igbackend.test -test.run '^TestExecHoldControllerE2EKernel$' -test.v -test.count=1
```

The snapshot selects on the container's API metadata only, as
`snapshotBindings` does without the fence census, so the hold keeps the
container by pod UID, container name and kind. Each run binds policy
`uid-hold-1` (deny `/tmp/x/true`) on one `serve` pod, deletes it (held: the
denied path runs, no refresh error), then:

| `IG_EXEC_E2E_HOLD_CASE` | Then | Expected |
| --- | --- | --- |
| `same` | re-create as `uid-hold-2`, same mode | IG accepts it, Ready True, enforced (Strict: EPERM; Audit: would-deny) with verdicts attributed to `uid-hold-2` |
| `modechange` | re-create in the other mode | Audit held, Strict back: switched to Strict in place (live Audit to Strict switch, no live Audit history), Ready True, deny verdicts attributed to `uid-hold-2` (before SUB-10616: each refresh `ExecHoldModeChange`). Strict held, Audit back: switched in place (live exec mode switch), Ready True, would-deny verdicts attributed to `uid-hold-2` |
| `switch` (`enforce` only) | no delete: edit the bound policy to Audit, then back to Strict | Audit: Ready True, the denied path runs with a would-deny verdict (no exec refused). Strict again (live Audit to Strict switch, the audited probes have exited): Ready True, the denied path is denied with a deny verdict attributed to `uid-hold-1`. |
| `switch-tainted` (`enforce` only) | as `switch`, with a live `/tmp/x/sleep` started under Audit (`pods.sh` `taint`) before the edit back to Strict, then killed (`untaint`) | Strict with the live process: each refresh `ExecModeSwitchRestartRequired` with the Audit history counts, the route stays Audit (would-deny). After `untaint`: switched, Ready True, enforced |
| `switch-untracked` (`enforce` only) | as `switch`, with a shell entered by `crictl exec` held open before the edit back to Strict, then closed | While the shell runs: `ExecModeSwitchRestartRequired` with 1 untracked task and no lasting Audit history, the route stays Audit. After it exits: switched, Ready True, enforced |
| `switch-chroot` (`enforce` only) | as `switch`, with a `chroot` under Audit (`pods.sh` `chroot`, which must succeed) before the edit back to Strict | `ExecModeSwitchRestartRequired` with lasting Audit history, still refused at later refreshes after the chroot process exited |
| `switch-mnt` (`enforce` only, kind `blind`: Unconfined) | as `switch-chroot`, with a user and mount namespace (`pods.sh` `mnt`, which must succeed) | as `switch-chroot` |
| `expiry` | wait past the 20 s grace, then re-create same mode | withdrawn at expiry; each refresh `ExecHoldExpired`; no exec refused |

Measured on Debian 13 (6.12, containerd 1.7), both modes. With IG
`4a2729b5` (live exec mode switch) every case, `switch` included, was run on
AL2023 6.12.113 and 6.18.56 (x86, containerd 2.3, runc 1.4); `modechange`
in both modes, `same` in both modes, `expiry` Strict.
With the live Audit to Strict switch (SUB-10616) every case above (`same` and
`modechange` in both modes, `switch`, `switch-tainted`, `switch-untracked`,
`switch-chroot`, `switch-mnt`, `expiry` Strict) passed on AL2023 6.12.113 and
6.18.56 (x86, IG pin `85aeacac`). Not run on a kernel: the quarantined
task (an Audit engine fault, no injection seam), a mapping-gate would-deny
(needs an image-only policy, which this case's allow probe does not fit) and
births past the TASK quota.

### Live exec mode switch on the restart fence (`TestExecFenceSwitchKernel`)

In `pkg/sandboxpolicy/integration` (build tag `fence_retirement_helper`). It
provisions and adopts the real exec restart fence (it changes the host's
bpffs and `/run/kubescape`), then drives the fence manager and the product
backend in the controller's order on one `serve` pod created with `POD_UID`
(a canonical UID: `pods.sh` puts the pod under
`/kubepods/besteffort/pod<uid>`, the kubelet layout the fence requires).

```sh
go test -c -tags fence_retirement_helper -o integration.test ./pkg/sandboxpolicy/integration/
go build -tags fence_retirement_helper,fence_retirement_provisioner -o fence-provision \
  github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/restartfence/cmd/fence-provision
UID_=$(cat /proc/sys/kernel/random/uuid)
CID=$(POD_UID=$UID_ ./pods.sh create fsw serve)
PID=$(crictl inspect -o go-template --template '{{.info.pid}}' $CID)
NODE_AGENT_FENCE_SWITCH_KERNEL_TEST=1 FENCE_PROVISION_BIN=$PWD/fence-provision FENCE_SWITCH_PHASE=clean \
  FENCE_SWITCH_CONTAINER_ID=$CID FENCE_SWITCH_PID=$PID FENCE_SWITCH_POD_UID=$UID_ \
  IG_EXEC_E2E_LAYOUT=... IG_EXEC_E2E_IMAGE=... IG_EXEC_E2E_DIGEST=... \
  ./integration.test -test.run '^TestExecFenceSwitchKernel$' -test.v -test.count=1
```

| `FENCE_SWITCH_PHASE` | Expected |
| --- | --- |
| `clean` | Strict enforced, child Strict bound to this incarnation; the switch publishes Audit with no refence and `CommitClassWeaken` makes the child Audit, bound at the next generation; the denied path runs; after a graceful stop (arm, close) the Audit child allows every exec |
| `kill` | as `clean` up to the committed Audit publication; the process then kills itself (SIGKILL, exit 137) before the weaken |
| `after-kill` (same pod, right after `kill`) | a new process adopts the fence: the child is still Strict, bound to the dead incarnation; every exec in the container is refused. The Audit publication is admitted and commits, with every exec still refused; `VerifyAndMove` then releases the child (Off, `ExecFenceAdoptedError` with `Released`), the next census republishes it Audit, and both probes run with no container restart |
| `strengthen` (fresh pod) | Audit enforced and handed over (child Audit, bound); the backend's census reads eligible; the Strict plan with the intent keeps the child Audit and bound at the census, the guard strengthens it in place (`StrengthenChild`), IG commits, `VerifyAndMove` moves it to the Strict generation; the denied path is refused (rc 126), the allowed one runs |
| `rollback` (fresh pod) | as `strengthen`, with a live `/tmp/x/sleep` started under Audit (`taint`): the census reads it ineligible, IG refuses the class change at the commit (`ExecModeSwitchTaintedError`), the child is Strict and bound; `RollbackClassStrengthen` binds it Audit at the committed Audit generation; the denied path runs |
| `release` (fresh pod) | as `rollback` up to the refusal; the route is then withdrawn with the child strengthened, so `RollbackClassStrengthen` fails with `ErrExecFenceRouteGone`; an Audit census keeps the child Strict and every exec in the container is refused (rc 126); `ReleaseStrictChild` refences it and commits it Off, the next Audit census republishes it Audit (`StrictChildReleased`), and every exec runs again with no restart |
| `strengthen-kill` (fresh pod) | as `strengthen` up to the guard's strengthen; the process then kills itself (SIGKILL, exit 137) before IG's commit |
| `after-strengthen-kill` (same pod, right after `strengthen-kill`) | a new process adopts the fence: the child is Strict, bound to the dead incarnation; every exec in the container is refused (fail-closed). The Audit publication (the policy reverted) commits and the child is released and republished Audit, as in `after-kill` |
| `bind-audit` (fresh pod) | the real controller drives the edits: a failed attestation (injected) leaves the Audit child unbound; a Strict edit does not switch and `ExecStrictEligible` is Unknown with the cause while it fails; the first refresh after it heals binds the child (`BindCommittedAudit`) and switches the running container: the denied path is refused (rc 126) |
| `withdrawn` (fresh pod) | the real controller; the container gets Audit history after the guard's strengthen, so IG refuses the switch, and the rollback cannot attest (injected). IG's session then withdraws the route (injected with IG's own withdrawal): with the child still Strict and bound, every exec runs with no verdict, and the status names the withdrawal. After the edit to Audit the child is released and republished Audit at the second refresh. IG refuses that cgroup for the container's life, so no exec is judged until it restarts and Ready stays False |
| `held-census` (fresh pod) | the real controller; the first census is held (injected), so the Audit route is published and judges execs with no fence child (Ready False). The refresh after a Strict edit creates the child Audit, binds it and switches the running container: the denied path is refused (rc 126), Ready True |
| `adopted-edit` (same pod, right after `strengthen-kill`) | the real controller in a new process; the Audit route commits over the killed agent's Strict child and fails its attestation (injected), so the child is not released and every exec is refused; the status says so, also after a Strict edit. The first refresh after it heals binds the child Audit (`BindCommittedAudit`) and switches the running container: the denied path is refused (rc 126), the allowed one runs, Ready True |

The four Audit to Strict phases (SUB-10616) passed on AL2023 6.12.113 and 6.18.56
(x86), with every `TestExecHoldControllerE2EKernel` case of the table above.
`bind-audit`, `withdrawn`, `held-census` and `adopted-edit` passed on both kernels too.

Measured on AL2023 6.12.113 and 6.18.56 (x86, containerd 2.3.7, runc 1.4.3),
IG `85aeacac`.

## Live exec mode switch tests

In `pkg/sandboxpolicy/igbackend` (common environment above). Each test
creates its own `serve` pods with `pods.sh` (`IG_EXEC_E2E_PODS`) and removes
them at the end by the container ID it created
(`pods.sh remove-container`): a failed create never removes another run's pod
of the same name. `remove-container` reports a container as absent only when
`crictl ps` succeeds and lists nothing; any `crictl` failure exits nonzero.
The test keeps the ID until a removal succeeds, so the cleanup retries a
removal that failed during the test, and a cleanup that still fails is a test
error (`t.Errorf`). The policy denies `/tmp/x/true` in namespace `rc`.

Every Ready check also needs the condition's `observedGeneration` to be the
policy generation the step expects: 1 at bind, 2 after the edit to Audit
(also while the switch drains). A condition left from generation 1 does not
pass for generation 2. At the end the backend, the source and the runtime are
closed, and each failure is a test error; every step runs after a failure.
`FullBackend.Close` attempts the engine close also when stopping a binding
failed; the engine refuses while it still owns a binding, and the error says
so. Unit tests that need no guest pin both checks
(`TestSwitchE2EReadyNeedsGeneration`, `TestCloseSwitchE2EReportsEveryStep`).

### Blocked-exec drain (`TestExecSwitchDrainE2EKernel`)

```sh
IG_EXEC_E2E_DRAIN_CASE=ptrace ./igbackend.test -test.run '^TestExecSwitchDrainE2EKernel$' -test.v -test.count=1
IG_EXEC_E2E_DRAIN_CASE=fuse   ./igbackend.test -test.run '^TestExecSwitchDrainE2EKernel$' -test.v -test.count=1
```

Both cases hold a task between IG's `bprm_check_security` claim and the
end of `bprm_execve`:

- `ptrace`: the pod's `hold` child is seized with `PTRACE_O_TRACEEXEC` and
  stops at its exec event. Needs `kernel.yama.ptrace_scope` below 3.
- `fuse`: the test mounts a one-file FUSE file system (direct I/O) at
  `/tmp/f` in the pod's mount namespace. A child execs `/tmp/f/true`, and
  the read of its program headers is held. Needs `/dev/fuse`.

Expected while the task is held: first a refresh whose publication time (1 s)
ends inside IG's drain wait. It is refused as `ExecModeSwitching` with
`ErrSharedRevisionNotCommitted` and nothing pending. Then two refreshes, each
refused with `ExecModeSwitchDraining` (wrapping IG's `ErrSharedRevisionDraining`, after
the drain timeout). Ready is False with that reason, and the denied path
still gets EPERM with a deny verdict of generation 1. After the release,
the next refresh commits: Ready True, with would-deny verdicts of
generation 2.

### Fork after the flip (`TestExecSwitchForkAfterFlipE2EKernel`)

```sh
IG_EXEC_E2E_K2=1 ./igbackend.test -test.run '^TestExecSwitchForkAfterFlipE2EKernel$' -test.v -test.count=1
```

The pod's `k2` command forks a collector. The collector forks a child and
a waiter, and the waiter forks a grandchild. All of them are forked before
the switch, and none execs before it. After the switch, the child and the
grandchild exec the denied path in place (`exec`), so each exec runs in a
task born under Strict with a generation 1 birth receipt. Their parents
record the exit codes. A command that the shell forks to run after the
switch would get a generation 2 receipt and miss the K2 path.

Expected:

- `k2 deny rc=0` and `k2g deny rc=0`;
- exactly two verdicts, both would-deny of the policy at generation 2;
- IG's birth park witness `CrossGeneration` (receipts of an older
  generation admitted across a class change, read with
  `NodeEnforcer.BirthParkHealth`) grows by exactly 2.

### Switch soak (`TestExecSwitchSoakE2EKernel`)

```sh
IG_EXEC_E2E_SOAK=10m ./igbackend.test -test.run '^TestExecSwitchSoakE2EKernel$' -test.v -test.count=1 -test.timeout 30m
```

| Variable | Default | Meaning |
| --- | --- | --- |
| `IG_EXEC_E2E_SOAK` | (required) | duration |
| `IG_EXEC_E2E_SOAK_PODS` | 2 | pods per cycle (g19pkg512 binds 32) |
| `IG_EXEC_E2E_SOAK_LOOPS` | 1 | births loops per pod |
| `IG_EXEC_E2E_SOAK_SLEEP` | 0.004 | seconds between turns |
| `IG_EXEC_E2E_SOAK_RATE` | 400 | births/s the run must reach (90%) |
| `IG_EXEC_E2E_SOAK_PHASE` | 3s | time in each mode |
| `IG_EXEC_E2E_SOAK_STRICT` | off | `1`: each cycle also switches the running pods back to Strict in place, then runs a second Strict phase |

Each cycle goes through these steps:

1. Create the pods and a Strict policy with a new UID, and bind them.
2. Start the births loops (`pods.sh` `births`).
3. Switch the policy to Audit in place. A Draining refresh is retried up to
   5 times and counted.
4. With `IG_EXEC_E2E_SOAK_STRICT=1`, switch the policy back to Strict in place
   with the births still running. A denied-path process that is alive at the
   census, or starts during the commit, refuses the switch: the refresh is
   retried up to 20 times and counted by Ready reason. Only live Audit
   activity, a drain or unread Audit history, reported for the new generation
   by that refresh, is retried, and only if that holds for every pod's cause.
   Any other refusal or error, lasting Audit history included, fails the
   cycle at once.
5. Stop the loops, then remove the pods and the policy.

Each cycle checks:

- no allowed exec or fork fails;
- per pod, every refusal of the denied path is a Strict deny of
  generation 1 (or 3, after the switch back) and every run of it is a
  would-deny of generation 2 (each generation's count above 0, no other
  verdict on that path): a pod left Strict after
  the switch, or an Audit route that still blocks, fails the cycle;
- no engine instance or backend record is left;
- every IG binding slot can be bound again. IG exposes no slot occupancy,
  so this is a bind of as many pods as the profile has slots: a slot left
  reserved makes it fail with "shared binding capacity exhausted". With
  `IG_EXEC_E2E_SOAK_PODS` equal to the profile's slots (32), the
  next cycle's bind is that probe; otherwise (the default of 2) a probe of
  32 pods runs after each cycle. Both retry the bind for 30 s, since the recycle of a slot just
  withdrawn can still be contended. A last probe runs after the final cycle.

At the end, the run waits for a fail-closed sample IG took after the last
births stopped (IG samples every few seconds), then checks that IG's
fail-closed witness, root barrier and exec mapping counters did not move (a failed read of the witness, at the
baseline or at the end, fails the test), that no verdict failed to decode,
and the births rate. The profile has 4 policy objects, so a leak of one
object per cycle stops the run within 4 cycles.

### Withdrawn record retry (`TestExecRetryRetiredE2EKernel`)

```sh
IG_EXEC_E2E_RETRY=1 ./igbackend.test -test.run '^TestExecRetryRetiredE2EKernel$' -test.v -test.count=1
```

Backend A binds one pod. Backend B, on the same engine, binds the same
container: the engine refuses (`cgroup ... is already bound`), and B's
lease Close fails once (an injected wrapper). The test drives
`SectionBackend.RetryExecCleanups` on B's clock and expects these lease
Close counts and states:

| Sweep | Lease Close calls | State after |
| --- | --- | --- |
| held | 1 | record kept |
| unheld, before the 10 s backoff | 1 | record kept |
| held, after the backoff | 1 | record kept |
| unheld, after the backoff | 2 | record and source lease released |

A's route stays enforced throughout: at each checkpoint the denied path is
refused and a fresh Strict deny verdict of A's policy names the pod's cgroup
and the path (a nonzero exit code alone, such as 127, is not proof).

A WithdrawExec that commits with a cleanup error, the other input of
`RetryExecCleanups`, cannot be produced with the real engine: on error,
`sharedInstance.Stop` neither detaches the route nor drops the lease, and
it never reports Detached.

### Cleanup gone proof on cgroupfs (`TestExecCleanupGoneRealCgroupfs`)

In `pkg/sandboxpolicy/integration`, without build tags:

```sh
go test -c -o integration.test ./pkg/sandboxpolicy/integration/
NODE_AGENT_CGROUP_KERNEL_TEST=1 ./integration.test -test.run '^TestExecCleanupGoneRealCgroupfs$' -test.v
```

It creates and removes cgroups under `/sys/fs/cgroup/kt-gone-<pid>`.
cgroup v2 refuses rename, so the "ID alive under another name" case uses a
path that never existed.

Measured on AL2023 6.12.113 and 6.18.56 (x86, containerd 2.3, runc 1.4),
IG `b795ff0e`.

### NRI start gate across a node-agent restart (`TestStartGateRestartE2EKernel`)

In `pkg/sandboxpolicy/integration` (build tag `fence_retirement_helper`).
The guest needs containerd 2.2 or later with NRI enabled (the default
`[plugins.'io.containerd.nri.v1.nri']` section, `disable = false`), and its
`/etc/containerd/config.toml` must hold the default validator block as
`containerd config default` writes it (`enable = false`,
`required_plugins = []`). The test rewrites that block (`enable = true`,
`required_plugins = ['10-kubescape-start-gate']`), restarts containerd, and
restores the file when it ends. It also removes every CRI pod in the
namespaces `rc` and `lat` before it starts.

The agent is the test binary itself, run as a separate process
(`TestStartGateKernelAgent`), so that stopping it (SIGTERM, then SIGKILL
after 60 s) and starting it again is a node-agent restart. It runs the real
`Service`: IG's container collection (containerd), the shared exec engine,
the privilege section, the active exec restart fence (`EXEC_RESTART_FENCE=enabled`,
`/usr/bin/fence-provision`) and `EnableNRIStartGate`, in its own mount
namespace with the host root at `/host` (rslave, as the chart's
HostToContainer mount). The Kubernetes clients are fakes: the node, the
namespaces `rc` and `lat`, one enforce policy in `rc` (exec: default allow,
`/tmp/x/true` denied; privilege: default allow, because a Strict policy with
only an exec section is refused at the gate), and the pods, which the
orchestrator writes as files before it creates each CRI pod (and again with
a kubelet's Running status once the container runs). The pods are `pods.sh`
`serve` pods under a kubelet pod cgroup (`POD_UID`).

```sh
make gadgets   # tracers.tar with the product image and enforce_privilege
flags=$(go run ./cmd/check-product-images -ldflags tracers.tar)
CGO_ENABLED=0 go test -c -tags fence_retirement_helper -ldflags "$flags" -o integration.test ./pkg/sandboxpolicy/integration/
go build -tags fence_retirement_helper,fence_retirement_provisioner -o fence-provision \
  github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/restartfence/cmd/fence-provision
# on the guest, as root; DIR outside /tmp, holding tracers.tar:
install -m 755 fence-provision /usr/bin/fence-provision
NODE_AGENT_STARTGATE_KERNEL_TEST=1 STARTGATE_E2E_CASE=required STARTGATE_E2E_DIR=$DIR IG_EXEC_E2E_PODS=$PWD/pods.sh \
  ./integration.test -test.run '^TestStartGateRestartE2EKernel$' -test.v -test.count=1
```

| `STARTGATE_E2E_CASE` | Expected |
| --- | --- |
| `required` | `required_plugins` names the gate. The agent connects; a pod created then runs `/tmp/x/true` with rc 126 and an enforced deny verdict (baseline). The agent is stopped; `slot-sg2` is created with `CREATE_RETRY`: its sandbox is Ready, and each container create is refused (`validator "00-default-validator" rejected container adjustment ... required plugin "10-kubescape-start-gate" not present`). The agent is started again; once it connects, the retried create starts the container, and its first exec of `/tmp/x/true` fails with rc 126, with an enforced deny verdict (rule `deny-x`); `/tmp/y/true` runs |
| `gap` | containerd's defaults (nothing required). After the same baseline and stop, `slot-sg2` starts with the agent down, and `/tmp/x/true` runs (rc 0, no verdict). The test then starts the agent again and logs what the same exec does 15 s after it connects (not asserted) |
| `latency` | `STARTGATE_E2E_RUNS` (default 30) pods in namespace `lat`, which no policy selects, after one warm-up pod per mode: with no agent (`none`), the agent with the gate off (`off`, nothing required) and on (`on`, `required_plugins`). `pods.sh` `TIMING=1` times `crictl runp`, `create` and `start` (not the readiness wait); `LATENCY` lines give the median and p95, `$DIR/latency.json` every sample |

Each agent's log is `$DIR/agent-<n>.log`, its exec verdicts
`$DIR/verdicts-<n>.jsonl`, and its gate connection and policy status
`$DIR/state.json`.

Measured on AL2023 6.12.113 (x86, containerd 2.3.7, runc 1.4.3, 4 vCPU),
IG `a35c76099fea`: `required` and `gap` passed, results in
[sandbox-policy.md](sandbox-policy.md#real-runtime-run-a-restart-with-required_plugins).

## Reading the logs

Lines prefixed `RESULT`, `RACE`, `READY`, `SLOT`, `FRESH`, `BLIND`, `REFRESH`, `EXEC`, `HOLD`, `DRAIN`, `K2`, `SOAK`, `SWITCH`, `RETRY` and `LATENCY` carry the
outcome; `engine report` lines are IG's own reports. Clean up with
`crictl pods -q | xargs -r -n1 crictl stopp` and `... crictl rmp`, or discard
the VM.
