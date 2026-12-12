# Exec root contract: kernel e2e on a disposable guest

The exec root contract ([Workload root contract](sandbox-policy.md#workload-root-contract))
and IG's adoption refusals are proven on real containerd CRI pods by three
opt-in tests in `pkg/sandboxpolicy/igbackend`, the exec binding hold by a fourth, and the live exec mode switch on the restart fence by a fifth (`pkg/sandboxpolicy/integration`). They run as root, load BPF LSM
programs and create pods: use a throwaway VM, never a shared host.

| Test | Proves |
| --- | --- |
| `TestExecRootContractE2EKernel` | one container through `FullBackend` + the shared product engine: commit and enforcement, or the expected refusal |
| `TestExecRefusalControllerE2EKernel` | a refused container through the controller: Ready reason across refreshes, `status.error`, its slot |
| `TestExecSlotRecycleE2EKernel` | refused adoptions (`fork`: `AdoptionIdentity`, `userns`: `AdoptionUserNamespaceNotHost`) free their slot once removed |
| `TestExecFenceSwitchKernel` (package `integration`) | the live exec mode switch on the real exec restart fence: `CommitClassWeaken` after the Audit commit, and an agent killed between the commit and the weaken |
| `TestExecHoldControllerE2EKernel` | the exec binding hold through the controller: a same-class re-create publishes in place under the route's native ID, a held Strict route whose policy comes back Audit switches in place, a held Audit route whose policy comes back Strict or an expired hold withdraws with no EPERM window; and the live exec mode switch (case `switch`) |

Measured on Debian 13 (6.12, containerd 1.7, runc 1.1) and Ubuntu 26.04
(7.0, containerd 2.2, runc 1.4).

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

## Inputs (built on the workstation)

- The test binary: `go test -c -o igbackend.test ./pkg/sandboxpolicy/igbackend/`.
- The product image as an OCI layout, built from the IG commit of the
  `go.mod` replace (needs git, docker and go):
  `make "$HOME/.cache/node-agent/product-images/$(make -s ig-product-commit).tar"`.
  Unpack it on the guest: `mkdir product-layout && tar -C product-layout -xf <commit>.tar`.
- `pkg/sandboxpolicy/igbackend/testdata/kernel-e2e/pods.sh`: creates and
  removes the pods (kinds `serve`, `blind`, `fork`, `userns`, `chroot`,
  `userns-pre`, `chroot-pre`; see its header). `create` returns once the
  init reached its starting state (its control FIFO, or its final `sleep`),
  and removes the pod if it does not within 60 s; `remove` matches the exact
  pod name and fails on any CRI error.

Copy the three to the guest. Common environment:

```sh
export IG_EXEC_E2E=1 IG_EXEC_E2E_LAYOUT=/root/product-layout \
  IG_EXEC_E2E_IMAGE=enforce-exec-shared:g19pkg128 \
  IG_EXEC_E2E_DIGEST=sha256:8184a292dcf02e227f3bbfe6ee17a447b7b6c99d1fb875edebfacdaf06dee7be \
  IG_EXEC_E2E_PODS=/root/pods.sh
```

`IG_EXEC_E2E_DIGEST` is the product image's manifest for the guest's
architecture: the amd64 one above, or on an arm64 guest
`sha256:3b749170aaf5c7157d58b39ba5b0f8adf669031d1f5f572425e56ab188d3d290`.

The digest is the image's row in the product image table of
[sandbox-policy.md](sandbox-policy.md); the tests fail if it is not IG's pin.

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
`status.error`; it creates two fresh `serve` pods and expects both protected
while a node-agent refusal runs, one while an IG refusal runs (two slots per
node), and both after the refused pod is removed.

### Slot recycle (`TestExecSlotRecycleE2EKernel`)

```sh
IG_EXEC_E2E_MODE=enforce IG_EXEC_E2E_ROUNDS=3 \
  ./igbackend.test -test.run '^TestExecSlotRecycleE2EKernel$' -test.v -test.count=1 -test.timeout 40m
```

Each round refuses a `fork` and a `userns` pod (each must name its IG adoption
reason), removes it, waits for its slot to leave IG's status, then binds two
fresh pods.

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
| `modechange` | re-create in the other mode | Audit held, Strict back: each refresh `ExecHoldModeChange`; no exec refused at any point. Strict held, Audit back: switched in place (live exec mode switch), Ready True, would-deny verdicts attributed to `uid-hold-2` |
| `switch` (`enforce` only) | no delete: edit the bound policy to Audit, then back to Strict | Audit: Ready True, the denied path runs with a would-deny verdict (no exec refused). Strict again: each refresh `ExecModeSwitchRestartRequired`, the route stays Audit |
| `expiry` | wait past the 20 s grace, then re-create same mode | withdrawn at expiry; each refresh `ExecHoldExpired`; no exec refused |

Measured on Debian 13 (6.12, containerd 1.7), both modes. With IG
`4a2729b5` (live exec mode switch) every case, `switch` included, was run on
AL2023 6.12.113 and 6.18.56 (x86, containerd 2.3, runc 1.4); `modechange`
in both modes, `same` in both modes, `expiry` Strict.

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
| `after-kill` (same pod, right after `kill`) | a new process adopts the fence: the child is still Strict, bound to the dead incarnation; every exec in the container is refused; an Audit publication is refused with `ErrExecFenceKeepsStrict` (the controller's `ExecModeSwitchInterrupted`) |

Measured on AL2023 6.12.113 and 6.18.56 (x86, containerd 2.3.7, runc 1.4.3),
IG `4a2729b5`.

## Reading the logs

Lines prefixed `RESULT`, `RACE`, `READY`, `SLOT`, `FRESH`, `BLIND`, `REFRESH` and `EXEC` carry the
outcome; `engine report` lines are IG's own reports. Clean up with
`crictl pods -q | xargs -r -n1 crictl stopp` and `... crictl rmp`, or discard
the VM.
