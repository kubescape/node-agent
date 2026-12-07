# Open `exepath` CEL field

`event.exepath` on an `open` event is the path of the executable of the process
that opened the file, the same field exec and DNS events carry. `""` means
unknown.

Before this, a rule could identify the opening process only by `event.comm`:
the name of the thread that made the call. A process can set it itself, and
default thread names are shared by unrelated programs (every .NET 8+
thread-pool thread is named `.NET TP Worker`). So a rule could not reliably
exclude a known program's own file access. With `exepath` it can:

```cel
event.exepath == '/app/MyService'
```

## Semantics

- **Thread group, not thread.** The value is the path of
  `current->mm->exe_file`, which every thread of a process shares. A
  thread-pool thread reports the program's binary, whatever its thread name.
- **Captured at event time.** `trace_open` reads it in eBPF when the open
  returns. Nothing reads `/proc` later, so short-lived processes are covered.
- **`""` means unknown.** It is empty for a kernel thread (no `mm`), when the
  kernel read fails, and for a `trace_open` image without the field. A rule
  must not treat `""` as a known program, so an exclusion on `exepath` never
  hides an alert because data is missing. An equality check against a real
  path already behaves that way.
- **Path form.** The path is resolved by walking the dentries of the
  executable's mount, like `fpath`: it is the path in the process's mount
  namespace, capped at `GADGET_PATH_MAX` (512) bytes. A binary renamed after
  the process started reports its current name; a deleted one reports its last
  name, without the ` (deleted)` suffix `/proc/<pid>/exe` shows. The walk
  ignores a `chroot`: a chrooted process reports the full path in its mount
  namespace. A longer path is cut at the end, not left empty, so do not rely
  on a prefix check alone for very long paths.
- **Harder to fake than `comm`, not impossible.** A process with
  `CAP_SYS_RESOURCE`, or `CAP_CHECKPOINT_RESTORE` in its own user namespace
  (5.9+), can repoint its executable with `prctl(PR_SET_MM, PR_SET_MM_EXE_FILE)`.
  Combine an exclusion on `exepath` with other conditions (container, image)
  for workloads that may hold those capabilities.

`StructEvent` (ptrace and tests) carries it in `ExePath`.

## Alerts

The open rule adapter sets `ProcessTree.Path` of the runtime process details to
`exepath` (`""` when unknown), as the DNS adapter does. When enrichment attaches a
matching process tree, that tree replaces the runtime process details.

## Version gate

`event.exepath` was already a CEL field for other event types, so a rule that
uses it on `open` compiles on older agents too: it reads `""` there. But an older
agent's `GetExePath` logs a `field not found` warning on every open event it
evaluates, and open is the busiest event type. So a rule that reads
`event.exepath` on `open` must set `agentVersionRequirement` to the first
release that carries this change (kubescape/node-agent, and for private agents
the first private-node-agent release that pins it).

## Cost

One path walk of the executable's `struct path` per open event (the same
helper `fpath` uses, bounded at `MAX_PATH_COMPONENTS`), and 512 more bytes per
event in the ring buffer. It runs whether or not full-path tracing
(`EnableFullPathTracing`, the gadget's `paths` parameter) is on; with it off,
it is the only path walk. The exit programs grow from about 16k to 23.5k
instructions.

## Code

- `pkg/ebpf/gadgets/trace_open/program.bpf.c`: `read_current_exepath()` fills
  `exepath`.
- `pkg/utils/datasource_event.go`: `GetExePath()` reads the open datasource's
  own `exepath` field and returns `""` when the image lacks it.
- `pkg/utils/events.go`: `OpenEvent` exposes `GetExePath()`.
- `pkg/rulemanager/ruleadapters/adapters/open.go`: sets `ProcessTree.Path`.
- `pkg/rulemanager/cel/cel_open_exepath_test.go`: known program, same thread
  name from another program, unknown and missing-field cases against both
  `StructEvent` and a synthetic open datasource.
