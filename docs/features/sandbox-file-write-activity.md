# Sandbox policy: file writes as activity

The file section reports a write only when a rule denies it or would deny it. To test file
rules on past activity, the backend also needs the writes that were allowed. This feature
counts them per path, per container, per hour.

## Switch

Off by default. A `SandboxPolicy` or `ClusterSandboxPolicy` with this annotation switches it on
for the containers it selects:

```yaml
metadata:
  annotations:
    kubescape.io/file-write-activity: "true"
```

- Only the value `"true"` switches it on. A policy with `mode: off`, or a policy that does not
  decode or validate, counts nothing. A policy that decodes but that reconcile later refuses
  (for example a missing class) still counts.
- The annotation changes no enforcement.
- A container that node-agent's ignore settings skip (a namespace in `excludeNamespaces` or not
  in a set `includeNamespaces`, `excludeLabels`, or node-agent's own pods) has no open events, so it is never counted, even when an annotated
  policy selects it.

## What is counted

The source is the open tracer (it runs when application profiles or runtime detection are on).
A write is a successful open with `O_WRONLY`, `O_RDWR`, `O_CREAT` or `O_TRUNC`.

| Operation | Meaning |
|---|---|
| `create` | `O_CREAT\|O_EXCL`: the open made a new file |
| `write` | every other write open (a plain `O_CREAT` may or may not create a file) |

Not counted:

- Paths under `/proc`, `/sys` and `/dev`, `memfd:` files, relative paths and directories.
- Paths longer than 512 bytes: they go to the overflow row.
- Delete, rename, chmod, mkdir and link. The open tracer does not see them, and the file gadget
  reports only denies.

## Rows and caps

Each hour (UTC, by event time) and each container gets rows of (operation, path, count):

- A directory with more distinct files than `maxFilesPerDirectory` (20) for one operation folds to
  one `dir/**` row of that operation. `FoldedFiles` is the number of distinct files seen before the
  fold.
- At `maxPathsPerContainerHour` (200) rows, a new path goes to one overflow row
  (operation and path `*`, `Overflow` true).
- At `maxContainersPerHour` (250, at most 500) containers, the writes of a new container are not
  counted.

The caps are in [CONFIGURATION.md](../CONFIGURATION.md#sandbox-policy-file-write-activity).
A row holds at most a 512-byte path. With its directory entry it costs up to about 900 bytes.
Two hours are live at a time, as long as each receiver returns quickly (see Delivery). Worst case: rows × containers × 2 × ~900 bytes, which is about
90 MB at the defaults (200 × 250) and about 1.8 GB at the maximums (2000 × 500). A delivery
adds its row slice for a short time. Typical (short paths, a few annotated
containers): under 1 MB.

Every delivery logs one `sandbox file write activity` line with the totals: rows, counted,
overflow, containerCapDrops (writes of containers over the cap), late (writes of an hour already
delivered) and receiverErrors. A cap value out of range is logged as a warning, and node-agent
uses the defaults for all three caps, not only for the bad one; it never stops enforcement.

## Delivery

About one minute after an hour closes, node-agent calls `ReportFileWriteActivity(rows)` on each
receiver registered under the file authorization event type that implements
`sandboxpolicy.FileWriteActivityReceiver`. Receivers without it get nothing. A receiver must not
block: it is called from the counter's goroutine, so a blocked receiver stops the 30-second flush,
the closed hours stay in memory, and the two-live-hour bound above no longer holds. Hand the rows
off (for example to a buffered channel) and return. At shutdown the open
hours are delivered as partial rows (node-agent waits up to 5 seconds for it); the receiver sums
counts of the same key.

With `sandboxPolicyDebugExport` the debug receiver logs each delivered hour (rows, containers and up to 200
rows as JSON).

Counts of an open hour are lost when node-agent stops without a clean shutdown.
