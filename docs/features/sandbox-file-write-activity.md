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

- Only the value `"true"` switches it on. A policy with `mode: off` or a policy that does not
  validate counts nothing.
- The annotation changes no enforcement. An edit of only this annotation (same generation, same
  spec) is applied; other annotation edits are ignored as before.

## What is counted

The source is the open tracer (it runs when application profiles or runtime detection are on).
A write is a successful open with `O_WRONLY`, `O_RDWR`, `O_CREAT` or `O_TRUNC`.

| Operation | Meaning |
|---|---|
| `create` | `O_CREAT\|O_EXCL`: the open made a new file |
| `write` | every other write open (a plain `O_CREAT` may or may not create a file) |

Not counted:

- Paths under `/proc`, `/sys` and `/dev`, `memfd:` files, relative paths and directories.
- Delete, rename, chmod, mkdir and link. The open tracer does not see them, and the file gadget
  reports only denies.

## Rows and caps

Each hour (UTC, by event time) and each container gets rows of (operation, path, count):

- A directory with more distinct files than `maxFilesPerDirectory` (20) folds to one `dir/**` row.
  `FoldedFiles` is the number of distinct files seen before the fold.
- At `maxPathsPerContainerHour` (200) rows, a new path goes to one overflow row
  (operation and path `*`, `Overflow` true).
- At `maxContainersPerHour` (500) containers, a new container is not counted (a stat).

The caps are in [CONFIGURATION.md](../CONFIGURATION.md#sandbox-policy-file-write-activity).
Worst case memory is about 40 KB per container per hour, two hours at a time.

## Delivery

About one minute after an hour closes, node-agent calls `ReportFileWriteActivity(rows)` on each
receiver registered under the file authorization event type that implements
`sandboxpolicy.FileWriteActivityReceiver`. Receivers without it get nothing. At shutdown the open
hours are delivered as partial rows; the receiver sums counts of the same key.

With `sandboxPolicyDebugExport` the debug receiver logs each delivered hour (rows, containers and the rows
as JSON).

Counts of an open hour are lost when node-agent stops without a clean shutdown.
