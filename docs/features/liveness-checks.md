# Liveness checks

The health manager (`pkg/healthmanager`) serves `/livez` and `/readyz` on port
7888. `/readyz` reports whether the container watcher is ready.

`/livez` returns 200 unless a registered liveness check fails, in which case
it returns 503 with the joined errors and logs a warning. Components register
checks with:

```go
healthManager.AddLivenessCheck("container-hook", containerhook.Health)
```

Register only conditions a restart fixes: kubelet restarts the container
after the probe's failure threshold (the chart uses a 3s period and the
default threshold of 3). A check must be fast and must not block.

Example: the inspektor-gadget container hook's `Health()` fails when its
fanotify gatekeeper was lost or a watcher is stuck. Both leave the node
working but container detection off until node-agent restarts.
