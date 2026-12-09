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

`cmd/main.go` registers the inspektor-gadget container hook's
`containerhook.Health()`. It fails when the hook's fanotify gatekeeper was
lost or a watcher has spent more than 30s on one event while another waits.
The gatekeeper is lost when it exits, or when it stops answering the hook's
pings (every 2s) for 5 rounds in a row: the hook then kills it.
Both leave the node working but container detection off until node-agent
restarts. Running without a gatekeeper does not fail it, since a restart does
not change that. The image ships the gatekeeper as
`/usr/bin/ig-container-hook-gatekeeper` (`build/README.md`).

The hook also records `ig_container_hook_gatekeeper_*` metrics through IG's
`pkg/metrics`; node-agent does not export IG metrics yet, so here the
gatekeeper's state is visible only in the log.
