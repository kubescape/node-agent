# Procfs first-scan signal

At start-up the procfs tracer scans `/proc` once before the eBPF tracers start,
so that eBPF events can be enriched with process data. Before this change the
tracer manager waited a fixed `procfsScanInterval` for that scan. Now the scan
reports when it ends, and the wait ends then.

## The signal

- `feeder.ProcfsFeeder.FirstScanDone()` closes after the first full scan of a
  run returns. That scan sends with backpressure (a blocking send per
  subscriber), so every process event of the scan is in every subscriber
  channel. It also closes when the scan finds no PID and when the context is
  cancelled during the scan (then some events may be missing). The feeder logs
  the PID count and the duration of the first scan at Info.
- `tracers.ProcfsTracer.FirstScanDone()` closes after the tracer's consumer
  has run the callbacks for every event of that scan. When the feeder signal
  arrives, the consumer counts the events still queued in its channel (the
  channel is FIFO and the consumer is its only reader, so the first-scan events
  are among them) and closes its own signal after it has handled that many.
  It also closes when the consumer stops (Stop, cancel, failed Start). For a
  tracer that never started the channel is already closed.

The signal does not mean that later stages processed the events: the callback
can put them on the ordered event queue, which drains on its own.

A restart arms a new signal; call `FirstScanDone()` again after `Start`.

## Tracer manager

`TracerManager.startProcfsTracer` waits for the tracer's signal, the
`procfsScanInterval` safety limit, or the context, whichever comes first. It
logs the wait time when the signal fires and a warning when the limit fires.
A procfs tracer without the signal keeps the fixed wait.
