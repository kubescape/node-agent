package processtree

import (
	"github.com/armosec/armoapi-go/armotypes"
	"github.com/kubescape/node-agent/pkg/utils"
)

type ProcessTreeManager interface {
	Start()
	Stop()
	GetContainerProcessTree(containerID string, pid uint32, useCache bool) (armotypes.Process, error)
	ReportEvent(eventType utils.EventType, event utils.K8sEvent) error
	GetPidList() []uint32
	// GetContainerIDForPid returns the container that owns pid, or an empty
	// string when the process is not in any known container.
	GetContainerIDForPid(pid uint32) string
	// GetProcessBootTimeNs returns the process's creation time as nanoseconds
	// since boot (CLOCK_BOOTTIME), sourced exclusively from /proc/<pid>/stat
	// field 22 — either the periodic scan or the on-demand read performed when a
	// fork/exec creates the node. Returns 0 when unknown: the process died
	// before its creation event was processed, or it has already exited.
	//
	// This is the sole process-identity time source. The wall-clock
	// armotypes.Process.StartTime carried on tree nodes is display-only and
	// inherits btime's whole-second skew, so it must never be compared for
	// identity.
	//
	// Outside Linux there is no /proc: the value is the start time the caller
	// supplied with a scan event, in nanoseconds since the Unix epoch, and not
	// boot-relative. See docs/features/process-id-reuse-hardening.md.
	GetProcessBootTimeNs(pid uint32) uint64
}
