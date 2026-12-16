package conversion

import (
	"fmt"
	"strings"
	"time"

	"github.com/kubescape/node-agent/pkg/ebpf/events"
	"github.com/kubescape/node-agent/pkg/utils"
)

func ConvertEvent(eventType utils.EventType, event utils.K8sEvent) (ProcessEvent, error) {
	switch eventType {
	case utils.ExecveEventType:
		return convertExecEvent(event.(utils.ExecEvent)), nil
	case utils.ForkEventType:
		return convertForkEvent(event.(utils.ForkEvent)), nil
	case utils.ExitEventType:
		return convertExitEvent(event.(utils.ExitEvent)), nil
	case utils.ProcfsEventType:
		return convertProcfsEvent(event.(*events.ProcfsEvent)), nil
	default:
		return ProcessEvent{}, fmt.Errorf("unsupported event type: %s", eventType)
	}
}

// IsThreadEvent reports whether a fork or exit event describes one thread of a
// process and not the process itself.
//
// The kernel raises sched_process_fork for every new thread and
// sched_process_exit for every thread that ends, and both events carry the
// process id (tgid). The tree is keyed by process id, so it must not read a
// thread exit as the death of the process, nor a thread start as a new process
// under the same id.
//
// The main thread has a thread id equal to the process id. A zero thread id
// means the event does not carry one (the /proc exit fallback), and such an
// event is taken as a process event.
func IsThreadEvent(eventType utils.EventType, event utils.K8sEvent) bool {
	if eventType != utils.ForkEventType && eventType != utils.ExitEventType {
		return false
	}
	e, ok := event.(utils.EnrichEvent)
	if !ok {
		return false
	}
	tid := uint32(e.GetPID64())
	return tid != 0 && tid != e.GetPID()
}

// convertExecEvent converts an ExecEvent to ProcessEvent
func convertExecEvent(execEvent utils.ExecEvent) ProcessEvent {
	event := ProcessEvent{
		Type:        ExecEvent,
		Timestamp:   time.Now(),
		PID:         execEvent.GetPID(),
		PPID:        execEvent.GetPpid(),
		Comm:        execEvent.GetComm(),
		Path:        execEvent.GetExePath(),
		Pcomm:       execEvent.GetPcomm(),
		StartTimeNs: uint64(execEvent.GetTimestamp()), // Use event timestamp for consistency
	}

	// Convert command line arguments to string
	if args := execEvent.GetArgs(); len(args) > 0 {
		cmdline := strings.Join(args, " ")
		event.Cmdline = cmdline
	}

	// Set UID and GID if available
	if uid := execEvent.GetUid(); uid != nil {
		event.Uid = uid
	}
	if gid := execEvent.GetGid(); gid != nil {
		event.Gid = gid
	}

	// Set container context if available
	if containerId := execEvent.GetContainerID(); containerId != "" {
		event.ContainerID = containerId
	}

	return event
}

// convertForkEvent converts a ForkEvent to ProcessEvent
func convertForkEvent(forkEvent utils.ForkEvent) ProcessEvent {
	event := ProcessEvent{
		Type:        ForkEvent,
		Timestamp:   time.Now(),
		PID:         forkEvent.GetPID(),
		PPID:        forkEvent.GetPpid(),
		Comm:        forkEvent.GetComm(),
		Pcomm:       forkEvent.GetPcomm(),
		Path:        forkEvent.GetExePath(),
		StartTimeNs: uint64(forkEvent.GetTimestamp()), // Use event timestamp for consistency
	}

	// Set UID and GID if available
	if uid := forkEvent.GetUid(); uid != nil {
		event.Uid = uid
	}
	if gid := forkEvent.GetGid(); gid != nil {
		event.Gid = gid
	}

	// Set container context if available
	if containerId := forkEvent.GetContainerID(); containerId != "" {
		event.ContainerID = containerId
	}

	return event
}

// convertExitEvent converts an ExitEvent to ProcessEvent
func convertExitEvent(exitEvent utils.ExitEvent) ProcessEvent {
	event := ProcessEvent{
		Type:        ExitEvent,
		Timestamp:   time.Now(),
		PID:         exitEvent.GetPID(),
		PPID:        exitEvent.GetPpid(),
		Comm:        exitEvent.GetComm(),
		Pcomm:       exitEvent.GetPcomm(),
		StartTimeNs: uint64(exitEvent.GetTimestamp()), // Use event timestamp for consistency
	}

	// Set UID and GID if available
	if uid := exitEvent.GetUid(); uid != nil {
		event.Uid = uid
	}
	if gid := exitEvent.GetGid(); gid != nil {
		event.Gid = gid
	}

	// Set container context if available
	if containerId := exitEvent.GetContainerID(); containerId != "" {
		event.ContainerID = containerId
	}

	return event
}

// convertProcfsEvent converts a ProcfsEvent to ProcessEvent
func convertProcfsEvent(procfsEvent *events.ProcfsEvent) ProcessEvent {
	event := ProcessEvent{
		Type:        ProcfsEvent,
		Timestamp:   time.Unix(0, int64(procfsEvent.Timestamp)),
		PID:         procfsEvent.PID,
		PPID:        procfsEvent.PPID,
		Comm:        procfsEvent.Comm,
		Pcomm:       procfsEvent.Pcomm,
		Cmdline:     procfsEvent.Cmdline,
		Argv:        procfsEvent.Argv,
		Uid:         procfsEvent.Uid,
		Gid:         procfsEvent.Gid,
		Cwd:         procfsEvent.Cwd,
		Path:        procfsEvent.Path,
		StartTimeNs: procfsEvent.StartTimeNs,
		// Only ProcfsEvent carries a real start time. The exec/fork/exit
		// converters above set StartTimeNs from the event's wall-clock timestamp
		// — a different clock domain (epoch ns, not boot ns) with different
		// semantics — and deliberately leave StartTimeWall zero.
		StartTimeWall: procfsEvent.StartTimeWall,
		ContainerID:   procfsEvent.ContainerID,
		HostPID:       procfsEvent.HostPID,
		HostPPID:      procfsEvent.HostPPID,
	}

	return event
}
