package plan

import (
	"hash/maphash"

	"github.com/kubescape/node-agent/pkg/detection"
	"github.com/kubescape/node-agent/pkg/utils"
)

// Both DatasourceEvent and StructEvent implement the shared getter surface.
// GetEventType determines which fields can be used for a particular event.
type event interface {
	utils.OpenEvent
	utils.ExecEvent
	utils.SshEvent
}

// Keep fingerprints stable across identical rule refreshes in this process.
// String collisions can merge members. Group strings retain exact identity.
var memberSeed = maphash.MakeSeed()

func text(read func(event) string) field {
	return scalar(func(e event) (string, bool) {
		v := read(e)
		return v, v != ""
	}, detection.StringGroup, func(v string) uint64 { return maphash.String(memberSeed, v) })
}

func unsigned[T uint16 | uint32](read func(event) (T, bool)) field {
	return scalar(read, func(v T) detection.Group { return detection.UintGroup(uint64(v)) }, func(v T) uint64 { return uint64(v) })
}

var (
	pid = unsigned(func(e event) (uint32, bool) {
		id := e.GetPID()
		return id, id != 0
	})
	comm        = text(event.GetComm)
	containerID = text(event.GetContainerID)
)

var registry = map[utils.EventType]map[string]field{
	utils.OpenEventType: {
		"event.pid":         pid,
		"event.comm":        comm,
		"event.containerId": containerID,
		"event.path":        text(event.GetPath),
		"event.flags": stringList(func(names []string) (predicate, error) {
			match, err := utils.CompileOpenFlagMatch(names)
			if err != nil {
				return nil, err
			}
			return func(e event) bool { return match(e) }, nil
		}),
	},
	utils.ExecveEventType: {
		"event.pid":         pid,
		"event.comm":        comm,
		"event.containerId": containerID,
		"event.args": stringList(func(names []string) (predicate, error) {
			match := utils.CompileExecArgMatch(names)
			return func(e event) bool { return match(e) }, nil
		}),
		"event.tty": scalar(func(e event) (int32, bool) {
			if !e.FieldPresent("tty") {
				return 0, false
			}
			return e.GetTTY(), true
		}, func(v int32) detection.Group { return detection.IntGroup(int64(v)) }, func(v int32) uint64 { return uint64(v) }),
		"event.hasTty": scalar(func(e event) (bool, bool) {
			if !e.FieldPresent("tty_major") && !e.FieldPresent("tty") {
				return false, false
			}
			return e.GetHasTTY(), true
		}, detection.BoolGroup, func(v bool) uint64 {
			if v {
				return 1
			}
			return 0
		}),
	},
	utils.SSHEventType: {
		"event.pid":         pid,
		"event.comm":        comm,
		"event.containerId": containerID,
		"event.srcIp":       text(event.GetSrcIP),
		"event.dstPort": unsigned(func(e event) (uint16, bool) {
			if ds, ok := e.(*utils.DatasourceEvent); ok {
				return ds.LookupSSHDstPort()
			}
			return e.GetDstPort(), true
		}),
	},
}
