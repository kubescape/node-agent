package adapters

import (
	"path/filepath"

	"github.com/armosec/armoapi-go/armotypes"
	"github.com/armosec/armoapi-go/armotypes/common"
	"github.com/kubescape/node-agent/pkg/ebpf/events"
	"github.com/kubescape/node-agent/pkg/rulemanager/types"
	"github.com/kubescape/node-agent/pkg/utils"
)

// setLinkFailureMetadata fills failure from a hardlink or symlink event, which carry the same fields.
func setLinkFailureMetadata(failure types.RuleFailure, enrichedEvent *events.EnrichedEvent) {
	linkEvent, ok := enrichedEvent.Event.(utils.LinkEvent)
	if !ok {
		return
	}

	failure.SetExtra(linkEvent.GetExtra())

	pid := linkEvent.GetPID()
	comm := linkEvent.GetComm()
	exePath := linkEvent.GetExePath()
	oldPath := linkEvent.GetOldPath()
	baseRuntimeAlert := failure.GetBaseRuntimeAlert()
	baseRuntimeAlert.InfectedPID = pid
	if baseRuntimeAlert.Arguments == nil {
		baseRuntimeAlert.Arguments = make(map[string]any)
	}
	baseRuntimeAlert.Arguments["oldPath"] = oldPath
	baseRuntimeAlert.Arguments["newPath"] = linkEvent.GetNewPath()
	baseRuntimeAlert.Identifiers = &common.Identifiers{
		Process: &common.ProcessEntity{
			Name: comm,
		},
		File: &common.FileEntity{
			Name:      filepath.Base(oldPath),
			Directory: filepath.Dir(oldPath),
		},
	}
	failure.SetBaseRuntimeAlert(baseRuntimeAlert)

	upperLayer := linkEvent.GetUpperLayer()
	runtimeProcessDetails := armotypes.ProcessTree{
		ProcessTree: armotypes.Process{
			Comm:       comm,
			PPID:       linkEvent.GetPpid(),
			PID:        pid,
			UpperLayer: &upperLayer,
			Uid:        linkEvent.GetUid(),
			Gid:        linkEvent.GetGid(),
			Path:       exePath,
			Hardlink:   exePath,
		},
		ContainerID: linkEvent.GetContainerID(),
	}
	failure.SetRuntimeProcessDetails(runtimeProcessDetails)

	failure.SetTriggerEvent(linkEvent)

	runtimeAlertK8sDetails := armotypes.RuntimeAlertK8sDetails{
		PodName:   linkEvent.GetPod(),
		PodLabels: linkEvent.GetPodLabels(),
	}
	failure.SetRuntimeAlertK8sDetails(runtimeAlertK8sDetails)
}
