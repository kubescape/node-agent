package contextdetection

import (
	containercollection "github.com/inspektor-gadget/inspektor-gadget/pkg/container-collection"
)

type EventSourceContext string

const (
	Kubernetes EventSourceContext = "kubernetes"
	Host       EventSourceContext = "host"
	Standalone EventSourceContext = "standalone"
	Container  EventSourceContext = "container"
	ECS        EventSourceContext = "ecs"
	// CI is a machine that runs one CI job and is then discarded, such as a
	// GitHub-hosted runner. Rules tagged context:ci, context:host or
	// context:container all apply to it (see RuleMatchesContext).
	CI EventSourceContext = "ci"
)

type ContextInfo interface {
	Context() EventSourceContext
	WorkloadID() string
}

type ContextDetector interface {
	Detect(container *containercollection.Container) (ContextInfo, bool)
	Priority() int
}
