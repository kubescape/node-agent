package contextdetection

import (
	containercollection "github.com/inspektor-gadget/inspektor-gadget/pkg/container-collection/containertypes"
)

type EventSourceContext string

const (
	Kubernetes EventSourceContext = "kubernetes"
	Host       EventSourceContext = "host"
	Standalone EventSourceContext = "standalone"
	Container  EventSourceContext = "container"
	ECS        EventSourceContext = "ecs"
	// CI is a machine that runs one CI job and is then discarded, such as a
	// GitHub-hosted runner. Only rules tagged context:ci apply to it: a rule
	// that must also run on a CI runner carries context:ci next to its other
	// context tags (see RuleMatchesContext).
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
