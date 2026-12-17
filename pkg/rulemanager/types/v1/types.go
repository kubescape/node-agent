package types

import (
	"github.com/armosec/armoapi-go/armotypes"
	"github.com/kubescape/node-agent/pkg/detection"
	"github.com/kubescape/node-agent/pkg/detection/plan"
	"github.com/kubescape/node-agent/pkg/rulemanager/prefilter"
	"github.com/kubescape/node-agent/pkg/utils"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

type Rules struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata"`

	Spec RulesSpec `json:"spec"`
}

type RulesSpec struct {
	Rules []Rule `json:"rules" yaml:"rules"`
}

type Rule struct {
	Enabled                 bool                        `json:"enabled" yaml:"enabled"`
	ID                      string                      `json:"id" yaml:"id"`
	Name                    string                      `json:"name" yaml:"name"`
	Description             string                      `json:"description" yaml:"description"`
	Expressions             RuleExpressions             `json:"expressions" yaml:"expressions"`
	Detections              []Detection                 `json:"detections,omitempty" yaml:"detections,omitempty"`
	DetectionGeneration     uint64                      `json:"-" yaml:"-"`
	ProfileDependency       armotypes.ProfileDependency `json:"profileDependency" yaml:"profileDependency"`
	ProfileDataRequired     *ProfileDataRequired        `json:"profileDataRequired,omitempty" yaml:"profileDataRequired,omitempty"`
	Severity                int                         `json:"severity" yaml:"severity"`
	SupportPolicy           bool                        `json:"supportPolicy" yaml:"supportPolicy"`
	Tags                    []string                    `json:"tags" yaml:"tags"`
	State                   map[string]any              `json:"state,omitempty" yaml:"state,omitempty"`
	AgentVersionRequirement string                      `json:"agentVersionRequirement" yaml:"agentVersionRequirement"`
	IsTriggerAlert          bool                        `json:"isTriggerAlert" yaml:"isTriggerAlert"`
	MitreTactic             string                      `json:"mitreTactic" yaml:"mitreTactic"`
	MitreTechnique          string                      `json:"mitreTechnique" yaml:"mitreTechnique"`
	Prefilter               *prefilter.Params           `json:"-" yaml:"-"`
}

// Detection retains the wire duration until rule load, so a bad window
// rejects only its own rule and the Kubernetes converter preserves integers.
type Detection struct {
	Name       string           `json:"name" yaml:"name"`
	Type       detection.Kind   `json:"type" yaml:"type"`
	EventType  utils.EventType  `json:"eventType" yaml:"eventType"`
	Scope      string           `json:"scope" yaml:"scope"`
	When       []plan.Condition `json:"when,omitempty" yaml:"when,omitempty"`
	GroupBy    string           `json:"groupBy" yaml:"groupBy"`
	DistinctBy string           `json:"distinctBy,omitempty" yaml:"distinctBy,omitempty"`
	Threshold  int              `json:"threshold" yaml:"threshold"`
	Window     string           `json:"window" yaml:"window"`
}

type RuleExpressions struct {
	Message        string           `json:"message" yaml:"message"`
	UniqueID       string           `json:"uniqueId" yaml:"uniqueId"`
	RuleExpression []RuleExpression `json:"ruleExpression" yaml:"ruleExpression"`
}

type RuleExpression struct {
	EventType  utils.EventType `json:"eventType" yaml:"eventType"`
	Expression string          `json:"expression" yaml:"expression"`
}
