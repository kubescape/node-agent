package cache

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	mapset "github.com/deckarep/golang-set/v2"
	"github.com/goradd/maps"
	"github.com/kubescape/k8s-interface/k8sinterface"
	"github.com/kubescape/node-agent/mocks"
	"github.com/kubescape/node-agent/pkg/rulebindingmanager"
	rbtypes "github.com/kubescape/node-agent/pkg/rulebindingmanager/types"
	typesv1 "github.com/kubescape/node-agent/pkg/rulebindingmanager/types/v1"
	rulemanagertypesv1 "github.com/kubescape/node-agent/pkg/rulemanager/types/v1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	k8sfake "k8s.io/client-go/kubernetes/fake"
	"k8s.io/client-go/rest"
)

func TestRuntimeObjAddHandler(t *testing.T) {
	type rules struct {
		ruleID string
	}
	type args struct {
		c   *RBCache
		pod *corev1.Pod
		rb  []typesv1.RuntimeAlertRuleBinding
	}
	tests := []struct {
		name          string
		args          args
		expectedRules []rules
	}{
		{
			name: "Add a pod to the cache",
			args: args{
				c: NewCacheMock(""),
				pod: &corev1.Pod{
					Name:      "testPod",
					Namespace: "testNamespace",
					Labels: map[string]string{
						"app": "testPod",
					},
				},
				rb: []typesv1.RuntimeAlertRuleBinding{
					{
						Name:      "testRB",
						Namespace: "testNamespace",
						Spec: typesv1.RuntimeAlertRuleBindingSpec{
							PodSelector: metav1.LabelSelector{
								MatchLabels: map[string]string{
									"app": "testPod",
								},
							},
							Rules: []typesv1.RuntimeAlertRuleBindingRule{
								{
									RuleID: "R0001",
								},
							},
						},
					},
				},
			},
			expectedRules: []rules{
				{
					ruleID: "R0001",
				},
			},
		},
		{
			name: "Pod with MatchExpressions",
			args: args{
				c: NewCacheMock(""),
				pod: &corev1.Pod{
					Name:      "testPod",
					Namespace: "testNamespace",
					Labels: map[string]string{
						"app": "testPod",
					},
				},
				rb: []typesv1.RuntimeAlertRuleBinding{
					{
						Name:      "testRB",
						Namespace: "testNamespace",
						Spec: typesv1.RuntimeAlertRuleBindingSpec{
							PodSelector: metav1.LabelSelector{
								MatchExpressions: []metav1.LabelSelectorRequirement{
									{
										Key:      "app",
										Operator: metav1.LabelSelectorOpIn,
										Values:   []string{"testPod"},
									},
								},
							},
							Rules: []typesv1.RuntimeAlertRuleBindingRule{
								{
									RuleID: "R0001",
								},
							},
						},
					},
				},
			},
			expectedRules: []rules{
				{
					ruleID: "R0001",
				},
			},
		},
		{
			name: "Pod with mismatch labels",
			args: args{
				c: NewCacheMock(""),
				pod: &corev1.Pod{
					Name:      "testPod",
					Namespace: "testNamespace",
					Labels: map[string]string{
						"app": "testPod",
					},
				},
				rb: []typesv1.RuntimeAlertRuleBinding{
					{
						Name:      "testRB",
						Namespace: "testNamespace",
						Spec: typesv1.RuntimeAlertRuleBindingSpec{
							PodSelector: metav1.LabelSelector{
								MatchLabels: map[string]string{
									"app": "testPod1",
								},
							},
							Rules: []typesv1.RuntimeAlertRuleBindingRule{
								{
									RuleID: "R0001",
								},
							},
						},
					},
				},
			},
			expectedRules: []rules{},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			for i := range tt.args.rb {
				tt.args.c.addRuleBinding(context.Background(), &tt.args.rb[i])
			}
			tt.args.c.addPod(context.Background(), tt.args.pod)
			r := tt.args.c.ListRulesForPod(tt.args.pod.GetNamespace(), tt.args.pod.GetName())
			assert.Equal(t, len(tt.expectedRules), len(r))
			for i := range r {
				assert.Equal(t, tt.expectedRules[i].ruleID, r[i].ID)

			}
		})

	}
}
func TestDeletePod(t *testing.T) {
	tests := []struct {
		setup      func(*RBCache)
		name       string
		uniqueName string
	}{
		{
			name:       "Test with existing pod",
			uniqueName: "default/pod-1",
			setup: func(c *RBCache) {
				c.allPods.Add("default/pod-1")
				c.podToRBNames.Set("default/pod-1", mapset.NewSet[string]("rb-1"))
				c.rbNameToPods.Set("rb-1", mapset.NewSet[string]("default/pod-1"))
			},
		},
		{
			name:       "Test with non-existing pod",
			uniqueName: "default/pod-2",
			setup:      func(c *RBCache) {},
		},
		{
			name:       "Test pod not found",
			uniqueName: "default/pod-2",
			setup: func(c *RBCache) {
				c.allPods.Add("default/pod-1")
				c.podToRBNames.Set("default/pod-1", mapset.NewSet[string]("rb-1"))
				c.rbNameToPods.Set("rb-1", mapset.NewSet[string]("default/pod-1"))
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := &RBCache{
				allPods:      mapset.NewSet[string](),
				podToRBNames: maps.SafeMap[string, mapset.Set[string]]{},
				rbNameToPods: maps.SafeMap[string, mapset.Set[string]]{},
			}
			tt.setup(c)

			c.deletePod(tt.uniqueName)

			assert.False(t, c.allPods.Contains(tt.uniqueName))
			assert.False(t, c.podToRBNames.Has(tt.uniqueName))
			for _, rbName := range c.rbNameToPods.Keys() {
				assert.False(t, c.rbNameToPods.Get(rbName).Contains(tt.uniqueName))
			}
		})
	}
}

func TestDeleteHandler(t *testing.T) {
	type expected struct {
		pod  string
		rule string
	}
	tests := []struct {
		name     string
		obj      runtime.Object
		expected expected
	}{
		{
			name: "Test with Pod kind",
			obj: &corev1.Pod{
				Name:      "pod-1",
				Namespace: "default",
			},
			expected: expected{
				pod:  "default/pod-1",
				rule: "default/rule-1",
			},
		},
		{
			name: "Test with RuntimeRuleBindingAlert kind",
			obj: &unstructured.Unstructured{
				Object: map[string]any{
					"kind": "RuntimeRuleAlertBinding",
					"metadata": map[string]any{
						"name":      "rule-1",
						"namespace": "default",
					},
				},
			},
			expected: expected{
				pod:  "default/pod-1",
				rule: "default/rule-1",
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := &RBCache{
				allPods: mapset.NewSet[string](tt.expected.pod),
			}
			c.DeleteHandler(context.Background(), tt.obj)
			if _, ok := tt.obj.(*corev1.Pod); ok {
				assert.False(t, c.allPods.Contains(tt.expected.pod))
			} else {
				assert.True(t, c.allPods.Contains(tt.expected.pod))
			}
		})
	}
}

func TestModifyHandler(t *testing.T) {
	type expected struct {
		pod  string
		rule string
	}
	tests := []struct {
		name     string
		obj      runtime.Object
		expected expected
		addedPod bool
		addedRB  bool
	}{
		{
			name: "Test with Pod kind",
			obj: &corev1.Pod{
				Name:      "pod-1",
				Namespace: "default",
			},
			addedPod: true,
			addedRB:  false,
			expected: expected{
				pod:  "default/pod-1",
				rule: "default/rule-1",
			},
		},
		{
			name: "Test with RuntimeRuleBindingAlert kind",
			obj: &unstructured.Unstructured{
				Object: map[string]any{
					"kind": "RuntimeRuleAlertBinding",
					"metadata": map[string]any{
						"name":      "rule-1",
						"namespace": "default",
					},
				},
			},
			addedPod: false,
			addedRB:  true,
			expected: expected{
				pod:  "default/pod-1",
				rule: "default/rule-1",
			},
		},
		{
			name: "Test with invalid RuntimeRuleBindingAlert kind",
			obj: &unstructured.Unstructured{
				Object: map[string]any{
					"apiVersion": "v1",
					"kind":       "RuntimeAlertRuleBinding",
					"metadata": map[string]any{
						"name":      "rule-1",
						"namespace": "default",
					},
					"spec": "invalid",
				},
			},
			addedPod: false,
			addedRB:  false,
			expected: expected{
				pod:  "default/pod-1",
				rule: "default/rule-1",
			},
		},
		{
			name: "Test with invalid Pod kind",
			obj: &unstructured.Unstructured{
				Object: map[string]any{
					"apiVersion": "v1",
					"kind":       "Pod",
					"metadata": map[string]any{
						"name":      "pod-1",
						"namespace": "default",
					},
					"spec": map[string]any{
						"containers": "invalid",
					},
				},
			},
			addedPod: false,
			addedRB:  false,
			expected: expected{
				pod:  "default/pod-1",
				rule: "default/rule-1",
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {

			c := NewCacheMock("")

			c.ModifyHandler(context.Background(), tt.obj)

			if tt.addedPod {
				assert.True(t, c.allPods.Contains(tt.expected.pod))
			}
			if tt.addedRB {
				assert.False(t, c.allPods.Contains(tt.expected.pod))
			}
			if !tt.addedPod && !tt.addedRB {
				assert.False(t, c.allPods.Contains(tt.expected.pod))
			}
		})
	}
}

func TestAddHandler(t *testing.T) {
	type expected struct {
		pod  string
		rule string
	}
	tests := []struct {
		name     string
		obj      runtime.Object
		expected expected
		addedPod bool
		addedRB  bool
	}{
		{
			name: "Test with Pod kind",
			obj: &corev1.Pod{
				Name:      "pod-1",
				Namespace: "default",
			},
			addedPod: true,
			addedRB:  false,
			expected: expected{
				pod:  "default/pod-1",
				rule: "default/rule-1",
			},
		},
		{
			name: "Test with RuntimeRuleBindingAlert kind",
			obj: &unstructured.Unstructured{
				Object: map[string]any{
					"kind": "RuntimeRuleAlertBinding",
					"metadata": map[string]any{
						"name":      "rule-1",
						"namespace": "default",
					},
				},
			},
			addedPod: false,
			addedRB:  true,
			expected: expected{
				pod:  "default/pod-1",
				rule: "default/rule-1",
			},
		},
		{
			name: "Test with invalid RuntimeRuleBindingAlert kind",
			obj: &unstructured.Unstructured{
				Object: map[string]any{
					"apiVersion": "v1",
					"kind":       "RuntimeAlertRuleBinding",
					"metadata": map[string]any{
						"name":      "rule-1",
						"namespace": "default",
					},
					"spec": "invalid",
				},
			},
			addedPod: false,
			addedRB:  false,
			expected: expected{
				pod:  "default/pod-1",
				rule: "default/rule-1",
			},
		},
		{
			name: "Test with invalid Pod kind",
			obj: &unstructured.Unstructured{
				Object: map[string]any{
					"apiVersion": "v1",
					"kind":       "Pod",
					"metadata": map[string]any{
						"name":      "pod-1",
						"namespace": "default",
					},
					"spec": map[string]any{
						"containers": "invalid",
					},
				},
			},
			addedPod: false,
			addedRB:  false,
			expected: expected{
				pod:  "default/pod-1",
				rule: "default/rule-1",
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {

			c := NewCacheMock("")

			c.AddHandler(context.Background(), tt.obj)

			if tt.addedPod {
				assert.True(t, c.allPods.Contains(tt.expected.pod))
			}
			if tt.addedRB {
				assert.False(t, c.allPods.Contains(tt.expected.pod))
			}
			if !tt.addedPod && !tt.addedRB {
				assert.False(t, c.allPods.Contains(tt.expected.pod))
			}
		})
	}
}
func TestDeleteRuleBinding(t *testing.T) {

	tests := []struct {
		podToRBNames         map[string][]string
		expectedPodToRBNames map[string][]string
		name                 string
		uniqueName           string
	}{
		{
			name:                 "Test with valid unique name without pods",
			uniqueName:           "test-unique-name",
			podToRBNames:         map[string][]string{},
			expectedPodToRBNames: map[string][]string{},
		},
		{
			name:       "Test with valid unique name one pod",
			uniqueName: "test-unique-name",
			podToRBNames: map[string][]string{
				"default/pod-1": {"test-unique-name"},
			},
			expectedPodToRBNames: map[string][]string{},
		},
		{
			name:       "Delete all pods with the same unique name",
			uniqueName: "test-unique-name",
			podToRBNames: map[string][]string{
				"default/pod-1": {"test-unique-name"},
				"default/pod-2": {"test-unique-name"},
				"default/pod-3": {"test-unique-name"},
			},
			expectedPodToRBNames: map[string][]string{},
		},
		{
			name:       "Delete one pod with the same unique name",
			uniqueName: "test-unique-name",
			podToRBNames: map[string][]string{
				"default/pod-1": {"test-unique-name"},
				"default/pod-2": {"test-unique-name", "test-unique-name-2", "test-unique-name-3"},
				"default/pod-3": {"test-unique-name-2", "test-unique-name-3"},
			},
			expectedPodToRBNames: map[string][]string{
				"default/pod-2": {"test-unique-name-2", "test-unique-name-3"},
				"default/pod-3": {"test-unique-name-2", "test-unique-name-3"},
			},
		},
		{
			name:       "Do not delete any",
			uniqueName: "test-unique-name",
			podToRBNames: map[string][]string{
				"default/pod-2": {"test-unique-name-2", "test-unique-name-3"},
				"default/pod-3": {"test-unique-name-2", "test-unique-name-3"},
			},
			expectedPodToRBNames: map[string][]string{
				"default/pod-2": {"test-unique-name-2", "test-unique-name-3"},
				"default/pod-3": {"test-unique-name-2", "test-unique-name-3"},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := NewCacheMock("")

			for k, v := range tt.podToRBNames {
				for _, s := range v {
					c.rbNameToRB.Set(s, typesv1.RuntimeAlertRuleBinding{})
					c.rbNameToRules.Set(s, []rulemanagertypesv1.Rule{{}})

					if !c.rbNameToPods.Has(s) {
						c.rbNameToPods.Set(s, mapset.NewSet[string]())
					}
					c.rbNameToPods.Get(s).Add(k)

					if !c.podToRBNames.Has(k) {
						c.podToRBNames.Set(k, mapset.NewSet[string]())
					}
					c.podToRBNames.Get(k).Add(s)
				}

			}

			c.deleteRuleBinding(context.Background(), tt.uniqueName)

			assert.False(t, c.rbNameToPods.Has(tt.uniqueName))
			assert.False(t, c.rbNameToRB.Has(tt.uniqueName))
			assert.False(t, c.rbNameToRules.Has(tt.uniqueName))
			for k, v := range tt.expectedPodToRBNames {
				slices.Sort(v)
				tmp := c.podToRBNames.Get(k).ToSlice()
				slices.Sort(tmp)
				assert.Equal(t, v, tmp)
			}
		})
	}
}

func TestAddRuleBinding(t *testing.T) {

	defer func() {
		mocks.NAMESPACE = ""
	}()

	k8sClient := k8sinterface.NewKubernetesApiMock()
	var r []runtime.Object
	mocks.NAMESPACE = "default"
	r = append(r, &corev1.Namespace{Name: mocks.NAMESPACE, Labels: map[string]string{"app": mocks.NAMESPACE}})
	r = append(r, mocks.GetRuntime(mocks.TestKindPod, mocks.TestCollection))
	r = append(r, mocks.GetRuntime(mocks.TestKindPod, mocks.TestNginx))

	mocks.NAMESPACE = "other"
	r = append(r, &corev1.Namespace{Name: mocks.NAMESPACE, Labels: map[string]string{"app": mocks.NAMESPACE}})
	r = append(r, mocks.GetRuntime(mocks.TestKindPod, mocks.TestCollection))
	r = append(r, mocks.GetRuntime(mocks.TestKindPod, mocks.TestNginx))

	mocks.NAMESPACE = "test"
	r = append(r, &corev1.Namespace{Name: mocks.NAMESPACE, Labels: map[string]string{"app": mocks.NAMESPACE}})
	r = append(r, mocks.GetRuntime(mocks.TestKindPod, mocks.TestCollection))
	r = append(r, mocks.GetRuntime(mocks.TestKindPod, mocks.TestNginx))

	k8sClient.KubernetesClient = k8sfake.NewClientset(r...)

	tests := []struct {
		rb                   *typesv1.RuntimeAlertRuleBinding
		name                 string
		expectedNotifiedPods []string
		invalidRB            bool
	}{
		{
			name: "Add roleBinding",
			rb: &typesv1.RuntimeAlertRuleBinding{
				Name: "rb1",
				Spec: typesv1.RuntimeAlertRuleBindingSpec{
					Rules: []typesv1.RuntimeAlertRuleBindingRule{
						{
							RuleID: "R0001",
						},
					},
				},
			},
			expectedNotifiedPods: []string{
				"default/collection-94c495554-z8s5k",
				"default/nginx-77b4fdf86c-hp4x5",
				"other/collection-94c495554-z8s5k",
				"other/nginx-77b4fdf86c-hp4x5",
				"test/collection-94c495554-z8s5k",
				"test/nginx-77b4fdf86c-hp4x5",
			},
		},
		{
			name: "Add roleBinding namespace 'other'",
			rb: &typesv1.RuntimeAlertRuleBinding{
				Name: "rb1",
				Spec: typesv1.RuntimeAlertRuleBindingSpec{
					NamespaceSelector: metav1.LabelSelector{
						MatchExpressions: []metav1.LabelSelectorRequirement{
							{
								Key:      "app",
								Operator: metav1.LabelSelectorOpIn,
								Values:   []string{"other"},
							},
						},
					},
					Rules: []typesv1.RuntimeAlertRuleBindingRule{
						{
							RuleID: "R0001",
						},
						{
							RuleID: "R0002",
						},
					},
				},
			},
			expectedNotifiedPods: []string{
				"other/collection-94c495554-z8s5k",
				"other/nginx-77b4fdf86c-hp4x5",
			},
		},
		{
			name: "Add namespaced roleBinding",
			rb: &typesv1.RuntimeAlertRuleBinding{
				Name:      "rb1",
				Namespace: "other",
				Spec: typesv1.RuntimeAlertRuleBindingSpec{
					NamespaceSelector: metav1.LabelSelector{
						MatchExpressions: []metav1.LabelSelectorRequirement{
							{
								Key:      "app",
								Operator: metav1.LabelSelectorOpIn,
								Values:   []string{"other"},
							},
						},
					},
					Rules: []typesv1.RuntimeAlertRuleBindingRule{
						{
							RuleID: "R0001",
						},
						{
							RuleID: "R0002",
						},
					},
				},
			},
			expectedNotifiedPods: []string{
				"other/collection-94c495554-z8s5k",
				"other/nginx-77b4fdf86c-hp4x5",
			},
		},
		{
			name: "Add namespaced roleBinding without pods",
			rb: &typesv1.RuntimeAlertRuleBinding{
				Name:      "rb1",
				Namespace: "blabla",
				Spec: typesv1.RuntimeAlertRuleBindingSpec{
					NamespaceSelector: metav1.LabelSelector{
						MatchExpressions: []metav1.LabelSelectorRequirement{
							{
								Key:      "app",
								Operator: metav1.LabelSelectorOpIn,
								Values:   []string{"other"},
							},
						},
					},
					Rules: []typesv1.RuntimeAlertRuleBindingRule{
						{
							RuleID: "R0001",
						},
						{
							RuleID: "R0002",
						},
					},
				},
			},
			expectedNotifiedPods: []string{},
		},
		{
			name: "Add roleBinding exclude namespace 'other'",
			rb: &typesv1.RuntimeAlertRuleBinding{
				Name: "rb1",
				Spec: typesv1.RuntimeAlertRuleBindingSpec{
					NamespaceSelector: metav1.LabelSelector{
						MatchExpressions: []metav1.LabelSelectorRequirement{
							{
								Key:      "app",
								Operator: metav1.LabelSelectorOpNotIn,
								Values:   []string{"other"},
							},
						},
					},
					Rules: []typesv1.RuntimeAlertRuleBindingRule{
						{
							RuleID: "R0001",
						},
						{
							RuleID: "R0002",
						},
					},
				},
			},
			expectedNotifiedPods: []string{
				"default/collection-94c495554-z8s5k",
				"default/nginx-77b4fdf86c-hp4x5",
				"test/collection-94c495554-z8s5k",
				"test/nginx-77b4fdf86c-hp4x5",
			},
		},
		{
			name: "Add roleBinding MatchLabels",
			rb: &typesv1.RuntimeAlertRuleBinding{
				Name: "rb1",
				Spec: typesv1.RuntimeAlertRuleBindingSpec{
					NamespaceSelector: metav1.LabelSelector{
						MatchLabels: map[string]string{
							"app": "test",
						},
					},
					PodSelector: metav1.LabelSelector{
						MatchLabels: map[string]string{
							"app": "collection",
						},
					},
					Rules: []typesv1.RuntimeAlertRuleBindingRule{
						{
							RuleID: "R0001",
						},
						{
							RuleID: "R0002",
						},
					},
				},
			},
			expectedNotifiedPods: []string{
				"test/collection-94c495554-z8s5k",
			},
		},
		{
			name: "Namespace does not exists",
			rb: &typesv1.RuntimeAlertRuleBinding{
				Name: "rb1",
				Spec: typesv1.RuntimeAlertRuleBindingSpec{
					NamespaceSelector: metav1.LabelSelector{
						MatchLabels: map[string]string{
							"app": "bla",
						},
					},
					Rules: []typesv1.RuntimeAlertRuleBindingRule{
						{
							RuleID: "R0001",
						},
					},
				},
			},
			expectedNotifiedPods: []string{},
		},
		{
			name: "Invalid ns selector",
			rb: &typesv1.RuntimeAlertRuleBinding{
				Name: "rb1",
				Spec: typesv1.RuntimeAlertRuleBindingSpec{
					NamespaceSelector: metav1.LabelSelector{
						MatchExpressions: []metav1.LabelSelectorRequirement{
							{
								Key:      "app",
								Operator: metav1.LabelSelectorOperator("invalid"),
								Values:   []string{"other"},
							},
						},
					},
					Rules: []typesv1.RuntimeAlertRuleBindingRule{
						{
							RuleID: "R0001",
						},
					},
				},
			},
			invalidRB:            true,
			expectedNotifiedPods: []string{},
		},
		{
			name: "Invalid label selector",
			rb: &typesv1.RuntimeAlertRuleBinding{
				Name: "rb1",
				Spec: typesv1.RuntimeAlertRuleBindingSpec{
					PodSelector: metav1.LabelSelector{
						MatchExpressions: []metav1.LabelSelectorRequirement{
							{
								Key:      "app",
								Operator: metav1.LabelSelectorOperator("invalid"),
								Values:   []string{"other"},
							},
						},
					},
					Rules: []typesv1.RuntimeAlertRuleBindingRule{
						{
							RuleID: "R0001",
						},
					},
				},
			},
			invalidRB:            true,
			expectedNotifiedPods: []string{},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := NewCacheMock("")
			c.k8sClient = k8sClient

			c.addRuleBinding(context.Background(), tt.rb)

			rbName := uniqueName(tt.rb)

			if tt.invalidRB {
				assert.False(t, c.rbNameToPods.Has(rbName))
				assert.False(t, c.rbNameToRB.Has(rbName))
				assert.False(t, c.rbNameToRules.Has(rbName))
				return
			}

			assert.True(t, c.rbNameToPods.Has(rbName))
			assert.True(t, c.rbNameToRB.Has(rbName))
			assert.True(t, c.rbNameToRules.Has(rbName))

			for _, pod := range tt.expectedNotifiedPods {
				assert.True(t, c.podToRBNames.Has(pod))
				assert.True(t, c.podToRBNames.Get(pod).Contains(rbName))
			}

		})
	}
}

func TestDiff(t *testing.T) {
	tests := []struct {
		name string
		a, b []rulebindingmanager.RuleBindingNotify
		want []rulebindingmanager.RuleBindingNotify
	}{
		{
			name: "Test with non-overlapping slices",
			a: []rulebindingmanager.RuleBindingNotify{
				{
					Pod:    corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "pod-1", Namespace: "default"}},
					Action: rulebindingmanager.Added,
				},
				{
					Pod:    corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "pod-2", Namespace: "default"}},
					Action: rulebindingmanager.Added,
				},
			},
			b: []rulebindingmanager.RuleBindingNotify{
				{
					Pod:    corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "pod-2", Namespace: "default-2"}},
					Action: rulebindingmanager.Removed,
				},
			},
			want: []rulebindingmanager.RuleBindingNotify{
				{
					Pod:    corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "pod-1", Namespace: "default"}},
					Action: rulebindingmanager.Added,
				},
				{
					Pod:    corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "pod-2", Namespace: "default"}},
					Action: rulebindingmanager.Added,
				},
				{
					Pod:    corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "pod-2", Namespace: "default-2"}},
					Action: rulebindingmanager.Removed,
				},
			},
		},
		{
			name: "Test with overlapping slices",
			a: []rulebindingmanager.RuleBindingNotify{
				{
					Pod:    corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "pod-1", Namespace: "default"}},
					Action: rulebindingmanager.Added,
				},
				{
					Pod:    corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "pod-2", Namespace: "default"}},
					Action: rulebindingmanager.Added,
				},
			},
			b: []rulebindingmanager.RuleBindingNotify{
				{
					Pod:    corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "pod-2", Namespace: "default"}},
					Action: rulebindingmanager.Removed,
				},
			},
			want: []rulebindingmanager.RuleBindingNotify{
				{
					Pod:    corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "pod-1", Namespace: "default"}},
					Action: rulebindingmanager.Added,
				},
			},
		},
		{
			name: "Test with overlapping slices - 2",
			a: []rulebindingmanager.RuleBindingNotify{
				{
					Pod:    corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "pod-2", Namespace: "default"}},
					Action: rulebindingmanager.Added,
				},
			},
			b: []rulebindingmanager.RuleBindingNotify{
				{
					Pod:    corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "pod-1", Namespace: "default"}},
					Action: rulebindingmanager.Removed,
				},
				{
					Pod:    corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "pod-2", Namespace: "default"}},
					Action: rulebindingmanager.Removed,
				},
			},
			want: []rulebindingmanager.RuleBindingNotify{
				{
					Pod:    corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "pod-1", Namespace: "default"}},
					Action: rulebindingmanager.Removed,
				},
			},
		},
		{
			name: "Test all overlapping slices",
			a: []rulebindingmanager.RuleBindingNotify{
				{
					Pod:    corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "pod-1", Namespace: "default"}},
					Action: rulebindingmanager.Added,
				},
				{
					Pod:    corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "pod-2", Namespace: "default"}},
					Action: rulebindingmanager.Added,
				},
			},
			b: []rulebindingmanager.RuleBindingNotify{
				{
					Pod:    corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "pod-1", Namespace: "default"}},
					Action: rulebindingmanager.Removed,
				},
				{
					Pod:    corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "pod-2", Namespace: "default"}},
					Action: rulebindingmanager.Removed,
				},
			},
			want: []rulebindingmanager.RuleBindingNotify{},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := diff(tt.a, tt.b)
			var gotL []string
			for _, v := range got {
				gotL = append(gotL, fmt.Sprintf("%s-%s-%d", v.Pod.Namespace, v.Pod.Name, v.Action))
			}
			var wantL []string
			for _, v := range tt.want {
				wantL = append(wantL, fmt.Sprintf("%s-%s-%d", v.Pod.Namespace, v.Pod.Name, v.Action))
			}
			slices.Sort(gotL)
			slices.Sort(wantL)

			assert.Equal(t, wantL, gotL)
		})
	}
}

func TestCreateRulePrefilter(t *testing.T) {
	tests := []struct {
		name       string
		binding    *typesv1.RuntimeAlertRuleBindingRule
		wantNil    bool
		wantIgnore []string
		wantIncl   []string
	}{
		{
			name: "parameters propagate to prefilter",
			binding: &typesv1.RuntimeAlertRuleBindingRule{
				RuleID: "R0002",
				Parameters: map[string]any{
					"ignorePrefixes":  []any{"/tmp", "/var/log"},
					"includePrefixes": []any{"/etc"},
				},
			},
			wantIgnore: []string{"/tmp", "/var/log"},
			wantIncl:   []string{"/etc"},
		},
		{
			name:    "nil parameters produce nil prefilter",
			binding: &typesv1.RuntimeAlertRuleBindingRule{RuleID: "R0002"},
			wantNil: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := NewCacheMock("")
			rules := c.createRule(tt.binding)
			require.Len(t, rules, 1)
			if tt.wantNil {
				assert.Nil(t, rules[0].Prefilter)
			} else {
				require.NotNil(t, rules[0].Prefilter)
				assert.Equal(t, tt.wantIgnore, rules[0].Prefilter.IgnorePrefixes)
				assert.Equal(t, tt.wantIncl, rules[0].Prefilter.IncludePrefixes)
			}
		})
	}
}

type blockingK8sClient struct {
	cs kubernetes.Interface
}

func (b *blockingK8sClient) GetWorkload(_, _, _ string) (k8sinterface.IWorkload, error) {
	return nil, nil
}

func (b *blockingK8sClient) CalculateWorkloadParentRecursive(_ k8sinterface.IWorkload) (string, string, error) {
	return "", "", nil
}

func (b *blockingK8sClient) GetKubernetesClient() kubernetes.Interface {
	return b.cs
}

func (b *blockingK8sClient) GetDynamicClient() dynamic.Interface {
	return nil
}

func TestAddRuleBinding_ContextCancelledAndAPITimeout(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	}))
	defer srv.Close()

	cs, err := kubernetes.NewForConfig(&rest.Config{Host: srv.URL, QPS: 1000, Burst: 1000})
	require.NoError(t, err)

	rb := &typesv1.RuntimeAlertRuleBinding{
		ObjectMeta: metav1.ObjectMeta{Name: "test-rb"},
		Spec: typesv1.RuntimeAlertRuleBindingSpec{
			NamespaceSelector: metav1.LabelSelector{},
			PodSelector:       metav1.LabelSelector{},
		},
	}

	c := NewCacheMock("node-1")
	c.k8sClient = &blockingK8sClient{cs: cs}
	c.apiTimeout = 40 * time.Millisecond
	c.reconcileDelay = 10 * time.Millisecond
	t.Cleanup(func() {
		c.mutex.Lock()
		if c.reconcileTimer != nil {
			c.reconcileTimer.Stop()
		}
		c.pendingRBs = nil
		c.pendingRemovals = nil
		c.mutex.Unlock()
	})

	// 1. Cancelled caller context aborts Namespaces().List without waiting for timeout.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	start := time.Now()
	rbs := c.addRuleBinding(ctx, rb)
	assert.Empty(t, rbs)
	assert.Less(t, time.Since(start), 500*time.Millisecond)

	// 2. Hanging API server is bounded by apiTimeout.
	start = time.Now()
	rbs = c.addRuleBinding(context.Background(), rb)
	assert.Empty(t, rbs)
	assert.Less(t, time.Since(start), 500*time.Millisecond)
}

func TestRuleBindingTimeoutRecovery(t *testing.T) {
	var stallNS atomic.Bool
	var stallPodGet atomic.Bool

	nsList := corev1.NamespaceList{
		TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "NamespaceList"},
		Items:    []corev1.Namespace{{ObjectMeta: metav1.ObjectMeta{Name: "default"}}},
	}
	pod := corev1.Pod{
		TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "Pod"},
		ObjectMeta: metav1.ObjectMeta{
			Name:      "pod-1",
			Namespace: "default",
			Labels:    map[string]string{"app": "web"},
		},
		Spec: corev1.PodSpec{NodeName: "node-1"},
	}
	podList := corev1.PodList{
		TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "PodList"},
		Items:    []corev1.Pod{pod},
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/v1/namespaces":
			if stallNS.Load() {
				<-r.Context().Done()
				return
			}
			_ = json.NewEncoder(w).Encode(nsList)
		case "/api/v1/namespaces/default/pods":
			_ = json.NewEncoder(w).Encode(podList)
		case "/api/v1/namespaces/default/pods/pod-1":
			if stallPodGet.Load() {
				<-r.Context().Done()
				return
			}
			_ = json.NewEncoder(w).Encode(pod)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	cs, err := kubernetes.NewForConfig(&rest.Config{Host: srv.URL, QPS: 1000, Burst: 1000})
	require.NoError(t, err)

	makeRBUnstructured := func(name, ruleID string) *unstructured.Unstructured {
		return &unstructured.Unstructured{
			Object: map[string]any{
				"apiVersion": "kubescape.io/v1",
				"kind":       rbtypes.RuntimeRuleBindingAlertKind,
				"metadata":   map[string]any{"name": name, "namespace": "default"},
				"spec": map[string]any{
					"namespaceSelector": map[string]any{},
					"podSelector":       map[string]any{},
					"rules": []any{
						map[string]any{"ruleID": ruleID},
					},
				},
			},
		}
	}

	t.Run("add_existing_pod_recovers_after_list_timeout", func(t *testing.T) {
		c := NewCacheMock("node-1")
		c.k8sClient = &blockingK8sClient{cs: cs}
		c.apiTimeout = 40 * time.Millisecond
		c.reconcileDelay = 20 * time.Millisecond

		notifCh := make(chan rulebindingmanager.RuleBindingNotify, 10)
		c.AddNotifier(&notifCh)

		// Pre-bind pod-1 to an existing binding so addPod would skip it.
		stallNS.Store(false)
		c.AddHandler(context.Background(), makeRBUnstructured("rb-existing", "R0001"))
		select {
		case n := <-notifCh:
			assert.Equal(t, rulebindingmanager.Added, n.GetAction())
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for initial Added notification")
		}

		// Stall namespace list so rb-new times out, then recover.
		stallNS.Store(true)
		c.AddHandler(context.Background(), makeRBUnstructured("rb-new", "R0002"))
		stallNS.Store(false)

		require.Eventually(t, func() bool {
			c.mutex.RLock()
			defer c.mutex.RUnlock()
			return c.rbNameToPods.Has("default/rb-new") && c.rbNameToPods.Get("default/rb-new").Contains("default/pod-1")
		}, 2*time.Second, 10*time.Millisecond)

		c.rulesForPod.Purge()
		rules := c.ListRulesForPod("default", "pod-1")
		require.Len(t, rules, 2)

		select {
		case n := <-notifCh:
			assert.Equal(t, rulebindingmanager.Added, n.GetAction())
			assert.Equal(t, "pod-1", n.GetPod().Name)
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for reconciled Added notification")
		}
	})

	t.Run("modify_recovers_after_list_timeout", func(t *testing.T) {
		c := NewCacheMock("node-1")
		c.k8sClient = &blockingK8sClient{cs: cs}
		c.apiTimeout = 40 * time.Millisecond
		c.reconcileDelay = 20 * time.Millisecond

		notifCh := make(chan rulebindingmanager.RuleBindingNotify, 10)
		c.AddNotifier(&notifCh)

		stallNS.Store(false)
		c.AddHandler(context.Background(), makeRBUnstructured("rb-mod", "R0001"))
		<-notifCh

		// Stall namespace list during ModifyHandler, then recover.
		stallNS.Store(true)
		c.ModifyHandler(context.Background(), makeRBUnstructured("rb-mod", "R0002"))
		stallNS.Store(false)

		require.Eventually(t, func() bool {
			c.mutex.RLock()
			defer c.mutex.RUnlock()
			return c.rbNameToPods.Has("default/rb-mod") && c.rbNameToPods.Get("default/rb-mod").Contains("default/pod-1")
		}, 2*time.Second, 10*time.Millisecond)

		c.rulesForPod.Purge()
		rules := c.ListRulesForPod("default", "pod-1")
		require.Len(t, rules, 1)
		assert.Equal(t, "R0002", rules[0].ID)

		// First notification is Removed from deleteRuleBinding before addRuleBinding timed out;
		// second notification is Added once reconcilePending recovers.
		select {
		case n := <-notifCh:
			assert.Equal(t, rulebindingmanager.Removed, n.GetAction())
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for modify Removed notification")
		}
		select {
		case n := <-notifCh:
			assert.Equal(t, rulebindingmanager.Added, n.GetAction())
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for reconciled modify Added notification")
		}
	})

	t.Run("delete_recovers_removal_after_pod_get_timeout", func(t *testing.T) {
		c := NewCacheMock("node-1")
		c.k8sClient = &blockingK8sClient{cs: cs}
		c.apiTimeout = 40 * time.Millisecond
		c.reconcileDelay = 20 * time.Millisecond

		notifCh := make(chan rulebindingmanager.RuleBindingNotify, 10)
		c.AddNotifier(&notifCh)

		stallNS.Store(false)
		stallPodGet.Store(false)
		c.AddHandler(context.Background(), makeRBUnstructured("rb-del", "R0001"))
		<-notifCh

		// Stall Pod GET during DeleteHandler, then recover.
		stallPodGet.Store(true)
		c.DeleteHandler(context.Background(), makeRBUnstructured("rb-del", "R0001"))
		stallPodGet.Store(false)

		select {
		case n := <-notifCh:
			assert.Equal(t, rulebindingmanager.Removed, n.GetAction())
			assert.Equal(t, "pod-1", n.GetPod().Name)
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for reconciled Removed notification")
		}
	})
}
