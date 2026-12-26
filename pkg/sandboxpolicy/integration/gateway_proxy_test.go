package integration

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/kubescape/node-agent/pkg/sandboxpolicy/httpgateway"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
)

var gatewayLabels = map[string]string{"app.kubernetes.io/component": "sandbox-gateway"}

func proxyTestPod(name, namespace, node string, lbls map[string]string, phase corev1.PodPhase) *corev1.Pod {
	controller := true
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: namespace, UID: types.UID("uid-" + name), Labels: lbls,
			OwnerReferences: []metav1.OwnerReference{{Kind: "DaemonSet", Name: "gw", Controller: &controller}}},
		Spec:   corev1.PodSpec{NodeName: node, HostNetwork: true},
		Status: corev1.PodStatus{Phase: phase, QOSClass: corev1.PodQOSBurstable},
	}
}

func proxyTestNode(name, podCIDR, addr string) *corev1.Node {
	n := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: name},
		Status:     corev1.NodeStatus{Addresses: []corev1.NodeAddress{{Type: corev1.NodeInternalIP, Address: addr}}},
	}
	if podCIDR != "" {
		n.Spec = corev1.NodeSpec{PodCIDR: podCIDR, PodCIDRs: []string{podCIDR}}
	}
	return n
}

func testGatewayProxy(client *fake.Clientset, reported *[]error) *gatewayProxy {
	return &gatewayProxy{
		client: client, nodeName: "node-a", namespace: "kubescape", selector: labels.SelectorFromSet(gatewayLabels),
		podCgroup: func(pod *corev1.Pod) (string, bool) { return "/kubepods/burstable/pod" + string(pod.UID), true },
		report:    func(err error) { *reported = append(*reported, err) },
	}
}

func denies(spec httpgateway.ProxySpec, addr string) bool {
	return slices.ContainsFunc(spec.Deny, func(p netip.Prefix) bool { return p.Contains(netip.MustParseAddr(addr)) })
}

func TestGatewayProxySpec(t *testing.T) {
	t.Setenv("KUBERNETES_SERVICE_HOST", "10.96.0.1")
	t.Setenv("KUBERNETES_SERVICE_PORT", "443")
	notDS := proxyTestPod("gw-deploy", "kubescape", "node-a", gatewayLabels, corev1.PodRunning)
	notDS.OwnerReferences[0].Kind = "ReplicaSet"
	notHost := proxyTestPod("gw-podnet", "kubescape", "node-a", gatewayLabels, corev1.PodRunning)
	notHost.Spec.HostNetwork = false
	client := fake.NewSimpleClientset(
		proxyTestPod("gw-a", "kubescape", "node-a", gatewayLabels, corev1.PodRunning),
		proxyTestPod("gw-b", "kubescape", "node-b", gatewayLabels, corev1.PodRunning),
		proxyTestPod("gw-done", "kubescape", "node-a", gatewayLabels, corev1.PodSucceeded),
		proxyTestPod("other", "kubescape", "node-a", map[string]string{"app": "node-agent"}, corev1.PodRunning),
		proxyTestPod("gw-elsewhere", "default", "node-a", gatewayLabels, corev1.PodRunning),
		notDS, notHost,
		proxyTestNode("node-a", "10.244.0.0/24", "192.168.1.10"),
		proxyTestNode("node-b", "10.244.1.0/24", "192.168.1.11"),
		serviceCIDR("10.96.0.0/12"),
	)
	dns, err := httpgateway.ParseProxyAllow("10.96.0.10:53")
	if err != nil {
		t.Fatal(err)
	}
	var reported []error
	g := testGatewayProxy(client, &reported)
	g.allow = []httpgateway.ProxyAllow{dns}
	spec, err := g.spec(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(spec.Cgroups, []string{"/kubepods/burstable/poduid-gw-a"}) {
		t.Errorf("cgroups %v, want only the running host-network DaemonSet gateway pod of this node", spec.Cgroups)
	}
	if len(spec.Pods) != 1 || spec.Pods["uid-gw-a"] != "/kubepods/burstable/poduid-gw-a" {
		t.Errorf("pods %v, want the gateway pod's UID mapped to its cgroup", spec.Pods)
	}
	if len(spec.NotReady) != 2 {
		t.Errorf("not ready %v, want the two pods that match but are not host-network DaemonSet pods", spec.NotReady)
	}
	for _, addr := range []string{"169.254.169.254", "127.0.0.1", "fd00:ec2::23", "fd20:ce::254"} {
		if !denies(spec, addr) {
			t.Errorf("%s is not covered by the deny set %v", addr, spec.Deny)
		}
	}
	// The gateway forwards redirected in-cluster traffic: pods, services and nodes stay reachable.
	for _, addr := range []string{"10.244.0.5", "10.244.1.5", "192.168.1.10", "192.168.1.11", "10.96.0.1", "10.111.0.1"} {
		if denies(spec, addr) {
			t.Errorf("the in-cluster address %s is denied by default: %v", addr, spec.Deny)
		}
	}
	api := httpgateway.ProxyAllow{Prefix: netip.MustParsePrefix("10.96.0.1/32"), Port: 443}
	if !slices.Equal(spec.Allow, []httpgateway.ProxyAllow{dns, api}) {
		t.Errorf("allow %v, want the configured entry and the API server", spec.Allow)
	}

	// A gateway pod whose cgroup is not known keeps everything as it is.
	g.podCgroup = func(*corev1.Pod) (string, bool) { return "", false }
	if _, err := g.spec(context.Background()); err == nil {
		t.Error("spec with an unknown gateway pod cgroup did not fail")
	}
}

func TestNodePodsLeavesOutTheGateway(t *testing.T) {
	g := &gatewayProxy{namespace: "kubescape", selector: labels.SelectorFromSet(gatewayLabels)}
	list := []corev1.Pod{
		*proxyTestPod("gw", "kubescape", "node-a", gatewayLabels, corev1.PodRunning),
		*proxyTestPod("app", "default", "node-a", nil, corev1.PodRunning),
		*proxyTestPod("far", "default", "node-b", nil, corev1.PodRunning),
	}
	impostor := proxyTestPod("impostor", "kubescape", "node-a", gatewayLabels, corev1.PodRunning)
	impostor.Spec.HostNetwork = false
	list = append(list, *impostor)
	got := nodePods(list, "node-a", g)
	if len(got) != 2 || got[0].Name != "app" || got[1].Name != "impostor" {
		t.Errorf("node pods %v, want app and the labelled pod that is not a host-network DaemonSet pod", got)
	}
}

func TestIsGatewayPod(t *testing.T) {
	g := &gatewayProxy{namespace: "kubescape", selector: labels.SelectorFromSet(gatewayLabels)}
	if !g.isGatewayPod(proxyTestPod("gw", "kubescape", "n", gatewayLabels, corev1.PodRunning)) {
		t.Error("the gateway pod is not recognized")
	}
	if g.isGatewayPod(proxyTestPod("gw", "default", "n", gatewayLabels, corev1.PodRunning)) {
		t.Error("a pod with the label in another namespace is recognized")
	}
	if g.isGatewayPod(proxyTestPod("x", "kubescape", "n", nil, corev1.PodRunning)) {
		t.Error("another pod of the namespace is recognized")
	}
	if (&gatewayProxy{namespace: "kubescape", selector: labels.Nothing()}).isGatewayPod(proxyTestPod("gw", "kubescape", "n", gatewayLabels, corev1.PodRunning)) {
		t.Error("no selector recognized a pod")
	}
	var none *gatewayProxy
	if none.isGatewayPod(proxyTestPod("gw", "kubescape", "n", gatewayLabels, corev1.PodRunning)) {
		t.Error("a nil proxy recognized a pod")
	}
}

func TestAPIServerAllow(t *testing.T) {
	t.Setenv("KUBERNETES_SERVICE_HOST", "fd00::1")
	t.Setenv("KUBERNETES_SERVICE_PORT", "6443")
	if a, ok := apiServerAllow(); !ok || a != (httpgateway.ProxyAllow{Prefix: netip.MustParsePrefix("fd00::1/128"), Port: 6443}) {
		t.Errorf("IPv6 API server: %v %t", a, ok)
	}
	t.Setenv("KUBERNETES_SERVICE_HOST", "")
	if _, ok := apiServerAllow(); ok {
		t.Error("no API server address gave an entry")
	}
}

// TestGatewayProxySpecConfiguredDeny: sandboxPolicyGatewayProxyDeniedCIDRs
// joins the default deny set, needs no cluster range read, and a range that
// does not parse is reported and keeps the gateway not ready.
func TestGatewayProxySpecConfiguredDeny(t *testing.T) {
	client := fake.NewSimpleClientset(proxyTestPod("gw-a", "kubescape", "node-a", gatewayLabels, corev1.PodRunning))
	client.PrependReactor("*", "*", func(a k8stesting.Action) (bool, runtime.Object, error) {
		if a.GetResource().Resource != "pods" {
			t.Errorf("the spec read %s", a.GetResource().Resource)
		}
		return false, nil, nil
	})
	var reported []error
	g := testGatewayProxy(client, &reported)
	g.extraDeny = []string{"10.0.0.0/16", "nope"}
	spec, err := g.spec(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, addr := range []string{"10.0.5.5", "10.0.200.1", "169.254.169.254"} {
		if !denies(spec, addr) {
			t.Errorf("%s is not covered by the deny set %v", addr, spec.Deny)
		}
	}
	if denies(spec, "198.51.100.10") || denies(spec, "10.1.0.1") {
		t.Error("an address outside the configured range is denied")
	}
	if len(spec.NotReady) != 1 || !strings.Contains(spec.NotReady[0], "nope") {
		t.Errorf("not ready %v, want the range that does not parse", spec.NotReady)
	}
	if len(reported) != 1 || !strings.Contains(reported[0].Error(), "nope") {
		t.Errorf("reported %v, want the range that does not parse", reported)
	}
	g.extraDeny = []string{"10.0.0.0/16"}
	if spec, err := g.spec(context.Background()); err != nil || len(spec.NotReady) != 0 {
		t.Errorf("valid ranges: not ready %v, %v", spec.NotReady, err)
	}
}

func TestHeldEscapeCapabilities(t *testing.T) {
	yes := true
	sc := func(add, drop []corev1.Capability) *corev1.SecurityContext {
		return &corev1.SecurityContext{Capabilities: &corev1.Capabilities{Add: add, Drop: drop}}
	}
	for name, tc := range map[string]struct {
		sc   *corev1.SecurityContext
		want []string
	}{
		"drop ALL":                       {sc(nil, []corev1.Capability{"ALL"}), nil},
		"drop all, lower case, CAP_":     {sc(nil, []corev1.Capability{"cap_all"}), nil},
		"drop ALL, add NET_BIND_SERVICE": {sc([]corev1.Capability{"NET_BIND_SERVICE"}, []corev1.Capability{"ALL"}), nil},
		"drop NET_RAW only":              {sc(nil, []corev1.Capability{"NET_RAW"}), nil},
		"no security context":            {nil, []string{"gw: NET_RAW"}},
		"drop other":                     {sc(nil, []corev1.Capability{"CHOWN"}), []string{"gw: NET_RAW"}},
		"drop ALL, add CAP_BPF":          {sc([]corev1.Capability{"CAP_BPF"}, []corev1.Capability{"ALL"}), []string{"gw: BPF"}},
		"drop ALL, add SYS_ADMIN":        {sc([]corev1.Capability{"SYS_ADMIN"}, []corev1.Capability{"ALL"}), []string{"gw: SYS_ADMIN"}},
		"drop ALL, add NET_RAW":          {sc([]corev1.Capability{"NET_RAW"}, []corev1.Capability{"ALL"}), []string{"gw: NET_RAW"}},
		"drop ALL, add NET_ADMIN":        {sc([]corev1.Capability{"NET_ADMIN"}, []corev1.Capability{"ALL"}), []string{"gw: NET_ADMIN"}},
		"drop ALL, add CHOWN, FOWNER":    {sc([]corev1.Capability{"CHOWN", "FOWNER"}, []corev1.Capability{"ALL"}), nil},
		"add ALL":                        {sc([]corev1.Capability{"ALL"}, []corev1.Capability{"ALL"}), []string{"gw: NET_RAW", "gw: NET_ADMIN", "gw: BPF", "gw: SYS_ADMIN", "gw: SYS_MODULE"}},
		"privileged":                     {&corev1.SecurityContext{Privileged: &yes, Capabilities: &corev1.Capabilities{Drop: []corev1.Capability{"ALL"}}}, []string{"gw: NET_RAW", "gw: NET_ADMIN", "gw: BPF", "gw: SYS_ADMIN", "gw: SYS_MODULE"}},
	} {
		pod := &corev1.Pod{Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "gw", SecurityContext: tc.sc}}}}
		if got := heldEscapeCapabilities(pod); !slices.Equal(got, tc.want) {
			t.Errorf("%s: %v, want %v", name, got, tc.want)
		}
	}
	// Every container counts, init and ephemeral ones too.
	dropAll := sc(nil, []corev1.Capability{"ALL"})
	pod := &corev1.Pod{Spec: corev1.PodSpec{
		InitContainers:      []corev1.Container{{Name: "init"}},
		Containers:          []corev1.Container{{Name: "gw", SecurityContext: dropAll}},
		EphemeralContainers: []corev1.EphemeralContainer{{EphemeralContainerCommon: corev1.EphemeralContainerCommon{Name: "debug"}}},
	}}
	if got := heldEscapeCapabilities(pod); !slices.Equal(got, []string{"init: NET_RAW", "debug: NET_RAW"}) {
		t.Errorf("init and ephemeral: %v", got)
	}
	// A privileged init container that has finished still counts: its netfilter rules or BPF attachments can outlive it.
	pod = &corev1.Pod{
		Spec: corev1.PodSpec{
			InitContainers: []corev1.Container{{Name: "sysctl", SecurityContext: &corev1.SecurityContext{Privileged: &yes}}},
			Containers:     []corev1.Container{{Name: "gw", SecurityContext: dropAll}},
		},
		Status: corev1.PodStatus{InitContainerStatuses: []corev1.ContainerStatus{{Name: "sysctl", State: corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{ExitCode: 0, Reason: "Completed"}}}}},
	}
	if got := heldEscapeCapabilities(pod); !slices.Equal(got, []string{"sysctl: NET_RAW", "sysctl: NET_ADMIN", "sysctl: BPF", "sysctl: SYS_ADMIN", "sysctl: SYS_MODULE"}) {
		t.Errorf("finished privileged init container: %v", got)
	}
}

// An added BPF that cannot be raised (explicit non-root user, no privilege escalation) is only in the
// bounding set, where the runtime's seccomp profile wants it; the host bpffs is the pins' owner's alone.
func TestHeldEscapeCapabilitiesBoundOnly(t *testing.T) {
	yes, no := true, false
	uid, root := int64(65532), int64(0)
	sc := func(user *int64, escalate *bool, add ...corev1.Capability) *corev1.SecurityContext {
		return &corev1.SecurityContext{RunAsUser: user, AllowPrivilegeEscalation: escalate, Capabilities: &corev1.Capabilities{Drop: []corev1.Capability{"ALL"}, Add: add}}
	}
	pins := corev1.Volume{Name: "bpf", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/sys/fs/bpf/kubescape-sandbox/http"}}}
	hostRoot := corev1.Volume{Name: "host", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/"}}}
	logs := corev1.Volume{Name: "logs", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/var/log"}}}
	bpffsRoot := corev1.Volume{Name: "bpffs", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/sys/fs/bpf"}}}
	mount := func(names ...string) []corev1.VolumeMount {
		var out []corev1.VolumeMount
		for _, n := range names {
			out = append(out, corev1.VolumeMount{Name: n, MountPath: "/" + n})
		}
		return out
	}
	sub := func(volume, subPath, expr string) []corev1.VolumeMount {
		return []corev1.VolumeMount{{Name: volume, MountPath: "/m", SubPath: subPath, SubPathExpr: expr}}
	}
	for name, tc := range map[string]struct {
		sc     *corev1.SecurityContext
		podUID *int64
		mounts []corev1.VolumeMount
		want   []string
	}{
		"BPF, non-root, no escalation":           {sc(&uid, &no, "BPF"), nil, mount("bpf"), nil},
		"BPF, pod-level non-root, no escalation": {sc(nil, &no, "BPF"), &uid, mount("bpf"), nil},
		"BPF, non-root, escalation allowed":      {sc(&uid, &yes, "BPF"), nil, nil, []string{"gw: BPF"}},
		"BPF, escalation unset":                  {sc(&uid, nil, "BPF"), nil, nil, []string{"gw: BPF"}},
		"BPF, user unset":                        {sc(nil, &no, "BPF"), nil, nil, []string{"gw: BPF"}},
		"BPF, root":                              {sc(&root, &no, "BPF"), nil, nil, []string{"gw: BPF"}},
		"SYS_ADMIN, non-root, no escalation":     {sc(&uid, &no, "SYS_ADMIN"), nil, nil, []string{"gw: SYS_ADMIN"}},
		"pins, root, no capability":              {sc(&root, &no), nil, mount("bpf"), []string{"gw: host bpffs"}},
		"pins, user unset":                       {sc(nil, &no), nil, mount("bpf"), []string{"gw: host bpffs"}},
		"host root, root":                        {sc(&root, &no), nil, mount("host"), []string{"gw: host bpffs"}},
		"other hostPath, root":                   {sc(&root, &no), nil, mount("logs"), nil},
		"host root, subPath var/log":             {sc(&root, &no), nil, sub("host", "var/log", ""), nil},
		"host root, subPath sys/fs/bpf":          {sc(&root, &no), nil, sub("host", "sys/fs/bpf", ""), []string{"gw: host bpffs"}},
		"host root, subPath sys (above bpffs)":   {sc(&root, &no), nil, sub("host", "sys", ""), []string{"gw: host bpffs"}},
		"host root, subPath of the pin dir":      {sc(&root, &no), nil, sub("host", "sys/fs/bpf/kubescape-sandbox/http/", ""), []string{"gw: host bpffs"}},
		"bpffs root, subPath of the pin dir":     {sc(&root, &no), nil, sub("bpffs", "kubescape-sandbox/http", ""), []string{"gw: host bpffs"}},
		"logs, subPath":                          {sc(&root, &no), nil, sub("logs", "pods", ""), nil},
		"host root, subPathExpr":                 {sc(&root, &no), nil, sub("host", "", "$(POD_NAME)"), []string{"gw: host bpffs"}},
		"logs, subPathExpr":                      {sc(&root, &no), nil, sub("logs", "", "$(POD_NAME)"), nil},
		"host root, subPath with ..":             {sc(&root, &no), nil, sub("host", "var/../sys/fs/bpf", ""), []string{"gw: host bpffs"}},
		"host root, subPath sys/fs/bpf, BPF ok":  {sc(&uid, &no, "BPF"), nil, sub("host", "sys/fs/bpf", ""), nil},
		"pins, non-root, DAC_OVERRIDE":           {sc(&uid, &no, "DAC_OVERRIDE"), nil, mount("bpf"), []string{"gw: host bpffs"}},
		"pins, non-root, BPF and FOWNER":         {sc(&uid, &no, "BPF", "cap_fowner"), nil, mount("bpf"), []string{"gw: host bpffs"}},
		"pins, non-root, ALL added":              {sc(&uid, &no, "ALL"), nil, mount("bpf"), []string{"gw: NET_RAW", "gw: NET_ADMIN", "gw: SYS_ADMIN", "gw: SYS_MODULE", "gw: host bpffs"}},
		"pins, non-root, default set kept":       {&corev1.SecurityContext{RunAsUser: &uid, AllowPrivilegeEscalation: &no}, nil, mount("bpf"), []string{"gw: NET_RAW", "gw: host bpffs"}},
		"pins, non-root, only DAC_OVERRIDE kept": {&corev1.SecurityContext{RunAsUser: &uid, AllowPrivilegeEscalation: &no, Capabilities: &corev1.Capabilities{Drop: []corev1.Capability{"NET_RAW"}}}, nil, mount("bpf"), []string{"gw: host bpffs"}},
	} {
		pod := &corev1.Pod{Spec: corev1.PodSpec{
			Volumes:    []corev1.Volume{pins, hostRoot, logs, bpffsRoot},
			Containers: []corev1.Container{{Name: "gw", SecurityContext: tc.sc, VolumeMounts: tc.mounts}},
		}}
		if tc.podUID != nil {
			pod.Spec.SecurityContext = &corev1.PodSecurityContext{RunAsUser: tc.podUID}
		}
		if got := heldEscapeCapabilities(pod); !slices.Equal(got, tc.want) {
			t.Errorf("%s: %v, want %v", name, got, tc.want)
		}
	}
	// The chart's gateway pod: nothing held.
	gid := int64(65532)
	envoyUID := int64(101)
	pod := &corev1.Pod{Spec: corev1.PodSpec{
		Volumes: []corev1.Volume{pins},
		InitContainers: []corev1.Container{
			{Name: "dirs", SecurityContext: &corev1.SecurityContext{RunAsUser: &root, AllowPrivilegeEscalation: &no, Capabilities: &corev1.Capabilities{Drop: []corev1.Capability{"ALL"}, Add: []corev1.Capability{"CHOWN", "FOWNER"}}}},
			{Name: "drain-helper", SecurityContext: sc(&uid, &no)},
		},
		Containers: []corev1.Container{
			{Name: "envoy", SecurityContext: sc(&envoyUID, &no)},
			{Name: "node-controller", SecurityContext: sc(&uid, &no)},
			{Name: "processor", SecurityContext: &corev1.SecurityContext{RunAsUser: &uid, RunAsGroup: &gid, AllowPrivilegeEscalation: &no, Capabilities: &corev1.Capabilities{Drop: []corev1.Capability{"ALL"}, Add: []corev1.Capability{"BPF"}}}, VolumeMounts: mount("bpf")},
		},
	}}
	if got := heldEscapeCapabilities(pod); got != nil {
		t.Errorf("the chart's gateway pod: %v", got)
	}
}

// A gateway pod that could hold an escape capability is still limited, and the gateway counts as down.
func TestGatewayProxySpecCapabilities(t *testing.T) {
	pod := proxyTestPod("gw-a", "kubescape", "node-a", gatewayLabels, corev1.PodRunning)
	pod.Spec.Containers = []corev1.Container{{Name: "envoy"}}
	client := fake.NewSimpleClientset(pod, proxyTestNode("node-a", "10.244.0.0/24", "10.0.1.10"), serviceCIDR("10.96.0.0/12"))
	var reported []error
	g := testGatewayProxy(client, &reported)
	spec, err := g.spec(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(spec.Cgroups) != 1 || len(spec.NotReady) != 1 || !strings.Contains(spec.NotReady[0], "envoy: NET_RAW") {
		t.Errorf("cgroups %v not ready %v", spec.Cgroups, spec.NotReady)
	}
	pod.Spec.Containers[0].SecurityContext = &corev1.SecurityContext{Capabilities: &corev1.Capabilities{Drop: []corev1.Capability{"ALL"}}}
	if _, err := client.CoreV1().Pods("kubescape").Update(context.Background(), pod, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	if spec, _ := g.spec(context.Background()); len(spec.NotReady) != 0 {
		t.Errorf("drop ALL: not ready %v", spec.NotReady)
	}
}

// A terminating gateway pod's cgroup is listed apart, so a gone one does not block the cleanup.
func TestGatewayProxySpecTerminating(t *testing.T) {
	running := proxyTestPod("gw-a", "kubescape", "node-a", gatewayLabels, corev1.PodRunning)
	leaving := proxyTestPod("gw-b", "kubescape", "node-a", gatewayLabels, corev1.PodRunning)
	now := metav1.Now()
	leaving.DeletionTimestamp = &now
	client := fake.NewSimpleClientset(running, leaving, proxyTestNode("node-a", "10.244.0.0/24", "10.0.1.10"), serviceCIDR("10.96.0.0/12"))
	var reported []error
	spec, err := testGatewayProxy(client, &reported).spec(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(spec.Cgroups, []string{"/kubepods/burstable/poduid-gw-a"}) || !slices.Equal(spec.Terminating, []string{"/kubepods/burstable/poduid-gw-b"}) {
		t.Errorf("cgroups %v terminating %v", spec.Cgroups, spec.Terminating)
	}
}

// A gateway pod none of whose containers has started is listed as starting too: its cgroup may not exist yet.
func TestGatewayProxySpecStarting(t *testing.T) {
	waiting := corev1.ContainerStatus{State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "PodInitializing"}}}
	starting := proxyTestPod("gw-new", "kubescape", "node-a", gatewayLabels, corev1.PodPending)
	starting.Status.InitContainerStatuses = []corev1.ContainerStatus{waiting}
	starting.Status.ContainerStatuses = []corev1.ContainerStatus{waiting}
	initRan := proxyTestPod("gw-init", "kubescape", "node-a", gatewayLabels, corev1.PodPending)
	initRan.Status.InitContainerStatuses = []corev1.ContainerStatus{{State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{}}}}
	restarted := proxyTestPod("gw-restarted", "kubescape", "node-a", gatewayLabels, corev1.PodRunning)
	restarted.Status.ContainerStatuses = []corev1.ContainerStatus{{State: waiting.State, RestartCount: 1}}
	running := proxyTestPod("gw-old", "kubescape", "node-a", gatewayLabels, corev1.PodRunning)
	running.Status.ContainerStatuses = []corev1.ContainerStatus{{State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{}}}}
	client := fake.NewSimpleClientset(starting, initRan, restarted, running, proxyTestNode("node-a", "10.244.0.0/24", "10.0.1.10"), serviceCIDR("10.96.0.0/12"))
	var reported []error
	spec, err := testGatewayProxy(client, &reported).spec(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(spec.Cgroups) != 4 {
		t.Errorf("cgroups %v, want all four pods", spec.Cgroups)
	}
	if !slices.Equal(spec.Starting, []string{"/kubepods/burstable/poduid-gw-new"}) {
		t.Errorf("starting %v, want only the pod with no container started", spec.Starting)
	}
}

func TestGatewayProxySpecConnector(t *testing.T) {
	client := fake.NewSimpleClientset(proxyTestPod("gw-a", "kubescape", "node-a", gatewayLabels, corev1.PodRunning))
	var reported []error
	g := testGatewayProxy(client, &reported)
	spec, err := g.spec(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if spec.ConnectorWanted || spec.Connector != nil {
		t.Errorf("connector without the netns upstream: %v %v", spec.ConnectorWanted, spec.Connector)
	}
	running := []string{"/kubepods/burstable/podna/cri-containerd-c1.scope"}
	g.connector = func(context.Context) ([]string, error) { return running, nil }
	if spec, err = g.spec(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !spec.ConnectorWanted || !slices.Equal(spec.Connector, running) {
		t.Errorf("connector %v %v, want %v", spec.ConnectorWanted, spec.Connector, running)
	}
	running = nil
	if spec, err = g.spec(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !spec.ConnectorWanted || len(spec.Connector) != 0 {
		t.Errorf("no running connector: %v %v", spec.ConnectorWanted, spec.Connector)
	}
	// A failed lookup (the API server away) keeps the last one found, not "no connector".
	running = []string{"/kubepods/burstable/podna/cri-containerd-c2.scope"}
	if spec, err = g.spec(context.Background()); err != nil {
		t.Fatal(err)
	}
	g.connector = func(context.Context) ([]string, error) { return nil, errors.New("connection refused") }
	if spec, err = g.spec(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !spec.ConnectorWanted || !slices.Equal(spec.Connector, running) {
		t.Errorf("after a failed lookup: %v %v, want the last one %v", spec.ConnectorWanted, spec.Connector, running)
	}
}

func TestConnectorCgroupPaths(t *testing.T) {
	root := t.TempDir()
	podPath := "/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-podna.slice"
	for _, d := range []string{"cri-containerd-aaaa1111.scope", "cri-containerd-bbbb2222.scope"} {
		if err := os.MkdirAll(filepath.Join(root, podPath, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	pod := &corev1.Pod{Status: corev1.PodStatus{ContainerStatuses: []corev1.ContainerStatus{
		{Name: "node-agent", ContainerID: "containerd://aaaa1111", State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{}}},
		{Name: "netns-connector", ContainerID: "containerd://bbbb2222", State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{}}},
	}}}
	got, err := connectorCgroupPaths(root, pod, "netns-connector", podPath)
	if err != nil || !slices.Equal(got, []string{podPath + "/cri-containerd-bbbb2222.scope"}) {
		t.Errorf("running connector: %v, %v", got, err)
	}
	pod.Status.ContainerStatuses[1].State = corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{}}
	if got, err := connectorCgroupPaths(root, pod, "netns-connector", podPath); err != nil || got != nil {
		t.Errorf("waiting connector: %v, %v", got, err)
	}
	if got, err := connectorCgroupPaths(root, pod, "other", podPath); err != nil || got != nil {
		t.Errorf("no such container: %v, %v", got, err)
	}
	// crun (systemd driver) runs the process in a "container" child of the scope.
	pod.Status.ContainerStatuses[1].State = corev1.ContainerState{Running: &corev1.ContainerStateRunning{}}
	if err := os.MkdirAll(filepath.Join(root, podPath, "cri-containerd-bbbb2222.scope", "container"), 0o755); err != nil {
		t.Fatal(err)
	}
	if got, err := connectorCgroupPaths(root, pod, "netns-connector", podPath); err != nil || !slices.Equal(got, []string{podPath + "/cri-containerd-bbbb2222.scope/container"}) {
		t.Errorf("crun's container child: %v, %v", got, err)
	}
	// CRI-O with conmon_cgroup = "pod": the monitor's scope sits next to the container's.
	crioPod := "/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-podnb.slice"
	for _, d := range []string{"crio-cccc3333.scope", "crio-conmon-cccc3333.scope"} {
		if err := os.MkdirAll(filepath.Join(root, crioPod, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	pod.Status.ContainerStatuses[1].ContainerID = "cri-o://cccc3333"
	if got, err := connectorCgroupPaths(root, pod, "netns-connector", crioPod); err != nil || !slices.Equal(got, []string{crioPod + "/crio-cccc3333.scope"}) {
		t.Errorf("CRI-O with conmon in the pod's cgroup: %v, %v", got, err)
	}
	// CRI-O with conmon elsewhere: only the container's scope.
	crioPod2 := "/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-podnc.slice"
	if err := os.MkdirAll(filepath.Join(root, crioPod2, "crio-cccc3333.scope"), 0o755); err != nil {
		t.Fatal(err)
	}
	if got, err := connectorCgroupPaths(root, pod, "netns-connector", crioPod2); err != nil || !slices.Equal(got, []string{crioPod2 + "/crio-cccc3333.scope"}) {
		t.Errorf("CRI-O with conmon outside the pod's cgroup: %v, %v", got, err)
	}
}

func TestCompatSyscallContainers(t *testing.T) {
	localhost := func(path string) *corev1.SeccompProfile {
		return &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeLocalhost, LocalhostProfile: &path}
	}
	runtimeDefault := &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeRuntimeDefault}
	sc := func(p *corev1.SeccompProfile) *corev1.SecurityContext {
		return &corev1.SecurityContext{SeccompProfile: p}
	}
	for _, tt := range []struct {
		name       string
		podProfile *corev1.SeccompProfile
		envoy      *corev1.SecurityContext
		processor  *corev1.SecurityContext
		init       *corev1.SecurityContext
		ephemeral  *corev1.SecurityContext
		want       []string
	}{
		{name: "pod profile covers all", podProfile: localhost(httpgateway.SeccompProfile)},
		{name: "processor on the bpf profile", podProfile: localhost(httpgateway.SeccompProfile), processor: sc(localhost(httpgateway.SeccompProfileBPF))},
		{name: "no profile", want: []string{"dirs", "envoy", "processor", "debug"}},
		{name: "runtime default", podProfile: runtimeDefault, want: []string{"dirs", "envoy", "processor", "debug"}},
		{name: "container overrides to runtime default", podProfile: localhost(httpgateway.SeccompProfile), envoy: sc(runtimeDefault), want: []string{"envoy"}},
		{name: "container overrides to unconfined", podProfile: localhost(httpgateway.SeccompProfile), init: sc(&corev1.SeccompProfile{Type: corev1.SeccompProfileTypeUnconfined}), want: []string{"dirs"}},
		{name: "another localhost profile", podProfile: localhost("kubescape.io/other.json"), processor: sc(localhost(httpgateway.SeccompProfileBPF)), want: []string{"dirs", "envoy", "debug"}},
		{name: "ephemeral container overrides", podProfile: localhost(httpgateway.SeccompProfile), ephemeral: sc(runtimeDefault), want: []string{"debug"}},
		{name: "container sets it without a pod profile", envoy: sc(localhost(httpgateway.SeccompProfile)), want: []string{"dirs", "processor", "debug"}},
		{name: "security context without a profile keeps the pod's", podProfile: localhost(httpgateway.SeccompProfile), envoy: &corev1.SecurityContext{}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			pod := proxyTestPod("gw-a", "kubescape", "node-a", gatewayLabels, corev1.PodRunning)
			if tt.podProfile != nil {
				pod.Spec.SecurityContext = &corev1.PodSecurityContext{SeccompProfile: tt.podProfile}
			}
			pod.Spec.InitContainers = []corev1.Container{{Name: "dirs", SecurityContext: tt.init}}
			pod.Spec.Containers = []corev1.Container{{Name: "envoy", SecurityContext: tt.envoy}, {Name: "processor", SecurityContext: tt.processor}}
			pod.Spec.EphemeralContainers = []corev1.EphemeralContainer{{EphemeralContainerCommon: corev1.EphemeralContainerCommon{Name: "debug", SecurityContext: tt.ephemeral}}}
			if got := compatSyscallContainers(pod); !slices.Equal(got, tt.want) {
				t.Errorf("got %v, want %v", got, tt.want)
			}
		})
	}
}

func TestUsesNetNSConnector(t *testing.T) {
	hostPath := func(name, path string) corev1.Volume {
		return corev1.Volume{Name: name, VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: path}}}
	}
	mount := func(name, subPath string) []corev1.VolumeMount {
		return []corev1.VolumeMount{{Name: name, MountPath: "/x", SubPath: subPath}}
	}
	for _, tt := range []struct {
		name      string
		volume    corev1.Volume
		init      []corev1.VolumeMount
		envoy     []corev1.VolumeMount
		ephemeral []corev1.VolumeMount
		want      bool
	}{
		{name: "the chart's mount", volume: hostPath("c", netnsConnectorDir), envoy: mount("c", ""), want: true},
		{name: "host root", volume: hostPath("c", "/"), envoy: mount("c", ""), want: true},
		{name: "a directory above", volume: hostPath("c", "/run"), envoy: mount("c", ""), want: true},
		{name: "subPath to it", volume: hostPath("c", "/run"), envoy: mount("c", "kubescape-sandbox-connector"), want: true},
		{name: "subPath elsewhere", volume: hostPath("c", "/run"), envoy: mount("c", "kubescape-sandbox"), want: false},
		{name: "another host path", volume: hostPath("c", "/run/kubescape-sandbox"), envoy: mount("c", ""), want: false},
		{name: "declared, not mounted", volume: hostPath("c", netnsConnectorDir), want: false},
		{name: "not a host path", volume: corev1.Volume{Name: "c", VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}}}, envoy: mount("c", ""), want: false},
		{name: "init container", volume: hostPath("c", netnsConnectorDir), init: mount("c", ""), want: true},
		{name: "ephemeral container", volume: hostPath("c", netnsConnectorDir), ephemeral: mount("c", ""), want: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			pod := proxyTestPod("gw-a", "kubescape", "node-a", gatewayLabels, corev1.PodRunning)
			pod.Spec.Volumes = []corev1.Volume{tt.volume}
			pod.Spec.InitContainers = []corev1.Container{{Name: "dirs", VolumeMounts: tt.init}}
			pod.Spec.Containers = []corev1.Container{{Name: "envoy", VolumeMounts: tt.envoy}}
			pod.Spec.EphemeralContainers = []corev1.EphemeralContainer{{EphemeralContainerCommon: corev1.EphemeralContainerCommon{Name: "debug", VolumeMounts: tt.ephemeral}}}
			if got := usesNetNSConnector(pod); got != tt.want {
				t.Errorf("got %v, want %v", got, tt.want)
			}
		})
	}
}

// With the netns upstream, a gateway pod that uses the connector and may make 32-bit system calls counts
// the gateway down; one from before the netns upstream (no connector mount) does not.
func TestGatewayProxySpecNativeOnly(t *testing.T) {
	pod := proxyTestPod("gw-a", "kubescape", "node-a", gatewayLabels, corev1.PodRunning)
	dropAll := &corev1.SecurityContext{Capabilities: &corev1.Capabilities{Drop: []corev1.Capability{"ALL"}}}
	pod.Spec.Containers = []corev1.Container{{Name: "envoy", SecurityContext: dropAll}}
	pod.Spec.SecurityContext = &corev1.PodSecurityContext{SeccompProfile: &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeRuntimeDefault}}
	client := fake.NewSimpleClientset(pod, proxyTestNode("node-a", "10.244.0.0/24", "10.0.1.10"), serviceCIDR("10.96.0.0/12"))
	var reported []error
	g := testGatewayProxy(client, &reported)
	if spec, err := g.spec(context.Background()); err != nil || len(spec.NotReady) != 0 {
		t.Fatalf("without the netns upstream: not ready %v, err %v", spec.NotReady, err)
	}
	g.nativeOnly = true
	if spec, err := g.spec(context.Background()); err != nil || len(spec.NotReady) != 0 {
		t.Fatalf("a pod without the connector mount: not ready %v, err %v", spec.NotReady, err)
	}
	pod.Spec.Volumes = []corev1.Volume{{Name: "netns-connector", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: netnsConnectorDir}}}}
	pod.Spec.Containers[0].VolumeMounts = []corev1.VolumeMount{{Name: "netns-connector", MountPath: netnsConnectorDir, ReadOnly: true}}
	if _, err := client.CoreV1().Pods("kubescape").Update(context.Background(), pod, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	spec, err := g.spec(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(spec.Cgroups) != 1 || len(spec.NotReady) != 1 || !strings.Contains(spec.NotReady[0], "envoy may make 32-bit system calls") ||
		!strings.Contains(spec.NotReady[0], httpgateway.SeccompProfile+" ("+httpgateway.SeccompProfileBPF+" for the processor") {
		t.Errorf("cgroups %v not ready %v", spec.Cgroups, spec.NotReady)
	}
	path := httpgateway.SeccompProfile
	pod.Spec.SecurityContext.SeccompProfile = &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeLocalhost, LocalhostProfile: &path}
	if _, err := client.CoreV1().Pods("kubescape").Update(context.Background(), pod, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	if spec, _ := g.spec(context.Background()); len(spec.NotReady) != 0 {
		t.Errorf("native-only profile: not ready %v", spec.NotReady)
	}
}
