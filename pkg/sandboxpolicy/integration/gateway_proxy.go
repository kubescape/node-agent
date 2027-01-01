package integration

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/inspektor-gadget/inspektor-gadget/pkg/utils/host"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy/httpgateway"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/client-go/informers"
	"k8s.io/client-go/kubernetes"
	corelisters "k8s.io/client-go/listers/core/v1"
	"k8s.io/client-go/tools/cache"
)

// gatewayProxy finds the gateway's own pods and the limit on their outbound connections.
type gatewayProxy struct {
	client    kubernetes.Interface
	nodeName  string
	namespace string
	selector  labels.Selector
	allow     []httpgateway.ProxyAllow
	extraDeny []string // sandboxPolicyGatewayProxyDeniedCIDRs
	// pods is the informer cache of the gateway pods (nil: the API server is asked).
	pods corelisters.PodLister
	// podCgroup returns a pod's cgroup path below the cgroup root, or false while it is not known.
	podCgroup func(*corev1.Pod) (string, bool)
	// connector returns the cgroup paths of the netns connector's running container (nil: not wanted).
	connector func(context.Context) ([]string, error)
	// lastConnector is the last connector lookup that succeeded: a failed one (the API server away)
	// keeps it, as the other inputs keep their last state; the kernel checks its guard on every probe.
	lastConnector []string
	// nativeOnly counts the gateway down while a container of a gateway pod that uses the netns
	// connector may make 32-bit system calls.
	nativeOnly bool
	report     func(error)
}

func (s *Service) newGatewayProxy() *gatewayProxy {
	o := s.options.Gateway
	namespace := o.ProxyNamespace
	if namespace == "" {
		namespace = s.options.AgentNamespace
	}
	selector := o.ProxySelector
	if selector == nil {
		selector = labels.Nothing()
	}
	return &gatewayProxy{
		client: s.options.Kubernetes, nodeName: s.options.NodeName, namespace: namespace, selector: selector, allow: o.ProxyAllow, extraDeny: o.ProxyDeniedCIDRs,
		podCgroup: func(pod *corev1.Pod) (string, bool) {
			layout, known, _, _, _ := s.podCgroupLayout()
			if !known {
				return "", false
			}
			path := layout.path(pod.UID, pod.Status.QOSClass)
			return path, path != ""
		},
		connector:  s.connectorCgroups(),
		nativeOnly: o.NetNSUpstream,
		report:     func(err error) { s.report(fmt.Errorf("sandbox gateway redirect: %w", err)) },
	}
}

// connectorCgroups finds the netns connector in node-agent's own pod (nil without the netns upstream).
// The container collection leaves node-agent's own pod out, so the container is found from the pod's
// status and its cgroup below the pod's cgroup.
func (s *Service) connectorCgroups() func(context.Context) ([]string, error) {
	o := s.options.Gateway
	if !o.NetNSUpstream {
		return nil
	}
	root := filepath.Join(host.HostRoot, "sys/fs/cgroup")
	return func(ctx context.Context) ([]string, error) {
		pod, err := s.options.Kubernetes.CoreV1().Pods(s.options.AgentNamespace).Get(ctx, s.options.PodName, metav1.GetOptions{ResourceVersion: "0"})
		if err != nil {
			return nil, fmt.Errorf("node-agent's own pod: %w", err)
		}
		layout, known, _, _, _ := s.podCgroupLayout()
		if !known {
			return nil, nil
		}
		return connectorCgroupPaths(root, pod, o.NetNSConnectorContainer, layout.path(pod.UID, pod.Status.QOSClass))
	}
}

// connectorCgroupPaths returns the cgroup (below root) of the running container name of pod, whose
// cgroup sits below podPath with the container id in its name; none while it does not run.
func connectorCgroupPaths(root string, pod *corev1.Pod, name, podPath string) ([]string, error) {
	var id string
	for _, st := range pod.Status.ContainerStatuses {
		if st.Name == name && st.State.Running != nil {
			_, id, _ = strings.Cut(st.ContainerID, "://")
		}
	}
	if id == "" || podPath == "" {
		return nil, nil
	}
	entries, err := os.ReadDir(filepath.Join(root, podPath))
	if err != nil {
		return nil, fmt.Errorf("pod cgroup of the netns connector: %w", err)
	}
	var out []string
	for _, e := range entries {
		// CRI-O can put the container's monitor (conmon) in the pod's cgroup, with the same id in its name.
		if e.IsDir() && !strings.HasPrefix(e.Name(), "crio-conmon-") && strings.Contains(e.Name(), id) {
			p := path.Join(podPath, e.Name())
			// crun with the systemd driver runs the process in a "container" child of the scope.
			if st, err := os.Stat(filepath.Join(root, p, "container")); err == nil && st.IsDir() {
				p = path.Join(p, "container")
			}
			out = append(out, p)
		}
	}
	if len(out) > 1 {
		return nil, fmt.Errorf("%d cgroups below %s name the netns connector's container %s", len(out), podPath, id)
	}
	return out, nil
}

// watch starts the informer of the gateway pods and waits for it. Cancel ctx to stop it.
func (g *gatewayProxy) watch(ctx context.Context) error {
	pods := informers.NewSharedInformerFactoryWithOptions(g.client, 0, informers.WithNamespace(g.namespace), informers.WithTweakListOptions(func(o *metav1.ListOptions) {
		o.FieldSelector = fields.OneTermEqualSelector("spec.nodeName", g.nodeName).String()
		o.LabelSelector = g.selector.String()
	}))
	podInformer := pods.Core().V1().Pods()
	synced := podInformer.Informer().HasSynced
	pods.Start(ctx.Done())
	waitCtx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	if !cache.WaitForCacheSync(waitCtx.Done(), synced) {
		return fmt.Errorf("the gateway pod cache did not sync")
	}
	g.pods = podInformer.Lister()
	return nil
}

// isGatewayPod reports whether pod is one of the gateway's own pods.
func (g *gatewayProxy) isGatewayPod(pod *corev1.Pod) bool {
	return g != nil && pod.Namespace == g.namespace && g.selector.Matches(labels.Set(pod.Labels))
}

// limitable reports whether a gateway pod looks like the gateway: host network, run by a DaemonSet.
func limitable(pod *corev1.Pod) bool {
	owner := metav1.GetControllerOf(pod)
	return pod.Spec.HostNetwork && owner != nil && owner.Kind == "DaemonSet"
}

// escapeCapabilities could take a gateway pod around its limit: raw and packet
// sockets skip the cgroup socket hooks, BPF or SYS_ADMIN can detach them,
// NET_ADMIN on the host network can rewrite a checked destination (a DNAT rule)
// that outlives the container, and SYS_MODULE can load any kernel code.
var escapeCapabilities = []string{"NET_RAW", "NET_ADMIN", "BPF", "SYS_ADMIN", "SYS_MODULE"}

// hostBPFFS is where node-agent pins the limit's maps and links (root-owned).
const hostBPFFS = "/sys/fs/bpf"

// heldEscapeCapabilities returns "<container>: <capability>" for each escape
// capability a container of the pod could hold, init containers included: what
// one did before the limit was attached can outlive it. A privileged container
// holds all. NET_RAW is in the runtime's default set, so it is held unless
// dropped (by name or ALL); the others are not, so they are held only when
// added (by name or ALL). Names compare case-insensitively, with or without
// the CAP_ prefix. An added BPF is not counted on a non-root container without
// privilege escalation (boundOnly): the runtime's default seccomp profile allows
// bpf(2) only with BPF or SYS_ADMIN in the bounding set, so a pod that reads
// node-agent's maps adds it. A container that mounts the host bpffs gets
// "<container>: host bpffs" unless it is boundOnly, drops ALL and adds nothing
// but BPF: as uid 0 it owns the 0600 pins, and a file capability can make any
// other capability in its bounding set effective (DAC_OVERRIDE, FOWNER, CHOWN,
// SETUID and the like get past the pins' owner and mode).
func heldEscapeCapabilities(pod *corev1.Pod) []string {
	var out []string
	hostPaths := map[string]string{}
	for _, v := range pod.Spec.Volumes {
		if v.HostPath != nil {
			hostPaths[v.Name] = v.HostPath.Path
		}
	}
	bpffs := func(m corev1.VolumeMount) bool {
		path, ok := hostPaths[m.Name]
		if !ok {
			return false
		}
		if m.SubPathExpr != "" {
			return exposesHostBPFFS(path) // expanded by the kubelet: judged by the whole volume
		}
		return exposesHostBPFFS(filepath.Join(path, m.SubPath)) // the API refuses an absolute subPath or ".."
	}
	check := func(name string, sc *corev1.SecurityContext, mounts []corev1.VolumeMount) {
		var add, drop []corev1.Capability
		privileged := false
		if sc != nil {
			privileged = sc.Privileged != nil && *sc.Privileged
			if sc.Capabilities != nil {
				add, drop = sc.Capabilities.Add, sc.Capabilities.Drop
			}
		}
		has := func(list []corev1.Capability, c string) bool {
			return slices.ContainsFunc(list, func(v corev1.Capability) bool {
				n := strings.TrimPrefix(strings.ToUpper(string(v)), "CAP_")
				return n == "ALL" || n == c
			})
		}
		inert := boundOnly(pod, sc)
		for _, c := range escapeCapabilities {
			held := privileged || (has(add, c) && (c != "BPF" || !inert))
			if c == "NET_RAW" && !has(drop, c) {
				held = true
			}
			if held {
				out = append(out, name+": "+c)
			}
		}
		onlyBPF := !slices.ContainsFunc(add, func(v corev1.Capability) bool {
			return strings.TrimPrefix(strings.ToUpper(string(v)), "CAP_") != "BPF"
		})
		dropsAll := slices.ContainsFunc(drop, func(v corev1.Capability) bool { return strings.ToUpper(string(v)) == "ALL" })
		pinsSafe := inert && dropsAll && onlyBPF // no capability that gets past the pins' owner and mode
		if !pinsSafe && slices.ContainsFunc(mounts, bpffs) {
			out = append(out, name+": host bpffs")
		}
	}
	for _, c := range pod.Spec.InitContainers {
		check(c.Name, c.SecurityContext, c.VolumeMounts)
	}
	for _, c := range pod.Spec.Containers {
		check(c.Name, c.SecurityContext, c.VolumeMounts)
	}
	for _, c := range pod.Spec.EphemeralContainers {
		check(c.Name, c.SecurityContext, c.VolumeMounts)
	}
	return out
}

// compatSyscallContainers returns the containers of pod, init and ephemeral ones included, whose
// seccomp profile is not one node-agent writes for the gateway (each allows only the native
// architecture). A container's own profile wins over the pod's.
func compatSyscallContainers(pod *corev1.Pod) []string {
	var podProfile *corev1.SeccompProfile
	if pod.Spec.SecurityContext != nil {
		podProfile = pod.Spec.SecurityContext.SeccompProfile
	}
	var out []string
	check := func(name string, sc *corev1.SecurityContext) {
		p := podProfile
		if sc != nil && sc.SeccompProfile != nil {
			p = sc.SeccompProfile
		}
		if p == nil || p.Type != corev1.SeccompProfileTypeLocalhost || p.LocalhostProfile == nil ||
			(*p.LocalhostProfile != httpgateway.SeccompProfile && *p.LocalhostProfile != httpgateway.SeccompProfileBPF) {
			out = append(out, name)
		}
	}
	for _, c := range pod.Spec.InitContainers {
		check(c.Name, c.SecurityContext)
	}
	for _, c := range pod.Spec.Containers {
		check(c.Name, c.SecurityContext)
	}
	for _, c := range pod.Spec.EphemeralContainers {
		check(c.Name, c.SecurityContext)
	}
	return out
}

// boundOnly reports whether a container is not privileged, runs as an explicit
// non-root user and sets allowPrivilegeEscalation false. An added BPF is then
// in its bounding set, and effective only through a file capability (the
// runtime puts it in the permitted set, so no_new_privs does not stop that).
// Even effective, it reaches only the read-only conns and bindings fds the
// processor's group gets, and bindings is read-only to programs too.
func boundOnly(pod *corev1.Pod, sc *corev1.SecurityContext) bool {
	if sc == nil || (sc.Privileged != nil && *sc.Privileged) || sc.AllowPrivilegeEscalation == nil || *sc.AllowPrivilegeEscalation {
		return false
	}
	uid := sc.RunAsUser
	if uid == nil && pod.Spec.SecurityContext != nil {
		uid = pod.Spec.SecurityContext.RunAsUser
	}
	return uid != nil && *uid > 0
}

// exposesHostBPFFS reports whether the host path shows the host bpffs: it or a directory above or below it.
func exposesHostBPFFS(path string) bool {
	return exposesHostDir(path, hostBPFFS)
}

// exposesHostDir reports whether the host path shows dir: it or a directory above or below it.
func exposesHostDir(path, dir string) bool {
	p := filepath.Clean("/" + path)
	return p == "/" || p == dir || strings.HasPrefix(p, dir+"/") || strings.HasPrefix(dir, p+"/")
}

// netnsConnectorDir is the netns connector's socket directory on the host.
const netnsConnectorDir = "/run/kubescape-sandbox-connector"

// usesNetNSConnector reports whether a container of pod (init and ephemeral ones too) mounts a host
// path that shows the connector's socket directory: only such a pod is run for the netns upstream.
func usesNetNSConnector(pod *corev1.Pod) bool {
	hostPaths := map[string]string{}
	for _, v := range pod.Spec.Volumes {
		if v.HostPath != nil {
			hostPaths[v.Name] = v.HostPath.Path
		}
	}
	shows := func(mounts []corev1.VolumeMount) bool {
		return slices.ContainsFunc(mounts, func(m corev1.VolumeMount) bool {
			path, ok := hostPaths[m.Name]
			if !ok {
				return false
			}
			if m.SubPathExpr != "" {
				return exposesHostDir(path, netnsConnectorDir)
			}
			return exposesHostDir(filepath.Join(path, m.SubPath), netnsConnectorDir)
		})
	}
	for _, c := range slices.Concat(pod.Spec.InitContainers, pod.Spec.Containers) {
		if shows(c.VolumeMounts) {
			return true
		}
	}
	return slices.ContainsFunc(pod.Spec.EphemeralContainers, func(c corev1.EphemeralContainer) bool { return shows(c.VolumeMounts) })
}

func (g *gatewayProxy) listPods(ctx context.Context) ([]*corev1.Pod, error) {
	if g.pods != nil {
		return g.pods.Pods(g.namespace).List(g.selector)
	}
	list, err := g.client.CoreV1().Pods(g.namespace).List(ctx, metav1.ListOptions{
		LabelSelector: g.selector.String(), FieldSelector: fields.OneTermEqualSelector("spec.nodeName", g.nodeName).String(), ResourceVersion: "0",
	})
	if err != nil {
		return nil, err
	}
	out := make([]*corev1.Pod, 0, len(list.Items))
	for i := range list.Items {
		out = append(out, &list.Items[i])
	}
	return out, nil
}

// spec is the manager's Proxy hook. An error keeps what the kernel has.
func (g *gatewayProxy) spec(ctx context.Context) (httpgateway.ProxySpec, error) {
	pods, err := g.listPods(ctx)
	if err != nil {
		return httpgateway.ProxySpec{}, fmt.Errorf("list gateway pods: %w", err)
	}
	var out httpgateway.ProxySpec
	for _, pod := range pods {
		if pod.Spec.NodeName != g.nodeName || !g.isGatewayPod(pod) || pod.Status.Phase == corev1.PodSucceeded || pod.Status.Phase == corev1.PodFailed {
			continue
		}
		if !limitable(pod) {
			// Not attached, and the gateway counts as down while it runs unlimited.
			out.NotReady = append(out.NotReady, fmt.Sprintf("%s/%s matches the gateway selector but is not a host-network DaemonSet pod", pod.Namespace, pod.Name))
			continue
		}
		if held := heldEscapeCapabilities(pod); len(held) > 0 {
			// Still limited, but the limit can be gone around: the gateway counts as down.
			out.NotReady = append(out.NotReady, fmt.Sprintf("gateway pod %s/%s could hold capabilities that bypass its limit (%s); drop ALL", pod.Namespace, pod.Name, strings.Join(held, ", ")))
		}
		// A pod from before the netns upstream (no connector mount) keeps its old profile until it is replaced.
		if g.nativeOnly && usesNetNSConnector(pod) {
			if open := compatSyscallContainers(pod); len(open) > 0 {
				out.NotReady = append(out.NotReady, fmt.Sprintf("gateway pod %s/%s: %s may make 32-bit system calls, which skip the setsockopt guard; use the Localhost seccomp profile %s (%s for the processor, which needs bpf(2))", pod.Namespace, pod.Name, strings.Join(open, ", "), httpgateway.SeccompProfile, httpgateway.SeccompProfileBPF))
			}
		}
		path, ok := g.podCgroup(pod)
		if !ok {
			// Releasing the others now could drop a running pod's limit.
			return httpgateway.ProxySpec{}, fmt.Errorf("gateway pod %s/%s: its cgroup is not known yet", pod.Namespace, pod.Name)
		}
		if pod.DeletionTimestamp != nil {
			out.Terminating = append(out.Terminating, path)
			continue
		}
		out.Cgroups = append(out.Cgroups, path)
		if !containerStarted(pod) {
			out.Starting = append(out.Starting, path)
		}
		if out.Pods == nil {
			out.Pods = map[string]string{}
		}
		out.Pods[string(pod.UID)] = path
	}
	deny, bad := httpgateway.ProxyDenySet(g.extraDeny)
	if len(bad) > 0 {
		g.report(fmt.Errorf("gateway pod limit: denied ranges that do not parse: %v", bad))
		// A deny entry that is not in the kernel is lost protection: the gateway counts as down.
		out.NotReady = append(out.NotReady, fmt.Sprintf("gateway deny list has entries that do not parse: %v", bad))
	}
	if g.connector != nil {
		paths, err := g.connector(ctx)
		if err != nil {
			g.report(fmt.Errorf("netns connector (the last one found stays): %w", err))
			paths = g.lastConnector
		} else {
			g.lastConnector = paths
		}
		out.ConnectorWanted, out.Connector = true, slices.Clone(paths)
	}
	out.Deny = deny
	out.Allow = slices.Clone(g.allow)
	if a, ok := apiServerAllow(); ok {
		out.Allow = append(out.Allow, a)
	}
	return out, nil
}

// containerStarted reports whether any container of pod (init and ephemeral ones too) is or was running: its pod
// cgroup exists then, so a missing one is an error, not a pod still starting.
func containerStarted(pod *corev1.Pod) bool {
	for _, c := range slices.Concat(pod.Status.InitContainerStatuses, pod.Status.ContainerStatuses, pod.Status.EphemeralContainerStatuses) {
		if c.State.Running != nil || c.State.Terminated != nil || c.LastTerminationState.Terminated != nil || c.RestartCount > 0 {
			return true
		}
	}
	return false
}

// apiServerAllow returns the API server address node-agent uses, which the gateway's node controller uses too.
func apiServerAllow() (httpgateway.ProxyAllow, bool) {
	host, port := os.Getenv("KUBERNETES_SERVICE_HOST"), os.Getenv("KUBERNETES_SERVICE_PORT")
	if _, err := strconv.ParseUint(port, 10, 16); err != nil || host == "" {
		return httpgateway.ProxyAllow{}, false
	}
	if _, err := netip.ParseAddr(host); err != nil {
		return httpgateway.ProxyAllow{}, false
	}
	a, err := httpgateway.ParseProxyAllow(net.JoinHostPort(host, port))
	return a, err == nil
}

// nodePods keeps the pods of node, leaving out the gateway's own (host-network DaemonSet pods): they are never bound.
func nodePods(list []corev1.Pod, node string, proxy *gatewayProxy) []*corev1.Pod {
	var out []*corev1.Pod
	for i := range list {
		if list[i].Spec.NodeName == node && (!proxy.isGatewayPod(&list[i]) || !limitable(&list[i])) {
			out = append(out, &list[i])
		}
	}
	return out
}
