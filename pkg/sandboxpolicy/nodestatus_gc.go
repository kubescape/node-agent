package sandboxpolicy

import (
	"context"
	"fmt"
	"time"

	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/wait"
	"k8s.io/client-go/dynamic"
	coordination "k8s.io/client-go/kubernetes/typed/coordination/v1"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/leaderelection"
	"k8s.io/client-go/tools/leaderelection/resourcelock"
)

// NodeStatusGCLease is the Lease that elects the one agent that removes reports of removed nodes.
const NodeStatusGCLease = "kubescape-sandbox-nodestatus-gc"

const (
	nodeStatusGCInterval = 10 * time.Minute
	nodeStatusGCTimeout  = 30 * time.Second // per request, through the client config
	nodeStatusGCPage     = 500
)

var nodeGVR = schema.GroupVersionResource{Version: "v1", Resource: "nodes"}

// CollectNodeStatuses deletes the SandboxPolicyNodeStatus reports of nodes that no longer exist.
// The policy ownerReference cannot do it: Kubernetes keeps an object while any owner exists.
func CollectNodeStatuses(ctx context.Context, client dynamic.Interface) (int, error) {
	// alive caches each node UID's verdict for this pass.
	alive := map[types.UID]bool{}
	if err := eachPage(ctx, client.Resource(nodeGVR), func(node *unstructured.Unstructured) {
		alive[node.GetUID()] = true
	}); err != nil {
		return 0, fmt.Errorf("list Nodes: %w", err)
	}
	// An empty inventory is never proof that every node is gone.
	if len(alive) == 0 {
		return 0, nil
	}
	deleted := 0
	err := eachPage(ctx, client.Resource(NodeStatusGVR), func(report *unstructured.Unstructured) {
		name, _, _ := unstructured.NestedString(report.Object, "spec", "nodeRef", "name")
		uid, _, _ := unstructured.NestedString(report.Object, "spec", "nodeRef", "uid")
		nodeUID := types.UID(uid)
		if name == "" || nodeUID == "" {
			return
		}
		live, seen := alive[nodeUID]
		if !seen {
			// A fresh lookup covers a node created after the inventory; a failed one keeps the node for this pass.
			gone, err := nodeGone(ctx, client, name, nodeUID)
			if err != nil {
				logger.L().Warning("node status cleanup: node lookup failed", helpers.String("node", name), helpers.Error(err))
			}
			live = err != nil || !gone
			alive[nodeUID] = live
		}
		if live {
			return
		}
		if err := deleteReport(ctx, client, report); err != nil {
			logger.L().Warning("node status cleanup: delete failed", helpers.String("namespace", report.GetNamespace()),
				helpers.String("name", report.GetName()), helpers.Error(err))
			return
		}
		deleted++
	})
	if err != nil {
		return deleted, fmt.Errorf("list node statuses: %w", err)
	}
	return deleted, nil
}

// eachPage calls fn on every object, one page at a time. It lists again from the start when the continue token expires.
func eachPage(ctx context.Context, client dynamic.NamespaceableResourceInterface, fn func(*unstructured.Unstructured)) error {
	options := metav1.ListOptions{Limit: nodeStatusGCPage}
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		page, err := client.List(ctx, options)
		if apierrors.IsResourceExpired(err) && options.Continue != "" {
			options.Continue = ""
			continue
		}
		if err != nil {
			return err
		}
		for i := range page.Items {
			fn(&page.Items[i])
		}
		options.Continue = page.GetContinue()
		if options.Continue == "" {
			return nil
		}
	}
}

// nodeGone is true when no Node has that name, or the Node with that name is a newer one.
func nodeGone(ctx context.Context, client dynamic.Interface, name string, uid types.UID) (bool, error) {
	node, err := client.Resource(nodeGVR).Get(ctx, name, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	return node.GetUID() != uid, nil
}

func deleteReport(ctx context.Context, client dynamic.Interface, report *unstructured.Unstructured) error {
	uid, version := report.GetUID(), report.GetResourceVersion()
	// Never issue an unconditional delete.
	if uid == "" || version == "" {
		return fmt.Errorf("missing UID or resourceVersion")
	}
	err := client.Resource(NodeStatusGVR).Namespace(report.GetNamespace()).Delete(ctx, report.GetName(),
		metav1.DeleteOptions{Preconditions: &metav1.Preconditions{UID: &uid, ResourceVersion: &version}})
	if apierrors.IsNotFound(err) || apierrors.IsConflict(err) {
		return nil
	}
	return err
}

// NodeStatusGC runs CollectNodeStatuses on the one agent that holds NodeStatusGCLease.
type NodeStatusGC struct {
	Client    dynamic.Interface
	Leases    coordination.LeasesGetter
	Namespace string
	Identity  string
	Interval  time.Duration
}

// NewNodeStatusGC builds its own clients, so a long cleanup never uses the agent's rate limit.
func NewNodeStatusGC(config *rest.Config, namespace, nodeName string) (NodeStatusGC, error) {
	config = rest.CopyConfig(config)
	config.QPS, config.Burst, config.Timeout = 5, 10, nodeStatusGCTimeout
	client, err := dynamic.NewForConfig(config)
	if err != nil {
		return NodeStatusGC{}, err
	}
	leases, err := coordination.NewForConfig(config)
	if err != nil {
		return NodeStatusGC{}, err
	}
	return NodeStatusGC{Client: client, Leases: leases, Namespace: namespace, Identity: nodeName, Interval: nodeStatusGCInterval}, nil
}

// Run blocks until ctx ends. Two leaders can overlap for a moment; deletes are idempotent.
func (g NodeStatusGC) Run(ctx context.Context) {
	// Without the Lease RBAC, client-go would log a failure every RetryPeriod on every node.
	if _, err := g.Leases.Leases(g.Namespace).Get(ctx, NodeStatusGCLease, metav1.GetOptions{}); apierrors.IsForbidden(err) {
		logger.L().Warning("node status cleanup disabled: no access to its Lease", helpers.Error(err))
		return
	}
	for ctx.Err() == nil {
		elector, err := leaderelection.NewLeaderElector(leaderelection.LeaderElectionConfig{
			Lock: &resourcelock.LeaseLock{
				LeaseMeta:  metav1.ObjectMeta{Name: NodeStatusGCLease, Namespace: g.Namespace},
				Client:     g.Leases,
				LockConfig: resourcelock.ResourceLockConfig{Identity: g.Identity},
			},
			// A slow election is enough for a 10-minute job, and it keeps Lease traffic low on large clusters.
			LeaseDuration: 60 * time.Second, RenewDeadline: 40 * time.Second, RetryPeriod: 15 * time.Second,
			Name:      NodeStatusGCLease,
			Callbacks: leaderelection.LeaderCallbacks{OnStartedLeading: g.collectLoop, OnStoppedLeading: func() {}},
		})
		if err != nil {
			logger.L().Warning("node status cleanup disabled", helpers.Error(err))
			return
		}
		elector.Run(ctx)
		select {
		case <-ctx.Done():
		case <-time.After(2 * time.Second):
		}
	}
}

func (g NodeStatusGC) collectLoop(ctx context.Context) {
	wait.UntilWithContext(ctx, func(ctx context.Context) {
		deleted, err := CollectNodeStatuses(ctx, g.Client)
		if err != nil && ctx.Err() == nil {
			logger.L().Warning("node status cleanup failed; will retry", helpers.Error(err))
		}
		if deleted > 0 {
			logger.L().Info("node status cleanup: deleted reports of removed nodes", helpers.Int("count", deleted))
		}
	}, g.Interval)
}
