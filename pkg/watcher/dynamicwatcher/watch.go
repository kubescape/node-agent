package dynamicwatcher

import (
	"context"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/kubescape/node-agent/pkg/cooldownqueue"
	"github.com/kubescape/node-agent/pkg/k8sclient"
	"github.com/kubescape/node-agent/pkg/watcher"
	spdxv1beta1 "github.com/kubescape/storage/pkg/generated/clientset/versioned/typed/softwarecomposition/v1beta1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/tools/pager"

	"github.com/cenkalti/backoff/v4"

	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	k8sErrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/watch"
)

const (
	kubescapeCustomResourceGroup = "spdx.softwarecomposition.kubescape.io"
	kubescapeCRDGroup            = "kubescape.io"

	// healthyWatchAge is how long a watch must stay open for the next reconnect to
	// start from the initial delay again. The value is the interval after which
	// client-go's reflector resets its backoff (defaultBackoffReset).
	healthyWatchAge = 2 * time.Minute
)

// resourceVersionGetter is an interface used to get resource version from events.
type resourceVersionGetter interface {
	GetResourceVersion() string
}

type SkipNamespaceFunc func(string) bool

type WatchHandler struct {
	k8sClient                 k8sclient.K8sClientInterface
	storageClient             spdxv1beta1.SpdxV1beta1Interface
	resources                 map[string]watcher.WatchResource
	eventQueues               map[string]*cooldownqueue.CooldownQueue[watch.Event]
	handlers                  []watcher.Watcher
	skipNamespaceFunc         SkipNamespaceFunc
	dynamicNamespaceFiltering bool
}

var errWatchClosed = errors.New("watch channel closed")
var errNotImplemented = errors.New("not implemented")

func NewWatchHandler(k8sClient k8sclient.K8sClientInterface, storageClient spdxv1beta1.SpdxV1beta1Interface, skipNamespaceFunc SkipNamespaceFunc) *WatchHandler {
	return &WatchHandler{
		k8sClient:         k8sClient,
		storageClient:     storageClient,
		resources:         make(map[string]watcher.WatchResource),
		eventQueues:       make(map[string]*cooldownqueue.CooldownQueue[watch.Event]),
		skipNamespaceFunc: skipNamespaceFunc,
	}
}

// EnableDynamicNamespaceFiltering retains metadata for excluded namespaces.
// Monitoring remains gated by Config; metadata must be ready when a namespace
// is included later, even if its existing pods never emit another update.
// Call before Start.
func (wh *WatchHandler) EnableDynamicNamespaceFiltering() {
	wh.dynamicNamespaceFiltering = true
	wh.skipNamespaceFunc = func(string) bool { return false }
}

// seedPods initializes node-local pod metadata and returns the LIST's resource
// version, so the following watch does not miss changes during initialization.
func (wh *WatchHandler) seedPods(ctx context.Context, options metav1.ListOptions) (string, error) {
	pods, err := wh.k8sClient.GetKubernetesClient().CoreV1().Pods("").List(ctx, options)
	if err != nil {
		return "", err
	}
	for i := range pods.Items {
		for _, handler := range wh.handlers {
			handler.AddHandler(ctx, &pods.Items[i])
		}
	}
	return pods.ResourceVersion, nil
}

func (wh *WatchHandler) AddAdaptor(adaptor watcher.Adaptor) {

	// add handler
	wh.handlers = append(wh.handlers, adaptor)

	// add resources to watch
	for _, r := range adaptor.WatchResources() {
		if _, ok := wh.resources[r.GroupVersionResource().String()]; !ok {
			wh.resources[r.GroupVersionResource().String()] = r
			wh.eventQueues[r.GroupVersionResource().String()] = cooldownqueue.NewCooldownQueue[watch.Event](cooldownqueue.DefaultExpiration, cooldownqueue.EvictionInterval)
		}
	}
}

func (wh *WatchHandler) Start(ctx context.Context) {

	for k, v := range wh.resources {
		go func(r string, w watcher.WatchResource) {
			if err := wh.watch(ctx, w, wh.eventQueues[r]); err != nil && ctx.Err() == nil {
				logger.L().Fatal("WatchHandler - failed to watch resource", helpers.Error(err), helpers.String("resource", r))
			}
		}(k, v)
	}
}

func (wh *WatchHandler) watch(ctx context.Context, resource watcher.WatchResource, eventQueue *cooldownqueue.CooldownQueue[watch.Event]) error {
	// for our storage, we need to list all resources and get them one by one
	// as list returns objects with empty spec
	// and watch does not return existing objects
	res := resource.GroupVersionResource()
	opt := resource.ListOptions()

	// List existing objects at startup for storage resources (spdx.softwarecomposition.kubescape.io group)
	needsExistingObjectListing := res.Group == kubescapeCustomResourceGroup

	if needsExistingObjectListing {
		// For storage backend, check if storage client is available
		if res.Group == kubescapeCustomResourceGroup && wh.storageClient == nil {
			// Informative log so operators know why existing storage objects are not being listed.
			logger.L().Info("WatchHandler - storage client not available, skipping listing existing storage objects",
				helpers.String("resource", res.String()))
		} else {
			if err := backoff.RetryNotify(func() error {
				var err error
				opt.ResourceVersion, err = wh.getExistingStorageObjects(ctx, res, opt)
				// If the error indicates the storage client is not implemented/available,
				// treat this as permanent so RetryNotify does not keep retrying.
				if errors.Is(err, errNotImplemented) {
					return backoff.Permanent(err)
				}
				return err
			}, newBackOff(), func(err error, d time.Duration) {
				logger.L().Debug("WatchHandler - get existing objects", helpers.Error(err),
					helpers.String("retry in", d.String()))
			}); err != nil {
				return fmt.Errorf("giving up get existing objects: %w", err)
			}
		}
	}

	if wh.dynamicNamespaceFiltering && res.Group == "" && res.Resource == "pods" {
		if err := backoff.Retry(func() error {
			var err error
			opt.ResourceVersion, err = wh.seedPods(ctx, opt)
			return err
		}, backoff.WithContext(newBackOff(), ctx)); err != nil {
			return err
		}
	}

	go wh.watchRetry(ctx, res, opt, eventQueue)

	// process events
	for event := range eventQueue.ResultChan() {
		// skip non-objects
		if event.Object == nil {
			continue
		}
		obj := event.Object
		for _, handler := range wh.handlers {
			switch event.Type {
			case watch.Added:
				handler.AddHandler(ctx, obj)
			case watch.Modified:
				handler.ModifyHandler(ctx, obj)
			case watch.Deleted:
				handler.DeleteHandler(ctx, obj)
			}
		}
	}
	return nil
}

func (wh *WatchHandler) Stop(_ context.Context) {
	for _, q := range wh.eventQueues {
		q.Stop()
	}
}

func (wh *WatchHandler) chooseWatcher(res schema.GroupVersionResource, opts metav1.ListOptions) (watch.Interface, error) {
	switch res.Resource {
	case "pods":
		return wh.k8sClient.GetKubernetesClient().CoreV1().Pods("").Watch(context.Background(), opts)
	case "runtimerulealertbindings":
		return wh.k8sClient.GetDynamicClient().Resource(res).Namespace("").Watch(context.Background(), opts)
	case "rules":
		return wh.k8sClient.GetDynamicClient().Resource(res).Namespace("").Watch(context.Background(), opts)
	case "operatorcommands":
		return wh.k8sClient.GetDynamicClient().Resource(res).Namespace("").Watch(context.Background(), opts)
	default:
		// Make sure the resource version is not our storage, if so we panic.
		if res.Group == kubescapeCustomResourceGroup {
			return nil, fmt.Errorf("resource must use the storage client %s: %w", res.Resource, errNotImplemented)
		}

		return wh.k8sClient.GetDynamicClient().Resource(res).Watch(context.Background(), opts)
	}
}

func (wh *WatchHandler) watchRetry(_ context.Context, res schema.GroupVersionResource, watchOpts metav1.ListOptions, eventQueue *cooldownqueue.CooldownQueue[watch.Event]) {
	exitFatal := true
	b := newBackOff()
	if err := backoff.RetryNotify(func() error {
		w, err := wh.chooseWatcher(res, watchOpts)
		if err != nil {
			if k8sErrors.ReasonForError(err) == metav1.StatusReasonNotFound || errors.Is(err, errNotImplemented) {
				exitFatal = false
				return backoff.Permanent(err)
			}
			dropGoneVersion(&watchOpts, err)
			return fmt.Errorf("client resource: %w", err)
		}
		logger.L().Debug("WatchHandler - starting watch", helpers.String("resource", res.Resource))
		// The API server closes every watch after a while, which ends this attempt with
		// an error, and RetryNotify resets the backoff only before the first attempt.
		// Without a reset here, routine closes add up to the maximum delay. A watch
		// that ends sooner does not count, so a failing one still backs off.
		opened := time.Now()
		defer func() {
			if time.Since(opened) >= healthyWatchAge {
				b.Reset()
			}
		}()
		for {
			event, chanActive := <-w.ResultChan()
			resumeFrom(&watchOpts, event)
			if eventQueue.Closed() {
				exitFatal = false // Intentional shutdown must not bypass deferred cleanup.
				w.Stop()
				return backoff.Permanent(errors.New("event queue closed"))
			}
			if !chanActive {
				// channel closed, retry
				return errWatchClosed
			}
			if event.Type == watch.Error {
				return fmt.Errorf("watch error: %s", event.Object)
			}
			obj := event.Object.(metav1.Object)
			// Skip namespace filtering for kubescape.io CRDs (rules, operatorcommands)
			// @amirmalka @amitschendel
			skipNamespaceFiltering := res.Group == kubescapeCRDGroup
			if !skipNamespaceFiltering && wh.skipNamespaceFunc(obj.GetNamespace()) {
				continue
			}
			eventQueue.Enqueue(event, watcher.MakeEventKey(event))
		}
	}, b, func(err error, d time.Duration) {
		if !errors.Is(err, errWatchClosed) {
			logger.L().Debug("WatchHandler - watch", helpers.Error(err),
				helpers.String("resource", res.Resource),
				helpers.String("retry in", d.String()))
		}
	}); err != nil {
		logger.L().Debug("WatchHandler - giving up watch", helpers.Error(err),
			helpers.String("resource", res.String()))
		if exitFatal {
			os.Exit(1)
		}
	}
}

// resumeFrom records where the next watch resumes, the way client-go's RetryWatcher does
// (https://github.com/kubernetes/client-go/blob/5a0a4247921dd9e72d158aaa6c1ee124aba1da80/tools/watch/retrywatcher.go#L157):
// at the version of the last object received, or from the current state when the server
// says that version is gone. An error event carries a Status, not an object, and its
// empty version is not a place to resume: taking it restarted the watch from scratch
// after any error and replayed every object.
func resumeFrom(opts *metav1.ListOptions, event watch.Event) {
	switch event.Type {
	case watch.Added, watch.Modified, watch.Deleted, watch.Bookmark:
		if metaObject, ok := event.Object.(resourceVersionGetter); ok {
			opts.ResourceVersion = metaObject.GetResourceVersion()
		}
	case watch.Error:
		dropGoneVersion(opts, k8sErrors.FromObject(event.Object))
	}
}

// dropGoneVersion forgets the resume version when err says the server no longer has it,
// whether the server said so in an event or by refusing the watch request itself.
func dropGoneVersion(opts *metav1.ListOptions, err error) {
	if k8sErrors.IsResourceExpired(err) || k8sErrors.IsGone(err) {
		opts.ResourceVersion = ""
	}
}

func (wh *WatchHandler) chooseLister(res schema.GroupVersionResource, opts metav1.ListOptions) (runtime.Object, error) {
	switch res.Resource {
	case "pods":
		return wh.k8sClient.GetKubernetesClient().CoreV1().Pods("").List(context.Background(), opts)
	case "runtimerulealertbindings":
		return wh.k8sClient.GetDynamicClient().Resource(res).Namespace("").List(context.Background(), opts)
	case "operatorcommands":
		return wh.k8sClient.GetDynamicClient().Resource(res).Namespace("").List(context.Background(), opts)
	default:
		// Make sure the resource version is not our storage, if so we panic.
		if res.Group == kubescapeCustomResourceGroup {
			return nil, fmt.Errorf("resource must use the storage client %s: %w", res.Resource, errNotImplemented)
		}

		return wh.k8sClient.GetDynamicClient().Resource(res).List(context.Background(), opts)
	}
}

func (wh *WatchHandler) getExistingStorageObjects(ctx context.Context, res schema.GroupVersionResource, watchOpts metav1.ListOptions) (string, error) {
	logger.L().Debug("WatchHandler - getting existing objects from storage", helpers.String("resource", res.Resource))
	list := pager.New(func(ctx context.Context, opts metav1.ListOptions) (runtime.Object, error) {
		return wh.chooseLister(res, opts)
	})
	var resourceVersion string
	if err := list.EachListItem(context.Background(), watchOpts, func(obj runtime.Object) error {
		meta := obj.(metav1.Object)
		resourceVersion = meta.GetResourceVersion()
		if wh.skipNamespaceFunc(meta.GetNamespace()) {
			return nil
		}
		for _, handler := range wh.handlers {
			handler.AddHandler(ctx, obj)
		}
		return nil
	}); err != nil {
		return "", fmt.Errorf("list resources: %w", err)
	}
	// set resource version to watch from
	return resourceVersion, nil
}

func newBackOff() backoff.BackOff {
	b := backoff.NewExponentialBackOff()
	// never stop retrying (unless PermanentError is returned)
	b.MaxElapsedTime = 0
	return b
}
