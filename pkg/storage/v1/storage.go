package storage

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/cenkalti/backoff/v4"
	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	"github.com/kubescape/node-agent/pkg/config"
	"github.com/kubescape/node-agent/pkg/storage"
	"github.com/kubescape/storage/pkg/apis/softwarecomposition"
	"github.com/kubescape/storage/pkg/apis/softwarecomposition/v1beta1"
	"github.com/kubescape/storage/pkg/generated/clientset/versioned"
	"github.com/kubescape/storage/pkg/generated/clientset/versioned/fake"
	spdxv1beta1 "github.com/kubescape/storage/pkg/generated/clientset/versioned/typed/softwarecomposition/v1beta1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
)

const (
	KubeConfig = "KUBECONFIG"
)

type Storage struct {
	storageClient spdxv1beta1.SpdxV1beta1Interface
	namespace     string
	multiplier    *int // used for testing to multiply the resources by this
	// ready is closed once WaitReady succeeded (nil: no wait, ready).
	ready     chan struct{}
	readyOnce sync.Once
}

var _ storage.ProfileClient = (*Storage)(nil)
var _ storage.ProfileCreator = (*Storage)(nil)
var _ storage.SbomClient = (*Storage)(nil)
var _ storage.StorageClient = (*Storage)(nil)

// CreateStorage builds the storage client and waits for storage to serve
// (WaitReady).
func CreateStorage(namespace string) (*Storage, error) {
	s, err := NewStorage(namespace)
	if err != nil {
		return nil, err
	}
	if err := s.WaitReady(); err != nil {
		return nil, err
	}
	return s, nil
}

// NewStorage builds the storage client without waiting for storage: a call
// fails until storage serves. WaitReady waits for that.
func NewStorage(namespace string) (*Storage, error) {
	var cfg *rest.Config
	kubeconfig := os.Getenv(KubeConfig)
	// use the current context in kubeconfig
	cfg, err := clientcmd.BuildConfigFromFlags("", kubeconfig)
	if err != nil {
		cfg, err = rest.InClusterConfig()
		if err != nil {
			return nil, fmt.Errorf("failed to create K8S Aggregated API Client with err: %v", err)
		}
	}
	// force GRPC
	cfg.AcceptContentTypes = "application/vnd.kubernetes.protobuf"
	cfg.ContentType = "application/vnd.kubernetes.protobuf"
	// The client-go defaults (QPS 5 / Burst 10) starve the reconciler: per-tick
	// CP refresh GETs plus profile operations exceed 5 QPS on busy nodes,
	// causing queued waiters to expire on context deadlines.
	cfg.QPS = 50
	cfg.Burst = 100

	clientset, err := versioned.NewForConfig(cfg)
	if err != nil {
		return nil, fmt.Errorf("failed to create K8S Aggregated API Client with err: %v", err)
	}

	return &Storage{
		storageClient: clientset.SpdxV1beta1(),
		namespace:     namespace,
		multiplier:    getMultiplier(),
		ready:         make(chan struct{}),
	}, nil
}

// Ready is closed once WaitReady succeeded (storage.ReadyNotifier).
func (sc *Storage) Ready() <-chan struct{} {
	return sc.ready
}

// WaitReady waits for storage to be ready: 60 tries 5 s apart, then an error.
// It probes ContainerProfiles — the unified profile resource — not
// ApplicationProfiles, which no longer exists in storage.
func (sc *Storage) WaitReady() error {
	err := waitForStorage(func(ctx context.Context) error {
		_, err := sc.storageClient.ContainerProfiles("default").List(ctx, metav1.ListOptions{Limit: 1})
		return err
	}, storageProbeTimeout, backoff.WithMaxRetries(backoff.NewConstantBackOff(5*time.Second), 60))
	if err == nil && sc.ready != nil {
		sc.readyOnce.Do(func() { close(sc.ready) })
	}
	return err
}

// storageProbeTimeout bounds each readiness probe, under the 5 s retry
// interval: a hung call cannot stretch the wait.
const storageProbeTimeout = 4 * time.Second

func waitForStorage(probe func(context.Context) error, timeout time.Duration, b backoff.BackOff) error {
	if err := backoff.RetryNotify(func() error {
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		return probe(ctx)
	}, b, func(err error, d time.Duration) {
		logger.L().Info("waiting for storage to be ready", helpers.Error(err), helpers.String("retry in", d.String()))
	}); err != nil {
		return fmt.Errorf("too many retries waiting for storage: %w", err)
	}
	return nil
}

func CreateFakeStorage(namespace string) (*Storage, error) {
	return &Storage{
		storageClient: fake.NewSimpleClientset().SpdxV1beta1(),
		namespace:     namespace,
		multiplier:    getMultiplier(),
	}, nil
}

func (sc *Storage) CreateSBOM(SBOM *v1beta1.SBOMSyft) (*v1beta1.SBOMSyft, error) {
	return sc.storageClient.SBOMSyfts(sc.namespace).Create(context.Background(), SBOM, metav1.CreateOptions{})
}

func (sc *Storage) GetSBOMMeta(name string) (*v1beta1.SBOMSyft, error) {
	return sc.storageClient.SBOMSyfts(sc.namespace).Get(context.Background(), name, metav1.GetOptions{ResourceVersion: softwarecomposition.ResourceVersionMetadata})
}

func (sc *Storage) GetStorageClient() spdxv1beta1.SpdxV1beta1Interface {
	return sc.storageClient
}

func (sc *Storage) ReplaceSBOM(SBOM *v1beta1.SBOMSyft) (*v1beta1.SBOMSyft, error) {
	return sc.storageClient.SBOMSyfts(sc.namespace).Update(context.Background(), SBOM, metav1.UpdateOptions{})
}

func (sc *Storage) PatchSBOMAnnotations(name string, annotations map[string]any) (*v1beta1.SBOMSyft, error) {
	patch, err := json.Marshal(map[string]any{
		"metadata": map[string]any{
			"annotations": annotations,
		},
	})
	if err != nil {
		return nil, err
	}
	return sc.storageClient.SBOMSyfts(sc.namespace).Patch(context.Background(), name, types.MergePatchType, patch, metav1.PatchOptions{})
}

func (sc *Storage) modifyName(n string) string {
	if sc.multiplier != nil {
		return fmt.Sprintf("%s-%d", n, *sc.multiplier)
	}
	return n
}

func (sc *Storage) modifyNameP(n *string) {
	if sc.multiplier != nil {
		*n = fmt.Sprintf("%s-%d", *n, *sc.multiplier)
	}
}

func (sc *Storage) revertNameP(n *string) {
	if sc.multiplier != nil {
		*n = strings.TrimSuffix(*n, fmt.Sprintf("-%d", *sc.multiplier))
	}
}

func getMultiplier() *int {
	if m := os.Getenv("MULTIPLY"); m != "true" {
		return nil
	}
	podName := os.Getenv(config.PodNameEnvVar)
	s := strings.Split(podName, "-")
	if len(s) > 0 {
		if m, err := strconv.Atoi(s[len(s)-1]); err == nil {
			return &m
		}
	}
	return nil
}

// CreateSeccompProfileClient creates the appropriate SeccompProfileClient based on config
// For "crd" backend, uses the dynamic client to interact with kubescape.io/v1beta1 CRDs
// For "storage" backend (default), uses the typed storage client for spdx.softwarecomposition.kubescape.io/v1beta1
func CreateSeccompProfileClient(backend string, storageClient spdxv1beta1.SpdxV1beta1Interface, dynamicClient dynamic.Interface) storage.SeccompProfileClient {
	if backend == config.SeccompBackendCRD {
		return NewCRDSeccompProfileClient(dynamicClient)
	}
	return NewStorageSeccompProfileClient(storageClient)
}
