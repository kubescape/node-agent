package objectcache

import (
	"fmt"
	"iter"
	"maps"
	"strings"
	"sync"
	"time"

	"github.com/armosec/armoapi-go/armotypes"
	"github.com/google/go-containerregistry/pkg/name"
	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	"github.com/kubescape/k8s-interface/instanceidhandler"
	helpersv1 "github.com/kubescape/k8s-interface/instanceidhandler/v1/helpers"
	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/kubescape/node-agent/pkg/utils"
	v1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/validate/content"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

type ContainerType int

const (
	// ContainerType represents the type of container in a pod
	Unknown = iota
	Container
	InitContainer
	EphemeralContainer
)

type WatchedContainerStatus string

const (
	// WatchedContainerStatus represents the status of a watched container
	WatchedContainerStatusInitializing WatchedContainerStatus = helpersv1.Initializing
	WatchedContainerStatusReady        WatchedContainerStatus = helpersv1.Learning
	WatchedContainerStatusCompleted    WatchedContainerStatus = helpersv1.Completed
	WatchedContainerStatusFailed       WatchedContainerStatus = helpersv1.Failed

	WatchedContainerStatusMissingRuntime WatchedContainerStatus = helpersv1.MissingRuntime
	WatchedContainerStatusTooLarge       WatchedContainerStatus = helpersv1.TooLarge
	// Rejected means storage permanently refused the report; no completed baseline exists.
	WatchedContainerStatusRejected WatchedContainerStatus = "rejected"
)

type WatchedContainerCompletionStatus string

const (
	// WatchedContainerCompletionStatus represents the completion status of a watched container
	WatchedContainerCompletionStatusPartial WatchedContainerCompletionStatus = helpersv1.Partial
	WatchedContainerCompletionStatusFull    WatchedContainerCompletionStatus = helpersv1.Full
)

func (c ContainerType) String() string {
	return [...]string{"unknown", "containers", "initContainers", "ephemeralContainers"}[c]
}

type WatchedContainerData struct {
	InstanceID            instanceidhandler.IInstanceID
	UpdateDataTicker      *time.Ticker
	SyncChannel           chan error
	AckChan               chan struct{}
	ParentResourceVersion string
	ContainerID           string
	PodName               string
	PodUID                string // UID of the Pod fetched to derive this metadata.
	Namespace             string
	ImageTag              string
	ImageID               string
	Wlid                  string
	WorkloadUID           string // UID of the top-level workload (from WLID)
	// WorkloadLabels holds the labels of the top-level workload, read once when
	// the container starts. Nil when the workload is the pod itself. Non-nil
	// whenever it is not, also when the workload has no labels (an empty map).
	WorkloadLabels      map[string]string
	ContainerType       ContainerType
	ContainerIndex      int
	ContainerInfos      map[ContainerType][]ContainerInfo
	NsMntId             uint64
	InitialDelayExpired bool
	// statusMu guards status and completionStatus. Both are read and written
	// from several goroutines at once — the monitoring loop sets them on every
	// tick and at termination, while deleteContainer sets them from the
	// container callback — and they are string-typed, so an unsynchronised
	// write is not a single store. A torn read yields a status that matches
	// nothing, and this is the field that decides whether a profile is stamped
	// completed. Caught by the race detector, intermittently: two of eight
	// runs.
	statusMu                sync.RWMutex
	status                  WatchedContainerStatus
	completionStatus        WatchedContainerCompletionStatus
	ParentWorkloadSelector  *metav1.LabelSelector
	SeccompProfilePath      *string
	PreRunningContainer     bool
	LateAdmission           bool // Monitoring started after namespace inclusion, missing earlier activity.
	SeriesID                string
	PreviousReportTimestamp time.Time
	CurrentReportTimestamp  time.Time
	UserDefinedProfile      string
	LabelOverrides          map[string]string // optional label overrides applied after GetLabels()
	LearningPeriod          time.Duration
}

type ContainerInfo struct {
	Name     string
	ImageTag string
	ImageID  string
}

func formatDuration(d time.Duration) string {
	s := d.String()
	s = strings.Replace(s, "m0s", "m", 1)
	s = strings.Replace(s, "h0m", "h", 1)
	return s
}

func CloudMetadataAnnotations(cloudMetadata *armotypes.CloudMetadata) map[string]string {
	out := map[string]string{}
	if cloudMetadata == nil {
		return out
	}
	for k, v := range map[string]string{
		helpersv1.HostTypeMetadataKey:               string(cloudMetadata.HostType),
		helpersv1.HostIDMetadataKey:                 cloudMetadata.MachineID,
		helpersv1.ClusterMetadataKey:                cloudMetadata.ClusterName,
		helpersv1.CloudAccountIdentifierMetadataKey: cloudMetadata.AccountID,
		helpersv1.RegionMetadataKey:                 cloudMetadata.Region,
	} {
		if v != "" {
			out[k] = v
		}
	}
	return out
}

func GetLabels(cloudMetadata *armotypes.CloudMetadata, watchedContainer *WatchedContainerData, stripContainer bool) map[string]string {
	labels := watchedContainer.InstanceID.GetLabels()
	labels[helpersv1.LearningPeriodMetadataKey] = formatDuration(watchedContainer.LearningPeriod)
	// Apply label overrides
	maps.Copy(labels, watchedContainer.LabelOverrides)
	if watchedContainer.ParentResourceVersion != "" {
		labels[helpersv1.ResourceVersionMetadataKey] = watchedContainer.ParentResourceVersion
	}
	if cloudMetadata != nil {
		labels[helpersv1.HostTypeMetadataKey] = string(cloudMetadata.HostType)
		if machineID := cloudMetadata.MachineID; machineID != "" {
			labels[helpersv1.HostIDMetadataKey] = machineID
		}
		if clusterName := cloudMetadata.ClusterName; clusterName != "" {
			labels[helpersv1.ClusterMetadataKey] = clusterName
		}
		if accountID := cloudMetadata.AccountID; accountID != "" {
			labels[helpersv1.CloudAccountIdentifierMetadataKey] = accountID
		}
		if region := cloudMetadata.Region; region != "" {
			labels[helpersv1.RegionMetadataKey] = region
		}
	}
	// Sanitize labels
	for i := range labels {
		if labels[i] == "" || (stripContainer && i == helpersv1.ContainerNameMetadataKey) {
			delete(labels, i)
			continue
		}
		if errs := content.IsLabelValue(labels[i]); len(errs) != 0 {
			logger.L().Debug("GetLabels - label is not valid", helpers.String("label", labels[i]))
			for j := range errs {
				logger.L().Debug("GetLabels - label err description", helpers.String("Err: ", errs[j]))
			}
			delete(labels, i)
		}
	}
	return labels
}

// IsTerminal reports whether the status represents a terminal lifecycle state.
func (s WatchedContainerStatus) IsTerminal() bool {
	switch s {
	case WatchedContainerStatusCompleted,
		WatchedContainerStatusFailed,
		WatchedContainerStatusMissingRuntime,
		WatchedContainerStatusTooLarge,
		WatchedContainerStatusRejected:
		return true
	default:
		return false
	}
}

func (watchedContainer *WatchedContainerData) GetStatus() WatchedContainerStatus {
	watchedContainer.statusMu.RLock()
	defer watchedContainer.statusMu.RUnlock()
	return watchedContainer.status
}

// IsTerminal reports whether the container has reached a terminal status.
func (watchedContainer *WatchedContainerData) IsTerminal() bool {
	watchedContainer.statusMu.RLock()
	defer watchedContainer.statusMu.RUnlock()
	return watchedContainer.status.IsTerminal()
}

func (watchedContainer *WatchedContainerData) GetCompletionStatus() WatchedContainerCompletionStatus {
	watchedContainer.statusMu.RLock()
	defer watchedContainer.statusMu.RUnlock()
	return watchedContainer.completionStatus
}

func (watchedContainer *WatchedContainerData) SetStatus(newStatus WatchedContainerStatus) {
	watchedContainer.statusMu.Lock()
	defer watchedContainer.statusMu.Unlock()
	watchedContainer.status = newStatus
}

// SetReadyUnlessTerminal sets the container status to Ready unless it has already
// reached a terminal state (Completed, Failed, MissingRuntime, TooLarge, Rejected).
// It reports whether the status was updated to Ready.
func (watchedContainer *WatchedContainerData) SetReadyUnlessTerminal() bool {
	watchedContainer.statusMu.Lock()
	defer watchedContainer.statusMu.Unlock()
	if watchedContainer.status.IsTerminal() {
		return false
	}
	watchedContainer.status = WatchedContainerStatusReady
	return true
}

func (watchedContainer *WatchedContainerData) SetCompletionStatus(newStatus WatchedContainerCompletionStatus) {
	watchedContainer.statusMu.Lock()
	defer watchedContainer.statusMu.Unlock()
	watchedContainer.completionStatus = newStatus
}

func (watchedContainer *WatchedContainerData) SetContainerInfo(wl workloadinterface.IWorkload, containerName string) error {
	labels := wl.GetPodLabels()
	// check for user defined profile
	if userDefinedProfile, ok := labels[helpersv1.UserDefinedProfileMetadataKey]; ok {
		if userDefinedProfile != "" {
			logger.L().Info("container has a user defined profile",
				helpers.String("profile", userDefinedProfile),
				helpers.String("container", containerName),
				helpers.String("workload", wl.GetName()))
			watchedContainer.UserDefinedProfile = userDefinedProfile
		}
	}
	podSpec, err := wl.GetPodSpec()
	if err != nil {
		return fmt.Errorf("failed to get pod spec: %w", err)
	}
	podStatus, err := wl.GetPodStatus()
	if err != nil {
		return fmt.Errorf("failed to get pod status: %w", err)
	}
	// check pod level seccomp profile (might be overridden at container level)
	if podSpec.SecurityContext != nil && podSpec.SecurityContext.SeccompProfile != nil {
		watchedContainer.SeccompProfilePath = podSpec.SecurityContext.SeccompProfile.LocalhostProfile
	}
	// fill container infos
	if watchedContainer.ContainerInfos == nil {
		watchedContainer.ContainerInfos = make(map[ContainerType][]ContainerInfo)
	}
	checkContainers := func(containers iter.Seq2[int, v1.Container], containerStatuses []v1.ContainerStatus, containerType ContainerType) error {
		statusesMap := utils.MapContainerStatuses(containerStatuses)
		var containersInfo []ContainerInfo
		for i, c := range containers {
			normalizedImageName := normalizeImageName(c.Image)
			containersInfo = append(containersInfo, ContainerInfo{
				Name:     c.Name,
				ImageTag: normalizedImageName,
				ImageID:  statusesMap[c.Name].ImageID,
			})
			if c.Name == containerName {
				watchedContainer.ContainerIndex = i
				watchedContainer.ContainerType = containerType
				if c.SecurityContext != nil && c.SecurityContext.SeccompProfile != nil {
					watchedContainer.SeccompProfilePath = c.SecurityContext.SeccompProfile.LocalhostProfile
				}
				watchedContainer.ImageTag = normalizedImageName
				watchedContainer.ImageID = statusesMap[c.Name].ImageID
			}
		}
		watchedContainer.ContainerInfos[containerType] = containersInfo
		return nil
	}
	// containers
	if err := checkContainers(containersIterator(podSpec.Containers), podStatus.ContainerStatuses, Container); err != nil {
		return err
	}
	// initContainers
	if err := checkContainers(containersIterator(podSpec.InitContainers), podStatus.InitContainerStatuses, InitContainer); err != nil {
		return err
	}
	// ephemeralContainers
	if err := checkContainers(ephemeralContainersIterator(podSpec.EphemeralContainers), podStatus.EphemeralContainerStatuses, EphemeralContainer); err != nil {
		return err
	}
	return nil
}

func containersIterator(c []v1.Container) iter.Seq2[int, v1.Container] {
	return func(yield func(int, v1.Container) bool) {
		for i := range c {
			if !yield(i, c[i]) {
				return
			}
		}
	}
}

func ephemeralContainersIterator(c []v1.EphemeralContainer) iter.Seq2[int, v1.Container] {
	return func(yield func(int, v1.Container) bool) {
		for i := range c {
			if !yield(i, v1.Container(c[i].EphemeralContainerCommon)) {
				return
			}
		}
	}
}

func normalizeImageName(image string) string {
	ref, err := name.ParseReference(image)
	if err != nil {
		logger.L().Debug("failed to parse image reference", helpers.Error(err), helpers.String("image", image))
		return image
	}
	// docker.io is parsed as index.docker.io. Rename only the registry, so
	// a repository or tag that contains "index.docker.io" keeps it.
	registry := ref.Context().RegistryStr()
	if registry == name.DefaultRegistry {
		registry = "docker.io"
	}
	separator := ":"
	if _, ok := ref.(name.Digest); ok {
		separator = "@"
	}
	return registry + "/" + ref.Context().RepositoryStr() + separator + ref.Identifier()
}
