//go:build !linux

package hostfimsensor

import (
	"errors"

	"github.com/kubescape/node-agent/pkg/exporters"
)

// ErrNotSupported is returned by the constructors that need Linux.
var ErrNotSupported = errors.New("host FIM sensor: not supported on this platform")

// NewHostFimSensorWithBackend has no backend outside Linux (fanotify and the
// periodic scanner read Linux file metadata).
func NewHostFimSensorWithBackend(
	hostPath string,
	config HostFimConfig,
	exporter exporters.Exporter,
) (HostFimSensor, error) {
	return nil, ErrNotSupported
}
