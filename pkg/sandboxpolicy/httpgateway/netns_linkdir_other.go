//go:build !linux

package httpgateway

import "errors"

// ErrNotSupported is returned where the gateway needs Linux.
var ErrNotSupported = errors.New("httpgateway: not supported on this platform")

// ensureLinkDir needs Linux file ownership; network namespace links exist only on Linux.
func ensureLinkDir(dir string) error {
	return ErrNotSupported
}
