// Copyright 2026 The Kubescape Authors
// SPDX-License-Identifier: Apache-2.0

package httpgateway

import (
	"errors"
	"fmt"
	"sync"
	"time"
)

// ProxyCgroupGrace is how long a gateway pod's cgroup may be missing before the refresh reports it.
// A new pod (a gateway roll) is listed before the kubelet creates its cgroup.
const ProxyCgroupGrace = time.Minute

// CgroupMissingError is a wanted gateway pod cgroup that does not exist.
type CgroupMissingError struct {
	Path string
	Err  error
}

func (e *CgroupMissingError) Error() string { return e.Err.Error() }
func (e *CgroupMissingError) Unwrap() error { return e.Err }

// cgroupPendingError is a refresh error made only of cgroups missing for less than ProxyCgroupGrace.
type cgroupPendingError struct{ err error }

func (e cgroupPendingError) Error() string { return e.err.Error() }
func (e cgroupPendingError) Unwrap() error { return e.err }

// missingCgroups remembers since when each wanted gateway pod cgroup is missing.
type missingCgroups struct {
	mu    sync.Mutex
	since map[string]time.Time
}

// classify takes one refresh's attach error. An error made only of cgroups missing for less than
// ProxyCgroupGrace comes back as a pending error, which the refresh loop does not report; any other
// error comes back as it is. nil forgets every missing cgroup.
func (w *missingCgroups) classify(err error, now time.Time) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	missing := map[string]bool{}
	other := false
	for _, e := range joined(err) {
		var m *CgroupMissingError
		if errors.As(e, &m) {
			missing[m.Path] = true
		} else {
			other = true
		}
	}
	for p := range w.since {
		if !missing[p] {
			delete(w.since, p)
		}
	}
	var longest time.Duration
	for p := range missing {
		if w.since == nil {
			w.since = map[string]time.Time{}
		}
		if _, ok := w.since[p]; !ok {
			w.since[p] = now
		}
		longest = max(longest, now.Sub(w.since[p]))
	}
	switch {
	case err == nil || other:
		return err
	case longest < ProxyCgroupGrace:
		return cgroupPendingError{err}
	default:
		return fmt.Errorf("%w (missing for %s)", err, longest.Round(time.Second))
	}
}

// withoutPending drops the pending errors from a refresh error.
func withoutPending(err error) error {
	var keep []error
	for _, e := range joined(err) {
		if !errors.As(e, new(cgroupPendingError)) {
			keep = append(keep, e)
		}
	}
	return errors.Join(keep...)
}

// joined returns the errors of an errors.Join, or err alone.
func joined(err error) []error {
	if err == nil {
		return nil
	}
	if j, ok := err.(interface{ Unwrap() []error }); ok {
		return j.Unwrap()
	}
	return []error{err}
}
