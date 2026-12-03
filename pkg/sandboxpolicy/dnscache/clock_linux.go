// Copyright 2026 The Kubescape Authors
// SPDX-License-Identifier: Apache-2.0

package dnscache

import "golang.org/x/sys/unix"

// MonoNow returns CLOCK_MONOTONIC in nanoseconds, the clock of bpf_ktime_get_ns.
func MonoNow() uint64 {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts); err != nil {
		return 0
	}
	return uint64(ts.Nano())
}
