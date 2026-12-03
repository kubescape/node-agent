// Copyright 2026 The Kubescape Authors
// SPDX-License-Identifier: Apache-2.0

//go:build !linux

package dnscache

import "time"

var start = time.Now()

// MonoNow returns nanoseconds since the process started; there is no kernel map to share a clock with.
func MonoNow() uint64 { return uint64(time.Since(start)) }
