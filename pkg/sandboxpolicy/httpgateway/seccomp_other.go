// Copyright 2026 The Kubescape Authors
// SPDX-License-Identifier: Apache-2.0

//go:build !linux

package httpgateway

import (
	"errors"

	"github.com/opencontainers/runtime-spec/specs-go"
)

func runtimeDefaultProfile([]string) (*specs.LinuxSeccomp, error) {
	return nil, errors.New("seccomp profiles are linux only")
}
