// Copyright 2026 The Kubescape Authors
// SPDX-License-Identifier: Apache-2.0

package httpgateway

import (
	"testing"

	"github.com/opencontainers/runtime-spec/specs-go"
)

func TestNativeArch(t *testing.T) {
	for goarch, want := range map[string]specs.Arch{"amd64": specs.ArchX86_64, "arm64": specs.ArchAARCH64} {
		if got, err := nativeArch(goarch); err != nil || got != want {
			t.Errorf("%s: %q %v, want %q", goarch, got, err, want)
		}
	}
	for _, goarch := range []string{"386", "arm", "s390x", "riscv64"} {
		if got, err := nativeArch(goarch); err == nil {
			t.Errorf("%s: %q, want an error", goarch, got)
		}
	}
}
