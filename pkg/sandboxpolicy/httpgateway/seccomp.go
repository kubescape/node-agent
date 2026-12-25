// Copyright 2026 The Kubescape Authors
// SPDX-License-Identifier: Apache-2.0

package httpgateway

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"

	"github.com/opencontainers/runtime-spec/specs-go"
)

// The gateway pod's seccomp profiles, relative to the kubelet's seccomp directory. "kubescape.io" is
// not a namespace name, so the SeccompProfile manager (one directory per namespace) never writes there.
const (
	SeccompProfile    = "kubescape.io/sandbox-gateway.json"
	SeccompProfileBPF = "kubescape.io/sandbox-gateway-bpf.json"
)

// nativeArch is the one architecture the profiles allow: a 32-bit (compat) setsockopt skips the
// cgroup setsockopt programs, and the runtime's default profile allows the compat entry.
func nativeArch(goarch string) (specs.Arch, error) {
	switch goarch {
	case "amd64":
		return specs.ArchX86_64, nil
	case "arm64":
		return specs.ArchAARCH64, nil
	}
	return "", fmt.Errorf("no native-only seccomp profile for %s", goarch)
}

// seccompProfiles returns each profile's runtime default for its bounding set, native architecture only.
func seccompProfiles() (map[string]*specs.LinuxSeccomp, error) {
	arch, err := nativeArch(runtime.GOARCH)
	if err != nil {
		return nil, err
	}
	out := map[string]*specs.LinuxSeccomp{}
	// The processor keeps BPF in its bounding set: the default allows bpf(2) only then.
	for name, bounding := range map[string][]string{SeccompProfile: nil, SeccompProfileBPF: {"CAP_BPF"}} {
		p, err := runtimeDefaultProfile(bounding)
		if err != nil {
			return nil, err
		}
		p.Architectures = []specs.Arch{arch}
		out[name] = p
	}
	return out, nil
}

// WriteSeccompProfiles writes the gateway pod's profiles below dir, the kubelet's seccomp directory.
// Each file is replaced atomically, so a container never loads a partial one.
func WriteSeccompProfiles(dir string) error {
	profiles, err := seccompProfiles()
	if err != nil {
		return err
	}
	for name, p := range profiles {
		data, err := json.Marshal(p)
		if err != nil {
			return err
		}
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			return fmt.Errorf("seccomp profile %s: %w", name, err)
		}
		tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
		if err != nil {
			return fmt.Errorf("seccomp profile %s: %w", name, err)
		}
		_, err = tmp.Write(data)
		if err == nil {
			err = tmp.Chmod(0o644)
		}
		if cerr := tmp.Close(); err == nil {
			err = cerr
		}
		if err == nil {
			err = os.Rename(tmp.Name(), path)
		}
		if err != nil {
			_ = os.Remove(tmp.Name())
			return fmt.Errorf("seccomp profile %s: %w", name, err)
		}
	}
	return nil
}
