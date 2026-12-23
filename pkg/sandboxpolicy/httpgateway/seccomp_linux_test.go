// Copyright 2026 The Kubescape Authors
// SPDX-License-Identifier: Apache-2.0

package httpgateway

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"testing"

	"github.com/containerd/containerd/v2/contrib/seccomp"
	"github.com/opencontainers/runtime-spec/specs-go"
)

func allows(p *specs.LinuxSeccomp, syscall string) bool {
	return slices.ContainsFunc(p.Syscalls, func(s specs.LinuxSyscall) bool {
		return s.Action == specs.ActAllow && slices.Contains(s.Names, syscall)
	})
}

// Each profile is containerd's default for its bounding set with the native architecture alone.
func TestSeccompProfilesNativeOnly(t *testing.T) {
	native, err := nativeArch(runtime.GOARCH)
	if err != nil {
		t.Skip(err)
	}
	profiles, err := seccompProfiles()
	if err != nil {
		t.Fatal(err)
	}
	for name, bounding := range map[string][]string{SeccompProfile: nil, SeccompProfileBPF: {"CAP_BPF"}} {
		got := profiles[name]
		if got == nil {
			t.Fatalf("%s: missing", name)
		}
		if !slices.Equal(got.Architectures, []specs.Arch{native}) {
			t.Errorf("%s: architectures %v, want only %s", name, got.Architectures, native)
		}
		want := seccomp.DefaultProfile(&specs.Spec{Process: &specs.Process{Capabilities: &specs.LinuxCapabilities{Bounding: bounding}}})
		if len(want.Architectures) < 2 {
			t.Errorf("containerd's default lists %v: the compat architectures this profile removes are gone", want.Architectures)
		}
		want.Architectures = got.Architectures
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s: differs from containerd's default beyond the architectures", name)
		}
	}
	if allows(profiles[SeccompProfile], "bpf") || !allows(profiles[SeccompProfileBPF], "bpf") {
		t.Errorf("bpf(2) allowed: plain %v, bpf %v; want only with CAP_BPF", allows(profiles[SeccompProfile], "bpf"), allows(profiles[SeccompProfileBPF], "bpf"))
	}
}

func TestWriteSeccompProfiles(t *testing.T) {
	native, err := nativeArch(runtime.GOARCH)
	if err != nil {
		t.Skip(err)
	}
	dir := t.TempDir()
	stale := filepath.Join(dir, SeccompProfile)
	if err := os.MkdirAll(filepath.Dir(stale), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(stale, []byte(`{"defaultAction":"SCMP_ACT_ALLOW"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	for range 2 { // replaces what is there, twice the same
		if err := WriteSeccompProfiles(dir); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{SeccompProfile, SeccompProfileBPF} {
		path := filepath.Join(dir, name)
		st, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if st.Mode().Perm() != 0o644 {
			t.Errorf("%s: mode %v, want 0644", name, st.Mode().Perm())
		}
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		// containerd reads a Localhost profile as an OCI LinuxSeccomp.
		var p specs.LinuxSeccomp
		if err := json.Unmarshal(data, &p); err != nil {
			t.Fatal(err)
		}
		if p.DefaultAction != specs.ActErrno || !slices.Equal(p.Architectures, []specs.Arch{native}) || !allows(&p, "setsockopt") {
			t.Errorf("%s: default %s, architectures %v", name, p.DefaultAction, p.Architectures)
		}
	}
	entries, err := os.ReadDir(filepath.Join(dir, "kubescape.io"))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 {
		t.Errorf("left %d files, want the 2 profiles", len(entries))
	}
}

func TestWriteSeccompProfilesFails(t *testing.T) {
	if _, err := nativeArch(runtime.GOARCH); err != nil {
		t.Skip(err)
	}
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := WriteSeccompProfiles(file); err == nil {
		t.Error("a directory that is a file: no error")
	}
}

// TestExportSeccompProfiles writes the profiles below HTTPGW_SECCOMP_OUT for testdata/seccomp-compat/run.sh.
func TestExportSeccompProfiles(t *testing.T) {
	dir := os.Getenv("HTTPGW_SECCOMP_OUT")
	if dir == "" {
		t.Skip("HTTPGW_SECCOMP_OUT is not set")
	}
	if err := WriteSeccompProfiles(dir); err != nil {
		t.Fatal(err)
	}
}
