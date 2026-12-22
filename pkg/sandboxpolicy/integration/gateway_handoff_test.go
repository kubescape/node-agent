// Copyright 2026 The Kubescape Authors
// SPDX-License-Identifier: Apache-2.0

package integration

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/kubescape/node-agent/pkg/sandboxpolicy/httpgateway"
)

// With the redirect off, the active port goes once the pins are gone, and stays when they could not be removed (the
// redirect may still run on the port it names). The pins are a temporary directory, never the host's.
func TestGatewayOffRemovesTheActivePort(t *testing.T) {
	for _, c := range []struct {
		name     string
		removeOK bool
		kept     bool
	}{
		{"pins removed", true, false},
		{"pin removal fails", false, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir, pins := t.TempDir(), t.TempDir()
			f := filepath.Join(dir, httpgateway.ActivePortFile)
			if err := os.WriteFile(f, []byte("18445\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			var removed []string
			var errs []error
			s := &Service{options: ServiceOptions{OnError: func(err error) { errs = append(errs, err) },
				Gateway: GatewayOptions{LookupSocket: filepath.Join(dir, "lookup.sock"), HandoffPort: 18445, HandoffHealthPort: 18446}},
				gatewayPins: &gatewayPins{root: func() string { return pins }, remove: func(p string) error {
					removed = append(removed, p)
					if !c.removeOK {
						return errors.New("unpin failed")
					}
					return nil
				}}}
			s.startGateway(context.Background())
			if len(removed) != 1 || removed[0] != filepath.Join(pins, gatewayPinDir) {
				t.Fatalf("pin removal asked for %v", removed)
			}
			_, err := os.Stat(f)
			if kept := err == nil; kept != c.kept {
				t.Fatalf("active port kept %v, want %v (errors %v)", kept, c.kept, errs)
			}
		})
	}
}

// The configured lookup socket is never removed as the active port.
func TestRemoveActivePortSparesTheLookupSocket(t *testing.T) {
	dir := t.TempDir()
	sock := filepath.Join(dir, httpgateway.ActivePortFile)
	if err := os.WriteFile(sock, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	s := &Service{options: ServiceOptions{Gateway: GatewayOptions{LookupSocket: sock}}}
	if err := s.removeActivePort(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(sock); err != nil {
		t.Fatalf("the lookup socket's path was removed: %v", err)
	}
}
