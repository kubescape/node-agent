// Copyright 2026 The Kubescape Authors
// SPDX-License-Identifier: Apache-2.0

package integration

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/kubescape/node-agent/pkg/sandboxpolicy/httpgateway"
)

// With the redirect off, the active port goes once the pins are gone, and stays when they could not be removed (the
// redirect may still run on the port it names). The pins are a temporary directory, never the host's.
func TestGatewayOffRemovesTheActivePort(t *testing.T) {
	for _, c := range []struct {
		name     string
		noBPFFS  bool
		removeOK bool
		kept     bool
	}{
		{"pins removed", false, true, false},
		{"pin removal fails", false, false, true},
		{"no host bpffs to see the pins", true, true, true},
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
				Gateway: GatewayOptions{LookupSocket: filepath.Join(dir, "lookup.sock"), ActivePortFile: f, HandoffPort: 18445, HandoffHealthPort: 18446}},
				gatewayPins: &gatewayPins{root: func() string {
					if c.noBPFFS {
						return ""
					}
					return pins
				}, remove: func(p string) error {
					removed = append(removed, p)
					if !c.removeOK {
						return errors.New("unpin failed")
					}
					return nil
				}}}
			s.startGateway(context.Background())
			if c.noBPFFS {
				if len(removed) != 0 {
					t.Fatalf("pins removed without a bpffs: %v", removed)
				}
			} else if len(removed) != 1 || removed[0] != filepath.Join(pins, gatewayPinDir) {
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
	s := &Service{options: ServiceOptions{Gateway: GatewayOptions{LookupSocket: sock, ActivePortFile: sock}}}
	if err := s.removeActivePort(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(sock); err != nil {
		t.Fatalf("the lookup socket's path was removed: %v", err)
	}
}

// A removal that fails with the redirect off is retried until it succeeds or the service stops.
func TestGatewayOffRetriesTheActivePortRemoval(t *testing.T) {
	dir, pins := t.TempDir(), t.TempDir()
	f := filepath.Join(dir, httpgateway.ActivePortFile)
	if err := syscall.Mkfifo(f, 0o644); err != nil { // not a regular file: the removal fails
		t.Fatal(err)
	}
	reports := make(chan error, 1)
	s := &Service{options: ServiceOptions{OnError: func(err error) {
		select {
		case reports <- err:
		default:
		}
	}, Gateway: GatewayOptions{LookupSocket: filepath.Join(dir, "lookup.sock"), ActivePortFile: f}},
		gatewayPins: &gatewayPins{root: func() string { return pins }, remove: func(string) error { return nil }}}
	old := gatewayRetryFirst
	gatewayRetryFirst = 10 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() {
		cancel()
		s.gatewayWG.Wait()
		gatewayRetryFirst = old
	})
	s.startGateway(ctx)
	select {
	case err := <-reports:
		if !strings.Contains(err.Error(), "retrying in") {
			t.Fatalf("first report %v, want a retry", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no retry reported")
	}
	// The marker becomes a regular file in one rename, so a retry never sees it missing; a later try removes it.
	tmp := filepath.Join(dir, ".marker")
	if err := os.WriteFile(tmp, []byte("18445\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, f); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, err := os.Lstat(f); os.IsNotExist(err) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("the active port was not removed by a retry")
		}
		time.Sleep(10 * time.Millisecond)
	}
}
