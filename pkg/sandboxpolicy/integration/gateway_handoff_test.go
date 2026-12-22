// Copyright 2026 The Kubescape Authors
// SPDX-License-Identifier: Apache-2.0

package integration

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/kubescape/node-agent/pkg/sandboxpolicy/httpgateway"
)

// With the redirect off, the active port goes once nothing redirects: gateway pods then take pair A and serve.
func TestGatewayOffRemovesTheActivePort(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, httpgateway.ActivePortFile)
	if err := os.WriteFile(f, []byte("18445\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var errs []error
	s := &Service{options: ServiceOptions{OnError: func(err error) { errs = append(errs, err) },
		Gateway: GatewayOptions{LookupSocket: filepath.Join(dir, "lookup.sock"), HandoffPort: 18445, HandoffHealthPort: 18446}}}
	s.startGateway(context.Background())
	if _, err := os.Stat(f); !os.IsNotExist(err) {
		t.Fatalf("active port left with the redirect off (errors %v): %v", errs, err)
	}
}
