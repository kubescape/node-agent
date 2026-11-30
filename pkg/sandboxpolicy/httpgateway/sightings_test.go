// Copyright 2026 The Kubescape Authors
// SPDX-License-Identifier: Apache-2.0

package httpgateway

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// gatewaySighting is the node controller's struct (internal/gatewaysock), copied.
type gatewaySighting struct {
	Name       string   `json:"name"`
	Addresses  []string `json:"addresses"`
	BindingIDs []uint32 `json:"bindingIds"`
}

func TestSightingsClient(t *testing.T) {
	t.Parallel()
	dir, err := os.MkdirTemp("", "sightings")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	path := filepath.Join(dir, "gateway.sock")
	l, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	got := make(chan gatewaySighting, 1)
	status := http.StatusOK
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/sightings" {
			http.Error(w, "wrong route", http.StatusNotFound)
			return
		}
		body, _ := io.ReadAll(r.Body)
		var s gatewaySighting
		if err := json.Unmarshal(body, &s); err != nil || s.Name == "" {
			http.Error(w, "bad body", http.StatusBadRequest)
			return
		}
		got <- s
		w.WriteHeader(status)
		_, _ = w.Write([]byte(`{"changed": true}`))
	})}
	go func() { _ = srv.Serve(l) }()
	t.Cleanup(func() { _ = srv.Close() })

	post := NewSightingsClient(path)
	want := Sighting{Name: "myres.openai.azure.com", Addresses: []string{"20.0.0.1"}, BindingIDs: []uint32{7}}
	if err := post(context.Background(), want); err != nil {
		t.Fatal(err)
	}
	s := <-got
	if s.Name != want.Name || !slices.Equal(s.Addresses, want.Addresses) || !slices.Equal(s.BindingIDs, want.BindingIDs) {
		t.Errorf("the node controller decoded %+v, want %+v", s, want)
	}
	status = http.StatusInternalServerError
	if err := post(context.Background(), want); err == nil {
		t.Error("a 500 reported no error")
	}
	<-got
}
