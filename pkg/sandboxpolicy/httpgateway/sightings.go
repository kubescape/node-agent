// Copyright 2026 The Kubescape Authors
// SPDX-License-Identifier: Apache-2.0

package httpgateway

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"time"
)

// sightingTimeout bounds one post to the node controller.
const sightingTimeout = time.Second

// NewSightingsClient posts sightings to the node controller's /v1/sightings on the unix socket at path.
func NewSightingsClient(path string) func(context.Context, Sighting) error {
	client := &http.Client{
		Timeout: sightingTimeout,
		Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", path)
		}},
	}
	return func(ctx context.Context, s Sighting) error {
		body, err := json.Marshal(s)
		if err != nil {
			return err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://gateway/v1/sightings", bytes.NewReader(body))
		if err != nil {
			return err
		}
		req.Header.Set("content-type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			return err
		}
		defer func() { _ = resp.Body.Close() }()
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("node controller answered %s", resp.Status)
		}
		return nil
	}
}
