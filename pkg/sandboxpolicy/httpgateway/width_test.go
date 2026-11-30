// Copyright 2026 The Kubescape Authors
// SPDX-License-Identifier: Apache-2.0

package httpgateway

import (
	"encoding/json"
	"os"
	"testing"
)

// The vectors are the node controller's and the policy compiler's.
func TestWidthVectors(t *testing.T) {
	t.Parallel()
	raw, err := os.ReadFile("testdata/host_pattern_vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Vectors []struct {
			Pattern string `json:"pattern"`
			OK      bool   `json:"ok"`
			Why     string `json:"why"`
		} `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Vectors) < 20 {
		t.Fatalf("only %d vectors read", len(doc.Vectors))
	}
	for _, v := range doc.Vectors {
		if err := CheckWidth(v.Pattern); (err == nil) != v.OK {
			t.Errorf("%q: got error %v, want ok=%v (%s)", v.Pattern, err, v.OK, v.Why)
		}
	}
}
