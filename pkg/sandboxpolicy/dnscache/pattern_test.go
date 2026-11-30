// Copyright 2026 The Kubescape Authors
// SPDX-License-Identifier: Apache-2.0

package dnscache

import "testing"

func TestMatch(t *testing.T) {
	t.Parallel()
	cases := []struct {
		pattern, name string
		want          bool
	}{
		{"api.anthropic.com", "api.anthropic.com", true},
		{"api.anthropic.com", "API.Anthropic.com.", true},
		{"api.anthropic.com", "x.api.anthropic.com", false},
		{"*.openai.azure.com", "myres.openai.azure.com", true},
		{"*.openai.azure.com", "a.b.openai.azure.com", true},
		{"*.openai.azure.com", "openai.azure.com", false},
		{"bedrock-runtime.*.amazonaws.com", "bedrock-runtime.us-east-1.amazonaws.com", true},
		{"bedrock-runtime.*.amazonaws.com", "bedrock-runtime.a.b.amazonaws.com", false},
		{"bedrock-runtime.*.amazonaws.com", "s3.us-east-1.amazonaws.com", false},
		{"bedrock-runtime.eu-*.amazonaws.com", "bedrock-runtime.eu-west-1.amazonaws.com", true},
		{"bedrock-runtime.eu-*.amazonaws.com", "bedrock-runtime.us-east-1.amazonaws.com", false},
		{"*-aiplatform.googleapis.com", "us-central1-aiplatform.googleapis.com", true},
		{"*-aiplatform.googleapis.com", "aiplatform.googleapis.com", false},
		{"*.com", "a.com", false},
		{"foo.*", "foo.com", false},
		{"", "a.com", false},
		{"*", "a.com", false},
		{"*.openai.azure.com", "a_b.openai.azure.com", false},
		{"*.openai.azure.com", "-a.openai.azure.com", false},
		{"api.anthropic.com", "api..anthropic.com", false},
		{"*.openai.azure.com", ".openai.azure.com", false},
		{"*.openai.azure.com", "..openai.azure.com", false},
		{"*.openai.azure.com", "a..openai.azure.com", false},
	}
	for _, c := range cases {
		if got := Match(c.pattern, c.name); got != c.want {
			t.Errorf("Match(%q, %q) = %v, want %v", c.pattern, c.name, got, c.want)
		}
	}
}
