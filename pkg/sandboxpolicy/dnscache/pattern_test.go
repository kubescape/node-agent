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
		{"db.example.com", "db.example.com", true},
		{"db.example.com", "DB.Example.com.", true},
		{"db.example.com", "x.db.example.com", false},
		{"*.mongodb.net", "shard0.mongodb.net", true},
		{"*.mongodb.net", "SHARD0.mongodb.net.", true},
		// "*" is one or more labels, never none.
		{"*.mongodb.net", "mongodb.net", false},
		{"*.mongodb.net", "a.b.mongodb.net", true},
		{"*.mongodb.net", "cluster0-shard-00-00.abcde.mongodb.net", true},
		{"*.abcde.mongodb.net", "abcde.mongodb.net", false},
		{"*.abcde.mongodb.net", "x.other.mongodb.net", false},
		// A label boundary, not a string suffix.
		{"*.mongodb.net", "evilmongodb.net", false},
		{"*.mongodb.net", "x.evilmongodb.net", false},
		// "*" only as the whole leading label.
		{"db*.mongodb.net", "db1.mongodb.net", false},
		{"db.*.net", "db.mongodb.net", false},
		{"*.*.net", "a.b.net", false},
		{"", "a.com", false},
		{"*", "a.com", false},
		{"*.", "a.com", false},
		{"*.mongodb.net", "a_b.mongodb.net", false},
		{"*.mongodb.net", "-a.mongodb.net", false},
		{"*.mongodb.net", ".mongodb.net", false},
		{"db.example.com", "db..example.com", false},
	}
	for _, c := range cases {
		if got := Match(c.pattern, c.name); got != c.want {
			t.Errorf("Match(%q, %q) = %v, want %v", c.pattern, c.name, got, c.want)
		}
	}
}
