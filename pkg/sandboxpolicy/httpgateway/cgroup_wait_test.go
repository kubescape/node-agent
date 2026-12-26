// Copyright 2026 The Kubescape Authors
// SPDX-License-Identifier: Apache-2.0

package httpgateway

import (
	"errors"
	"fmt"
	"io/fs"
	"strings"
	"testing"
	"time"
)

func missingErr(path string) error {
	return &CgroupMissingError{Path: path, Err: fmt.Errorf("httpgateway: open gateway pod cgroup %s: %w", path, fs.ErrNotExist)}
}

// TestMissingCgroupQuietWithinGrace: a new gateway pod's cgroup that does not exist yet is not
// reported until it has been missing for ProxyCgroupGrace; then it is, and other errors always are.
func TestMissingCgroupQuietWithinGrace(t *testing.T) {
	var w missingCgroups
	start := time.Unix(1000, 0)
	refresh := func(err error, at time.Time) error {
		return withoutPending(errors.Join(w.classify(err, at), nil))
	}
	newPod := errors.Join(missingErr("/kubepods.slice/new"))
	if err := refresh(newPod, start); err != nil {
		t.Fatalf("a cgroup missing for 0s was reported: %v", err)
	}
	if err := refresh(newPod, start.Add(ProxyCgroupGrace-time.Second)); err != nil {
		t.Fatalf("a cgroup missing within the grace was reported: %v", err)
	}
	// The cgroup appeared: the next one that is missing starts a new grace.
	if err := refresh(nil, start.Add(ProxyCgroupGrace)); err != nil {
		t.Fatal(err)
	}
	if err := refresh(newPod, start.Add(2*ProxyCgroupGrace)); err != nil {
		t.Fatalf("a cgroup missing again was reported at once: %v", err)
	}
	err := refresh(newPod, start.Add(3*ProxyCgroupGrace))
	if err == nil || !strings.Contains(err.Error(), "no such file") && !strings.Contains(err.Error(), "not exist") {
		t.Fatalf("a cgroup missing past the grace was not reported: %v", err)
	}
	if !strings.Contains(err.Error(), "missing for 1m0s") {
		t.Errorf("the report does not say how long: %v", err)
	}
	// Any other attach error is reported at once, also next to a missing cgroup.
	other := errors.New("httpgateway: /x is not a cgroup v2 directory")
	if err := refresh(errors.Join(missingErr("/kubepods.slice/b"), other), start.Add(4*ProxyCgroupGrace)); err == nil || !strings.Contains(err.Error(), "cgroup v2") {
		t.Errorf("another error was not reported: %v", err)
	}
	if err := refresh(other, start.Add(4*ProxyCgroupGrace)); !errors.Is(err, other) {
		t.Errorf("got %v, want the other error", err)
	}
}

// TestWithoutPendingKeepsOtherErrors: only the pending part of a refresh error is dropped.
func TestWithoutPendingKeepsOtherErrors(t *testing.T) {
	other := errors.New("httpgateway: pods (the bindings stay): boom")
	err := withoutPending(errors.Join(cgroupPendingError{missingErr("/p")}, other))
	if !errors.Is(err, other) || strings.Contains(err.Error(), "/p") {
		t.Errorf("got %v, want only the other error", err)
	}
	if err := withoutPending(errors.Join(cgroupPendingError{missingErr("/p")})); err != nil {
		t.Errorf("got %v, want nil", err)
	}
	if err := withoutPending(nil); err != nil {
		t.Errorf("got %v, want nil", err)
	}
}
