// Copyright 2026 The Kubescape Authors
// SPDX-License-Identifier: Apache-2.0

package runtime

import (
	"errors"
	"testing"
)

type verdict struct {
	rule              string
	deny, mode, isDef uint32
	access            uint32 // enum file_access; anyAccess: not compared
	path              string
	fromImage         uint32
	target            uint32 // target_tgid (ptrace hook); 0: not compared
}

// modeEnforce is the verdict mode of an enforced decision (POLICY_MODE_ENFORCE).
const modeEnforce = 2

// judgeDenied decides whether a command that exited with code was denied by
// the gadget: it failed, and verdicts (those made while it ran) hold an
// enforced deny. The message is not read: the coreutils of the runner print
// it, and uutils (Ubuntu 26.04) prints EPERM as "Permission denied", as
// EACCES.
func judgeDenied(code int, verdicts []verdict) error {
	if code == 0 {
		return errors.New("the command succeeded")
	}
	for _, v := range verdicts {
		if v.deny == 1 && v.mode == modeEnforce {
			return nil
		}
	}
	return errors.New("the command failed with no enforced deny verdict")
}

func TestJudgeDenied(t *testing.T) {
	deny := verdict{rule: "default", deny: 1, mode: modeEnforce}
	for _, tc := range []struct {
		name     string
		code     int
		out      string // what the command printed; not read by judgeDenied
		verdicts []verdict
		ok       bool
	}{
		{"GNU coreutils EPERM", 1, "mkdir: cannot create directory '/newdir': Operation not permitted", []verdict{deny}, true},
		{"uutils EPERM", 1, "mkdir: Permission denied", []verdict{deny}, true},
		{"uutils ln EPERM", 1, "ln: failed to create symbolic link '/root/.aws': Permission denied", []verdict{deny}, true},
		{"DAC EACCES, no verdict", 1, "mkdir: cannot create directory '/newdir': Permission denied", nil, false},
		{"EPERM text from another cause, no verdict", 1, "unshare: unshare failed: Operation not permitted", nil, false},
		{"audit verdict only", 1, "mkdir: Permission denied", []verdict{{rule: "default", deny: 1, mode: 1}}, false},
		{"allow verdict only", 1, "mkdir: Permission denied", []verdict{{rule: "workspace", mode: modeEnforce}}, false},
		{"succeeded under a deny verdict", 0, "", []verdict{deny}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := judgeDenied(tc.code, tc.verdicts); (err == nil) != tc.ok {
				t.Errorf("rc %d %q with %v: got %v, want ok=%v", tc.code, tc.out, tc.verdicts, err, tc.ok)
			}
		})
	}
}
