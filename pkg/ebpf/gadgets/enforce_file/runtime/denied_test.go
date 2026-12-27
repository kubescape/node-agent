// Copyright 2026 The Kubescape Authors
// SPDX-License-Identifier: Apache-2.0

package runtime

import (
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"syscall"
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

// helperErrno matches the errno that testdata/file-helper.c prints on a
// failure ("<command> <argument>: <strerror> (errno <n>)").
var helperErrnoRE = regexp.MustCompile(`(?m)\(errno ([0-9]+)\)$`)

// judgeErrno decides whether a file helper command that exited with code and
// printed out failed with errno want. It reads the number the helper prints,
// not the message.
func judgeErrno(code int, out string, want syscall.Errno) error {
	if code == 0 {
		return errors.New("the command succeeded")
	}
	m := helperErrnoRE.FindStringSubmatch(out)
	if m == nil {
		return fmt.Errorf("rc %d with no errno: %s", code, out)
	}
	if n, _ := strconv.Atoi(m[1]); syscall.Errno(n) != want {
		return fmt.Errorf("errno %d (%v), want %d (%v): %s", n, syscall.Errno(n), int(want), want, out)
	}
	return nil
}

func TestJudgeErrno(t *testing.T) {
	for _, tc := range []struct {
		code int
		out  string
		ok   bool
	}{
		{1, "setsec /work/a: Operation not permitted (errno 1)", true},
		{1, "setsec /work/a: Permission denied (errno 1)", true},
		{1, "setsec /work/a: Permission denied (errno 13)", false},
		{1, "setsec /work/a: Operation not permitted", false},
		{0, "setsec /work/a: Operation not permitted (errno 1)", false},
	} {
		if err := judgeErrno(tc.code, tc.out, syscall.EPERM); (err == nil) != tc.ok {
			t.Errorf("rc %d %q: got %v, want ok=%v", tc.code, tc.out, err, tc.ok)
		}
	}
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
