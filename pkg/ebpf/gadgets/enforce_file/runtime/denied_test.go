// Copyright 2026 The Kubescape Authors
// SPDX-License-Identifier: Apache-2.0

package runtime

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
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

// errAmbiguous: the command failed, and the only enforced denies that could be
// its own have no path. The program clears the path of an event when another
// task on the CPU overwrote its path scratch meanwhile (program.bpf.c, after
// VERDICT_FILL_BASE), so such a deny may be the command's: run it again.
var errAmbiguous = errors.New("the command failed, and its only enforced denies have no path (cleared by the program)")

// judgeDenied decides whether a command that exited with code was denied by
// the gadget: it failed, and verdicts (those made while it ran) hold an
// enforced deny of one of paths, the paths the command names (pathsIn). nil
// paths accepts a deny of any path: only for a command whose verdict path is
// not one it names. With paths that do not hold "", a pathless deny never
// counts: errAmbiguous when there is one. The message is not read: the coreutils of the runner
// print it, and uutils (Ubuntu 26.04) prints EPERM as "Permission denied", as
// EACCES.
func judgeDenied(code int, verdicts []verdict, paths []string) error {
	if code == 0 {
		return errors.New("the command succeeded")
	}
	var others []string
	pathless := false
	for _, v := range verdicts {
		if v.deny != 1 || v.mode != modeEnforce {
			continue
		}
		if paths == nil || slices.Contains(paths, v.path) {
			return nil
		}
		pathless = pathless || v.path == ""
		others = append(others, v.path)
	}
	if pathless {
		return errAmbiguous
	}
	if others != nil {
		return fmt.Errorf("the command failed, and the enforced denies are of %q, not of %q", others, paths)
	}
	return errors.New("the command failed with no enforced deny verdict")
}

// pathsIn returns the absolute paths a shell command names: its words that
// start with "/", split at blanks and shell operators.
func pathsIn(cmd string) []string {
	var paths []string
	for _, w := range strings.FieldsFunc(cmd, func(r rune) bool { return strings.ContainsRune(" \t\n;&|<>()'\"", r) }) {
		if strings.HasPrefix(w, "/") && !slices.Contains(paths, w) {
			paths = append(paths, w)
		}
	}
	return paths
}

func TestPathsIn(t *testing.T) {
	got := pathsIn(`mkdir -p /tmp/aws && echo '[default]' > /tmp/aws/config && mv /tmp/aws /root/.aws; read x </etc/shadow`)
	want := []string{"/tmp/aws", "/tmp/aws/config", "/root/.aws", "/etc/shadow"}
	if !slices.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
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
	deny := verdict{rule: "default", deny: 1, mode: modeEnforce, path: "/newdir"}
	newdir := []string{"/newdir"}
	for _, tc := range []struct {
		name     string
		code     int
		out      string // what the command printed; not read by judgeDenied
		verdicts []verdict
		paths    []string
		ok       bool
	}{
		{"GNU coreutils EPERM", 1, "mkdir: cannot create directory '/newdir': Operation not permitted", []verdict{deny}, newdir, true},
		{"uutils EPERM", 1, "mkdir: Permission denied", []verdict{deny}, newdir, true},
		{"uutils ln EPERM", 1, "ln: failed to create symbolic link '/root/.aws': Permission denied",
			[]verdict{{rule: "aws", deny: 1, mode: modeEnforce, path: "/root/.aws"}}, []string{"/tmp/aws", "/root/.aws"}, true},
		{"DAC EACCES, no verdict", 1, "mkdir: cannot create directory '/newdir': Permission denied", nil, newdir, false},
		{"EPERM text from another cause, no verdict", 1, "unshare: unshare failed: Operation not permitted", nil, newdir, false},
		{"failed, deny of another path", 1, "mkdir: cannot create directory '/newdir': No such file or directory",
			[]verdict{{rule: "default", deny: 1, mode: modeEnforce, path: "/var/upper.txt"}}, newdir, false},
		{"deny of another path, any path accepted", 1, "", []verdict{{rule: "default", deny: 1, mode: modeEnforce, path: "/var/upper.txt"}}, nil, true},
		{"pathless deny, pathless wanted", 1, "", []verdict{{rule: "unresolved-path", deny: 1, mode: modeEnforce}}, []string{""}, true},
		{"deny of a path, pathless wanted", 1, "", []verdict{deny}, []string{""}, false},
		{"cleared path only: ambiguous", 1, "", []verdict{{rule: "default", deny: 1, mode: modeEnforce}}, newdir, false},
		{"cleared path and another path: ambiguous", 1, "", []verdict{{rule: "default", deny: 1, mode: modeEnforce, path: "/var/upper.txt"}, {rule: "default", deny: 1, mode: modeEnforce}}, newdir, false},
		{"audit verdict only", 1, "mkdir: Permission denied", []verdict{{rule: "default", deny: 1, mode: 1, path: "/newdir"}}, newdir, false},
		{"allow verdict only", 1, "mkdir: Permission denied", []verdict{{rule: "workspace", mode: modeEnforce, path: "/newdir"}}, newdir, false},
		{"succeeded under a deny verdict", 0, "", []verdict{deny}, newdir, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := judgeDenied(tc.code, tc.verdicts, tc.paths)
			if (err == nil) != tc.ok {
				t.Errorf("rc %d %q with %v: got %v, want ok=%v", tc.code, tc.out, tc.verdicts, err, tc.ok)
			}
			if ambiguous := strings.HasPrefix(tc.name, "cleared path"); errors.Is(err, errAmbiguous) != ambiguous {
				t.Errorf("rc %d with %v: got %v, want errAmbiguous %v", tc.code, tc.verdicts, err, ambiguous)
			}
		})
	}
}
