package utils

import "testing"

// TestStructEventNativePaths checks every StructEvent getter that normalises
// a path: without NativePaths the result is NormalizePath of the stored
// value, with NativePaths the stored value comes back unchanged.
func TestStructEventNativePaths(t *testing.T) {
	getters := map[string]struct {
		set func(e *StructEvent, v string)
		get func(e *StructEvent) string
	}{
		"GetExePath":       {func(e *StructEvent, v string) { e.ExePath = v }, (*StructEvent).GetExePath},
		"GetFile":          {func(e *StructEvent, v string) { e.File = v }, (*StructEvent).GetFile},
		"GetParentExePath": {func(e *StructEvent, v string) { e.ParentExePath = v }, (*StructEvent).GetParentExePath},
		"GetFullPath":      {func(e *StructEvent, v string) { e.FullPath = v }, (*StructEvent).GetFullPath},
		"GetNewPath":       {func(e *StructEvent, v string) { e.NewPath = v }, (*StructEvent).GetNewPath},
		"GetOldPath":       {func(e *StructEvent, v string) { e.OldPath = v }, (*StructEvent).GetOldPath},
		"GetPath":          {func(e *StructEvent, v string) { e.Path = v }, (*StructEvent).GetPath},
		"GetPath/FullPathTracing": {func(e *StructEvent, v string) {
			e.FullPathTracing = true
			e.FullPath = v
		}, (*StructEvent).GetPath},
	}
	inputs := []string{
		`C:\Windows\System32\cmd.exe`,
		`C:\/../../../etc/shadow`,
		`\\host\share\a`,
		"etc/../etc//passwd",
		"/usr/./bin/../lib",
	}

	for name, g := range getters {
		for _, in := range inputs {
			e := &StructEvent{}
			g.set(e, in)
			if got, want := g.get(e), NormalizePath(in); got != want {
				t.Errorf("%s(%q) without NativePaths = %q, want %q", name, in, got, want)
			}

			e = &StructEvent{NativePaths: true}
			g.set(e, in)
			if got := g.get(e); got != in {
				t.Errorf("%s(%q) with NativePaths = %q, want the stored value", name, in, got)
			}
		}
	}
}
