package igbackend

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
)

// repoRoot is the repository root, from this package's directory.
const repoRoot = "../../.."

// sectionSourceDigest digests what make gadgets builds the image of a
// section from:
//   - every top-level file of the gadget directory except README.md (the
//     Makefile, gadget.yaml, the .c and .h files, and any build file added
//     later); the Go packages, examples and runtime below it are not in the
//     image;
//   - every file those C sources #include with quotes, transitively
//     (sourceIncludes): the shared headers in pkg/ebpf/gadgets/common that
//     the gadget uses, and only those;
//   - the IG version (VERSION in the root Makefile).
//
// CRLF is read as LF, so a checkout with core.autocrlf does not fail the
// test; a change of line endings alone does not move the digest.
func sectionSourceDigest(root, section string) (string, error) {
	dir := filepath.Join(root, "pkg", "ebpf", "gadgets", "enforce_"+section)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return "", err
	}
	files := map[string]bool{}
	var sources []string
	for _, e := range entries {
		if !e.Type().IsRegular() || e.Name() == "README.md" {
			continue
		}
		path := filepath.Join(dir, e.Name())
		files[path] = true
		if ext := filepath.Ext(path); ext == ".c" || ext == ".h" {
			sources = append(sources, path)
		}
	}
	included, err := sourceIncludes(root, sources)
	if err != nil {
		return "", err
	}
	for _, path := range included {
		files[path] = true
	}
	h := sha256.New()
	for _, file := range slices.Sorted(maps.Keys(files)) {
		data, err := os.ReadFile(file)
		if err != nil {
			return "", err
		}
		data = bytes.ReplaceAll(data, []byte("\r\n"), []byte("\n"))
		rel, err := filepath.Rel(root, file)
		if err != nil {
			return "", err
		}
		fmt.Fprintf(h, "%s\x00%d\x00", filepath.ToSlash(rel), len(data))
		h.Write(data)
	}
	makefile, err := os.ReadFile(filepath.Join(root, "Makefile"))
	if err != nil {
		return "", err
	}
	version := regexp.MustCompile(`(?m)^VERSION=(\S+?)\r?$`).FindSubmatch(makefile)
	if version == nil {
		return "", fmt.Errorf("no VERSION= line in the root Makefile")
	}
	fmt.Fprintf(h, "VERSION=%s", version[1])
	return "sha256:" + hex.EncodeToString(h.Sum(nil)), nil
}

// otherDirectives are the preprocessor directives that read no file.
var otherDirectives = []string{"define", "undef", "if", "ifdef", "ifndef", "elif", "elifdef", "elifndef", "else", "endif", "error", "warning", "pragma", "line"}

// systemHeaders are the angle-bracket includes the gadgets use today: the
// builder's own headers, which IG's version (VERSION) pins. The list is
// exact, not a prefix: the repository has headers of its own under
// pkg/ebpf/gadgets/bpf, and a builder that searched the source tree would
// resolve a new <bpf/...> include there, outside the digest. Any other angle
// include is an error until it is added here deliberately.
var systemHeaders = []string{
	"bpf/bpf_core_read.h",
	"bpf/bpf_endian.h",
	"bpf/bpf_helpers.h",
	"bpf/bpf_tracing.h",
	"gadget/macros.h",
	"gadget/types.h",
	"vmlinux.h",
}

func systemHeader(name string) bool { return slices.Contains(systemHeaders, name) }

// sourceIncludes returns the files that sources #include with quotes,
// transitively, resolved against the including file's directory. It cannot
// miss an include silently: every line whose first non-blank character is #
// must be a directive in otherDirectives, an empty directive, or exactly
// `#include "file"` (an existing file under root) or `#include <system>`
// (systemHeader); anything else (include_next, import, a macro include, a
// comment or a line continuation inside the directive, an unknown
// directive) is an error, never skipped. A directive in a block comment is
// read as code: it can only add a file or fail.
func sourceIncludes(root string, sources []string) ([]string, error) {
	quoted := regexp.MustCompile(`^include\s*"([^"]+)"\s*(//.*)?$`)
	angle := regexp.MustCompile(`^include\s*<([^>]+)>\s*(//.*)?$`)
	word := regexp.MustCompile(`^[A-Za-z_]\w*`)
	seen := map[string]bool{}
	var out []string
	queue := slices.Clone(sources)
	for len(queue) > 0 {
		file := queue[0]
		queue = queue[1:]
		data, err := os.ReadFile(file)
		if err != nil {
			return nil, err
		}
		for n, line := range strings.Split(string(data), "\n") {
			line = strings.TrimSpace(strings.TrimSuffix(line, "\r"))
			if !strings.HasPrefix(line, "#") {
				continue
			}
			d := strings.TrimSpace(line[1:])
			where := fmt.Sprintf("%s:%d: %q", file, n+1, line)
			if d == "" || slices.Contains(otherDirectives, word.FindString(d)) {
				continue
			}
			if m := angle.FindStringSubmatch(d); m != nil {
				if !systemHeader(m[1]) {
					return nil, fmt.Errorf("%s: not a known system header; quote it or extend systemHeader", where)
				}
				continue
			}
			m := quoted.FindStringSubmatch(d)
			if m == nil {
				return nil, fmt.Errorf("%s: a directive the include scan does not read", where)
			}
			path := filepath.Clean(filepath.Join(filepath.Dir(file), m[1]))
			if rel, err := filepath.Rel(root, path); err != nil || rel == ".." || strings.HasPrefix(rel, "../") {
				return nil, fmt.Errorf("%s: outside the repository", where)
			}
			if info, err := os.Stat(path); err != nil || !info.Mode().IsRegular() {
				return nil, fmt.Errorf("%s: not a file next to the including file", where)
			}
			if !seen[path] {
				seen[path] = true
				out = append(out, path)
				queue = append(queue, path)
			}
		}
	}
	return out, nil
}

// A gadget source change fails here until sectionSources is updated, next
// to the manifest pins: a source change cannot reach main without someone
// rebuilding the image and deciding about its pin. The build itself
// (make gadgets, then make check-section-images) proves the pin.
func TestSectionSourcesMatchPins(t *testing.T) {
	if got, want := slices.Sorted(maps.Keys(sectionSources)), slices.Sorted(maps.Keys(sectionManifests)); !slices.Equal(got, want) {
		t.Fatalf("sectionSources has sections %v, the pins %v", got, want)
	}
	for _, section := range slices.Sorted(maps.Keys(sectionSources)) {
		got, err := sectionSourceDigest(repoRoot, section)
		if err != nil {
			t.Fatalf("%s: %v", section, err)
		}
		if got != sectionSources[section] {
			t.Errorf("the %s gadget sources changed (%s, recorded %s): rebuild with `make gadgets`, "+
				"run `make check-section-images`, rotate the %s pins in section_images.go that it reports, then record %s in sectionSources",
				section, got, sectionSources[section], section, got)
		}
	}
}

// sourceTree writes a minimal repository for sectionSourceDigest under a
// temporary root and returns the root and a writer.
func sourceTree(t *testing.T) (string, func(path, data string)) {
	t.Helper()
	root := t.TempDir()
	write := func(path, data string) {
		t.Helper()
		path = filepath.Join(root, path)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	gadget := "pkg/ebpf/gadgets/enforce_" + sandboxpolicy.SectionFile + "/"
	write("Makefile", "VERSION=v0.57.0\n")
	write(gadget+"Makefile", "build:\n")
	write(gadget+"gadget.yaml", "name: x\n")
	write(gadget+"program.bpf.c", "#include <vmlinux.h>\n#include <bpf/bpf_helpers.h>\n#include \"../common/slots.h\"\n#include \"file_policy.h\"\nint x;\n")
	write(gadget+"file_policy.h", "#pragma once\n#define A\n")
	write("pkg/ebpf/gadgets/common/slots.h", "#ifndef SLOTS\n#define SLOTS\n#include \"pin.h\" // maps\n#endif\n")
	write("pkg/ebpf/gadgets/common/pin.h", "#define P\n")
	write("pkg/ebpf/gadgets/common/unused.h", "#define U\n")
	return root, write
}

func fileDigest(t *testing.T, root string) string {
	t.Helper()
	d, err := sectionSourceDigest(root, sandboxpolicy.SectionFile)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// Every input of the digest moves it: a gadget file, a header the gadget
// includes directly or through another header, and the IG version. A file
// that is not built into the image does not: a shared header no source
// includes, the README, the Go packages and the examples.
func TestSectionSourceDigestInputs(t *testing.T) {
	root, write := sourceTree(t)
	gadget := "pkg/ebpf/gadgets/enforce_" + sandboxpolicy.SectionFile + "/"
	seen := map[string]string{fileDigest(t, root): "initial"}
	for _, change := range []struct{ path, data string }{
		{gadget + "Makefile", "build: x\n"},
		{gadget + "gadget.yaml", "name: y\n"},
		{gadget + "program.bpf.c", "#include \"../common/slots.h\"\nint y;\n"},
		{gadget + "file_policy.h", "#define C\n"},
		{gadget + "new.h", ""},
		{gadget + "build.yaml", "cflags: -DX\n"},
		{"pkg/ebpf/gadgets/common/slots.h", "#include \"pin.h\"\n#define D\n"},
		{"pkg/ebpf/gadgets/common/pin.h", "#define Q\n"},
		{"Makefile", "VERSION=v0.58.0\n"},
	} {
		write(change.path, change.data)
		d := fileDigest(t, root)
		if prev, ok := seen[d]; ok {
			t.Errorf("changing %s left the digest of %s", change.path, prev)
		}
		seen[d] = change.path
	}
	before := fileDigest(t, root)
	write("pkg/ebpf/gadgets/common/unused.h", "#define V\n")
	write("pkg/ebpf/gadgets/common/new.h", "#define N\n")
	write(gadget+"README.md", "x")
	write(gadget+"policy/policy.go", "package policy\n")
	write(gadget+"examples/a.yaml", "x")
	write("pkg/ebpf/gadgets/common/enforcement/slots.go", "package enforcement\n")
	if fileDigest(t, root) != before {
		t.Error("a file outside the image moved the digest")
	}
}

// A CRLF checkout (core.autocrlf) gives the digest of the LF one, so it does
// not false-fail TestSectionSourcesMatchPins (rev-b LOW).
func TestSectionSourceDigestCRLF(t *testing.T) {
	root, write := sourceTree(t)
	lf := fileDigest(t, root)
	gadget := "pkg/ebpf/gadgets/enforce_" + sandboxpolicy.SectionFile + "/"
	for _, path := range []string{"Makefile", gadget + "Makefile", gadget + "gadget.yaml", gadget + "program.bpf.c", gadget + "file_policy.h", "pkg/ebpf/gadgets/common/slots.h", "pkg/ebpf/gadgets/common/pin.h"} {
		data, err := os.ReadFile(filepath.Join(root, path))
		if err != nil {
			t.Fatal(err)
		}
		write(path, strings.ReplaceAll(string(data), "\n", "\r\n"))
	}
	if got := fileDigest(t, root); got != lf {
		t.Fatalf("CRLF digest %s, LF %s", got, lf)
	}
}

// The include scan refuses every directive it cannot read, rather than skip
// a file the build may read.
func TestSourceIncludesRefusesUnreadDirectives(t *testing.T) {
	for name, line := range map[string]string{
		"missing file":         `#include "nowhere.h"`,
		"outside the repo":     `#include "../../../../../../etc/hostname"`,
		"unknown system":       `#include <common/slots.h>`,
		"macro include":        `#include HEADER`,
		"include_next":         `#include_next "pin.h"`,
		"import":               `#import "pin.h"`,
		"comment in directive": `# /* x */ include "pin.h"`,
		"line continuation":    "#include \\\n\"pin.h\"",
		"unknown directive":    `#embed "pin.h"`,
		"trailing text":        `#include "pin.h" x`,
	} {
		t.Run(name, func(t *testing.T) {
			root, write := sourceTree(t)
			write("pkg/ebpf/gadgets/common/pin.h", line+"\n")
			if _, err := sectionSourceDigest(root, sandboxpolicy.SectionFile); err == nil {
				t.Fatalf("%q was not refused", line)
			}
		})
	}
	// Angle includes: exactly the listed builder headers.
	for _, name := range append(slices.Clone(systemHeaders), "bpf/program.h", "bpf/bpf_helpers.h/../program.h", "gadget/other.h", "linux/bpf.h", "vmlinux") {
		root, write := sourceTree(t)
		write("pkg/ebpf/gadgets/common/pin.h", "#include <"+name+">\n")
		_, err := sectionSourceDigest(root, sandboxpolicy.SectionFile)
		if listed := slices.Contains(systemHeaders, name); listed != (err == nil) {
			t.Errorf("<%s>: listed %v, error %v", name, listed, err)
		}
	}
	// The forms it reads.
	root, write := sourceTree(t)
	write("pkg/ebpf/gadgets/common/pin.h", "#\n  #  include \"other.h\"  // why\n#if X\n#include <gadget/macros.h>\n#endif\n")
	write("pkg/ebpf/gadgets/common/other.h", "#define O\n")
	before := fileDigest(t, root)
	write("pkg/ebpf/gadgets/common/other.h", "#define O2\n")
	if fileDigest(t, root) == before {
		t.Error("a header included with spaces and a comment is not an input")
	}
}

// On the real tree, a cross-check by plain text: a shared header whose file
// name is on any line of a section's sources that says "include" (code,
// comment or string, any spacing or form) must be in the scan's result.
// Mentions in prose ("see arming.h") are not includes and are not counted.
func TestSectionSourceIncludesAreComplete(t *testing.T) {
	commons, err := filepath.Glob(filepath.Join(repoRoot, "pkg", "ebpf", "gadgets", "common", "*.h"))
	if err != nil || len(commons) == 0 {
		t.Fatalf("shared headers: %v %v", commons, err)
	}
	for _, section := range slices.Sorted(maps.Keys(sectionManifests)) {
		dir := filepath.Join(repoRoot, "pkg", "ebpf", "gadgets", "enforce_"+section)
		var sources []string
		for _, pattern := range []string{"*.c", "*.h"} {
			m, _ := filepath.Glob(filepath.Join(dir, pattern))
			sources = append(sources, m...)
		}
		included, err := sourceIncludes(repoRoot, sources)
		if err != nil {
			t.Fatalf("%s: %v", section, err)
		}
		all := append(slices.Clone(sources), included...)
		var lines []string
		for _, f := range all {
			data, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			for _, line := range strings.Split(string(data), "\n") {
				if strings.Contains(strings.ToLower(line), "include") {
					lines = append(lines, line)
				}
			}
		}
		for _, h := range commons {
			named := slices.ContainsFunc(lines, func(line string) bool { return strings.Contains(line, filepath.Base(h)) })
			if named && !slices.Contains(included, filepath.Clean(h)) {
				t.Errorf("%s: an include line names %s, which the scan did not include", section, filepath.Base(h))
			}
		}
		if len(included) == 0 {
			t.Errorf("%s: no shared header found", section)
		}
	}
}
