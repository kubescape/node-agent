package igbackend

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
	"gopkg.in/yaml.v3"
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
// It supports only the flat layout ig image build reads by default, and
// refuses anything that could add an input it does not read
// (checkFlatLayout): a build.yaml that names other inputs, a go/ folder,
// a top-level entry that is neither a regular file nor a directory.
//
// CRLF is read as LF, so a checkout with core.autocrlf does not fail the
// test; a change of line endings alone does not move the digest.
func sectionSourceDigest(root, section string) (string, error) {
	dir := filepath.Join(root, "pkg", "ebpf", "gadgets", "enforce_"+section)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return "", err
	}
	if err := checkFlatLayout(dir, entries); err != nil {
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

// checkFlatLayout refuses a gadget directory whose image could have inputs
// sectionSourceDigest does not read. ig image build v0.57.0
// (cmd/common/image/build.go) reads build.yaml, whose ebpfsource, wasm and
// metadata name the eBPF source, a wasm module and the metadata (defaults
// program.bpf.c, none, gadget.yaml), and builds a wasm module from a go/
// folder. Allowed: no build.yaml, or one that sets only those keys to their
// defaults (it is then a top-level file, so in the digest); no go/ folder;
// only regular files and directories at the top level (a symlink could point
// anywhere). Any other key, value or entry is an error (Copilot 4813060563).
func checkFlatLayout(dir string, entries []os.DirEntry) error {
	for _, e := range entries {
		if e.Name() == "go" && e.IsDir() {
			return fmt.Errorf("%s: a go/ folder builds a wasm module into the image, which the digest does not read", dir)
		}
		if !e.IsDir() && !e.Type().IsRegular() {
			return fmt.Errorf("%s/%s: not a regular file; the digest reads only regular files", dir, e.Name())
		}
	}
	data, err := os.ReadFile(filepath.Join(dir, "build.yaml"))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var conf struct {
		EBPFSource *string `yaml:"ebpfsource"`
		Wasm       *string `yaml:"wasm"`
		Metadata   *string `yaml:"metadata"`
	}
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)
	if err := decoder.Decode(&conf); err != nil && !errors.Is(err, io.EOF) {
		return fmt.Errorf("%s/build.yaml: %w (only ebpfsource, wasm and metadata, at their defaults, are supported)", dir, err)
	}
	for _, f := range []struct {
		key  string
		v    *string
		flat string
	}{{"ebpfsource", conf.EBPFSource, "program.bpf.c"}, {"wasm", conf.Wasm, ""}, {"metadata", conf.Metadata, "gadget.yaml"}} {
		if f.v != nil && *f.v != f.flat {
			return fmt.Errorf("%s/build.yaml: %s %q is outside the flat layout (want %q); the digest does not read it", dir, f.key, *f.v, f.flat)
		}
	}
	return nil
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

// repoShadow returns a file of the repository (relative to root) that an
// angle include of name could resolve to if the builder searched the
// source tree with -I: a path equal to name or ending in /name. "" when none.
// A listed builder header with a shadow is refused, so it can never stand
// for a repository file outside the digest (rev-b LOW-4).
func repoShadow(root, name string) (string, error) {
	var shadow string
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil || shadow != "" {
			return err
		}
		if d.IsDir() && d.Name() == ".git" {
			return filepath.SkipDir
		}
		rel, err := filepath.Rel(root, path)
		if err == nil && !d.IsDir() && (filepath.ToSlash(rel) == name || strings.HasSuffix(filepath.ToSlash(rel), "/"+name)) {
			shadow = filepath.ToSlash(rel)
		}
		return err
	})
	return shadow, err
}

// sourceIncludes returns the files that sources #include with quotes,
// transitively, resolved against the including file's directory. It cannot
// miss an include silently. Each file is first read as the preprocessor's
// early translation phases do (directiveText): a trigraph is an error, line
// continuations are spliced, comments are blanked, and the digraph %: reads
// as #. So `%:include \<newline> "f"`, `#\<newline>include "f"`,
// `/* x */ #include "f"` and `# /* x */ include "f"` are all read. Then every
// line whose first non-blank character is # must be a directive in
// otherDirectives, an empty directive, or exactly `#include "file"` (an
// existing file under root) or `#include <system>` (systemHeader); anything
// else (include_next, import, a macro include, %:%:, an unknown directive) is
// an error, never skipped. A line with an include or import directive that
// does not start the line (what comment blanking could leave, say after a
// stray quote) is an error too.
func sourceIncludes(root string, sources []string) ([]string, error) {
	quoted := regexp.MustCompile(`^include\s*"([^"]+)"\s*(//.*)?$`)
	angle := regexp.MustCompile(`^include\s*<([^>]+)>\s*(//.*)?$`)
	word := regexp.MustCompile(`^[A-Za-z_]\w*`)
	inner := regexp.MustCompile(`\S.*(#|%:)\s*(include|import)`)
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
		code, err := directiveText(string(data))
		if err != nil {
			return nil, fmt.Errorf("%s: %w", file, err)
		}
		for n, line := range strings.Split(code, "\n") {
			line = strings.TrimSpace(strings.TrimSuffix(line, "\r"))
			if inner.MatchString(line) {
				return nil, fmt.Errorf("%s:%d: %q: an include that does not start its line", file, n+1, line)
			}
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
				if shadow, err := repoShadow(root, m[1]); err != nil || shadow != "" {
					return nil, fmt.Errorf("%s: the repository has %q, which a builder search path could pick instead of the builder header (%v)", where, shadow, err)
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

// trigraph matches the nine C trigraphs (??= is #, ??/ is a backslash).
var trigraph = regexp.MustCompile(`\?\?[=(/)'<!>-]`)

// spliceLines refuses trigraphs and joins every line that ends in a
// backslash with the next one, as translation phase 2 does. White space
// between the backslash and the line break still splices, as GCC and clang
// accept it. The result has logical lines.
func spliceLines(src string) (string, error) {
	if loc := trigraph.FindStringIndex(src); loc != nil {
		return "", fmt.Errorf("line %d: trigraph %q: the include scan refuses trigraphs", strings.Count(src[:loc[0]], "\n")+1, src[loc[0]:loc[1]])
	}
	return regexp.MustCompile(`\\[ \t\f\v]*\r?\n`).ReplaceAllString(src, ""), nil
}

// leadingDigraph is a %: that introduces a directive: the first token of a
// logical line.
var leadingDigraph = regexp.MustCompile(`(?m)^([ \t\f\v]*)%:`)

// directiveText is src as the directive scan reads it: spliced
// (spliceLines), comments blanked (stripComments), and a %: that starts a
// line read as # (so %:%: reads as #%:, which no directive accepts). Only
// that one is the digraph token: a %: anywhere else, in a header name or a
// literal, is kept as written (Copilot 4811937127), and a %: or # directive
// after other text on its line is an error (sourceIncludes).
func directiveText(src string) (string, error) {
	spliced, err := spliceLines(src)
	if err != nil {
		return "", err
	}
	code, err := stripComments(spliced)
	if err != nil {
		return "", err
	}
	return leadingDigraph.ReplaceAllString(code, "$1#"), nil
}

// stripComments replaces every C comment of src by spaces, keeping its line
// breaks, so lines keep their numbers. String and character literals are
// skipped (a "/*" in a string is not a comment); a literal ends at the end of
// its line at the latest, so a stray quote cannot hide the rest of the file.
// An unterminated block comment is an error.
func stripComments(src string) (string, error) {
	out := []byte(src)
	const (
		code = iota
		line
		block
		str
		char
	)
	state := code
	for i := 0; i < len(out); i++ {
		c := out[i]
		next := byte(0)
		if i+1 < len(out) {
			next = out[i+1]
		}
		switch state {
		case code:
			switch {
			case c == '/' && next == '/':
				state = line
				out[i], out[i+1] = ' ', ' '
				i++
			case c == '/' && next == '*':
				state = block
				out[i], out[i+1] = ' ', ' '
				i++
			case c == '"':
				state = str
			case c == '\'':
				state = char
			}
		case line:
			if c == '\n' {
				state = code
			} else {
				out[i] = ' '
			}
		case block:
			if c == '*' && next == '/' {
				state = code
				out[i], out[i+1] = ' ', ' '
				i++
			} else if c != '\n' {
				out[i] = ' '
			}
		case str, char:
			quote := byte('"')
			if state == char {
				quote = '\''
			}
			switch {
			case c == '\\' && next != '\n':
				i++
			case c == quote || c == '\n':
				state = code
			}
		}
	}
	if state == block {
		return "", fmt.Errorf("unterminated block comment")
	}
	return string(out), nil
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
		{gadget + "build.yaml", "ebpfsource: program.bpf.c\n"},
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
		"missing file":     `#include "nowhere.h"`,
		"outside the repo": `#include "../../../../../../etc/hostname"`,
		"unknown system":   `#include <common/slots.h>`,
		"macro include":    `#include HEADER`,
		"include_next":     `#include_next "pin.h"`,
		"import":           `#import "pin.h"`,
		"include after a stray quote and a comment": "#error don't /* x\n*/ #include \"pin.h\"",
		"include after code":                        `int x; #include "pin.h"`,
		"unterminated comment":                      `/* x`,
		"unknown directive":                         `#embed "pin.h"`,
		"trailing text":                             `#include "pin.h" x`,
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

// uncovered cross-checks an include scan by plain text, independently of
// its parser: on every line of sources and included that says "include"
// (code, comment or string, any spacing or form), each name ending in .h
// that resolves to a file next to that line's file, or that is the base
// name of a header anywhere under pkg/ebpf/gadgets/common (nested
// directories included), must be in sources or included. It returns the
// names that are not.
func uncovered(t *testing.T, root string, sources, included []string) []string {
	t.Helper()
	var commons []string
	err := filepath.WalkDir(filepath.Join(root, "pkg", "ebpf", "gadgets", "common"), func(path string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() && strings.HasSuffix(path, ".h") {
			commons = append(commons, filepath.Clean(path))
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	covered := map[string]bool{}
	for _, f := range append(slices.Clone(sources), included...) {
		covered[filepath.Clean(f)] = true
	}
	// Any run of characters a header name can hold between quotes or angle
	// brackets (%:, # and the like included), ending in .h.
	name := regexp.MustCompile(`[^\s"'<>()]+\.h\b`)
	var out []string
	for f := range covered {
		data, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		// Spliced, so a name continued on the next line is whole.
		text, err := spliceLines(string(data))
		if err != nil {
			t.Fatal(err)
		}
		for _, line := range strings.Split(text, "\n") {
			if !strings.Contains(strings.ToLower(line), "include") {
				continue
			}
			for _, n := range name.FindAllString(line, -1) {
				if p := filepath.Clean(filepath.Join(filepath.Dir(f), n)); !covered[p] {
					if info, err := os.Stat(p); err == nil && info.Mode().IsRegular() {
						out = append(out, f+": "+n)
					}
				}
				for _, h := range commons {
					if filepath.Base(h) == filepath.Base(n) && !covered[h] {
						out = append(out, f+": "+n+" ("+h+")")
					}
				}
			}
		}
	}
	return out
}

// On the real tree, the scan covers every header an include line names
// (uncovered). Mentions in prose ("see arming.h") are not on include lines
// and are not counted.
func TestSectionSourceIncludesAreComplete(t *testing.T) {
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
		if len(included) == 0 {
			t.Errorf("%s: no shared header found", section)
		}
		if u := uncovered(t, repoRoot, sources, included); len(u) > 0 {
			t.Errorf("%s: include lines name headers the scan did not include: %v", section, u)
		}
	}
}

// A comment before a directive is white space to the preprocessor: the
// header it includes, in a nested directory of common, is an input, and
// the cross-check sees it too (Copilot 4811715182).
func TestSourceIncludesReadsCommentPrefixedNestedInclude(t *testing.T) {
	for name, line := range map[string]string{
		"block comment before #":   `/* dependency */ #include "nested/extra.h"`,
		"multi-line comment":       "/* a\n b */ #include \"nested/extra.h\"",
		"comment inside directive": `# /* x */ include "nested/extra.h"`,
	} {
		t.Run(name, func(t *testing.T) {
			root, write := sourceTree(t)
			write("pkg/ebpf/gadgets/common/slots.h", line+"\n#include \"pin.h\"\n")
			write("pkg/ebpf/gadgets/common/nested/extra.h", "#define E\n")
			before := fileDigest(t, root)
			write("pkg/ebpf/gadgets/common/nested/extra.h", "#define E2\n")
			if fileDigest(t, root) == before {
				t.Fatal("a change of the nested header left the digest")
			}
			gadget := filepath.Join(root, "pkg", "ebpf", "gadgets", "enforce_"+sandboxpolicy.SectionFile)
			sources := []string{filepath.Join(gadget, "program.bpf.c"), filepath.Join(gadget, "file_policy.h")}
			included, err := sourceIncludes(root, sources)
			if err != nil {
				t.Fatal(err)
			}
			if u := uncovered(t, root, sources, included); len(u) > 0 {
				t.Fatalf("uncovered: %v", u)
			}
			// The cross-check itself sees the nested header: without it
			// in the scan's result, it is reported.
			without := slices.DeleteFunc(slices.Clone(included), func(p string) bool { return strings.HasSuffix(p, "extra.h") })
			if u := uncovered(t, root, sources, without); len(u) == 0 {
				t.Fatal("the cross-check misses a nested header")
			}
		})
	}
}

// No listed builder header has a file of the same path in the repository,
// at any depth (pkg/ebpf/gadgets/bpf included); a shadow makes the scan
// refuse the include (rev-b LOW-4).
func TestSystemHeadersHaveNoRepoShadow(t *testing.T) {
	for _, name := range systemHeaders {
		shadow, err := repoShadow(repoRoot, name)
		if err != nil || shadow != "" {
			t.Errorf("<%s>: shadowed by %q (%v)", name, shadow, err)
		}
	}
	for _, shadow := range []string{"pkg/ebpf/gadgets/bpf/bpf_helpers.h", "bpf/bpf_helpers.h", "x/y/bpf/bpf_helpers.h"} {
		root, write := sourceTree(t)
		before := fileDigest(t, root)
		write(shadow, "#define S\n")
		if _, err := sectionSourceDigest(root, sandboxpolicy.SectionFile); err == nil {
			t.Errorf("%s shadows <bpf/bpf_helpers.h> but was accepted", shadow)
		}
		// A file that only shares the base name is no shadow.
		root, write = sourceTree(t)
		write("pkg/ebpf/gadgets/other/bpf_helpers.h", "#define S\n")
		if fileDigest(t, root) != before {
			t.Error("an unrelated file moved the digest")
		}
	}
}

// The early translation phases cannot hide an include (Copilot
// 4811837908): a digraph %: directive, a continued directive, a name split
// across a continuation and a continued comment are read; a trigraph and
// %:%: are refused. Nothing is skipped.
func TestSourceIncludesReadsSplicedAndDigraphDirectives(t *testing.T) {
	for name, line := range map[string]string{
		"%:include with a continuation":         "%:include \\\n\"nested/extra.h\"",
		"#, continuation, include":              "#\\\ninclude \"nested/extra.h\"",
		"name split across a continuation":      "#include \"nested/ex\\\ntra.h\"",
		"continuation with trailing blanks":     "#include \\  \n\"nested/extra.h\"",
		"CRLF continuation":                     "#include \\\r\n\"nested/extra.h\"",
		"%: with spaces":                        "  %:  include \"nested/extra.h\"",
		"continued block comment, then include": "/* x \\\n y */ #include \"nested/extra.h\"",
	} {
		t.Run(name, func(t *testing.T) {
			root, write := sourceTree(t)
			write("pkg/ebpf/gadgets/common/slots.h", line+"\n#include \"pin.h\"\n")
			write("pkg/ebpf/gadgets/common/nested/extra.h", "#define E\n")
			before := fileDigest(t, root)
			write("pkg/ebpf/gadgets/common/nested/extra.h", "#define E2\n")
			if fileDigest(t, root) == before {
				t.Fatal("a change of the included header left the digest: the include was skipped")
			}
			gadget := filepath.Join(root, "pkg", "ebpf", "gadgets", "enforce_"+sandboxpolicy.SectionFile)
			sources := []string{filepath.Join(gadget, "program.bpf.c"), filepath.Join(gadget, "file_policy.h")}
			included, err := sourceIncludes(root, sources)
			if err != nil {
				t.Fatal(err)
			}
			without := slices.DeleteFunc(slices.Clone(included), func(p string) bool { return strings.HasSuffix(p, "extra.h") })
			if u := uncovered(t, root, sources, without); len(u) == 0 {
				t.Fatal("the cross-check misses the include")
			}
		})
	}
	for name, line := range map[string]string{
		"trigraph ??=":           `??=include "pin.h"`,
		"trigraph ??/ continued": "#include ??/\n\"pin.h\"",
		"trigraph in a comment":  `// ??!`,
		"%:%:":                   `%:%:include "pin.h"`,
		"%: after code":          `int x; %:include "pin.h"`,
	} {
		t.Run(name, func(t *testing.T) {
			root, write := sourceTree(t)
			write("pkg/ebpf/gadgets/common/pin.h", line+"\n")
			if _, err := sectionSourceDigest(root, sandboxpolicy.SectionFile); err == nil {
				t.Fatalf("%q was not refused", line)
			}
		})
	}
}

// A %: inside a header name is part of the name, not a digraph: the scan
// reads the file as written, never extra#dep.h, and the cross-check sees
// it. A leading %: still introduces the directive (Copilot 4811937127).
func TestSourceIncludesKeepsPercentColonInHeaderName(t *testing.T) {
	for name, line := range map[string]string{
		"#include":  `#include "nested/extra%:dep.h"`,
		"%:include": `%:include "nested/extra%:dep.h"`,
	} {
		t.Run(name, func(t *testing.T) {
			root, write := sourceTree(t)
			write("pkg/ebpf/gadgets/common/slots.h", line+"\n#include \"pin.h\"\n")
			write("pkg/ebpf/gadgets/common/nested/extra%:dep.h", "#define E\n")
			write("pkg/ebpf/gadgets/common/nested/extra#dep.h", "#define H\n")
			before := fileDigest(t, root)
			write("pkg/ebpf/gadgets/common/nested/extra#dep.h", "#define H2\n")
			if fileDigest(t, root) != before {
				t.Fatal("the scan read extra#dep.h, which nothing includes")
			}
			write("pkg/ebpf/gadgets/common/nested/extra%:dep.h", "#define E2\n")
			if fileDigest(t, root) == before {
				t.Fatal("a change of extra%:dep.h left the digest")
			}
			gadget := filepath.Join(root, "pkg", "ebpf", "gadgets", "enforce_"+sandboxpolicy.SectionFile)
			sources := []string{filepath.Join(gadget, "program.bpf.c"), filepath.Join(gadget, "file_policy.h")}
			included, err := sourceIncludes(root, sources)
			if err != nil {
				t.Fatal(err)
			}
			if u := uncovered(t, root, sources, included); len(u) > 0 {
				t.Fatalf("uncovered: %v", u)
			}
			without := slices.DeleteFunc(slices.Clone(included), func(p string) bool { return strings.HasSuffix(p, "extra%:dep.h") })
			if u := uncovered(t, root, sources, without); len(u) == 0 {
				t.Fatal("the cross-check misses extra%:dep.h")
			}
		})
	}
}

// ig image build reads more than the flat layout when build.yaml names other
// inputs or a go/ folder exists; the digest refuses those layouts rather
// than miss an input. A build.yaml at the defaults is read and is itself an
// input (Copilot 4813060563).
func TestSectionSourceDigestRefusesNonFlatLayouts(t *testing.T) {
	gadget := "pkg/ebpf/gadgets/enforce_" + sandboxpolicy.SectionFile + "/"
	for name, tc := range map[string]struct{ path, data string }{
		"nested ebpfsource": {gadget + "build.yaml", "ebpfsource: nested/program.bpf.c\n"},
		"nested metadata":   {gadget + "build.yaml", "metadata: nested/gadget.yaml\n"},
		"wasm":              {gadget + "build.yaml", "wasm: go/program.go\n"},
		"empty ebpfsource":  {gadget + "build.yaml", "ebpfsource: \"\"\n"},
		"unknown key":       {gadget + "build.yaml", "cflags: -DX\n"},
		"not a mapping":     {gadget + "build.yaml", "- ebpfsource\n"},
		"duplicate key":     {gadget + "build.yaml", "metadata: gadget.yaml\nmetadata: nested/gadget.yaml\n"},
		"go folder":         {gadget + "go/program.go", "package main\n"},
		"top-level symlink": {"", ""},
	} {
		t.Run(name, func(t *testing.T) {
			root, write := sourceTree(t)
			write(gadget+"nested/program.bpf.c", "int n;\n")
			write(gadget+"nested/gadget.yaml", "name: n\n")
			if tc.path == "" {
				if err := os.Symlink("nested/program.bpf.c", filepath.Join(root, gadget, "link.bpf.c")); err != nil {
					t.Fatal(err)
				}
			} else {
				write(tc.path, tc.data)
			}
			if _, err := sectionSourceDigest(root, sandboxpolicy.SectionFile); err == nil {
				t.Fatal("accepted a layout whose inputs the digest does not read")
			}
		})
	}
	// Flat build.yaml files are read, and are an input themselves.
	root, write := sourceTree(t)
	noBuildFile := fileDigest(t, root)
	seen := map[string]bool{noBuildFile: true}
	for _, data := range []string{"", "ebpfsource: program.bpf.c\n", "ebpfsource: program.bpf.c\nmetadata: gadget.yaml\nwasm: \"\"\n"} {
		write(gadget+"build.yaml", data)
		d := fileDigest(t, root)
		if seen[d] {
			t.Errorf("build.yaml %q did not move the digest", data)
		}
		seen[d] = true
	}
}
