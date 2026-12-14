package gadgets_test

import (
	"os"
	"regexp"
	"testing"
)

// The open event ring buffer size is a gadget parameter so that a host with
// process-start bursts (a CI runner) can raise it through the
// openEventsBufferBytes config while other hosts keep 256 KiB. inspektor-gadget
// only applies <map>_max_entries when the variable name matches the map name,
// so a rename on either side silently drops the override.
// See docs/features/trace-open-ring-buffer.md.
func TestTraceOpenRingBufferParam(t *testing.T) {
	src, err := os.ReadFile("trace_open/program.bpf.c")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []*regexp.Regexp{
		regexp.MustCompile(`(?m)^GADGET_TRACER_MAP\(events, 256 \* 1024\);$`),
		regexp.MustCompile(`(?m)^const volatile __u32 events_max_entries = 256 \* 1024;$`),
		regexp.MustCompile(`(?m)^GADGET_PARAM\(events_max_entries\);$`),
	} {
		if !want.Match(src) {
			t.Errorf("trace_open/program.bpf.c: no line matching %s", want)
		}
	}

	meta, err := os.ReadFile("trace_open/gadget.yaml")
	if err != nil {
		t.Fatal(err)
	}
	param := regexp.MustCompile(`(?m)^    events_max_entries:\n      key: events_max_entries\n      defaultValue: "262144"$`)
	if !param.Match(meta) {
		t.Error(`trace_open/gadget.yaml: no events_max_entries param with key events_max_entries and default "262144"`)
	}
}
