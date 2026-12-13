package gadgets_test

import (
	"os"
	"regexp"
	"strconv"
	"testing"
)

// minTraceOpenRingBufMiB is the smallest trace_open ring buffer that showed
// no lost open events when a GitHub-hosted runner starts many short
// processes at once. 256 KiB (about 180 open events) overflowed: the kernel
// dropped every open of a whole process start, so rules on file opens missed
// it. See docs/features/trace-open-ring-buffer.md.
const minTraceOpenRingBufMiB = 8

var traceOpenTracerMap = regexp.MustCompile(`GADGET_TRACER_MAP\(events, (\d+) \* 1024 \* 1024\);`)

func TestTraceOpenRingBufferSize(t *testing.T) {
	b, err := os.ReadFile("trace_open/program.bpf.c")
	if err != nil {
		t.Fatal(err)
	}
	m := traceOpenTracerMap.FindSubmatch(b)
	if m == nil {
		t.Fatalf("trace_open/program.bpf.c: no GADGET_TRACER_MAP(events, <n> * 1024 * 1024); the open ring buffer must be sized in MiB, at least %d", minTraceOpenRingBufMiB)
	}
	mib, err := strconv.Atoi(string(m[1]))
	if err != nil {
		t.Fatal(err)
	}
	if mib < minTraceOpenRingBufMiB {
		t.Errorf("trace_open ring buffer is %d MiB; below %d MiB it drops open events in process-start bursts", mib, minTraceOpenRingBufMiB)
	}
	if mib&(mib-1) != 0 {
		t.Errorf("trace_open ring buffer is %d MiB; a BPF ring buffer size must be a power of two", mib)
	}
}
