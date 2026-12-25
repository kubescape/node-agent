package tracers

import (
	"testing"

	"github.com/kubescape/node-agent/pkg/config"
)

func TestOpenGadgetParams(t *testing.T) {
	const key = "operator.oci.ebpf.events_max_entries"

	p := openGadgetParams(config.Config{EnableFullPathTracing: true})
	if p["operator.oci.ebpf.paths"] != "true" {
		t.Errorf("paths = %q, want true", p["operator.oci.ebpf.paths"])
	}
	if _, ok := p[key]; ok {
		t.Errorf("%s is set with OpenEventsBufferBytes 0; the gadget default must apply", key)
	}

	p = openGadgetParams(config.Config{OpenEventsBufferBytes: 8 * 1024 * 1024})
	if p[key] != "8388608" {
		t.Errorf("%s = %q, want 8388608", key, p[key])
	}
}
