//go:build linux && subscriber_load

package main

import (
	"strings"
	"testing"
)

const sample = `# TYPE node_agent_ebpf_lost_samples_total counter
node_agent_ebpf_lost_samples_total 5
# TYPE node_agent_ebpf_drop_count_total counter
node_agent_ebpf_drop_count_total 11
# TYPE node_agent_ebpf_events_dropped_total counter
node_agent_ebpf_events_dropped_total{event_type="exit",reason="missing_container_id"} 22
node_agent_ebpf_events_dropped_total{event_type="open",reason="subscriber_queue_full"} 1
node_agent_ebpf_events_dropped_total{event_type="exec",reason="ordered_queue_full"} 2
node_agent_ebpf_events_dropped_total{event_type="open",reason="worker_channel_full"} 3
# TYPE node_agent_ebpf_events_total counter
node_agent_ebpf_events_total{event_type="open",otel_scope_name="node-agent"} 101
node_agent_ebpf_events_total{event_type="exec"} 16
# TYPE node_agent_rule_processed_total counter
node_agent_rule_processed_total{rule_id="L0001"} 91
node_agent_rule_processed_total{rule_id="L0002"} 14
# TYPE node_agent_rule_evaluation_duration_seconds histogram
node_agent_rule_evaluation_duration_seconds_sum{event_type="open",rule_id="L0001"} 0.125
node_agent_rule_evaluation_duration_seconds_count{rule_id="L0001",event_type="open"} 91
node_agent_rule_evaluation_duration_seconds_sum{event_type="exec",rule_id="L0002"} 0.25
node_agent_rule_evaluation_duration_seconds_count{event_type="exec",rule_id="L0002"} 14
`

func TestTrialAccounting(t *testing.T) {
	got, err := parseMetrics(strings.NewReader(sample))
	if err != nil {
		t.Fatal(err)
	}
	// Some traffic arrived before the rules synced.
	base := counters{
		Open: 21, Exec: 6, OpenEvaluated: 11, OpenProcessed: 11, ExecEvaluated: 4, ExecProcessed: 4,
		Kernel: 1, TotalDropped: 1, OpenSeconds: 0.0625, ExecSeconds: 0.125,
	}
	delta := got.since(base)
	want := counters{
		Open: 80, Exec: 10, OpenProcessed: 80, ExecProcessed: 10, OpenEvaluated: 80, ExecEvaluated: 10,
		Kernel: 4, Subscriber: 1, Ordered: 2, Worker: 3, TotalDropped: 10, OpenSeconds: 0.0625, ExecSeconds: 0.125,
	}
	if delta != want || !delta.complete(88, 12) {
		t.Fatalf("delta = %+v, want %+v", delta, want)
	}
	for name, change := range map[string]func(*counters){
		"skipped rule": func(c *counters) { c.OpenEvaluated-- },
		"failed CEL":   func(c *counters) { c.ExecProcessed-- },
		"late loss":    func(c *counters) { c.Kernel-- },
		"unaccounted":  func(c *counters) { c.Worker--; c.TotalDropped-- },
		"wrong event type": func(c *counters) {
			c.Exec += 3
			c.ExecEvaluated += 3
			c.ExecProcessed += 3
			c.TotalDropped -= 3
			c.Kernel -= 3
		},
	} {
		bad := delta
		change(&bad)
		if bad.complete(88, 12) {
			t.Errorf("accepted %s: %+v", name, bad)
		}
	}
}

func TestRejectUnexpectedAlerts(t *testing.T) {
	const metrics = sample + `# TYPE node_agent_alert_total counter
node_agent_alert_total{rule_id="L0001"} 0
node_agent_alert_total{rule_id="L0002"} `
	if _, err := parseMetrics(strings.NewReader(metrics + "0\n")); err != nil {
		t.Fatal(err)
	}
	if _, err := parseMetrics(strings.NewReader(metrics + "1\n")); err == nil || !strings.Contains(err.Error(), "L0002") {
		t.Fatalf("expected an alert error identifying L0002, got %v", err)
	}
}

func TestRejectInvalidMetrics(t *testing.T) {
	for _, bad := range []string{
		"",
		strings.ReplaceAll(sample, "node_agent_ebpf_lost_samples_total", "other"),
		strings.Replace(sample, "subscriber_queue_full", "missing_container_id", 1),
		strings.Replace(sample, "counter", "gauge", 1),
	} {
		if _, err := parseMetrics(strings.NewReader(bad)); err == nil {
			t.Error("expected a metrics error")
		}
	}
}
