//go:build linux && subscriber_load

package main

import (
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/prometheus/common/expfmt"
	"github.com/prometheus/common/model"
)

// Keep event dispatch, CEL evaluation and successful rule completion
// separate. A missing rule or an evaluation error must fail a trial.
type counters struct {
	Open, Exec, OpenEvaluated, ExecEvaluated, OpenProcessed, ExecProcessed int64
	Kernel, Subscriber, Ordered, Worker, TotalDropped                      int64
	OpenSeconds, ExecSeconds                                               float64
}

func (c counters) since(b counters) counters {
	return counters{
		Open: c.Open - b.Open, Exec: c.Exec - b.Exec,
		OpenEvaluated: c.OpenEvaluated - b.OpenEvaluated, ExecEvaluated: c.ExecEvaluated - b.ExecEvaluated,
		OpenProcessed: c.OpenProcessed - b.OpenProcessed, ExecProcessed: c.ExecProcessed - b.ExecProcessed,
		Kernel: c.Kernel - b.Kernel, Subscriber: c.Subscriber - b.Subscriber, Ordered: c.Ordered - b.Ordered,
		Worker: c.Worker - b.Worker, TotalDropped: c.TotalDropped - b.TotalDropped,
		OpenSeconds: c.OpenSeconds - b.OpenSeconds, ExecSeconds: c.ExecSeconds - b.ExecSeconds,
	}
}

func (c counters) complete(opens, execs int64) bool {
	return c.Open > 0 && c.Open <= opens && c.Exec > 0 && c.Exec <= execs &&
		c.Open == c.OpenEvaluated && c.Open == c.OpenProcessed &&
		c.Exec == c.ExecEvaluated && c.Exec == c.ExecProcessed &&
		c.OpenSeconds > 0 && c.ExecSeconds > 0 &&
		c.Kernel >= 0 && c.Subscriber >= 0 && c.Ordered >= 0 && c.Worker >= 0 &&
		c.TotalDropped == c.Kernel+c.Subscriber+c.Ordered+c.Worker &&
		c.Open+c.Exec+c.TotalDropped == opens+execs
}

var client = http.Client{Timeout: 3 * time.Second}

func scrape() (counters, error) {
	res, err := client.Get("http://127.0.0.1:8080/metrics")
	if err != nil {
		return counters{}, err
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusOK {
		return counters{}, fmt.Errorf("metrics: %s", res.Status)
	}
	return parseMetrics(io.LimitReader(res.Body, 8<<20))
}

func parseMetrics(r io.Reader) (counters, error) {
	parser := expfmt.NewTextParser(model.UTF8Validation)
	families, err := parser.TextToMetricFamilies(r)
	if err != nil {
		return counters{}, err
	}
	var c counters
	const (
		lost        = "node_agent_ebpf_lost_samples_total"
		drops       = "node_agent_ebpf_drop_count_total"
		events      = "node_agent_ebpf_events_total"
		processed   = "node_agent_rule_processed_total"
		evaluations = "node_agent_rule_evaluation_duration_seconds"
		reasons     = "node_agent_ebpf_events_dropped_total"
		alerts      = "node_agent_alert_total"
	)
	for _, name := range []string{lost, drops, events, processed, evaluations, reasons, alerts} {
		mf := families[name]
		// The exporter omits drop and alert series until the first occurrence.
		if mf == nil && name != reasons && name != alerts {
			return counters{}, fmt.Errorf("missing metric %s", name)
		}
		for _, m := range mf.GetMetric() {
			if (name == evaluations && m.Histogram == nil) || (name != evaluations && m.Counter == nil) {
				return counters{}, fmt.Errorf("unexpected metric type for %s", name)
			}
			var event, rule, reason string
			for _, label := range m.GetLabel() {
				switch label.GetName() {
				case "event_type":
					event = label.GetValue()
				case "rule_id":
					rule = label.GetValue()
				case "reason":
					reason = label.GetValue()
				}
			}
			n := int64(m.GetCounter().GetValue())
			switch name {
			case lost:
				c.Kernel += n
			case drops:
				c.TotalDropped += n
			case alerts:
				// Each trial starts a fresh agent. Warmup must also be alert-free.
				if n != 0 {
					return counters{}, fmt.Errorf("rule %s fired %d unexpected alerts", rule, n)
				}
			case events:
				switch event {
				case "open":
					c.Open += n
				case "exec":
					c.Exec += n
				}
			case processed:
				switch rule {
				case "L0001":
					c.OpenProcessed += n
				case "L0002":
					c.ExecProcessed += n
				}
			case evaluations:
				h := m.GetHistogram()
				switch {
				case rule == "L0001" && event == "open":
					c.OpenEvaluated += int64(h.GetSampleCount())
					c.OpenSeconds += h.GetSampleSum()
				case rule == "L0002" && event == "exec":
					c.ExecEvaluated += int64(h.GetSampleCount())
					c.ExecSeconds += h.GetSampleSum()
				}
			case reasons:
				if event != "open" && event != "exec" {
					continue
				}
				switch reason {
				case "subscriber_queue_full":
					c.Subscriber += n
				case "ordered_queue_full":
					c.Ordered += n
				case "worker_channel_full":
					c.Worker += n
				default:
					return counters{}, fmt.Errorf("unexpected %s drop: %s", event, reason)
				}
			}
		}
	}
	return c, nil
}
