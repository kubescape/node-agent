import contextlib
import importlib.util
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("compare_metrics", Path(__file__).with_name("compare-metrics.py"))
compare = importlib.util.module_from_spec(spec)
spec.loader.exec_module(compare)


class BenchmarkGateTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.before, self.after = (Path(tmp.name) / phase for phase in ("before", "after"))
        for phase in (self.before, self.after):
            phase.mkdir()
            (phase / "expected_http_requests").write_text("60000\n")
            (phase / "tracked-simulators.txt").write_text("worker simulator containerd://abc\n")
            for name in ("cpu", "memory"):
                (phase / f"{name}_metrics.csv").write_text("Time,Pod,Value\n0,node-agent-example,1\n")

    def events(self, phase, count):
        vector = [{"metric": {"event_type": "open"}, "value": [1, "1000000"]}]
        if count is not None:
            vector.append({"metric": {"event_type": "http"}, "value": [1, str(count)]})
        (phase / "events_total.json").write_text(json.dumps({"status": "success", "data": {"result": vector}}))

    def gate(self):
        out, err = io.StringIO(), io.StringIO()
        argv = ["compare-metrics.py", "--check", "--format", "markdown", str(self.before), str(self.after)]
        with patch.object(sys, "argv", argv), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                compare.main()
            except SystemExit as exc:
                return exc.code, out.getvalue(), err.getvalue()
        return 0, out.getvalue(), err.getvalue()

    def test_comparable_workloads_still_gate_resources(self):
        self.events(self.before, 60000)
        self.events(self.after, 61000)
        status, report, _ = self.gate()
        self.assertEqual(status, 0)
        self.assertIn("| http | 60000 | 61000 |", report)
        (self.after / "cpu_metrics.csv").write_text("Time,Pod,Value\n0,node-agent-example,1.2\n")
        status, _, message = self.gate()
        self.assertNotEqual(status, 0)
        self.assertIn("Avg CPU", message)

    def test_sidecar_spike_fails_peak_pod_memory_gate(self):
        for phase in (self.before, self.after):
            self.events(phase, 60000)
            rows = ["Time,Pod,Value"]
            for scrape in range(4):
                sidecar = 40 if phase == self.after and scrape == 3 else 10
                rows.extend([
                    f"{scrape},node-agent-a,100",
                    f"{scrape},node-agent-a,{sidecar}",
                    f"{scrape},node-agent-b,50",
                ])
            (phase / "memory_metrics.csv").write_text("\n".join(rows) + "\n")

        status, report, error = self.gate()
        self.assertEqual(status, 1)
        self.assertIn("| Avg Memory (MiB) | 80.000 | 83.750 |", report)
        self.assertIn("| Peak Memory (MiB) | 110.000 | 140.000 |", report)
        self.assertIn("Peak Memory: +27.3%", error)

    def test_memory_sample_without_scrape_time_fails_gate(self):
        for phase in (self.before, self.after):
            self.events(phase, 60000)
        with (self.after / "memory_metrics.csv").open("a") as samples:
            samples.write(",node-agent-example,1\n")

        status, _, error = self.gate()
        self.assertEqual(status, 1)
        self.assertIn("Peak Memory: missing or invalid node-agent samples", error)

    def test_incomparable_workloads_never_get_a_resource_verdict(self):
        (self.after / "cpu_metrics.csv").write_text("Time,Pod,Value\n0,node-agent-example,2\n")
        for before, after in [(25000, 60000), (60000, 25000), (500, 500), (60000, None),
                              (60000, 0), (60000, "NaN"), (60000, "Inf"), (60000, "invalid")]:
            with self.subTest(before=before, after=after):
                self.events(self.before, before)
                self.events(self.after, after)
                status, report, error = self.gate()
                self.assertNotEqual(status, 0)
                self.assertIn("incomparable", report.lower())
                self.assertIn("HTTP", error)
                self.assertNotIn("Node-agent resource comparison", error)

    def test_legacy_artifact_has_no_measured_http_volume(self):
        legacy = {"metric": {"__name__": "node_agent_http_counter"}, "value": [1, "60000"]}
        for phase in (self.before, self.after):
            (phase / "events_total.json").write_text(json.dumps({"status": "success", "data": {"result": [legacy]}}))
        self.assertNotEqual(self.gate()[0], 0)

    def test_comparison_requires_the_same_tracked_simulators(self):
        for phase in (self.before, self.after):
            self.events(phase, 60000)
        for name, change in (("expected_http_requests", "120000"), ("tracked-simulators.txt", "worker simulator containerd://new")):
            with self.subTest(name=name):
                path = self.after / name
                original = path.read_text()
                path.write_text(change)
                status, report, _ = self.gate()
                self.assertNotEqual(status, 0)
                self.assertIn("incomparable", report.lower())
                path.write_text(original)

    def test_missing_resource_samples_cannot_pass(self):
        for phase in (self.before, self.after):
            self.events(phase, 60000)
        for metric in ("cpu", "memory"):
            with self.subTest(metric=metric):
                path = self.after / f"{metric}_metrics.csv"
                original = path.read_text()
                path.unlink()
                self.assertNotEqual(self.gate()[0], 0)
                path.write_text(original)


if __name__ == "__main__":
    unittest.main()
