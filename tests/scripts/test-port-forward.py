"""Exercise the real port-forward script without starting a Kubernetes cluster."""

import os
from pathlib import Path
import signal
import subprocess
import tempfile
import time
import unittest

SCRIPT = Path(os.environ.get("PORT_FORWARD_SCRIPT", Path(__file__).with_name("port-forward.sh"))).resolve()

FAKE_TOOL = r"""
import os
from pathlib import Path
import sys
import time

work = Path(os.environ["MOCK_DIR"])
case = os.environ["MOCK_CASE"]
args = sys.argv[1:]
tool = Path(sys.argv[0]).name

if tool == "kubectl":
    if "get" in args:
        print("mock service and pod diagnostics")
        sys.exit(0)
    port = next(a.split(":")[0] for a in args if a in ("9093:9093", "9090:9090"))
    if port == "9090" and case == "prometheus_exits":
        print("mock kubectl bind failure", file=sys.stderr)
        sys.exit(1)
    (work / (port + ".pid")).write_text(str(os.getpid()))
    print(f"Forwarding from 127.0.0.1:{port} -> {port}", flush=True)
    while True:
        time.sleep(1)

if tool == "curl":
    url = args[-1]
    port = "9093" if ":9093/" in url else "9090"
    counter = work / (port + ".calls")
    n = int(counter.read_text()) + 1 if counter.exists() else 1
    counter.write_text(str(n))
    if port == "9093" and case == "slow_alertmanager" and n <= 2:
        print("mock connection refused", file=sys.stderr)
        sys.exit(7)
    if port == "9093" and case == "http_error":
        if "--write-out" in args:
            print("503", end="")
        sys.exit(0)
    if "--write-out" in args:
        assert args[args.index("--max-time") + 1] == "2"
        print("200", end="")
    sys.exit(0)

if tool == "sleep":
    time.sleep(0.03)
    sys.exit(0)
raise AssertionError(tool)
"""


class PortForwardTests(unittest.TestCase):
    def run_case(self, case):
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            script = work / "tool"
            script.write_text("#!/usr/bin/env python3\n" + FAKE_TOOL)
            script.chmod(0o755)
            for name in ("kubectl", "curl", "sleep"):
                (work / name).symlink_to(script)
            env = {
                **os.environ,
                "PATH": f"{work}:{os.environ['PATH']}",
                "MOCK_DIR": directory,
                "MOCK_CASE": case,
                "TMPDIR": directory,
            }
            try:
                with (work / "output").open("w") as output:
                    result = subprocess.run(
                        ["bash", str(SCRIPT)], env=env, stdout=output,
                        stderr=subprocess.STDOUT, timeout=15, check=False,
                    )
                calls = {f.stem: int(f.read_text()) for f in work.glob("*.calls")}
                pids = {f.stem: int(f.read_text()) for f in work.glob("*.pid")}
                if result.returncode:
                    deadline = time.monotonic() + 1
                    while any(map(self.is_running, pids.values())) and time.monotonic() < deadline:
                        time.sleep(0.01)
                living = {name for name, pid in pids.items() if self.is_running(pid)}
                return result.returncode, (work / "output").read_text(), calls, living
            finally:
                for f in work.glob("*.pid"):
                    pid = int(f.read_text())
                    if self.is_running(pid):
                        try:
                            os.kill(pid, signal.SIGTERM)
                        except ProcessLookupError:
                            pass

    @staticmethod
    def is_running(pid):
        try:
            state = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[0]
            return state != "Z"
        except FileNotFoundError:
            return False

    def test_waits_for_slow_alertmanager(self):
        status, output, calls, living = self.run_case("slow_alertmanager")
        self.assertEqual(status, 0, output)
        self.assertEqual(calls, {"9093": 3, "9090": 1})
        self.assertEqual(living, {"9093", "9090"})
        self.assertIn("alertmanager-operated is ready", output)

    def test_http_503_times_out_and_cleans_up(self):
        status, output, calls, living = self.run_case("http_error")
        self.assertEqual(status, 1, output)
        self.assertEqual(set(calls), {"9093"})
        self.assertLessEqual(calls["9093"], 15)
        self.assertEqual(living, set())
        self.assertIn("HTTP 503", output)
        self.assertIn("mock service and pod diagnostics", output)

    def test_prometheus_bind_failure_does_not_probe_and_stops_alertmanager(self):
        status, output, calls, living = self.run_case("prometheus_exits")
        self.assertEqual(status, 1, output)
        self.assertEqual(calls, {"9093": 1})
        self.assertEqual(living, set())
        self.assertIn("mock kubectl bind failure", output)
        self.assertIn("mock service and pod diagnostics", output)


if __name__ == "__main__":
    unittest.main()
