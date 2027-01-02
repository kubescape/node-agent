#!/usr/bin/env python3
"""
Compare before/after eBPF dedup benchmark metrics.

Usage: python3 compare-metrics.py [--format text|markdown] <before-dir> <after-dir>

Reports resource usage, event counts, and deduplication from dedup-bench.sh.
The quality gate requires comparable HTTP workloads in both measurement windows.
"""

import argparse
import json
import math
import sys
from pathlib import Path

import pandas as pd

SIGNIFICANT_THRESHOLD = 10.0  # percent change that triggers quality gate failure

# Peak CPU is gated on p95, not max: a strict max is a max-of-two-independent-
# draws comparison that skews positive by construction (jitter can only push
# an observed peak up, never down -- see #519). p95 drops the single noisiest
# sample per run, which is where that jitter spike lands in practice.
PEAK_CPU_P95_THRESHOLD = 10.0

# Allow for scheduling and scrape jitter, while rejecting background-only runs.
MIN_HTTP_CAPTURE_FRACTION = 0.25
HTTP_VOLUME_TOLERANCE = 0.10


def load_csv(directory: Path, name: str) -> pd.DataFrame:
    path = directory / name
    if not path.exists():
        print(f"Warning: {path} not found", file=sys.stderr)
        return pd.DataFrame(columns=["Time", "Pod", "Value"])
    return pd.read_csv(path)


def load_json(directory: Path, name: str) -> dict | None:
    path = directory / name
    if not path.exists():
        return None
    try:
        with open(path) as f:
            return json.load(f)
    except json.JSONDecodeError as error:
        print(f"Warning: {path}: {error}", file=sys.stderr)
        return None


def compute_resource_stats(df: pd.DataFrame) -> dict:
    """Compute avg/peak/p95 over one total per node-agent pod and scrape."""
    rows = df.loc[df["Pod"].str.contains("node-agent", na=False)]
    samples = pd.to_numeric(rows["Value"], errors="coerce")
    if samples.empty or rows["Time"].isna().any() or not samples.map(math.isfinite).all():
        return {"avg": math.nan, "peak": math.nan, "p95": math.nan}
    # Older memory CSVs contain one row per container at the same pod and time.
    samples = samples.groupby([rows["Pod"], rows["Time"]], sort=False).sum()
    return {"avg": samples.mean(), "peak": samples.max(), "p95": samples.quantile(0.95)}


def format_delta(before: float, after: float) -> str:
    if before == 0 or not (math.isfinite(before) and math.isfinite(after)):
        return "N/A"
    pct = (after - before) / before * 100
    sign = "+" if pct >= 0 else ""
    return f"{sign}{pct:.1f}%"


def format_delta_md(before: float, after: float) -> str:
    """Format delta for markdown, bolding significant changes."""
    if before == 0 or not (math.isfinite(before) and math.isfinite(after)):
        return "N/A"
    pct = (after - before) / before * 100
    sign = "+" if pct >= 0 else ""
    text = f"{sign}{pct:.1f}%"
    if abs(pct) >= SIGNIFICANT_THRESHOLD:
        return f"**{text}**"
    return text


# ---------------------------------------------------------------
#  Text output (original format)
# ---------------------------------------------------------------

def print_resource_table_text(before_dir: Path, after_dir: Path) -> None:
    before_cpu = compute_resource_stats(load_csv(before_dir, "cpu_metrics.csv"))
    after_cpu = compute_resource_stats(load_csv(after_dir, "cpu_metrics.csv"))
    before_mem = compute_resource_stats(load_csv(before_dir, "memory_metrics.csv"))
    after_mem = compute_resource_stats(load_csv(after_dir, "memory_metrics.csv"))

    rows = [
        ("Avg CPU (cores)", before_cpu["avg"], after_cpu["avg"]),
        ("Peak CPU (cores)", before_cpu["peak"], after_cpu["peak"]),
        ("Peak CPU p95 (cores)", before_cpu["p95"], after_cpu["p95"]),
        ("Avg Memory (MiB)", before_mem["avg"], after_mem["avg"]),
        ("Peak Memory (MiB)", before_mem["peak"], after_mem["peak"]),
    ]

    print("  Node-Agent Resource Usage")
    print("  " + "-" * 55)
    print(f"  {'Metric':<22}{'BEFORE':>12}{'AFTER':>12}{'Delta':>12}")
    print("  " + "-" * 55)
    for label, bv, av in rows:
        print(f"  {label:<22}{bv:>12.3f}{av:>12.3f}{format_delta(bv, av):>12}")
    print()


def print_dedup_table_text(after_dir: Path) -> None:
    data = load_json(after_dir, "dedup_total.json")
    if not data or data.get("status") != "success":
        print("  Dedup Effectiveness: no data available\n")
        return

    results = data.get("data", {}).get("result", [])
    if not results:
        print("  Dedup Effectiveness: no data available\n")
        return

    by_type = _aggregate_dedup(results)

    print("  Dedup Effectiveness (AFTER only)")
    print("  " + "-" * 55)
    print(f"  {'Event Type':<16}{'Passed':>10}{'Deduped':>10}{'Ratio':>10}")
    print("  " + "-" * 55)
    for et in sorted(by_type):
        passed = by_type[et]["passed"]
        deduped = by_type[et]["deduplicated"]
        total = passed + deduped
        ratio = f"{deduped / total * 100:.1f}%" if total > 0 else "N/A"
        print(f"  {et:<16}{passed:>10.0f}{deduped:>10.0f}{ratio:>10}")
    print()


def print_event_comparison_text(before_dir: Path, after_dir: Path) -> None:
    before_counters = _extract_counters(load_json(before_dir, "events_total.json"))
    after_counters = _extract_counters(load_json(after_dir, "events_total.json"))
    all_names = sorted(set(before_counters) | set(after_counters))

    if not all_names:
        return

    print("  Event Counters")
    print("  " + "-" * 55)
    print(f"  {'Metric':<35}{'BEFORE':>10}{'AFTER':>10}")
    print("  " + "-" * 55)
    for name in all_names:
        bv = _format_counter(before_counters.get(name))
        av = _format_counter(after_counters.get(name))
        short = name.replace("node_agent_", "")
        print(f"  {short:<35}{bv:>10}{av:>10}")
    print()


# ---------------------------------------------------------------
#  Markdown output (for PR comments)
# ---------------------------------------------------------------

def print_resource_table_md(before_dir: Path, after_dir: Path) -> None:
    before_cpu = compute_resource_stats(load_csv(before_dir, "cpu_metrics.csv"))
    after_cpu = compute_resource_stats(load_csv(after_dir, "cpu_metrics.csv"))
    before_mem = compute_resource_stats(load_csv(before_dir, "memory_metrics.csv"))
    after_mem = compute_resource_stats(load_csv(after_dir, "memory_metrics.csv"))

    rows = [
        ("Avg CPU (cores)", before_cpu["avg"], after_cpu["avg"]),
        ("Peak CPU (cores)", before_cpu["peak"], after_cpu["peak"]),
        ("Peak CPU p95 (cores)", before_cpu["p95"], after_cpu["p95"]),
        ("Avg Memory (MiB)", before_mem["avg"], after_mem["avg"]),
        ("Peak Memory (MiB)", before_mem["peak"], after_mem["peak"]),
    ]

    print("<details>")
    print("<summary>Node-Agent Resource Usage</summary>")
    print()
    print("| Metric | BEFORE | AFTER | Delta |")
    print("|--------|-------:|------:|------:|")
    for label, bv, av in rows:
        print(f"| {label} | {bv:.3f} | {av:.3f} | {format_delta_md(bv, av)} |")
    print()
    print("</details>")
    print()


def print_dedup_table_md(after_dir: Path) -> None:
    data = load_json(after_dir, "dedup_total.json")
    if not data or data.get("status") != "success":
        print("<details>")
        print("<summary>Dedup Effectiveness</summary>")
        print()
        print("No data available.")
        print()
        print("</details>")
        print()
        return

    results = data.get("data", {}).get("result", [])
    if not results:
        print("<details>")
        print("<summary>Dedup Effectiveness</summary>")
        print()
        print("No data available.")
        print()
        print("</details>")
        print()
        return

    by_type = _aggregate_dedup(results)

    print("<details>")
    print("<summary>Dedup Effectiveness (AFTER only)</summary>")
    print()
    print("| Event Type | Passed | Deduped | Ratio |")
    print("|------------|-------:|--------:|------:|")
    for et in sorted(by_type):
        passed = by_type[et]["passed"]
        deduped = by_type[et]["deduplicated"]
        total = passed + deduped
        ratio = f"{deduped / total * 100:.1f}%" if total > 0 else "N/A"
        print(f"| {et} | {passed:.0f} | {deduped:.0f} | {ratio} |")
    print()
    print("</details>")
    print()


def print_event_comparison_md(before_dir: Path, after_dir: Path) -> None:
    before_counters = _extract_counters(load_json(before_dir, "events_total.json"))
    after_counters = _extract_counters(load_json(after_dir, "events_total.json"))
    all_names = sorted(set(before_counters) | set(after_counters))

    if not all_names:
        return

    print("<details>")
    print("<summary>Event Counters</summary>")
    print()
    print("| Metric | BEFORE | AFTER |")
    print("|--------|-------:|------:|")
    for name in all_names:
        bv = _format_counter(before_counters.get(name))
        av = _format_counter(after_counters.get(name))
        short = name.replace("node_agent_", "")
        print(f"| {short} | {bv} | {av} |")
    print()
    print("</details>")
    print()


# ---------------------------------------------------------------
#  Shared helpers
# ---------------------------------------------------------------

def _aggregate_dedup(results: list) -> dict:
    by_type: dict[str, dict[str, float]] = {}
    for item in results:
        et = item["metric"].get("event_type", "unknown")
        result = item["metric"].get("result", "unknown")
        value = float(item["value"][1]) if len(item.get("value", [])) > 1 else 0.0
        by_type.setdefault(et, {"passed": 0.0, "deduplicated": 0.0})
        by_type[et][result] = value
    return by_type


def _format_counter(value: float | None) -> str:
    return f"{value:.0f}" if value is not None and math.isfinite(value) else "N/A"


def _extract_counters(data: dict | None) -> dict[str, float]:
    if not data or data.get("status") != "success":
        return {}
    counters: dict[str, float] = {}
    for item in data.get("data", {}).get("result", []):
        name = item["metric"].get("event_type") or item["metric"].get("__name__", "")
        try:
            value = float(item["value"][1])
        except (KeyError, IndexError, TypeError, ValueError):
            value = math.nan
        counters[name] = counters.get(name, 0.0) + value
    return counters


# ---------------------------------------------------------------
#  Quality gate
# ---------------------------------------------------------------

def workload_error(before_dir: Path, after_dir: Path) -> str | None:
    counts = []
    fixtures = []
    for phase, directory in (("BEFORE", before_dir), ("AFTER", after_dir)):
        failure = directory / "workload-error.txt"
        if failure.exists():
            return f"{phase}: {failure.read_text().strip()}"
        events = _extract_counters(load_json(directory, "events_total.json"))
        count = events.get("http")
        if count is None or not math.isfinite(count) or count <= 0:
            return f"{phase} has no positive, finite HTTP event count for the measurement window."
        try:
            expected = int((directory / "expected_http_requests").read_text())
        except (FileNotFoundError, ValueError):
            return f"{phase} is missing the simulator's configured HTTP volume."
        if expected <= 0 or count < expected * MIN_HTTP_CAPTURE_FRACTION:
            return (f"{phase} recorded {count:.0f} HTTP events for {expected} configured requests "
                    f"(minimum {expected * MIN_HTTP_CAPTURE_FRACTION:.0f} events).")
        tracked = directory / "tracked-simulators.txt"
        if not tracked.exists() or not (containers := tracked.read_text().strip()):
            return f"{phase} has no confirmed load-simulator containers."
        fixtures.append((containers, expected))
        counts.append(count)
    if fixtures[0] != fixtures[1]:
        return "The tracked simulator containers or their configured HTTP volumes changed between phases."
    before, after = counts
    if abs(after - before) > min(before, after) * HTTP_VOLUME_TOLERANCE:
        return (f"HTTP event counts differ by more than {HTTP_VOLUME_TOLERANCE:.0%} "
                f"(BEFORE {before:.0f}, AFTER {after:.0f}).")
    return None


def check_degradation(
    before_dir: Path,
    after_dir: Path,
    threshold: float,
    peak_cpu_threshold: float = PEAK_CPU_P95_THRESHOLD,
) -> list[str]:
    """Return list of failure messages for metrics that degraded beyond threshold."""
    before_cpu = compute_resource_stats(load_csv(before_dir, "cpu_metrics.csv"))
    after_cpu = compute_resource_stats(load_csv(after_dir, "cpu_metrics.csv"))
    before_mem = compute_resource_stats(load_csv(before_dir, "memory_metrics.csv"))
    after_mem = compute_resource_stats(load_csv(after_dir, "memory_metrics.csv"))

    checks = [
        ("Avg CPU", before_cpu["avg"], after_cpu["avg"], threshold),
        # Gated on p95, not max -- see PEAK_CPU_P95_THRESHOLD comment above.
        ("Peak CPU (p95)", before_cpu["p95"], after_cpu["p95"], peak_cpu_threshold),
        ("Avg Memory", before_mem["avg"], after_mem["avg"], threshold),
        ("Peak Memory", before_mem["peak"], after_mem["peak"], threshold),
    ]

    failures = []
    for label, before, after, metric_threshold in checks:
        if not (math.isfinite(before) and math.isfinite(after)):
            failures.append(f"{label}: missing or invalid node-agent samples")
            continue
        if before == 0:
            continue
        pct = (after - before) / before * 100
        if pct > metric_threshold:
            failures.append(
                f"{label}: +{pct:.1f}% (before={before:.3f}, after={after:.3f}, threshold={metric_threshold}%)"
            )
    return failures


# ---------------------------------------------------------------
#  Main
# ---------------------------------------------------------------

def main() -> None:
    parser = argparse.ArgumentParser(
        description="Compare before/after eBPF dedup benchmark metrics."
    )
    parser.add_argument(
        "--format",
        choices=["text", "markdown"],
        default="text",
        help="Output format (default: text)",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Exit with code 1 if any node-agent metric degrades beyond threshold",
    )
    parser.add_argument(
        "--threshold",
        type=float,
        default=SIGNIFICANT_THRESHOLD,
        help=f"Degradation threshold in percent for Avg CPU / Avg+Peak Memory (default: {SIGNIFICANT_THRESHOLD}%%)",
    )
    parser.add_argument(
        "--peak-cpu-threshold",
        type=float,
        default=PEAK_CPU_P95_THRESHOLD,
        help=f"Degradation threshold in percent for Peak CPU (p95-gated, default: {PEAK_CPU_P95_THRESHOLD}%%)",
    )
    parser.add_argument("before_dir", type=Path, help="Directory with before metrics")
    parser.add_argument("after_dir", type=Path, help="Directory with after metrics")
    args = parser.parse_args()

    for d in (args.before_dir, args.after_dir):
        if not d.is_dir():
            print(f"Error: {d} is not a directory", file=sys.stderr)
            sys.exit(1)

    error = workload_error(args.before_dir, args.after_dir)
    if args.format == "markdown":
        print("## Performance Benchmark Results")
        print()
        if error:
            print(f"**Incomparable workloads.** {error}\n")
        print_resource_table_md(args.before_dir, args.after_dir)
        print_dedup_table_md(args.after_dir)
        print_event_comparison_md(args.before_dir, args.after_dir)
    else:
        print()
        print("=" * 61)
        print("  eBPF Dedup Benchmark Results")
        print("=" * 61)
        print()
        if error:
            print(f"  Incomparable workloads. {error}\n")
        print_resource_table_text(args.before_dir, args.after_dir)
        print_dedup_table_text(args.after_dir)
        print_event_comparison_text(args.before_dir, args.after_dir)
        print("=" * 61)
        print()

    if args.check:
        if error:
            print(f"QUALITY GATE FAILED: Incomparable workloads. {error}", file=sys.stderr)
            sys.exit(1)
        failures = check_degradation(args.before_dir, args.after_dir, args.threshold, args.peak_cpu_threshold)
        if failures:
            print("QUALITY GATE FAILED: Node-agent resource comparison", file=sys.stderr)
            for f in failures:
                print(f"  - {f}", file=sys.stderr)
            sys.exit(1)
        else:
            print(
                f"Quality gate passed: no metric degraded beyond its threshold "
                f"(Peak CPU p95: {args.peak_cpu_threshold}%, others: {args.threshold}%)",
                file=sys.stderr,
            )


if __name__ == "__main__":
    main()
