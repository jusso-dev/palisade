"""Compare two release agents on one disposable Windows runner using the reference workload."""

import argparse
from decimal import Decimal
import json
import os
from pathlib import Path
import subprocess
import sys


def metrics(report):
    launches = report["launch_us"]
    if (report["mode"] != "headless-smoke" or report["min_launch_interval_seconds"] != 1
            or report["requested_active_samples"] != 40
            or [len(launches[k]) for k in ("before", "active", "after")] != [20, 40, 20]
            or len(report["agent_samples"]) != 41):
        raise ValueError("incomplete 40-launch headless workload")
    resources = report["short_interval_resources"]
    return {
        "Mean agent CPU (%)": resources["normalized_mean_cpu_pct"],
        "Active launch p50 (µs)": report["comparison"]["p50"]["active_us"],
        "Active launch p95 (µs)": report["comparison"]["p95"]["active_us"],
        "Agent p99 working set (bytes)": resources["p99_working_set_bytes"],
    }


def compare(reference, candidate):
    for key in ("collector_sha256", "workload_sha256", "document_sha256", "os", "windows_build",
                "architecture", "processor", "logical_processors", "session"):
        if reference[key] != candidate[key]:
            raise ValueError(f"reference and candidate differ in {key}")
    volumes = set(reference["initial_scan_start"]).intersection(
        reference["initial_scan_end"], candidate["initial_scan_start"], candidate["initial_scan_end"])
    if not volumes:
        raise ValueError("no common volume under initial scan across trials")
    for volume in volumes:
        start, end = "initial_scan_start", "initial_scan_end"
        ref_advanced = reference[end][volume] > reference[start][volume]
        head_advanced = candidate[end][volume] > candidate[start][volume]
        if ref_advanced != head_advanced:
            raise ValueError("initial scan advanced in only one trial on a shared volume")
    base, head = metrics(reference), metrics(candidate)
    rows = ["| Metric | Reference | Candidate | Change | Result |",
            "|---|---:|---:|---:|---|"]
    passed = True
    for name, before in base.items():
        after = head[name]
        if not all(Decimal(v).is_finite() for v in (before, after)) or before <= 0 or after < 0:
            raise ValueError(f"invalid measurement for {name}")
        regressed = after * 10 > before * 11
        delta = 100 * (Decimal(after) / before - 1)
        rows.append(f"| {name} | {before} | {after} | {delta:+.2f}% | {'regressed' if regressed else 'ok'} |")
        passed &= not regressed
    return passed, "\n".join(rows)


def run_pair(reference_checkout, candidate_agent, out):
    reference_agent = reference_checkout / "target/release/palisade-agent.exe"
    if reference_agent.samefile(candidate_agent):
        raise ValueError("two independently built agents required")
    collector = reference_checkout / ".github/scripts/windows-foreground-perf.py"
    ref_sha = subprocess.check_output(["git", "-C", reference_checkout, "rev-parse", "HEAD"], text=True).strip()
    head_sha = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
    heading = f"### Windows foreground regression\n\nReference `{ref_sha}`, candidate `{head_sha}`."
    out.mkdir(parents=True, exist_ok=True)
    reports = []
    collectors_passed = True
    for label, agent in (("reference", reference_agent), ("candidate", candidate_agent)):
        path = out / f"{label}.json"
        path.unlink(missing_ok=True)
        print(f"Measuring {label}: {agent}", flush=True)
        trial = subprocess.run([sys.executable, "-I", collector, "--agent", agent, "--out", path,
                                "--mode", "headless-smoke", "--samples", "40", "--disposable"])
        report = json.loads(path.read_text(encoding="utf-8"), parse_float=Decimal)
        reports.append(report)
        collectors_passed &= trial.returncode == 0 and report["status"] == "passed"
    try:
        passed, table = compare(*reports)
    except (KeyError, ValueError) as err:
        passed, table = False, f"Comparison unavailable: {err}"
    summary = f"{heading}\n\n{table}\n"
    if not collectors_passed:
        summary += "\nA foreground trial failed. See its raw report above.\n"
    print(summary)
    if destination := os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(destination, "a", encoding="utf-8") as stream:
            stream.write(summary)
    return 0 if passed and collectors_passed else 1


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reference-checkout", type=Path, required=True)
    parser.add_argument("--candidate-agent", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--disposable", action="store_true", required=True)
    args = parser.parse_args()
    sys.exit(run_pair(args.reference_checkout, args.candidate_agent, args.out))
