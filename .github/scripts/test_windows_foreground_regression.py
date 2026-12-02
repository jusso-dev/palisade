"""Portable tests for the same-runner foreground regression gate."""

from contextlib import redirect_stdout
from copy import deepcopy
from decimal import Decimal
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location(
    "regression", Path(__file__).with_name("windows-foreground-regression.py"))
GATE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(GATE)


def trial():
    return {
        "mode": "headless-smoke", "status": "passed", "requested_active_samples": 40,
        "min_launch_interval_seconds": 1, "launch_us": {"before": [1] * 20, "active": [1] * 40, "after": [1] * 20},
        "agent_samples": [{}] * 41, "collector_sha256": "collector", "workload_sha256": "script",
        "document_sha256": "document", "os": "Windows", "windows_build": 26100, "architecture": "AMD64",
        "processor": "cpu", "logical_processors": 4, "session": 2,
        "initial_scan_start": {"volume": 10}, "initial_scan_end": {"volume": 20},
        "short_interval_resources": {"normalized_mean_cpu_pct": 1, "p99_working_set_bytes": 100},
        "comparison": {"p50": {"active_us": 100}, "p95": {"active_us": 100}},
    }


class Regression(unittest.TestCase):
    def test_each_metric_at_and_over_ten_percent(self):
        for section, key, metric in (("short_interval_resources", "normalized_mean_cpu_pct", "Mean agent CPU"),
                                     ("short_interval_resources", "p99_working_set_bytes", "Agent p99 working set"),
                                     ("comparison", "p50", "Active launch p50"),
                                     ("comparison", "p95", "Active launch p95")):
            with self.subTest(metric=metric):
                base = trial()
                head = deepcopy(base)
                if section == "comparison":
                    row, field = head[section][key], "active_us"
                else:
                    row, field = head[section], key
                row[field] *= Decimal("1.1")
                self.assertTrue(GATE.compare(base, head)[0])
                row[field] += Decimal("0.00001")
                passed, table = GATE.compare(base, head)
                self.assertFalse(passed)
                self.assertIn(metric, next(line for line in table.splitlines() if "regressed" in line))

    def test_incomparable_incomplete_and_zero_baseline(self):
        for key, value in (("workload_sha256", "other"), ("document_sha256", "other"),
                           ("collector_sha256", "other"), ("logical_processors", 8),
                           ("initial_scan_end", {"another": 10}), ("initial_scan_end", {"volume": 10}),
                           ("agent_samples", [])):
            with self.subTest(key=key), self.assertRaises(ValueError):
                GATE.compare(trial(), {**trial(), key: value})
        base = trial()
        base["short_interval_resources"]["normalized_mean_cpu_pct"] = 0
        with self.assertRaises(ValueError):
            GATE.compare(base, trial())

    def test_pair_uses_pinned_collector_and_propagates_both_gates(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            reference = root / "reference"
            ref_agent = reference / "target/release/palisade-agent.exe"
            ref_agent.parent.mkdir(parents=True)
            ref_agent.touch()
            candidate = root / "candidate.exe"
            candidate.touch()
            summary = root / "summary"
            agents = []

            def collect(cmd):
                self.assertEqual(cmd[2], reference / ".github/scripts/windows-foreground-perf.py")
                agent = cmd[cmd.index("--agent") + 1]
                agents.append(agent)
                report = trial()
                failed = native_failure and agent == candidate
                if agent == candidate:
                    report["short_interval_resources"]["p99_working_set_bytes"] = candidate_rss
                if failed:
                    report["status"] = "failed"
                cmd[cmd.index("--out") + 1].write_text(json.dumps(report), encoding="utf-8")
                return subprocess.CompletedProcess(cmd, int(failed))

            for native_failure, candidate_rss, expected in ((False, 110, 0), (False, 111, 1), (True, 100, 1)):
                agents.clear()
                summary.write_text("")
                with (self.subTest(native_failure=native_failure, rss=candidate_rss),
                      patch.object(subprocess, "check_output", side_effect=["reference-sha", "head-sha"]),
                      patch.object(subprocess, "run", side_effect=collect),
                      patch.dict(os.environ, {"GITHUB_STEP_SUMMARY": str(summary)}),
                      redirect_stdout(io.StringIO())):
                    self.assertEqual(GATE.run_pair(reference, candidate, root / "out"), expected)
                    self.assertEqual(agents, [ref_agent, candidate])
                    result = summary.read_text(encoding="utf-8")
                    self.assertIn("reference-sha", result)
                    self.assertEqual("regressed" in result, candidate_rss > 110)
                    self.assertEqual("foreground trial failed" in result, native_failure)


if __name__ == "__main__":
    unittest.main()
