"""Portable gate, counter and actual SQLite checkpoint regressions for the Windows workload."""

import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location(
    "foreground", Path(__file__).with_name("windows-foreground-perf.py"))
PERF = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(PERF)


class Foreground(unittest.TestCase):
    def test_paired_nearest_rank_and_strict_boundary(self):
        baseline = [1000] * 10
        within = PERF.compare(baseline, [1099] * 20, baseline)
        self.assertTrue(all(p["under_10_percent"] for p in within.values()))
        result = PERF.compare(baseline, [1000] * 18 + [1100] * 2, baseline)
        self.assertTrue(result["p50"]["under_10_percent"])
        self.assertFalse(result["p95"]["under_10_percent"])
        self.assertEqual(result["p95"]["increase_pct"], 10.0)
        with self.assertRaises(ValueError):
            PERF.compare(baseline, [1000] * 19, baseline)

    def test_result_file_and_summary_keep_failed_measurements(self):
        def failed_workload(args, report):
            launches = report["launch_us"]
            launches.update(before=[1000] * 10, active=[1200] * 20, after=[1000] * 10)
            report["comparison"] = PERF.compare(launches["before"], launches["active"], launches["after"])
            raise RuntimeError("measured regression")

        with tempfile.TemporaryDirectory() as temp:
            out = Path(temp) / "report.json"
            summary = Path(temp) / "summary.md"
            argv = ["perf", "--agent", "fixture", "--mode", "headless-smoke", "--out", str(out)]
            with (patch.object(sys, "argv", argv), patch.object(PERF, "measure", failed_workload),
                  patch.dict(os.environ, {"GITHUB_STEP_SUMMARY": str(summary)}),
                  contextlib.redirect_stdout(io.StringIO())):
                self.assertEqual(PERF.main(), 1)
            result = json.loads(out.read_text())
            self.assertEqual(result["status"], "failed")
            self.assertEqual(result["comparison"]["p95"]["increase_pct"], 20.0)
            self.assertEqual(len(result["launch_us"]["active"]), 20)
            self.assertIn("measured regression", summary.read_text())

    def test_foreground_script_reports_readiness_only_after_reading_the_document(self):
        shell = shutil.which("powershell.exe" if os.name == "nt" else "pwsh")
        if not shell:
            self.skipTest("PowerShell unavailable")
        with tempfile.TemporaryDirectory() as temp:
            doc = Path(temp) / "reference.txt"
            cmd = [shell, "-NoProfile", "-NonInteractive", "-File",
                   str(Path(__file__).with_name("foreground-document.ps1")), "-Document", str(doc), "-Headless"]
            missing = subprocess.run(cmd, capture_output=True, text=True, timeout=20)
            self.assertNotEqual(missing.returncode, 0)
            doc.write_text("Reference document.")
            ready = subprocess.run(cmd, capture_output=True, text=True, timeout=20, check=True)
            self.assertGreater(int(ready.stdout.strip()), 0)

    def test_process_cpu_normalized_to_logical_processors_and_sampled_rss(self):
        samples = [{"clock_ns": 0, "cpu_100ns": 100, "rss_bytes": 64},
                   {"clock_ns": 1_000_000_000, "cpu_100ns": 4_000_100, "rss_bytes": 96}]
        metrics = PERF.resources(samples, 4)
        self.assertEqual(metrics["normalized_mean_cpu_pct"], 10)
        self.assertEqual(metrics["p99_working_set_bytes"], 96)

    def test_only_initial_unfinished_checkpoint_with_real_candidate_counts(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "inventory.sqlite3"
            self.assertEqual(PERF.initial_scans(path), {})
            with contextlib.closing(sqlite3.connect(path)) as db:
                db.executescript("""
                    PRAGMA journal_mode=WAL;
                    CREATE TABLE positions(volume BLOB PRIMARY KEY, checkpoint BLOB);
                    CREATE TABLE files(volume BLOB);
                    INSERT INTO positions VALUES (x'01','{"reconcile":false,"files_seen":7}'),
                        (x'02','{"reconcile":true,"files_seen":8}'),(x'03',NULL),
                        (x'04','{"reconcile":false,"files_seen":0}');
                    INSERT INTO files VALUES (x'01'),(x'02'),(x'03');
                """)
                self.assertEqual(PERF.initial_scans(path), {"01": 7})
                db.execute("UPDATE positions SET checkpoint=NULL WHERE volume=x'01'")
                db.commit()
            self.assertEqual(PERF.initial_scans(path), {})


if __name__ == "__main__":
    unittest.main()
