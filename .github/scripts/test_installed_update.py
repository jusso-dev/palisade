"""Portable regression checks for the native trial's pass conditions."""

import importlib.util
import unittest
from datetime import timedelta
from pathlib import Path

spec = importlib.util.spec_from_file_location("installed_update", Path(__file__).with_name("installed-update.py"))
trial = importlib.util.module_from_spec(spec)
spec.loader.exec_module(trial)


class QualificationTest(unittest.TestCase):
    def setUp(self):
        self.start = trial.timestamp("2026-01-01T00:00:00Z")
        self.end = self.start + timedelta(seconds=180)
        self.snapshot = {
            "agent_version": "0.2.0", "written_at": self.end.isoformat(),
            "detail": {"state": "running", "subsystems": [{"name": "process-monitor", "status": "ok"}],
                       "selftest": {"ran_at": self.end.isoformat(), "checks": [
                           {"name": name, "status": "ok"} for name in ("etw_liveness", "spool_rw", "policy_vectors")
                       ]}},
        }

    def accepts(self, broken=False):
        return trial.snapshot_checks(self.snapshot, "0.2.0", self.start, self.end, broken)

    def test_version_and_freshness(self):
        self.assertTrue(self.accepts())
        self.snapshot["agent_version"] = "0.1.0"
        self.assertFalse(self.accepts())
        self.snapshot["agent_version"] = "0.2.0"
        self.snapshot["detail"]["selftest"]["ran_at"] = (self.start - timedelta(seconds=1)).isoformat()
        self.assertFalse(self.accepts())

    def test_missing_selftest_and_unknown_etw_fail(self):
        self.snapshot["detail"]["selftest"]["checks"][0]["status"] = "warn"
        self.assertFalse(self.accepts())
        del self.snapshot["detail"]["selftest"]
        self.assertFalse(self.accepts())

    def test_only_etw_loss_counts_for_the_broken_candidate(self):
        self.snapshot["detail"].update(state="degraded", subsystems=[
            {"name": "process-monitor", "status": "warn", "message": "starting"}])
        self.assertFalse(self.accepts(broken=True))
        self.snapshot["detail"]["subsystems"][0]["message"] = "EtwSessionLost (qualification)"
        self.assertTrue(self.accepts(broken=True))
        self.assertFalse(self.accepts())

    def test_watchdog_deadline_excludes_reinstall_time(self):
        record = {"finished_at": (self.end + timedelta(seconds=40)).isoformat(),
                  "timings": {"commit_ms": 40_000}, "reason": "commit timed out: self-tests failed; rolled back"}
        trial.verify_deadline(record, self.start, True)
        trial.verify_deadline(record, self.start, False)
        late = {**record, "timings": {"commit_ms": 186_000}}
        with self.assertRaises(ValueError):
            trial.verify_deadline(late, self.start, False)
        with self.assertRaises(ValueError):
            trial.verify_deadline(record, self.start + timedelta(seconds=20), True)
        record["reason"] = "commit timed out: no check-in, self-tests failed; rolled back"
        with self.assertRaises(ValueError):
            trial.verify_deadline(record, self.start, True)
