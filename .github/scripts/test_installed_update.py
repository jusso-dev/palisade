"""Portable regression checks for the native trial's pass conditions."""

import importlib.util
import os
import tempfile
import unittest
from datetime import timedelta
from pathlib import Path
from xml.etree import ElementTree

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
        return trial.snapshot_checks(self.observed(), broken)

    def observed(self):
        return trial.candidate_health(self.snapshot, "0.2.0", self.start, self.end)

    def test_diagnostics_report_only_known_checks_and_categories(self):
        checks = self.snapshot["detail"]["selftest"]["checks"]
        checks[0].update(status="fail", message="private failure detail")
        checks.append({"name": "private check name", "status": "private status"})
        self.snapshot["detail"]["subsystems"][0].update(
            status="warn", message="17 records not decoded; private OS detail")
        self.snapshot["detail"]["subsystems"].append({"name": "private subsystem", "status": "fail"})
        observed = self.observed()
        self.assertEqual(observed["failed_subsystems"], ["other"])
        self.assertEqual(observed["etw_liveness"], "fail")
        self.assertEqual(observed["monitor_findings"], ["records not decoded"])
        self.assertNotIn("private", str(observed))
        self.assertFalse(self.accepts())

    def test_gate_rejects_duplicate_and_stale_results(self):
        checks = self.snapshot["detail"]["selftest"]["checks"]
        checks.append(checks[0])
        self.assertEqual(self.observed()["etw_liveness"], "duplicate")
        self.assertFalse(self.accepts())
        checks.pop()
        self.snapshot["detail"]["selftest"]["ran_at"] = (self.end - timedelta(seconds=120)).isoformat()
        self.assertEqual(self.observed()["selftest"], "outside_window")
        self.assertFalse(self.accepts())

    def test_missing_snapshot_and_post_window_evidence(self):
        self.assertEqual(trial.candidate_health({}, "0.2.0", self.start, self.end), {"snapshot": "missing"})
        self.snapshot["written_at"] = (self.end + timedelta(microseconds=1)).isoformat()
        self.assertEqual(self.observed(), {"snapshot": "outside_window"})
        self.assertFalse(self.accepts())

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

    def test_recovery_msi_diagnostics_bind_source_and_allowlist_fields(self):
        previous = r"C:\ProgramData\Palisade\data\update\previous\previous.msi"
        log = (
            f"           ******* Product: {previous}\n"
            "Property(S): UNLOCK_TOKEN = private-value\n"
            "Property(S): PalisadeRecoveryRefusal = installed-verifier\n"
            "Property(S): PalisadeRecoveryRefusal = private-value\n"
            "Action ended 12:34:55: private_value. Return value 3.\n"
            "Action ended 12:34:55: AuthorizeRecoveryV2. Return value 3.\n"
            "Action ended 12:34:56: INSTALL. Return value 3. command=private-value\n"
            "MSI (s) (A0:BC) [12:34:55:001]: Machine policy value 'DisableMsi' is 0\n"
        )
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            current = root / "MSI123.LOG"
            current.write_text(log, encoding="utf-16")
            self.assertEqual(trial.recovery_msi_diagnostics([root], previous, 0), {
                "log": "matched", "failed_actions": ["AuthorizeRecoveryV2"],
                "machine_policy": {"disablemsi": 0}, "refusal": "installed-verifier"})
            os.utime(current, (1, 1))
            (root / "MSI456.LOG").write_text(log.replace("******* Product:", "Property(S): Arbitrary ="))
            self.assertEqual(trial.recovery_msi_diagnostics([root], previous, 2), {"log": "unavailable"})

    def test_execute_sequence_conditions_fit_the_msi_column(self):
        wxs = Path(__file__).resolve().parents[2] / "packaging/wix/Palisade.wxs"
        for action in ElementTree.parse(wxs).findall(".//{*}InstallExecuteSequence/*"):
            self.assertLessEqual(len(action.get("Condition", "")), 255, action.get("Action"))


if __name__ == "__main__":
    unittest.main()
