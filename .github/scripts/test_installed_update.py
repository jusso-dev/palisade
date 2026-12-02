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

    def test_progress_evidence_never_overrides_a_failed_check(self):
        row = self.snapshot["detail"]["selftest"]["checks"][0]
        row.update(status="fail", message="private detail; received=27 decoded=19 decode_errors=3 "
                   "rejected=file/16/2 buffers=16 free_buffers=0 password=123")
        observed = self.observed()
        self.assertEqual(observed["etw_counters"], {
            "received": 27, "decoded": 19, "decode_errors": 3, "buffers": 16, "free_buffers": 0})
        self.assertEqual(observed["etw_rejected_descriptor"], "file/16/2")
        self.assertNotIn("private", str(observed))
        self.assertNotIn("password", str(observed))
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
                "machine_policy": {"disablemsi": 0}, "refusal": "installed-verifier",
                "first_failure": {"action": "other", "preceding_records": []}})
            os.utime(current, (1, 1))
            (root / "MSI456.LOG").write_text(log.replace("******* Product:", "Property(S): Arbitrary ="))
            self.assertEqual(trial.recovery_msi_diagnostics([root], previous, 2), {"log": "unavailable"})

    def test_service_cost_before_nested_removal_and_recovery_failure(self):
        prefix = "MSI (s) (A0:BC) [12:34:55:001]: "
        lines = [
            "******* Product: previous.msi",
            prefix + "Component: Agent; Installed: Absent; Request: Local; Action: Null",
            prefix + "Component: Watchdog; Installed: Absent; Request: Local; Action: Local",
            prefix + "Component: Agent; Installed: Absent; Request: Local; Action: private",
            "Action start 12:34:54: RemoveExistingProducts.",
            prefix + "Component: Agent; Installed: Local; Request: Absent; Action: Absent",
            "Action ended 12:34:55: RemoveExistingProducts. Return value 1.",
            "CustomAction ConfigureRecovery returned actual error code 1060",
            "Action ended 12:34:55: InstallFinalize. Return value 3.",
        ]
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "MSI1.LOG").write_text("\n".join(lines))
            report = trial.recovery_msi_diagnostics([root], "previous.msi", 0)
        self.assertEqual(report["service_component_plan"], {
            "Agent": {"installed": "Absent", "request": "Local", "action": "Null"},
            "Watchdog": {"installed": "Absent", "request": "Local", "action": "Local"},
        })
        self.assertEqual(report["first_failure"]["preceding_records"],
                         [{"custom_action": "ConfigureRecovery", "return_code": 1060}])

    def test_first_deferred_failure_inside_remove_existing_products(self):
        prefix = "MSI (s) (A0:BC) [12:34:55:001]: "
        lines = [
            "Property(S): PALISADE_RECOVERY = test-transaction",
            prefix + "Machine policy value 'DisableMsi' is 1",
            "Action start 12:34:54: RemoveExistingProducts.",
            prefix + "Executing op: ActionStart(Name=StopServices,Description=private detail)",
            prefix + "Executing op: ServiceControl(,Name=PalisadeAgent,Action=2,Wait=1,)",
            prefix + "Executing op: ServiceControl(,Name=private-service,Action=2,Wait=1,)",
            "[SC] ControlService FAILED 1061:",
            "Property(N): UNLOCK_TOKEN = Error 1625. private",
            prefix + "Note: 1: 1921 2: private detail",
            prefix + "Product: Palisade -- Error 1921. private detail",
            "Rollback: private detail",
            prefix + "Executing op: ActionStart(Name=StartServices,,)",
            "Action ended 12:34:55: InstallFinalize. Return value 3.",
            "Action ended 12:34:55: RemoveExistingProducts. Return value 3.",
            "Action ended 12:34:55: INSTALL. Return value 3.",
            prefix + "MainEngineThread is returning 1603",
        ]
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "MSI1.LOG").write_text("\n".join(lines), encoding="utf-16")
            diagnostic = trial.recovery_msi_diagnostics([root], "previous.msi", 0, "test-transaction")
        self.assertEqual(diagnostic["first_failure"], {
            "action": "InstallFinalize", "during_remove_existing_products": True,
            "preceding_records": [{"action": "StopServices"}, {"service": "PalisadeAgent", "control": 2},
                                  {"sc_error": 1061}, {"msi_note": 1921}, {"msi_error": 1921}]})
        self.assertEqual(diagnostic["engine_returns"], [1603])
        self.assertNotIn("private", str(diagnostic))
        self.assertNotIn("1625", str(diagnostic))

    def test_bounded_records_and_allowlisted_error_details(self):
        prefix = "MSI (s) (A0:BC) [12:34:55:001]: "
        lines = ["******* Product: previous.msi"]
        for _ in range(15):
            lines.extend([prefix + "Executing op: ActionStart(Name=InstallFiles,,)",
                          prefix + "Executing op: ActionStart(Name=InstallServices,,)"])
        lines.extend([prefix + "Executing op: CustomActionSchedule(Action=ConfigureRecovery,Target=private)",
                      "CustomAction ConfigureRecovery returned actual error code 5",
                      prefix + "Note: 1: 1714 2: Palisade 3: 1625",
                      "Action ended 12:34:55: InstallFinalize. Return value 3."])
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "MSI1.LOG").write_text("\n".join(lines))
            records = trial.recovery_msi_diagnostics([root], "previous.msi", 0)["first_failure"]["preceding_records"]
        self.assertEqual(len(records), 12)
        self.assertEqual(records[-3:], [{"deferred_action": "ConfigureRecovery"},
                                        {"custom_action": "ConfigureRecovery", "return_code": 5},
                                        {"msi_note": 1714, "removal_error": 1625}])

    def test_separate_removal_log_requires_exact_product_pair_and_direction(self):
        previous = "{00000000-0000-0000-0000-000000000001}"
        candidate = "{00000000-0000-0000-0000-000000000002}"
        parent = ("******* Product: previous.msi\n"
                  f"Property(S): ProductCode = {previous}\nProperty(S): PALISADE_DOWNGRADE_DETECTED = {candidate}\n"
                  "Action ended 12:34:55: InstallFinalize. Return value 3.")
        nested = (f"Property(N): ProductCode = {candidate}\nProperty(N): UPGRADINGPRODUCTCODE = {previous}\n"
                  "Property(N): REMOVE = ALL\n"
                  "MSI (s) (A0:BC) [12:34:55:001]: MainEngineThread is returning 1625")
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "MSI1.LOG").write_text(parent)
            child = root / "MSI2.LOG"
            for wrong in [nested.replace(candidate, previous), nested.replace(previous, candidate),
                          nested.replace(previous, "TEMP").replace(candidate, previous).replace("TEMP", candidate),
                          nested.replace("REMOVE = ALL", "REMOVE = private"),
                          nested + f"\nProperty(S): ProductCode = {previous}"]:
                child.write_text(wrong)
                self.assertNotIn("nested_removal", trial.recovery_msi_diagnostics([root], "previous.msi", 0))
            child.write_text(nested)
            result = trial.recovery_msi_diagnostics([root], "previous.msi", 0)
            self.assertEqual(result["nested_removal"]["engine_returns"], [1625])
            self.assertNotIn(previous, str(result))
            self.assertNotIn(candidate, str(result))
            (root / "MSI3.LOG").write_text(nested.replace("(N)", "(S)").replace("1625", "1603"))
            self.assertEqual(trial.recovery_msi_diagnostics([root], "previous.msi", 0)["nested_removal"],
                             {"log": "ambiguous"})
            child.unlink()
            (root / "MSI3.LOG").write_text(nested.replace("MainEngineThread is returning 1625",
                "Windows Installer removed the product. Product Name: Palisade. Product Version: 0.2.0. "
                "Product Language: 1033. Manufacturer: Palisade Project. Removal success or error status: 0."))
            self.assertEqual(trial.recovery_msi_diagnostics([root], "previous.msi", 0)["nested_removal"]["removal_status"],
                             [0])

    def test_execute_sequence_conditions_fit_the_msi_column(self):
        wxs = Path(__file__).resolve().parents[2] / "packaging/wix/Palisade.wxs"
        for action in ElementTree.parse(wxs).findall(".//{*}InstallExecuteSequence/*"):
            self.assertLessEqual(len(action.get("Condition", "")), 255, action.get("Action"))


if __name__ == "__main__":
    unittest.main()
