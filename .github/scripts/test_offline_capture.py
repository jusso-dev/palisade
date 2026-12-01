"""Host checks for disconnected Windows capture. Docker calls are simulated."""

import importlib.util
from pathlib import Path
import subprocess
import unittest
from unittest.mock import Mock, patch


SPEC = importlib.util.spec_from_file_location(
    "roundtrip", Path(__file__).with_name("offline-scan-roundtrip.py"))
ROUNDTRIP = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(ROUNDTRIP)


class OfflineCapture(unittest.TestCase):
    def engine(self, state, report):
        def run(cmd, **kwargs):
            self.assertEqual(cmd[:3], ["docker", "--context", "disposable"])
            output = {"create": "test-id", "start": report, "inspect": state}.get(cmd[3], "")
            return subprocess.CompletedProcess(cmd, 0, stdout=output, stderr="")
        return Mock(side_effect=run)

    def capture(self, engine):
        with patch.object(ROUNDTRIP.subprocess, "run", engine):
            return ROUNDTRIP.capture_container(
                "supplied-image", "disposable", Path("pal.exe"), Path("sample"), Path("scan.palscan"))

    def test_disconnected_export_and_cleanup(self):
        report = "Active non-loopback interfaces: 0\n"
        engine = self.engine("exited 0 none", report)
        self.assertEqual(self.capture(engine), report)
        commands = [c.args[0][3:] for c in engine.call_args_list]
        create = commands[0]
        self.assertEqual(create[create.index("--network") + 1], "none")
        self.assertNotIn("--mount", create)
        self.assertNotIn("--volume", create)
        self.assertEqual([c[0] for c in commands], ["create", "cp", "cp", "cp", "start",
                                                     "inspect", "cp", "rm"])
        self.assertEqual(commands[-2], ["cp", "test-id:C:/scan.palscan", "scan.palscan"])
        self.assertEqual(commands[-1], ["rm", "--force", "test-id"])

    def test_failed_guest_or_missing_isolation_refuses_export(self):
        for state, report in [("exited 1 none", "Active non-loopback interfaces: 0"),
                              ("exited 0 nat", "Active non-loopback interfaces: 0"),
                              ("exited 0 none", "")]:
            with self.subTest(state=state, report=report):
                engine = self.engine(state, report)
                with self.assertRaises(ValueError):
                    self.capture(engine)
                commands = [c.args[0][3:] for c in engine.call_args_list]
                self.assertFalse(any(c[:2] == ["cp", "test-id:C:/scan.palscan"] for c in commands))
                self.assertEqual(commands[-1], ["rm", "--force", "test-id"])

    def test_changed_export_and_ambiguous_console_pin_refused_before_import(self):
        wire = b"changed archive"
        digest = ROUNDTRIP.hashlib.sha256(wire).hexdigest()
        pin = "a" * 64
        request = Mock()
        for console in [f"Archive SHA-256: {pin}\nScan key SHA-256: {pin}",
                        f"Archive SHA-256: {digest}\nScan key SHA-256: {pin}\nScan key SHA-256: {pin}"]:
            with self.assertRaises(ValueError):
                ROUNDTRIP.verify(request, wire, console)
        request.assert_not_called()


if __name__ == "__main__":
    unittest.main()
