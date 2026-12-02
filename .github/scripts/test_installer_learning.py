"""Portable tests of the native evidence comparison, with synthetic service records."""

import copy
import importlib.util
from io import BytesIO
import json
from pathlib import Path
import tempfile
import unittest


spec = importlib.util.spec_from_file_location("fixture", Path(__file__).with_name("installer-learning.py"))
fixture = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fixture)


class InstallerLearning(unittest.TestCase):
    def setUp(self):
        self.policy = {"device": "device", "revision": 2, "from": "2026-01-01T01:00:00Z",
                       "until": "2026-01-01T01:20:00Z"}
        self.writers = {"machine": r"C:\Windows\System32\msiexec.exe", "user": r"C:\tools\powershell.exe"}
        self.installed = {role: {"path": rf"C:\test\{role}.exe", "sha256": char * 64,
                                 "source_sha256": char * 64}
                          for role, char in (("machine", "a"), ("user", "b"), ("outside", "c"))}
        self.rows = [self.event("machine"), self.event("user")]

    def event(self, role):
        file = self.installed[role]
        return {"event_type": "learning.item", "event_id": role, "host": {"id": "device"},
                "file": {"object_type": "executable", "path_normalised": file["path"], "hashes": {"sha256": file["sha256"]}},
                "mode": "learning", "user": {"sid": "sid"}, "learning": {
                    "window_revision": 2, "first_seen": "2026-01-01T01:01:00Z", "status": "learned",
                    "written_by_window_process": True, "ancestry": [self.writers.get(role, "other")],
                    "location": "protected" if role == "machine" else "per_user_programs", "learn_as": "hash_or_publisher"}}

    def report(self, rows):
        return fixture.evaluate(rows, self.installed, self.policy, self.writers, "sid")

    def test_pass_requires_both_files_and_no_unrelated_capture(self):
        self.assertTrue(fixture.passed(self.report(self.rows)))
        partial = self.report(self.rows[:1])
        self.assertEqual(partial["files"]["user"]["status"], "missing_observation")
        self.assertFalse(fixture.passed(partial))
        report = self.report(self.rows + [self.event("outside")])
        self.assertEqual(report["files"]["outside"]["status"], "unexpected_capture")
        self.assertFalse(fixture.passed(report))

    def test_unresolved_identity_or_wrong_event_never_qualifies(self):
        for path, value in [
            (("learning", "first_seen"), self.policy["until"]),
            (("learning", "window_revision"), 1),
            (("learning", "ancestry"), [self.writers["machine"]]),
            (("learning", "written_by_window_process"), False),
            (("learning", "status"), "not_learned"),
            (("learning", "location"), "other"),
            (("learning", "learn_as"), "path_publisher_or_hash"),
            (("file", "hashes"), {}),
            (("file", "object_type"), "library"),
            (("file", "path_normalised"), r"C:\wrong\user.exe"),
            (("host", "id"), "other-device"),
            (("user", "sid"), "other-user"),
        ]:
            with self.subTest(path=path):
                rows = copy.deepcopy(self.rows)
                rows[1][path[0]][path[1]] = value
                self.assertFalse(fixture.passed(self.report(rows)))
        self.installed["machine"]["sha256"] = None
        self.assertEqual(self.report(self.rows)["files"]["machine"]["status"], "unresolved_install")

    def test_concurrent_partial_append_is_read_exactly_once(self):
        stream = BytesIO(b'{"n":1}\n{"n":')
        self.assertEqual(list(fixture.records(stream)), [{"n": 1}])
        resume = stream.tell()
        stream.seek(0, 2)
        stream.write(b"2}\n")
        stream.seek(resume)
        self.assertEqual(list(fixture.records(stream)), [{"n": 2}])

    def test_local_assessment_and_unrelated_uploads_cannot_satisfy_trial(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "logs").mkdir()
            sha = self.installed["machine"]["sha256"]
            (root / "logs" / "agent.log.1").write_text(
                'Kernel-File write layout version=1 pointer_size=8 payload_bytes=48 decoded=true\n'
                f'learning write assessment revision=2 writer_pid=17 sha256="{sha}" status=Learned\n')
            server = root / "server.log"
            start = fixture.utc(self.policy["from"])
            def ingested(at, device):
                return json.dumps({"timestamp": at, "fields": {"event": "events.ingested", "device": device,
                                                               "event_type": "exec.decision"}}) + "\n"
            server.write_text(ingested("2026-01-01T00:59:00Z", "device")
                              + ingested(self.policy["from"], "other")
                              + ingested(self.policy["from"], "device") + '{"timestamp":')
            report = self.report([])
            d = fixture.trial_diagnostics(root, server, start, "device", self.installed)
            report["diagnostics"] = d
            self.assertEqual(d["write_layouts"], ["version=1 pointer_size=8 payload_bytes=48 decoded=true"])
            self.assertEqual(d["local_assessments"], {"machine": {"revision=2 pid=17 status=Learned": 1}})
            self.assertEqual(d["server_since_activation"], {"ingested exec.decision": 1})
            self.assertFalse(fixture.passed(report))


if __name__ == "__main__":
    unittest.main()
