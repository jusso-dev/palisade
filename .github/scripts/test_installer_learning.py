"""Portable tests of the native evidence comparison, with synthetic service records."""

import copy
from collections import Counter
import importlib.util
from io import BytesIO
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch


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

    def test_activation_waits_for_time_box_mode(self):
        with patch.object(fixture, "publish_and_wait", return_value=self.policy) as publish:
            fixture.activate(None, [Path("root")], self.writers.values())
        document = publish.call_args.args[1]["policy"]
        self.assertEqual(document["mode"], "audit")
        self.assertEqual(document["mode_options"]["time_box"]["mode"], "learning")
        self.assertEqual(publish.call_args.kwargs, {"required_mode": "learning"})

    def test_start_evidence_is_bounded_to_device_writer_period_and_policy(self):
        self.policy["bundle_hash"] = "d" * 64
        periods = {role: (fixture.utc("2026-01-01T01:01:00Z"), fixture.utc("2026-01-01T01:02:00Z"))
                   for role in self.writers}
        starts = {role: Counter() for role in self.writers}
        for role, writer in self.writers.items():
            pid = 31 if role == "user" else 42
            event = {"event_type": "process.created", "ts": "2026-01-01T01:01:10Z", "host": {"id": "device"},
                     "process": {"image_path_normalised": writer, "pid": pid, "process_key": f"{pid}-12345"}, "mode": "learning", "user": {"sid": "sid"},
                     "policy": {"hash": self.policy["bundle_hash"], "version": 2}}
            for changes in ({}, {"mode": "audit"}, {"policy": {"version": 1}}, {"user": {}},
                            {"user": {"sid": "other"}},
                            {"host": {"id": "foreign"}}, {"ts": self.policy["from"]},
                            {"process": {"image_path_normalised": r"C:\other\writer.exe"}}):
                fixture.count_writer_start({**event, **changes}, starts, self.writers, periods, self.policy, "sid", 31)
            if role == "user":
                other_pid = {**event, "process": {**event["process"], "pid": 32}}
                fixture.count_writer_start(other_pid, starts, self.writers, periods, self.policy, "sid", 31)
            self.assertEqual(starts[role]["starts"], 5)
            self.assertEqual(starts[role]["signed_learning_starts"], 3)
        self.assertEqual(starts["user"]["installing_user_starts"], 1)
        self.assertEqual(starts["user"]["installing_process_key=31-12345"], 1)
        self.assertEqual(starts["user"]["missing_sid_starts"], 1)
        self.assertEqual(starts["user"]["different_sid_starts"], 1)
        report = self.report([])
        report["diagnostics"] = {"writer_starts_during_install": starts}
        self.assertFalse(fixture.passed(report))

    def test_user_writer_stays_available_from_copy_completion_through_observation(self):
        shell = shutil.which("powershell.exe" if os.name == "nt" else "pwsh")
        if not shell:
            self.skipTest("PowerShell unavailable")
        local = subprocess.check_output([shell, "-NoProfile", "-NonInteractive", "-Command",
                                         "[Environment]::GetFolderPath('LocalApplicationData', 'Create')"],
                                        text=True, timeout=30).strip()
        self.assertTrue(Path(local).is_absolute())
        programs = Path(local) / "Programs"
        try:
            programs.mkdir()
        except FileExistsError:
            pass
        else:
            self.addCleanup(programs.rmdir)
        with (tempfile.TemporaryDirectory(dir=programs, prefix="PalisadeLearning-") as dest,
              tempfile.TemporaryDirectory() as work):
            source = Path(work) / "sample.bin"
            source.write_bytes(b"benign fixture")
            with fixture.installed_user_writer(shell, source, Path(dest).name) as process:
                self.assertEqual((Path(dest) / "user.exe").read_bytes(), source.read_bytes())
                # The previous two-second sleep had already released the PID at this point.
                with self.assertRaises(subprocess.TimeoutExpired):
                    process.wait(timeout=3)
            self.assertEqual(process.returncode, 0)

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

    def test_trace_correlates_destination_or_writer_before_content_hash_exists(self):
        trace = {}
        def add(message):
            fixture.collect_write_trace(message, trace, {"abc": "user"}, self.installed, 31, 1000)

        add("learning process registration pid=31 created_us=999 registered=true")
        add("learning process registration pid=32 created_us=1001 registered=true")
        add("learning process registration pid=31 created_us=1001 registered=true verified_path=true")
        add("Kernel-File unmapped write pid=32 at_us=1002 bytes=4096")
        add("Kernel-File unmapped write pid=31 at_us=1002 bytes=4096")
        add("Kernel-File executable activity pid=4 at_us=1005 operation=Write path_id=abc same_thread=false header_pid=4 issuing_tid=420")
        add("Kernel-File executable activity pid=4 at_us=1003 operation=Write path_id=abc same_thread=false header_pid=4 issuing_tid=420")
        add("learning write identity pid=31 at_us=1007 identified=false typed=false path_id=abc")
        add('learning write identity pid=31 at_us=1008 identified=true typed=true sha256="' + "a" * 64 + '" path_id=abc')
        add("Kernel-File unmapped write pid=")
        self.assertEqual(len(trace["learning process registration"]), 1)
        self.assertEqual(trace["Kernel-File unmapped write"][0]["fields"]["pid"], 31)
        activity, = trace["Kernel-File executable activity"]
        self.assertEqual((activity["first_us"], activity["last_us"], activity["count"]), (1003, 1005, 2))
        self.assertFalse(activity["fields"]["same_thread"])
        self.assertEqual(activity["fields"]["header_pid"], 4)
        self.assertEqual(activity["fields"]["issuing_tid"], 420)
        self.assertEqual(activity["fields"]["destination"], "user")
        self.assertEqual([r["fields"]["hash"] for r in trace["learning write identity"]], ["missing", "different"])

    def test_local_assessment_and_unrelated_uploads_cannot_satisfy_trial(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "logs").mkdir()
            sha = self.installed["machine"]["sha256"]
            (root / "logs" / "agent.log.1").write_text(
                '2026-01-01T01:00:01Z ETW session counters received=20 decoded=19 os_lost=0 queue_dropped=1 decode_errors=0 sink_dropped=0\n'
                '2026-01-01T01:00:06Z ETW session counters received=30 decoded=27 os_lost=0 queue_dropped=3 decode_errors=0 sink_dropped=0\n'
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
            period = (fixture.utc("2026-01-01T01:00:02Z"), fixture.utc("2026-01-01T01:00:03Z"))
            d = fixture.trial_diagnostics(root, server, start, "device", self.installed, 31, period)
            self.assertEqual(d["etw_session_samples"]["before_writer"]["queue_dropped"], 1)
            self.assertEqual(d["etw_session_samples"]["after_copy"]["queue_dropped"], 3)
            report["diagnostics"] = d
            self.assertEqual(d["write_layouts"], ["version=1 pointer_size=8 payload_bytes=48 decoded=true"])
            self.assertEqual(d["local_assessments"], {"machine": {"revision=2 pid=17 status=Learned": 1}})
            self.assertEqual(d["server_since_activation"], {"ingested exec.decision": 1})
            self.assertFalse(fixture.passed(report))


if __name__ == "__main__":
    unittest.main()
