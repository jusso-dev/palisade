"""Portable checks of evidence attribution and parity scoring using synthetic records."""

import contextlib
import copy
import io
import json
from pathlib import Path
import runpy
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch


trial = runpy.run_path(str(Path(__file__).with_name("audit-enforce-parity.py")))


class AuditEnforceParity(unittest.TestCase):
    def setUp(self):
        self.file = {"path": r"C:\trial\pal.exe", "sha256": "a" * 64}
        self.receipt = {"device": "guest", "revision": 1, "bundle_hash": "b" * 64}
        self.attempt = {"result": "ran", "pid": 123, "start": "2026-01-01T00:00:00+00:00",
                        "end": "2026-01-01T00:00:01+00:00"}
        self.rule = trial["RULES"]["deny"]
        self.event = {"event_id": "example", "event_type": "exec.decision", "mode": "audit",
                      "action": "would_block", "outcome": "audited", "ts": self.attempt["end"],
                      "host": {"id": "guest"}, "process": {"pid": 123},
                      "policy": {"hash": self.receipt["bundle_hash"], "version": 1, "rule_id": self.rule},
                      "file": {"object_type": "executable", "path_normalised": self.file["path"],
                               "hashes": {"sha256": self.file["sha256"]}}}

    def observe(self, mode, events):
        linked = trial["joined_events"](events, self.file, self.receipt, self.attempt, self.rule)
        return trial["observation"](mode, self.attempt, linked)[0]

    def test_checkin_requires_device_mode_in_addition_to_signature_enforcement(self):
        publish = trial["publish_and_wait"]
        with tempfile.TemporaryDirectory() as temp:
            args = SimpleNamespace(port=443, ca=None, device="guest", server_log=Path(temp) / "log")
            bundle = self.receipt["bundle_hash"]
            fields = {"event": "agent.checkin", "device": "guest", "policy_version": 2,
                      "bundle_hash": f"Some(Hex({bundle}))", "signature_mode": "Some(Enforce)"}
            for mode in (None, "Some(Audit)", "Some(Enforce)"):
                with self.subTest(mode=mode):
                    args.server_log.write_text(json.dumps({**fields, "device_mode": mode}) + "\n")
                    reply = io.BytesIO(json.dumps({"policy_version": 2, "bundle_hash": bundle}).encode())
                    with patch.dict(publish.__globals__, urlopen=lambda *_a, **_kw: reply), \
                            patch("time.sleep"), patch("time.monotonic", side_effect=[0, 1, 301]):
                        policy = {"policy": {"mode": "enforce", "revision": 2}}
                        if mode == "Some(Enforce)":
                            receipt = publish(args, policy, required_mode="enforce")
                            self.assertEqual(receipt["device_mode"], "enforce")
                        else:
                            with self.assertRaises(RuntimeError):
                                publish(args, policy, required_mode="enforce")

    def test_identical_policy_and_workload(self):
        files = {"deny": self.file, "allow": {"path": r"C:\trial\palisade-agent.exe", "sha256": "c" * 64}}
        a, e = (trial["policy_for"](files, mode, rev) for mode, rev in (("audit", 1), ("enforce", 2)))
        self.assertEqual(a["policy"].pop("mode"), "audit")
        self.assertEqual(e["policy"].pop("mode"), "enforce")
        self.assertEqual(a["policy"].pop("revision"), 1)
        self.assertEqual(e["policy"].pop("revision"), 2)
        self.assertEqual(a, e)
        deny, allow, fallback = a["rule_sets"][0]["rules"]
        self.assertEqual({part["criterion"]["field"] for part in deny["match"]["all"]}, {"hash.sha256", "path.full"})
        # A path allow would fail on a writable temp directory.
        self.assertEqual(allow["match"]["criterion"]["field"], "hash.sha256")
        self.assertTrue(fallback["catch_all"])
        self.assertEqual(fallback["action"]["type"], "allow")

    def test_audit_decision_belongs_to_this_launch_and_policy(self):
        self.assertEqual(self.observe("audit", [self.event]), "blocked")
        for fields, value in [
            (("ts",), "2025-12-31T00:00:00Z"), (("host", "id"), "foreign"),
            (("file", "hashes"), {}), (("file", "path_normalised"), r"C:\different.exe"),
            (("process", "pid"), 777), (("policy", "version"), 2),
            (("policy", "hash"), "c" * 64), (("policy", "rule_id"), "another-rule"),
            (("mode",), "enforce"), (("event_type",), "process.created"),
        ]:
            with self.subTest(fields=fields):
                event = copy.deepcopy(self.event)
                target = event
                for field in fields[:-1]:
                    target = target[field]
                target[fields[-1]] = value
                self.assertEqual(self.observe("audit", [event]), "unknown")
        self.assertEqual(self.observe("audit", [self.event] * 2), "unknown")

    def test_actual_block_needs_windows_policy_error_and_attributed_block(self):
        self.assertEqual(self.observe("enforce", [self.event]), "allowed")  # post-start would_block
        self.attempt.update(result="launch_error", winerror=1260)
        del self.attempt["pid"]
        self.assertEqual(self.observe("enforce", []), "unknown")
        self.assertEqual(self.observe("enforce", [self.event]), "unknown")
        self.event.update(mode="enforce", action="execute", outcome="blocked")
        self.assertEqual(self.observe("enforce", [self.event]), "blocked")
        self.attempt["winerror"] = 5
        self.assertEqual(self.observe("enforce", [self.event]), "unknown")
        self.attempt["result"] = "ran"
        self.assertEqual(self.observe("enforce", [self.event]), "unknown")

    def test_interrupted_switch_retains_launches_and_unknown_pairs(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            work = root / "copies"
            work.mkdir()
            for name in trial["FIXTURES"].values():
                (root / name).write_text("test")
            args = SimpleNamespace(device="guest", pal=root / "pal.exe", events=root / "journal", out=root / "report")
            qualify = trial["qualify"]
            def activate(_, doc, *, required_mode):
                self.assertEqual(required_mode, doc["policy"]["mode"])
                if doc["policy"]["mode"] == "audit":
                    return self.receipt
                raise RuntimeError("activation failed")

            with patch.dict(qualify.__globals__, publish_and_wait=activate, launch=lambda _: self.attempt.copy()), \
                    patch("time.sleep"), contextlib.redirect_stdout(io.StringIO()):
                with self.assertRaisesRegex(RuntimeError, "activation failed"):
                    qualify(args, work)
            report = json.loads(args.out.read_bytes())
            self.assertEqual(report["phases"]["audit"]["attempts"]["deny"]["result"], "ran")
            self.assertIn("journal_error", report)
            self.assertEqual(set(report["score"]["unknown_pairs"]), {"deny", "allow"})
            self.assertIsNone(report["score"]["blocked_set_percent"])
            self.assertFalse(report["score"]["qualified"])
            summary = args.out.with_suffix(".md").read_text(encoding="utf-8")
            self.assertIn("Unknown pairs: deny, allow.", summary)
            self.assertIn("The trial stopped while attempting to activate the Enforce policy.", summary)
            self.assertNotIn("activation failed", summary)

    def test_paired_launches_report_observed_miss_and_extra_block(self):
        # A deny fixture that actually runs and an allow control that Windows blocks.
        # Use the full report path so swapping in the expected rules cannot pass.
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            work = root / "private-fixture-dir"
            work.mkdir()
            for role, name in trial["FIXTURES"].items():
                (root / name).write_text(role)
            args = SimpleNamespace(device="private-device", pal=root / "pal.exe", events=root / "events", out=root / "report")
            modes, launches, events = [], [], []

            def activate(_, document, *, required_mode):
                self.assertEqual(required_mode, document["policy"]["mode"])
                modes.append(document["policy"]["mode"])
                return {"device": args.device, "revision": len(modes), "bundle_hash": str(len(modes)) * 64}

            def launch(file):
                role = next(r for r, name in trial["FIXTURES"].items() if Path(file["path"]).name == name)
                launches.append((file.copy(), modes[-1]))
                event = copy.deepcopy(self.event)
                event["host"]["id"] = args.device
                event["file"].update(path_normalised=file["path"], hashes={"sha256": file["sha256"]})
                event["policy"].update(rule_id=trial["RULES"][role], version=len(modes), hash=str(len(modes)) * 64)
                event["ts"] = f"2026-01-01T00:00:0{len(modes)}Z"
                attempt = {**self.attempt, "start": event["ts"].replace("Z", "+00:00"),
                           "end": event["ts"].replace("Z", "+00:00"), "version_output": "private-output"}
                if role == "allow":
                    if modes[-1] == "audit":
                        event.update(action="allow", outcome="allowed")
                    else:
                        event.update(mode="enforce", action="execute", outcome="blocked")
                        attempt.update(result="launch_error", winerror=1260)
                        del attempt["pid"]
                events.append(event)
                args.events.write_text("".join(json.dumps(e) + "\n" for e in events))
                return attempt

            output = io.StringIO()
            qualify = trial["qualify"]
            with patch.dict(qualify.__globals__, publish_and_wait=activate, launch=launch), patch("time.sleep"), \
                    contextlib.redirect_stdout(output):
                self.assertFalse(qualify(args, work))
            self.assertEqual(modes, ["audit", "enforce"])
            self.assertEqual([m for _, m in launches], ["audit", "audit", "enforce", "enforce"])
            self.assertEqual([f for f, _ in launches[:2]], [f for f, _ in launches[2:]])
            summary = args.out.with_suffix(".md").read_text(encoding="utf-8")
            self.assertEqual(output.getvalue().strip(), summary.strip())
            for text in ("Audit only: deny.", "Enforce only: allow.", "Unknown pairs: none.", "Blocked-set match: 0%."):
                self.assertIn(text, summary)
            for private in ("private-device", "private-output", "private-fixture-dir", trial["RULES"]["deny"]):
                self.assertIn(private, args.out.read_text(encoding="utf-8"))
                self.assertNotIn(private, summary)

    def test_blocked_set_denominator_and_unknowns(self):
        rows = {"deny": {"audit": "blocked", "enforce": "blocked"}, "allow": {"audit": "allowed", "enforce": "allowed"}}
        score = trial["score"](rows)
        self.assertTrue(score["qualified"])
        self.assertEqual((score["planned_pairs"], score["observed_intersection"], score["observed_union"]), (2, 1, 1))
        rows["deny"]["enforce"] = "allowed"
        self.assertEqual(trial["score"](rows)["blocked_set_percent"], 0)
        self.assertEqual(trial["score"](rows)["audit_only"], ["deny"])
        rows["deny"]["audit"] = "allowed"
        self.assertIsNone(trial["score"](rows)["blocked_set_percent"])  # empty union
        rows["deny"]["enforce"] = "blocked"
        self.assertEqual(trial["score"](rows)["enforce_only"], ["deny"])
        for partial in ({"deny": {"audit": "blocked", "enforce": "blocked"}}, {},
                        {**rows, "allow": {"audit": "unknown", "enforce": "allowed"}}):
            summary = trial["score"](partial)
            self.assertFalse(summary["qualified"])
            self.assertIsNone(summary["blocked_set_percent"])
            self.assertIn("allow", summary["unknown_pairs"])


if __name__ == "__main__":
    unittest.main()
