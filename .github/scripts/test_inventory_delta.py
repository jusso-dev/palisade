"""Portable checks for the installed inventory observer, including false-pass boundaries."""

import io
import json
import ntpath
from pathlib import Path
import runpy
import sqlite3
import time
import unittest
from unittest.mock import patch

trial = runpy.run_path(str(Path(__file__).with_name("inventory-delta.py")))
first = r"C:\Users\test\first.exe"
second = r"C:\Users\test\second.exe"
digest = "ab" * 32


def stream(*events):
    return io.BytesIO(b"".join(json.dumps({"fields": fields}).encode() + b"\n" for fields in events))


def commit(seq, *entries, generation=10, snapshot=False):
    return {"event": "inventory.trial_commit", "device": "guest", "generation": generation, "seq": seq,
            "snapshot": snapshot, "entries": json.dumps([
                {"op": op, "path": path, "sha256": digest} for path, op in entries])}


class InventoryDelta(unittest.TestCase):
    def test_local_identity_history_and_tombstone(self):
        db = sqlite3.connect(":memory:")
        self.addCleanup(db.close)
        db.execute("""CREATE TABLE inventory(volume, file_id, path, identity, history, discovery,
                       existing_install, state, deleted_at, stale)""")
        identity = json.dumps({"executable_content": True, "sha256": digest})
        db.execute("INSERT INTO inventory VALUES(?, ?, ?, ?, NULL, 1, 0, 0, NULL, 0)",
                   (b"volume", b"id", first, identity))
        observe = trial["wait_for_row"]
        key, _ = observe(db, Path(first), digest, time.monotonic())
        db.execute("UPDATE inventory SET path=?, history=?", (second, json.dumps([first])))
        observe(db, Path(second), digest, time.monotonic(), key=key, old_path=first)
        db.execute("UPDATE inventory SET state=1, deleted_at=42, stale=1")
        _, row = observe(db, Path(second), digest, time.monotonic(), key=key, deleted=True)
        self.assertEqual(row["deleted_at"], 42)
        # Even a correct row read just past the deadline fails.
        with self.assertRaisesRegex(RuntimeError, "5.001s"):
            with patch.object(time, "monotonic", return_value=5.001):
                observe(db, Path(second), digest, 0, key=key, deleted=True)
        for update in ["deleted_at=NULL", "file_id=x'626164'", "identity=NULL", "state=0"]:
            with self.subTest(update=update), self.assertRaises(RuntimeError):
                db.execute("SAVEPOINT trial")
                db.execute("UPDATE inventory SET " + update)
                with patch.object(time, "monotonic", side_effect=[0, 6]), patch.object(time, "sleep"):
                    try:
                        observe(db, Path(second), digest, 0, key=key, deleted=True)
                    finally:
                        db.execute("ROLLBACK TO trial")
                        db.execute("RELEASE trial")

    def test_device_scoped_receipt_sequence_and_rename(self):
        checkin = {"event": "agent.checkin", "device": "guest"}
        log = stream(commit(3, snapshot=True), {**checkin, "device": "other"}, checkin,
                     commit(4, (first, "removed")), commit(5, (second, "present")))
        wait = trial["wait_for_commit"]
        baseline = wait(log, "guest")
        expected = {ntpath.normcase(first): ("removed", digest), ntpath.normcase(second): ("present", digest)}
        result = wait(log, "guest", baseline=baseline, expected=expected)
        self.assertEqual([e["seq"] for e in result["entries"]], [4, 5])
        self.assertEqual(result["checkins_since_mutation"], 1)
        expected = {ntpath.normcase(first): ("present", digest)}
        good = commit(4, (first, "present"))
        for events in [[checkin, checkin, good], [commit(4), good], [commit(5, (first, "present"))],
                       [commit(4, (first, "removed"))], [{**good, "generation": 11}],
                       [{**good, "snapshot": True}], [commit(4, (second, "present"))],
                       [{**good, "entries": good["entries"].replace(digest, "00" * 32)}],
                       [{**good, "device": "other"}, checkin, checkin]]:
            with self.subTest(events=events), self.assertRaises(RuntimeError):
                wait(stream(*events), "guest", baseline={"generation": 10, "seq": 3}, expected=expected,
                     first_delta=True)


if __name__ == "__main__":
    unittest.main()
