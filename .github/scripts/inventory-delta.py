"""Time changes in the installed service's SQLite inventory and its enrolled server's receipts."""

import argparse
from contextlib import closing
import hashlib
import json
import ntpath
import os
from pathlib import Path
import sqlite3
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
from hosted_policy import records


def wait_for_commit(log, device, *, baseline=None, expected=None, mutation_offset=0, first_delta=False):
    """Wait for a committed snapshot, or all fixture entries by the next check-in."""
    snapshot = baseline is None
    deadline = time.monotonic() + (3600 if snapshot else 180)
    pending = dict(expected or {})
    checkins = 0
    receipts = []
    while time.monotonic() < deadline:
        for record in records(log):
            fields = record.get("fields", record)
            if fields.get("device") != device:
                continue
            event = fields.get("event")
            if event == "agent.checkin" and not snapshot and log.tell() > mutation_offset:
                checkins += 1
                if checkins > 1:
                    raise RuntimeError(f"next check-in missed fixture delta: {pending}")
            if event != "inventory.trial_commit":
                continue
            generation, seq = fields["generation"], fields["seq"]
            if snapshot:
                if fields["snapshot"] and generation > 0 and seq > 0:
                    return {"generation": generation, "seq": seq}
                continue
            if fields["snapshot"] or generation != baseline["generation"] or seq != baseline["seq"] + 1:
                raise RuntimeError("fixture was not uploaded as a new delta of the acknowledged snapshot")
            entries = json.loads(fields["entries"])
            if first_delta and not entries:
                raise RuntimeError("first delta after the snapshot contained no fixture entry")
            for entry in entries:
                path = ntpath.normcase(entry["path"])
                if pending.pop(path, None) != (entry["op"], entry["sha256"]):
                    raise RuntimeError(f"unexpected committed fixture entry: {entry}")
                receipts.append({**entry, "seq": seq})
            baseline["seq"] = seq
            if not pending:
                return {"entries": receipts, "checkins_since_mutation": checkins}
        time.sleep(0.1)
    raise RuntimeError("timed out waiting for acknowledged inventory snapshot" if snapshot
                       else f"timed out waiting for fixture delta: {pending}")


def wait_for_row(db, path, digest, start, *, key=None, old_path=None, deleted=False):
    # The first lookup discovers the file ID. All later lookups use the same primary key.
    where, args = ("volume=? AND file_id=?", key) if key else ("path=? COLLATE NOCASE", (str(path),))
    while True:
        row = db.execute(f"""SELECT volume, file_id, path, identity, history, discovery, existing_install,
                                    state, deleted_at, stale FROM inventory WHERE {where}""", args).fetchone()
        elapsed = time.monotonic() - start
        if elapsed > 5:
            raise RuntimeError(f"{path.name} missing expected committed inventory state at {elapsed:.3f}s")
        if row:
            volume, file_id, observed_path, raw_identity, raw_history, discovery, existing, state, deleted_at, stale = row
            identity = json.loads(raw_identity or "{}")
            history = json.loads(raw_history or "[]")
            same_path = ntpath.normcase(observed_path) == ntpath.normcase(str(path))
            moved_from_old = old_path is None or ntpath.normcase(str(old_path)) in map(ntpath.normcase, history)
            # SQLite uses discovery 1 for Change, state 0 for Present and 1 for Deleted.
            if deleted:
                expected_state = state == 1 and deleted_at is not None
            else:
                expected_state = state == 0 and deleted_at is None and not stale
            if (same_path and moved_from_old and expected_state and discovery == 1 and not existing
                    and identity.get("executable_content") is True and identity.get("sha256") == digest):
                return (volume, file_id), {"local_ms": elapsed * 1000, "path": observed_path,
                                           "sha256": identity["sha256"], "path_history": history,
                                           "file_id": file_id.hex(), "volume": volume.hex(), "deleted_at": deleted_at}
        time.sleep(0.05)


def qualify(args, report):
    db_path = Path(os.environ["ProgramData"]) / "Palisade/data/inventory/inventory.sqlite3"
    source = Path(os.environ["SystemRoot"]) / "System32/where.exe"
    original = source.read_bytes()
    suffix = b"inventory test"
    original_hash = hashlib.sha256(original).hexdigest()
    changed_hash = hashlib.sha256(original + suffix).hexdigest()
    first = args.fixture_dir / "first.exe"
    second = args.fixture_dir / "second.exe"
    with args.server_log.open("rb") as log:
        baseline = wait_for_commit(log, args.device)
        report["snapshot"] = baseline.copy()
        with closing(sqlite3.connect(db_path.as_uri() + "?mode=ro", uri=True, timeout=0.25)) as db:
            args.fixture_dir.mkdir()  # Refuse an existing directory; own only these two files.
            try:
                key = None
                for name, path, digest in [("create", first, original_hash), ("modify", first, changed_hash),
                                           ("rename", second, changed_hash), ("delete", second, changed_hash)]:
                    result = {"operation": name, "expected_sha256": digest}
                    report["operations"].append(result)
                    offset = os.fstat(log.fileno()).st_size
                    start = time.monotonic()
                    if name == "create":
                        first.write_bytes(original)
                    elif name == "modify":
                        with first.open("ab") as f:
                            f.write(suffix)
                    elif name == "rename":
                        first.rename(second)
                    else:
                        second.unlink()
                    key, row = wait_for_row(db, path, digest, start, key=key,
                                            old_path=first if name == "rename" else None, deleted=name == "delete")
                    result.update(row)
                    if name == "create":
                        position = db.execute("SELECT cursor FROM positions WHERE volume=?", key[:1]).fetchone()
                        cursor = json.loads(position[0]) if position and position[0] else None
                        if not cursor or not cursor["journal_id"]:
                            raise RuntimeError("fixture volume lacks an active USN journal cursor")
                        report["journal"] = cursor
                    expected = {ntpath.normcase(str(path)): ("removed" if name == "delete" else "present", digest)}
                    if name == "rename":
                        expected[ntpath.normcase(str(first))] = ("removed", digest)
                    result.update(wait_for_commit(log, args.device, baseline=baseline, expected=expected,
                                                  mutation_offset=offset, first_delta=name == "create"))
                    result["server_observed_ms"] = (time.monotonic() - start) * 1000
            finally:
                first.unlink(missing_ok=True)
                second.unlink(missing_ok=True)
                args.fixture_dir.rmdir()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for flag in ["fixture-dir", "server-log", "out"]:
        parser.add_argument("--" + flag, type=Path, required=True)
    parser.add_argument("--device", required=True)
    args = parser.parse_args()
    report = {"device": args.device, "status": "failed", "operations": []}
    try:
        qualify(args, report)
        report["status"] = "passed"
    except (Exception, KeyboardInterrupt) as error:
        report["error"] = str(error) or type(error).__name__
        print(report["error"], file=sys.stderr)
    args.out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return int(report["status"] != "passed")


if __name__ == "__main__":
    sys.exit(main())
