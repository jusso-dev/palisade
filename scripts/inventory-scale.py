"""Opt-in #60 measurements. Emit aggregate JSON lines. Run outside ordinary CI."""

import argparse
from collections import Counter
from contextlib import closing
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import subprocess
import time


def emit(**fields):
    print(json.dumps(fields, sort_keys=True), flush=True)


def census(roots):
    # Resolve parent aliases for overlap detection. Keep the final component
    # for lstat so an explicit link or junction is skipped just like a child.
    roots = [Path(os.path.normpath(p.parent.resolve(strict=True) / p.name)) for p in roots]
    if any(a == b or a in b.parents or b in a.parents
           for i, a in enumerate(roots) for b in roots[i + 1:]):
        raise ValueError("supply disjoint roots")
    pending = roots.copy()
    files = directories = skipped_links = logical_bytes = 0
    file_ids, suffixes, errors = set(), Counter(), Counter()
    while pending:
        path = pending.pop()
        try:
            info = path.lstat()
            if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
                skipped_links += 1
            elif stat.S_ISDIR(info.st_mode):
                directories += 1
                pending.extend(path.iterdir())
            elif stat.S_ISREG(info.st_mode):
                files += 1
                logical_bytes += info.st_size
                file_ids.add((info.st_dev, info.st_ino))
                suffixes[path.suffix.lower() or "(none)"] += 1
        except OSError as err:
            errors[err.errno] += 1
    emit(regular_paths=files, file_ids=len(file_ids), directories=directories,
         skipped_links=skipped_links, logical_bytes=logical_bytes,
         suffixes=suffixes, errors_by_errno=errors)
    return int(bool(errors))


def scan_report(path, samples):
    """Verify flat hashes after timing. Keep a fingerprint for repeat comparisons."""
    with path.open(encoding="utf-8") as f:
        doc = json.load(f)
    if doc["schema"] != "palisade.offline-scan.v1" or doc.get("partial"):
        raise ValueError("expected a complete offline scan")
    paths, digests, kinds = set(), set(), Counter()
    fingerprint = hashlib.sha256()
    for entry in sorted(doc["entries"], key=lambda e: e["path"]):
        name, digest = entry["path"], entry["sha256"]
        if name in paths:
            raise ValueError("duplicate path in scan output")
        with open(name, "rb") as f:
            if hashlib.file_digest(f, "sha256").hexdigest() != digest:
                raise ValueError("file content differs from reported SHA-256")
        kind = entry["identity"]["kind"]["value"]["content_kind"]
        paths.add(name)
        digests.add(digest)
        kinds[kind] += 1
        fingerprint.update(json.dumps([name, digest, kind]).encode() + b"\n")
    if samples:
        missing = {Path(p).absolute() for p in samples} - {Path(p).absolute() for p in paths}
        if missing:
            raise ValueError(f"{len(missing)} expected sample paths absent from scan")
    emit(returned_paths=len(paths), distinct_sha256=len(digests), kinds=kinds,
         path_digest_kind_sha256=fingerprint.hexdigest())


def read_position(path, volume):
    if not path.exists():
        return None, None
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as db:
        if not db.execute("SELECT 1 FROM sqlite_master WHERE name='positions'").fetchone():
            return None, None
        row = db.execute("SELECT checkpoint, cursor FROM positions WHERE volume=?", (volume,)).fetchone()
    checkpoint, cursor = row or (None, None)
    return json.loads(checkpoint) if checkpoint else None, json.loads(cursor) if cursor else None


def row_summary(path, volume, samples):
    kinds, states, digests = Counter(), Counter(), set()
    rows = hashed = existing = 0
    verified = {}
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as db:
        db.execute("BEGIN")
        records = db.execute("SELECT state, identity, existing_install FROM files WHERE volume=?", (volume,))
        for state, identity, existing_install in records:
            existing += existing_install
            rows += 1
            states[state] += 1
            record = json.loads(identity or "{}")
            kinds[record.get("kind") or "(unknown)"] += 1
            if digest := record.get("sha256"):
                digests.add(digest)
                hashed += 1
        for sample in samples:
            name = str(sample.resolve(strict=True))
            row = db.execute("""SELECT identity FROM inventory
                                WHERE volume=? AND path=? COLLATE NOCASE
                                AND state=0 AND existing_install=1 AND discovery=0 AND stale=0""",
                             (volume, name)).fetchone()
            with sample.open("rb") as f:
                digest = hashlib.file_digest(f, "sha256").hexdigest()
            if not row or json.loads(row[0] or "{}").get("sha256") != digest:
                raise ValueError(f"missing or mismatched initial inventory sample: {sample.name}")
            verified[name] = digest
    return dict(inventory_file_ids=rows, existing_at_install=existing, states=states, kinds=kinds, verified_samples=verified,
                rows_with_sha256=hashed, distinct_sha256=len(digests))


def continues(before, after):
    return (not after["reconcile"] and before["start"] == after["start"]
            and after["next_reference"] >= before["next_reference"]
            and after["files_seen"] >= before["files_seen"])


def measure(args):
    if os.name != "nt":
        raise ValueError("service measurement requires the Windows reference workstation")
    if not re.fullmatch(r"[0-9a-fA-F]{16}", args.volume):
        raise ValueError("use the full 16-digit NTFS serial from fsutil fsinfo ntfsinfo C:")
    volume = bytes.fromhex(args.volume)
    path = args.db.resolve()
    if not args.resume_from and path.exists():
        raise ValueError("fresh trial requires a pre-first-start image with no inventory database")
    previous, cursor = read_position(path, volume)
    boot = subprocess.check_output(
        ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
         "(Get-CimInstance Win32_OperatingSystem -ErrorAction Stop).LastBootUpTime.ToUniversalTime().ToString('o')"],
        text=True, timeout=20).strip()
    if not boot:
        raise ValueError("missing OS boot time")
    first_after_boot = None
    if args.resume_from:
        with args.resume_from.open(encoding="utf-8-sig") as f:
            saved = json.loads(f.read().strip().splitlines()[-1])
        if saved["event"] != "before_reboot" or saved["boot"] == boot or saved["volume"] != args.volume:
            raise ValueError("expected marked checkpoint for this volume from before reboot")
        if cursor or not previous or not continues(saved["checkpoint"], previous):
            raise ValueError("could not observe the saved initial scan after reboot")
        first_after_boot = previous
    start = time.monotonic()

    def record(**fields):
        emit(elapsed_s=round(time.monotonic() - start, 6), unix_s=time.time(), **fields)

    record(event="start", volume=args.volume, boot=boot, cache=args.cache, checkpoint=previous)
    if not args.await_install and not args.resume_from:
        subprocess.run(["sc.exe", "start", "PalisadeAgent"], check=True, stdout=subprocess.DEVNULL, timeout=30)
    while time.monotonic() - start < args.timeout:
        checkpoint, cursor = read_position(path, volume)
        if checkpoint:
            if checkpoint["reconcile"] or not checkpoint["start"]["journal_id"]:
                raise ValueError("expected initial NTFS journal-backed scan")
            if previous and not continues(previous, checkpoint):
                raise ValueError("initial checkpoint restarted or changed journals")
            if checkpoint != previous:
                record(event="checkpoint", checkpoint=checkpoint)
                previous = checkpoint
            if args.mark_after and checkpoint["files_seen"] >= args.mark_after and checkpoint["next_reference"]:
                record(event="before_reboot", checkpoint=checkpoint, boot=boot, volume=args.volume)
                return
        elif cursor:
            if (args.mark_after or not previous or not previous["files_seen"]
                    or cursor["journal_id"] != previous["start"]["journal_id"]
                    or cursor["next_usn"] < previous["start"]["next_usn"]):
                raise ValueError("missing initial scan or unexpected completion cursor")
            if first_after_boot and (previous["next_reference"] <= first_after_boot["next_reference"]
                                     or previous["files_seen"] <= first_after_boot["files_seen"]):
                raise ValueError("no later durable checkpoint observed after reboot")
            elapsed = time.monotonic() - start
            observed_at = time.time()
            summary = row_summary(path, volume, args.sample)
            emit(event="complete", elapsed_s=elapsed, unix_s=observed_at, cursor=cursor, volume=args.volume, **summary)
            return
        elif previous:
            raise ValueError("lost initial checkpoint")
        time.sleep(1)
    raise TimeoutError("initial NTFS scan did not finish within the measurement window")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    actions = parser.add_subparsers(dest="action", required=True)
    actions.add_parser("census").add_argument("roots", nargs="+", type=Path)
    report = actions.add_parser("scan-report")
    report.add_argument("json", type=Path)
    report.add_argument("--sample", type=Path, action="append", default=[],
                        help="expected executable path that must appear in the scan")
    service = actions.add_parser("service", help="time the installed Windows service on a reference workstation")
    service.add_argument("--db", type=Path, required=True)
    service.add_argument("--volume", required=True, help="16 hex digits, big-endian display order")
    service.add_argument("--cache", required=True, help="OS file-cache conditions for this trial")
    service.add_argument("--timeout", type=int, default=3900)
    service.add_argument("--mark-after", type=int, help="finish the first leg once this many listed records are durable")
    service.add_argument("--sample", type=Path, action="append", required=True,
                         help="stable, existing executable on the target volume, verified after completion")
    service.add_argument("--await-install", action="store_true",
                         help="arm immediately before installing the MSI; elapsed time includes installation")
    service.add_argument("--resume-from", type=Path, help="observe auto-start after reboot using the marked JSONL")
    args = parser.parse_args()
    if args.action == "census":
        return census(args.roots)
    if args.action == "scan-report":
        return scan_report(args.json, args.sample)
    if args.resume_from and (args.await_install or args.mark_after):
        parser.error("--resume-from observes the final leg only")
    if args.timeout <= 0 or (args.mark_after is not None and args.mark_after <= 0):
        parser.error("timeout and mark-after must be positive")
    measure(args)


if __name__ == "__main__":
    raise SystemExit(main())
