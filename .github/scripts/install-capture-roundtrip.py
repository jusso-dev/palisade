"""Measure offline installation capture with a local, instrumented packaging process (#72)."""

import argparse
import base64
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time

HOST = "01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e5f"
TENANT = "01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e60"
APP = "Billing"


def run(*args, **kwargs):
    result = subprocess.run(args, text=True, capture_output=True, timeout=90, **kwargs)
    if result.returncode:
        raise RuntimeError(f"{args[0]} failed ({result.returncode}): {result.stderr}")
    return result


def stamp(micros):
    return datetime.fromtimestamp(micros // 1_000_000, timezone.utc).replace(
        microsecond=micros % 1_000_000).isoformat(timespec="microseconds").replace("+00:00", "Z")


def micros():
    return time.time_ns() // 1000


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def instance(pid):
    # POSIX ps exposes start time to whole seconds. The harness separates starts
    # by >1s. Production Windows ETW provides microsecond instance keys.
    raw = run("ps", "-p", str(pid), "-o", "lstart=", env={**os.environ, "LC_ALL": "C", "TZ": "UTC0"}).stdout.strip()
    start = datetime.strptime(raw, "%a %b %d %H:%M:%S %Y").replace(tzinfo=timezone.utc)
    return {"pid": pid, "process_key": f"{pid}-{int(start.timestamp()) * 1_000_000}"}


def package(base, role):
    app = base / APP
    actor = instance(os.getpid())
    creator = instance(os.getppid())
    def record(kind, ts, **fields):
        with (base / "receipts").open("a") as sink:
            sink.write(json.dumps(dict(kind=kind, ts=ts, **fields)) + "\n")
    record("start", int(actor["process_key"].split("-")[1]),
           process={**actor, "creator_key": creator["process_key"], "image_path": sys.executable})
    paths = {"installer": ["billing.exe"], "helper": ["rates.dll", "keep.cmd", "unseen.cmd"],
             "background": ["other.cmd"]}
    for name in paths[role]:
        path = app / name
        created = not path.exists()
        shutil.copyfile(base / name, path)
        record("write", micros(), change="created" if created else "modified", process=actor, file={"path": str(path), "hashes": {"sha256": digest(path)}})
    if role == "installer":
        (app / "legacy.cmd").unlink()
        time.sleep(1.05)
        run(sys.executable, __file__, "--package", base, "helper")


def envelope(row, index):
    created = row["kind"] == "start"
    e = dict(schema_version="1.9.0", event_id=f"01936b2e-8c4a-7b3d-9f21-{index:012x}",
             event_type="process.created" if created else "integrity.fim.changed",
             category="execution" if created else "integrity", action="create",
             outcome="info", severity=2, description="Instrumented fixture observation.",
             ts=stamp(row["ts"]), clock_synced=True, host={"id": HOST, "name": "packager"},
             tenant_id=TENANT, seq=0, process=row["process"])
    if not created:
        e.update(file=row["file"], fim={"change": row["change"]})
    return e


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pal", required=True, type=Path)
    parser.add_argument("--server", required=True, type=Path)
    parser.add_argument("--cc", default="x86_64-w64-mingw32-gcc")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as temp:
        base = Path(temp).resolve()
        app = base / APP
        app.mkdir()
        for name in ["keep.cmd", "unseen.cmd", "other.cmd"]:
            (base / name).write_bytes(f"@echo {name}\r\n".encode())
        shutil.copyfile(base / "keep.cmd", app / "keep.cmd")
        (app / "legacy.cmd").write_bytes(b"@echo removed\r\n")

        def build(name, code, *flags):
            run(args.cc, "-s", "-Wl,--no-insert-timestamp", *flags, "-x", "c", "-", "-o", name, input=code)

        build(app / "billing.exe", "int main(void) {return 1;}")
        build(base / "billing.exe", "int main(void) {return 2;}")
        build(base / "rates.dll", "__declspec(dllexport) int rate(void) {return 7;}", "-shared")

        def scan(tag):
            archive = base / (tag + ".palscan")
            stderr = run(args.pal, "scan", app, "--device", "packager", "--out", archive).stderr
            return archive, next(l.split(": ")[1] for l in stderr.splitlines() if l.startswith("Scan key SHA-256: "))

        before, old_pin = scan("before")
        time.sleep(1.05)
        run(sys.executable, __file__, "--package", base, "installer")
        run(sys.executable, __file__, "--package", base, "background")
        until = micros()
        after, pin = scan("after")
        rows = [json.loads(l) for l in (base / "receipts").read_text().splitlines()]
        complete = [envelope(row, i + 1) for i, row in enumerate(rows)]
        root, helper, other = [e["process"] for e in complete if e["event_type"] == "process.created"]
        log = base / "events.jsonl"
        cmd = [args.server, "capture-install", after, "--before", before, "--key-sha256", pin,
               "--before-key-sha256", old_pin, "--root", app, "--name", APP, "--events", log,
               "--root-process", root["process_key"], "--host-id", HOST, "--until", stamp(until), "--catalog-os-attr", "2:10.0"]

        def replay(records, *extra):
            log.write_text("".join(json.dumps(e) + "\n" for e in records))
            return run(*cmd, *extra).stdout

        known = {"billing.exe", "rates.dll", "keep.cmd", "unseen.cmd"}
        full = json.loads(replay(complete))
        assert {f["path"] for f in full["capture"]["files"]} == known
        assert full["unsigned_catalog"]["members"] == len(known)
        # Before schema 1.9, starts identify their own process, but cannot
        # establish a creator chain. Only the root's write can be attributed.
        legacy = []
        for event in complete:
            process = event["process"].copy()
            process.pop("creator_key", None)
            legacy.append({**event, "process": process})
        for minor in range(1, 9):
            report = json.loads(replay({**e, "schema_version": f"1.{minor}.0"} for e in legacy))
            assert [p["process_key"] for p in report["processes"]] == [root["process_key"]]
            assert [f["path"] for f in report["capture"]["files"]] == ["billing.exe"]
            assert any(g["path"] == "rates.dll" for g in report["unresolved"])
        der = base64.b64decode(full["unsigned_catalog"]["der_base64"], validate=True)
        for f in full["capture"]["files"]:
            hashes = f["identity"]["hashes"]["value"]
            expected = (hashes["authenticode"]["value"]["sha256"]
                        if f["path"].endswith((".exe", ".dll")) else f["sha256"])
            assert bytes.fromhex(expected) in der
        events = [e for e in complete if e.get("file", {}).get("path") != str(app / "unseen.cmd")]
        empty = json.loads(replay([events[0]]))
        assert empty["application"] is None and empty["capture"] is None
        assert any(g["path"] == "billing.exe" for g in empty["unresolved"])
        for invalid, expected in [
            (events[1:], "missing exact root"),
            (events + [events[0]], "duplicate process creation identity"),
            ([{**events[0], "schema_version": "1.8.0"}], "NewerThanVersion"),
            ([{**events[0], "host": {"name": "other-device", "id": HOST}}], "conflicts with the packaging device"),
        ]:
            log.write_text("".join(json.dumps(e) + "\n" for e in invalid))
            refused = subprocess.run(cmd, text=True, capture_output=True, timeout=90)
            assert refused.returncode and not refused.stdout and expected in refused.stderr
        text = replay(events)
        assert text == replay(reversed(events)), "arrival order changed report"
        report = json.loads(text)
        actual = {f["path"] for f in report["capture"]["files"]}
        assert actual == known - {"unseen.cmd"}
        assert {m["sha256"] for m in report["application"]["members"]} == {digest(app / n) for n in actual}
        assert all(f["written"] for f in report["capture"]["files"])
        assert {p["process_key"] for p in report["processes"]} == {root["process_key"], helper["process_key"]}
        assert any(g["path"] == "unseen.cmd" for g in report["unresolved"])
        assert {(c["path"], c["status"]) for c in report["inventory_changes"]} == {
            ("billing.exe", "changed"), ("keep.cmd", "unchanged"), ("legacy.cmd", "missing"),
            ("rates.dll", "new"), ("unseen.cmd", "new"), ("other.cmd", "new")}
        # Replay incomplete, unscoped and stale evidence against the same real archives.
        write = next(e for e in events if e.get("file", {}).get("path") == str(app / "other.cmd"))
        reused = {**root, "process_key": f"{root['pid']}-{until - 1}"}
        missing = {**write, "process": {"pid": root["pid"]}}
        for untrusted in [missing, {**write, "process": reused},
                          {**write, "process": root, "ts": stamp(until)},
                          {**write, "process": root, "file": {**write["file"], "hashes": {}}},
                          {**write, "process": root, "file": {**write["file"], "hashes": {"sha256": "0"*64}}},
                          {**write, "process": root, "host": {"id": TENANT}}]:
            r = json.loads(replay(events + [untrusted]))
            assert {f["path"] for f in r["capture"]["files"]} == actual
        # A loader observation proves use of the DLL without a recorded write.
        dll_path = str(app / "rates.dll")
        dll = next(e for e in events if e.get("file", {}).get("path") == dll_path)
        load = {**dll, "schema_version": "1.0.0", "event_type": "library.decision",
                "category": "library", "outcome": "allowed", "action": "load"}
        load.pop("fim")
        without_dll = [e for e in events if e != dll]
        loaded = json.loads(replay(without_dll + [load]))
        assert {f["path"]: f["written"] for f in loaded["capture"]["files"]}["rates.dll"] is False
        assert any(g["path"] == "rates.dll" for g in loaded["unresolved"])
        denied = json.loads(replay(without_dll + [{**load, "outcome": "blocked"}]))
        assert "rates.dll" not in {f["path"] for f in denied["capture"]["files"]}
        # A second observed start with the root's PID ends its previous incarnation.
        reuse_at = until - 10
        reuse_start = {**events[0], "ts": stamp(reuse_at), "process": {
            "pid": root["pid"], "process_key": f"{root['pid']}-{reuse_at}", "image_path": sys.executable}}
        stale_write = {**write, "process": root, "ts": stamp(until - 1)}
        stale = json.loads(replay(events + [reuse_start, stale_write]))
        assert {f["path"] for f in stale["capture"]["files"]} == actual
        outsider = {**other, "parent": {k: root[k] for k in ("pid", "process_key")}}
        masked = [{**e, "process": outsider} if e["process"] == other else e for e in events]
        assert {f["path"] for f in json.loads(replay(masked))["capture"]["files"]} == actual
        build(app / "billing.exe", "int main(void) {return 3;}")
        (app / "rates.dll").unlink()
        (app / "other.cmd").write_bytes(b"@echo unrelated patch\r\n")
        (app / "new.cmd").write_bytes(b"@echo new candidate\r\n")
        patched, patch_pin = scan("patched")
        patch = json.loads(replay(complete, "--rescan", patched, "--rescan-key-sha256", patch_pin))["rescan"]
        assert {r["path"]: r["status"] for r in patch["member_changes"]} == {
            "billing.exe": "changed", "rates.dll": "missing", "keep.cmd": "unchanged", "unseen.cmd": "unchanged"}
        assert [(r["path"], r["status"]) for r in patch["unattributed_new_paths"]] == [("new.cmd", "new")]
        print(json.dumps({"known_installed": len(known), "complete_capture": len(full["capture"]["files"]), "complete_catalog": full["unsigned_catalog"]["members"],
                          "capture_without_one_receipt": len(actual), "false_positives": len(actual - known),
                          "missed": sorted(known - actual), "scoped_processes": len(report["processes"])}, indent=2))


if __name__ == "__main__":
    if len(sys.argv) == 4 and sys.argv[1] == "--package":
        package(Path(sys.argv[2]), sys.argv[3])
    else:
        main()
