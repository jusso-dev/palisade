"""Exercise signed folder capture with a real unsigned Windows EXE and DLL (#72)."""

import argparse
import csv
import hashlib
import io
import json
from pathlib import Path
import shutil
import subprocess
import tempfile


def run(*cmd, **kwargs):
    return subprocess.run(cmd, capture_output=True, text=True, timeout=90, **kwargs)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pal", type=Path, required=True)
    parser.add_argument("--server", type=Path, required=True)
    parser.add_argument("--cc", default="x86_64-w64-mingw32-gcc")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as temp:
        base = Path(temp).resolve()
        machine = base / "station"
        app = machine / "Billing"
        sibling = machine / "BillingHelper"
        app.mkdir(parents=True)
        sibling.mkdir()
        (app / "notes.txt").write_text("billing data")
        background = sibling / "background.cmd"
        background.write_bytes(b"@echo morning\r\n")

        def scan(tag, *opts, device="packager"):
            archive = base / (tag + ".palscan")
            result = run(args.pal, "scan", machine, "--device", device, "--out",
                         archive, *opts, check=True)
            pin = next(s.removeprefix("Scan key SHA-256: ") for s in result.stderr.splitlines()
                       if s.startswith("Scan key SHA-256: "))
            return archive, pin

        def capture(snapshot, before=None, *opts):
            path, pin = snapshot
            cmd = [args.server, "capture-folder", path, "--key-sha256", pin, "--root", app,
                   "--name", "Billing"]
            if before:
                cmd += ["--before", before[0], "--before-key-sha256", before[1]]
            return run(*cmd, *opts)

        empty = scan("empty")
        exe = app / "billing.exe"
        dll = app / "rates.dll"
        lib = base / "rates.a"
        run(args.cc, "-shared", "-s", "-Wl,--no-insert-timestamp", "-x", "c", "-", "-o", dll, f"-Wl,--out-implib,{lib}",
            input="__declspec(dllexport) int rate(void) { return 7; }", check=True)

        def compile_exe(version):
            run(args.cc, "-s", "-Wl,--no-insert-timestamp", "-x", "c", "-", "-x", "none", lib, "-o", exe,
                input=f"int rate(void); int main(void) {{ return rate() + {version}; }}", check=True)

        compile_exe(1)
        original_hash = hashlib.sha256(exe.read_bytes()).hexdigest()
        dll_hash = hashlib.sha256(dll.read_bytes()).hexdigest()
        old = app / "legacy.cmd"
        old.write_bytes(b"@echo old\r\n")
        shutil.copy(exe, sibling / "unrelated.exe")
        installed = scan("installed")
        first = capture(installed, empty)
        first.check_returncode()
        initial = json.loads(first.stdout)
        assert initial["application"]["install_locations"] == [str(app)]
        assert [(c["status"], c["path"]) for c in initial["changes"]] == [
            ("new", "billing.exe"), ("new", "legacy.cmd"), ("new", "rates.dll")]
        assert {m["sha256"]: m["role"] for m in initial["application"]["members"]} == {
            original_hash: "main_exe", dll_hash: "dll",
            hashlib.sha256(old.read_bytes()).hexdigest(): "script"}

        compile_exe(2)
        patched_hash = hashlib.sha256(exe.read_bytes()).hexdigest()
        old.unlink()
        (app / "plugins").mkdir()
        shutil.copy(dll, app / "plugins/rates.dll")
        background.write_bytes(b"@echo evening\r\n")
        shutil.copy(exe, sibling / "unrelated.exe")
        patched = scan("patched")
        result = capture(patched, installed)
        result.check_returncode()
        report = json.loads(result.stdout)
        assert {f["path"] for f in report["capture"]["files"]} == {
            "billing.exe", "rates.dll", r"plugins\rates.dll"}
        assert {m["sha256"] for m in report["application"]["members"]} == {patched_hash, dll_hash}
        assert len(report["duplicates"]) == 1
        digest, paths = report["duplicates"][0]
        assert digest == dll_hash and set(paths) == {"rates.dll", r"plugins\rates.dll"}
        parsed = capture(patched, installed, "--csv")
        parsed.check_returncode()
        rows = list(csv.DictReader(io.StringIO(parsed.stdout)))
        assert {r["status"]: r["path"] for r in rows} == {
            "unchanged": "rates.dll", "changed": "billing.exe",
            "missing": "legacy.cmd", "new": r"plugins\rates.dll"}
        change = next(r for r in rows if r["status"] == "changed")
        assert (change["before_sha256"], change["after_sha256"]) == (original_hash, patched_hash)
        flat = capture(patched, None, "--flat")
        flat.check_returncode()
        assert len(json.loads(flat.stdout)["capture"]["files"]) == 2
        for refused, message in [
            (capture((patched[0], installed[1])), "differs from"),
            (capture(scan("partial", "--max-entries", "1")), "complete scan"),
            (capture(scan("hash-only", "--no-identity")), "full identities"),
            (capture(scan("other", device="other-host"), installed), "same device"),
        ]:
            assert refused.returncode != 0 and message in refused.stderr and not refused.stdout
        shutil.rmtree(app)
        removed = capture(scan("removed"), patched)
        removed.check_returncode()
        removal = json.loads(removed.stdout)
        assert removal["application"] is None and removal["capture"] is None
        assert len(removal["changes"]) == 3 and all(
            row["status"] == "missing" for row in removal["changes"])
        print(json.dumps({"installed_members": len(initial["application"]["members"]),
                          "patched_members": len(report["application"]["members"]),
                          "changes": rows}, indent=2))


if __name__ == "__main__":
    main()
