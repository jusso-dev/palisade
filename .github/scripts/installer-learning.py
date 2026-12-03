"""Qualify scoped installer writes using the enrolled Windows service and loopback dev server (#70)."""

import argparse
from collections import Counter
from contextlib import contextmanager
import csv
from datetime import datetime, timedelta, timezone
import hashlib
import json
import ntpath
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time
import uuid

# The hosted harness uses python -I. Load only the helper beside this script.
sys.path.insert(0, str(Path(__file__).resolve().parent))
from hosted_policy import publish_and_wait, records


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def path_key(path):
    return ntpath.normcase(path.removeprefix("\\\\?\\")).rstrip("\\")


def utc(text):
    return datetime.fromisoformat(text.replace("Z", "+00:00"))


def build_sample(work, wix, tag):
    # Harmless, distinct PEs. Never execute any installed payload.
    for role in ("machine", "user", "outside"):
        source = work / f"{role}.rs"
        source.write_text(f'fn main() {{ println!("{tag}-{role}"); }}')
        subprocess.run(["rustc", "-C", "debuginfo=0", "-o", work / f"{role}.exe", source], check=True, timeout=90)
    source = work / "fixture.wxs"
    source.write_text(f'''<Wix xmlns="http://wixtoolset.org/schemas/v4/wxs">
  <Package Name="{tag}" Manufacturer="Palisade Tests" Version="1.0.0" Scope="perMachine" Compressed="yes" UpgradeCode="{uuid.uuid4()}">
    <MediaTemplate EmbedCab="yes" />
    <StandardDirectory Id="ProgramFiles64Folder">
      <Directory Id="InstallDir" Name="{tag}">
        <Component Id="Payload" Guid="*"><File Source="machine.exe" KeyPath="yes" /></Component>
      </Directory>
    </StandardDirectory>
    <Feature Id="Main"><ComponentRef Id="Payload" /></Feature>
  </Package>
</Wix>''')
    msi = work / "fixture.msi"
    subprocess.run(["dotnet", wix, "build", "-arch", "x64", "-o", msi, source],
                   cwd=work, check=True, timeout=90)
    return msi


def learning_policy(roots, writers):
    now = datetime.now(timezone.utc).replace(microsecond=0)
    window = {"mode": "learning", "from": now.isoformat(),
              "until": (now + timedelta(minutes=20)).isoformat(), "reason": "Hosted installer qualification"}
    scope = {"paths": [str(root / "*") for root in roots],
             "processes": [{"path": str(path), "descendants": True} for path in writers]}
    return {"schema_version": "1.0.0", "rule_sets": [], "policy": {
        "id": "019a0000-0000-7000-8000-0000000000d1", "name": "Installer learning qualification",
        "revision": 2, "mode": "audit", "rule_sets": [],
        "settings": {"advanced": {"diagnostics.subsystem": "telemetry", "diagnostics.start_unix_secs": int(now.timestamp()),
                                  "diagnostics.duration_secs": 1200, "diagnostics.level": "trace"}},
        "mode_options": {"time_box": window, "learning": scope}}}


def activate(args, roots, writers):
    policy = learning_policy(roots, writers)
    window = policy["policy"]["mode_options"]["time_box"]
    return {**publish_and_wait(args, policy, required_mode=window["mode"]), "from": window["from"], "until": window["until"]}


def evaluate(events, installed, policy, writers, sid):
    """Compare authenticated uploads with independently hashed destinations."""
    expected = {path_key(f["path"]): role for role, f in installed.items()}
    observed = {role: [] for role in installed}
    unexpected = []
    for event in events:
        if event.get("event_type") != "learning.item" or event["host"]["id"] != policy["device"]:
            continue
        item = event["learning"]
        if item.get("window_revision") != policy["revision"]:
            continue
        file = event["file"]
        role = expected.get(path_key(file.get("path_normalised", "")))
        if role is None:
            unexpected.append(event["event_id"])
            continue
        ancestry = item.get("ancestry", [])
        first_seen = utc(item["first_seen"])
        actual_hash = file.get("hashes", {}).get("sha256")
        user = event.get("user", {}).get("sid")
        matches = (role in writers and installed[role]["sha256"] is not None
                   and actual_hash == installed[role]["sha256"] == installed[role]["source_sha256"]
                   and file.get("object_type") == "executable"
                   and event.get("mode") == "learning" and item["status"] == "learned"
                   and item.get("written_by_window_process") is True and ancestry
                   and path_key(ancestry[0]) == path_key(str(writers[role]))
                   and utc(policy["from"]) <= first_seen < utc(policy["until"])
                   and (role != "machine" or item["location"] in ("protected", "protected_writable"))
                   and (role != "user" or (user == sid and item.get("location") == "per_user_programs"
                                            and item.get("learn_as") == "hash_or_publisher")))
        observed[role].append({"event_id": event["event_id"], "sha256": actual_hash,
                               "path": file.get("path_normalised"), "writer": next(iter(ancestry), None),
                               "sid": user, "learning": item, "matches": bool(matches)})
    results = {}
    for role, identity in installed.items():
        if identity["sha256"] is None or identity["sha256"] != identity["source_sha256"]:
            status = "unresolved_install"
        elif role == "outside":
            status = "unexpected_capture" if observed[role] else "no_capture_observed"
        elif not observed[role]:
            status = "missing_observation"
        else:
            status = "captured" if all(row["matches"] for row in observed[role]) else "unresolved_observation"
        results[role] = {**identity, "status": status, "items": observed[role]}
    return {"policy": policy, "files": results, "unexpected_event_ids": unexpected}


def passed(report):
    return (not report["unexpected_event_ids"] and all(
        report["files"][role]["status"] == status
        for role, status in (("machine", "captured"), ("user", "captured"), ("outside", "no_capture_observed"))))


def count_writer_start(event, counts, writers, periods, policy, sid, user_pid):
    """Count uploaded starts during each install, including the separately launched MSI service."""
    if event["host"]["id"] != policy["device"]:
        return
    image = path_key(event["process"].get("image_path_normalised", ""))
    for role, writer in writers.items():
        if image != path_key(str(writer)) or not periods[role][0] <= utc(event["ts"]) <= periods[role][1]:
            continue
        if role == "user" and event["process"].get("pid") != user_pid:
            continue
        row = counts[role]
        row["starts"] += 1
        receipt = event.get("policy", {})
        if (event.get("mode") == "learning" and receipt.get("hash") == policy["bundle_hash"]
                and receipt.get("version") == policy["revision"]):
            row["signed_learning_starts"] += 1
            if role == "user":
                observed_sid = event.get("user", {}).get("sid")
                if observed_sid == sid:
                    row["installing_user_starts"] += 1
                    key = event["process"].get("process_key", "")
                    if re.fullmatch(rf"{user_pid}-[0-9]{{1,19}}", key or ""):
                        row[f"installing_process_key={key}"] += 1
                elif observed_sid is None:
                    row["missing_sid_starts"] += 1
                else:
                    row["different_sid_starts"] += 1


def collect_write_trace(line, trace, path_ids, installed, user_pid, writer_start_us):
    """Keep only this trial's paths or writer. Retain earliest and latest event times across log rotations."""
    messages = ("learning process registration", "Kernel-File executable activity",
                "Kernel-File unmapped write", "learning write identity")
    message = next((m for m in messages if m in line), None)
    if not message:
        return
    fields = dict(re.findall(r'\b(\w+)="?([A-Za-z0-9]+)"?(?=\s|$)', line))
    # A rotating, still-open agent log may end in a partial record.
    at = fields.get("at_us", fields.get("created_us", ""))
    if not fields.get("pid", "").isdigit() or not at.isdigit():
        return
    pid, at = int(fields["pid"]), int(at)
    role = path_ids.get(fields.get("path_id"))
    # Destination paths include a fresh trial UUID. PID-only evidence also
    # needs the launch boundary, since the PID may have belonged to someone else.
    if role is None and (pid != user_pid or at < writer_start_us):
        return
    row = {"pid": pid}
    for key in ("revision", "created_us", "bytes", "header_pid", "issuing_tid"):
        if fields.get(key, "").isdigit():
            row[key] = int(fields[key])
    for key in ("registered", "verified_path", "normalised", "same_thread", "identified", "typed"):
        if fields.get(key) in ("true", "false"):
            row[key] = fields[key] == "true"
    if role:
        row["destination"] = role
    if "operation" in fields:
        row["operation"] = fields["operation"]
    if message == "learning write identity":
        sha = fields.get("sha256")
        row["hash"] = "present" if sha else "missing"
        if sha and role:
            row["hash"] = "matches_destination" if sha == installed[role]["sha256"] else "different"
    bucket = trace.setdefault(message, [])
    # Counts include repeated opens and reads. Keep diagnostic output bounded.
    for group in bucket:
        if group["fields"] == row:
            group["count"] += 1
            group["first_us"] = min(group["first_us"], at)
            group["last_us"] = max(group["last_us"], at)
            return
    if len(bucket) < 64:
        bucket.append({"fields": row, "count": 1, "first_us": at, "last_us": at})
    else:
        trace["omitted_records"] = trace.get("omitted_records", 0) + 1


def trial_diagnostics(agent_dir, server_log, activated_at, device, installed, user_pid, user_period):
    """Keep local assessments and delivery evidence before uninstall deregisters the device."""
    evidence = {"write_layouts": [], "local_assessments": {}, "errors": []}
    trace = evidence["write_trace"] = {}
    # The monitor fingerprints the UTF-8 path with ASCII-only case folding.
    fold = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz")
    path_ids = {hashlib.sha256(file["path"].translate(fold).encode()).hexdigest(): role
                for role, file in installed.items()}
    writer_start_us = int(user_period[0].timestamp() * 1_000_000)
    samples = evidence["etw_session_samples"] = {}
    hashes = {file["source_sha256"]: role for role, file in installed.items()}
    logs = list((agent_dir / "logs").glob("agent.log*"))
    if not logs:
        evidence["errors"].append("agent logs unavailable")
    for log in logs:
        try:
            with log.open(encoding="utf-8", errors="replace") as stream:
                for line in stream:
                    if "ETW session counters" in line:
                        stamp = line.split(maxsplit=1)[0]
                        when = utc(stamp)
                        if when < activated_at:
                            continue
                        counters = {k: int(v) for k, v in re.findall(
                            r"\b(received|decoded|os_lost|queue_dropped|decode_errors|sink_dropped)=(\d+)\b", line)}
                        if len(counters) == 6:
                            sample = {"at": stamp, **counters}
                            if when <= user_period[0] and (
                                    "before_writer" not in samples or when > utc(samples["before_writer"]["at"])):
                                samples["before_writer"] = sample
                            if when >= user_period[1] and (
                                    "after_copy" not in samples or when < utc(samples["after_copy"]["at"])):
                                samples["after_copy"] = sample
                            if "latest" not in samples or when > utc(samples["latest"]["at"]):
                                samples["latest"] = sample
                    elif "Kernel-File write layout" in line:
                        layout = re.search(r"version=\d+ pointer_size=\d+ payload_bytes=\d+ decoded=(?:true|false)", line)
                        if layout and layout[0] not in evidence["write_layouts"]:
                            evidence["write_layouts"].append(layout[0])
                    elif "learning write assessment" in line:
                        row = re.search(r'revision=(\d+) writer_pid=(\d+) sha256="?([0-9a-f]{64})"? status=(\w+(?:\(\w+\))?)', line)
                        if row and row[3] in hashes:
                            role = hashes[row[3]]
                            counts = evidence["local_assessments"].setdefault(role, Counter())
                            counts[f"revision={row[1]} pid={row[2]} status={row[4]}"] += 1
                    else:
                        collect_write_trace(line, trace, path_ids, installed, user_pid, writer_start_us)
        except (OSError, KeyError, ValueError) as error:
            evidence["errors"].append(f"{log.name}: {error}")
    try:
        health = json.loads((agent_dir / "data" / "health.json").read_bytes())
        evidence["health_at"] = health["written_at"]
        evidence["subsystems"] = {}
        for row in health["detail"]["subsystems"]:
            name = row["name"]
            if name in ("process-monitor", "event-pipeline", "comms", "mode"):
                evidence["subsystems"][name] = {"status": row["status"], "restarts": row.get("restarts", 0)}
                if name == "process-monitor":
                    evidence["subsystems"][name]["detail"] = row.get("message")
    except (KeyError, OSError, ValueError) as error:
        evidence["errors"].append(f"health: {error}")
    try:
        with server_log.open("rb") as stream:
            delivery = Counter()
            for record in records(stream):
                if utc(record["timestamp"]) < activated_at:
                    continue
                fields = record.get("fields", {})
                event = fields.get("event")
                if event == "device.rejected" and record.get("span", {}).get("route", "").endswith("/UploadEvents"):
                    delivery["upload authentication refused"] += 1
                elif fields.get("device") != device:
                    continue
                elif event == "events.ingested":
                    delivery[f"ingested {fields['event_type']}"] += 1
                elif event == "events.rejected":
                    delivery[f"rejected {fields['reason']}"] += 1
                elif event == "agent.checkin":
                    delivery[event] += 1
            evidence["server_since_activation"] = delivery
    except (KeyError, OSError, ValueError) as error:
        evidence["errors"].append(f"server log: {error}")
    return evidence


@contextmanager
def installed_user_writer(writer, source, tag):
    # Token enrichment opens the live PID and verifies its creation time. Keep the
    # writer available while the service consumes delayed ETW records.
    ready = source.with_name("user-installed")
    install_user = """
$ErrorActionPreference = 'Stop'
$dir = Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) ('Programs/' + $env:FIXTURE_NAME)
[void][IO.Directory]::CreateDirectory($dir)
[IO.File]::Copy($env:FIXTURE_SOURCE, (Join-Path $dir 'user.exe'))
[IO.File]::WriteAllText($env:FIXTURE_READY, '')
[void][Console]::ReadLine()
"""
    with subprocess.Popen([writer, "-NoProfile", "-NonInteractive", "-Command", install_user],
                          env={**os.environ, "FIXTURE_NAME": tag, "FIXTURE_SOURCE": str(source),
                               "FIXTURE_READY": str(ready)}, stdin=subprocess.PIPE) as process:
        try:
            deadline = time.monotonic() + 45
            while not ready.is_file():
                if process.poll() is not None:
                    raise RuntimeError(f"Per-user writer exited before completing its copy ({process.returncode})")
                if time.monotonic() >= deadline:
                    raise TimeoutError("Per-user writer did not complete its copy within 45 seconds")
                time.sleep(0.1)
            yield process
            if process.poll() is not None:
                raise RuntimeError(f"Per-user writer exited during observation ({process.returncode})")
        finally:
            process.stdin.close()
            try:
                status = process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
                raise
        if status:
            raise subprocess.CalledProcessError(status, process.args)


def qualify(args, work):
    tag = "PalisadeLearning-" + uuid.uuid4().hex
    machine_root = Path(os.environ["ProgramFiles"]) / tag
    user_root = Path(os.environ["LOCALAPPDATA"]) / "Programs" / tag
    paths = {"machine": machine_root / "machine.exe", "user": user_root / "user.exe",
             "outside": user_root / "outside.exe"}
    system = Path(os.environ["WINDIR"]) / "System32"
    writers = {"machine": system / "msiexec.exe", "user": system / "WindowsPowerShell/v1.0/powershell.exe"}
    sid = next(csv.reader(subprocess.check_output(["whoami.exe", "/user", "/fo", "csv", "/nh"],
                                                  text=True).splitlines()))[1]
    msi = build_sample(work, args.wix, tag)
    # An MSI server left over from the agent setup started before the learning window.
    # Let SCM start a new writer for this fixture on the disposable runner.
    subprocess.run([writers["user"], "-NoProfile", "-NonInteractive", "-Command",
                    "Stop-Service msiserver -ErrorAction Stop"], check=True, timeout=60)
    policy = activate(args, (machine_root, user_root), writers.values())
    activated_at = datetime.now(timezone.utc)
    if user_root.exists() or machine_root.exists():
        raise RuntimeError("Fixture install directory already exists")
    installed_msi = False
    try:
        machine_start = datetime.now(timezone.utc)
        subprocess.run([writers["machine"], "/i", msi, "/qn", "/norestart"], check=True, timeout=120)
        machine_end = datetime.now(timezone.utc)
        installed_msi = True
        user_start = datetime.now(timezone.utc)
        with installed_user_writer(writers["user"], work / "user.exe", tag) as user_writer:
            periods = {"machine": (machine_start, machine_end), "user": (user_start, datetime.now(timezone.utc))}
            # A fresh, unscoped process writes a distinct PE beside the per-user application.
            subprocess.run([sys.executable, "-I", "-c",
                            "import shutil,sys; shutil.copyfile(sys.argv[1], sys.argv[2])",
                            work / "outside.exe", paths["outside"]], check=True, timeout=30)
            installed = {role: {"path": str(path), "sha256": digest(path) if path.is_file() else None,
                                "source_sha256": digest(work / path.name)} for role, path in paths.items()}
            # Read only service uploads. A file existing on disk alone cannot pass.
            deadline = time.monotonic() + 180
            items = []
            starts = {role: Counter() for role in writers}
            with args.events.open("rb") as stream:
                while True:
                    for event in records(stream):
                        if event.get("event_type") == "learning.item":
                            if event["learning"].get("window_revision") == policy["revision"]:
                                items.append(event)
                        elif event.get("event_type") == "process.created":
                            count_writer_start(event, starts, writers, periods, policy, sid, user_writer.pid)
                    if time.monotonic() >= deadline:
                        break
                    time.sleep(2)
            report = evaluate(items, installed, policy, writers, sid)
            report["observation_wait_seconds"] = 180
            report["diagnostics"] = trial_diagnostics(
                Path(os.environ["ProgramData"]) / "Palisade", args.server_log, activated_at,
                policy["device"], installed, user_writer.pid, periods["user"])
            report["diagnostics"]["user_copy_period"] = [t.isoformat() for t in periods["user"]]
            report["diagnostics"]["user_writer_pid"] = user_writer.pid
            report["diagnostics"]["writer_starts_during_install"] = starts
            args.out.write_text(json.dumps(report, indent=2), encoding="utf-8")
            print(json.dumps(report), flush=True)
            if not passed(report):
                raise RuntimeError("Uploaded learning items did not match both installed payloads and the control")
    finally:
        try:
            if installed_msi:
                subprocess.run([writers["machine"], "/x", msi, "/qn", "/norestart"], check=True, timeout=120)
        finally:
            if user_root.is_dir():
                shutil.rmtree(user_root)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ("wix", "ca", "server-log", "events", "out"):
        parser.add_argument("--" + option, type=Path, required=True)
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--device", required=True)
    args = parser.parse_args()
    if os.name != "nt" or os.environ.get("PROCESSOR_ARCHITECTURE", "").upper() != "AMD64":
        parser.error("Requires a disposable x64 Windows runner with the enrolled service")
    args.out.unlink(missing_ok=True)
    with tempfile.TemporaryDirectory() as temp:
        qualify(args, Path(temp))


if __name__ == "__main__":
    main()
