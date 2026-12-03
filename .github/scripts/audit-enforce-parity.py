"""Compare signed Audit predictions with actual Windows launches on one disposable guest (#71)."""

import argparse
from datetime import datetime, timezone
import hashlib
import json
import ntpath
import os
from pathlib import Path
from urllib.error import HTTPError
import shutil
import subprocess
import sys
import tempfile
import time

# The hosted harness uses python -I. Load only the helper beside this script.
sys.path.insert(0, str(Path(__file__).resolve().parent))
from hosted_policy import publish_and_wait, records


# Both commands only print version information. Copy before activation so the deny
# can target one exact fixture path without changing the installed service or CLI.
FIXTURES = {"deny": "pal.exe", "allow": "palisade-agent.exe"}
SET_ID = "019a0000-0000-7000-8000-000000000071"
RULES = {"deny": "019a0000-0000-7000-8000-000000000072", "allow": "019a0000-0000-7000-8000-000000000073"}
UPLOAD_WAIT_SECONDS = 180
# ERROR_INVALID_IMAGE_HASH, ERROR_ACCESS_DISABLED_BY_POLICY, ERROR_SYSTEM_INTEGRITY_POLICY_VIOLATION.
POLICY_ERRORS = {577, 1260, 4551}


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def policy_for(files, mode, revision):
    rules = []
    for role, file in files.items():
        match = {"criterion": {"field": "hash.sha256", "operator": "equals", "values": [file["sha256"]]}}
        if role == "deny":
            match = {"all": [match, {"criterion": {"field": "path.full", "operator": "equals",
                                                   "values": [file["path"]]}}]}
        rules.append({"id": RULES[role], "name": f"{role} version fixture", "object_types": ["executable"],
                      "match": match, "action": {"type": role}, "effects": {"log": "always"}})
    rules.append({"id": "019a0000-0000-7000-8000-000000000074", "name": "Default allow unrelated activity",
                  "catch_all": True, "match": {"all": []}, "action": {"type": "allow"}, "order": 999990})
    return {"schema_version": "1.0.0", "policy": {
        "id": "019a0000-0000-7000-8000-0000000000d1", "name": "Hosted parity trial",
        "mode": mode, "revision": revision, "rule_sets": [SET_ID], "confirm_permit_all": "I UNDERSTAND",
        "settings": {"events": {"allowed_mode": "per_rule"}}},
        "rule_sets": [{"id": SET_ID, "name": "Packaged executables", "kind": "mixed", "rules": rules}]}


def now():
    return datetime.now(timezone.utc).isoformat()


def launch(file):
    path = Path(file["path"])
    row = {"sha256": digest(path), "start": now()}
    if row["sha256"] != file["sha256"]:
        return {**row, "end": now(), "result": "file_changed"}
    try:
        child = subprocess.Popen([path, "--version"], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    except OSError as error:
        return {**row, "end": now(), "result": "launch_error", "winerror": error.winerror}
    with child:
        try:
            stdout, _ = child.communicate(timeout=30)
            if child.returncode == 0 and stdout.startswith(file["banner"].encode()):
                result = "ran"
                row["version_output"] = stdout.decode("ascii", errors="replace").strip()[:160]
            else:
                result = "unexpected_exit"
        except subprocess.TimeoutExpired:
            child.kill()
            child.communicate()
            result = "timed_out"
    return {**row, "end": now(), "result": result, "pid": child.pid, "exit_code": child.returncode}


def path_key(path):
    return ntpath.normcase(path.removeprefix("\\\\?\\") or ".")


def joined_events(events, file, receipt, attempt, rule_id):
    """Keep candidate receipts even when a missing fact prevents attribution."""
    start = datetime.fromisoformat(attempt["start"])
    end = datetime.fromisoformat(attempt["end"])
    result = []
    for event in events:
        policy = event.get("policy", {})
        identity = event.get("file", {})
        if (event.get("event_type") != "exec.decision" or event.get("host", {}).get("id") != receipt["device"]
                or path_key(identity.get("path_normalised", "")) != path_key(file["path"])):
            continue
        at = datetime.fromisoformat(event["ts"].replace("Z", "+00:00"))
        if not start <= at <= end:
            continue
        pid = event.get("process", {}).get("pid")
        sha256 = identity.get("hashes", {}).get("sha256")
        attributed = (identity.get("object_type") == "executable" and sha256 == file["sha256"]
                      and policy.get("version") == receipt["revision"] and policy.get("hash") == receipt["bundle_hash"]
                      and policy.get("rule_id") == rule_id and ("pid" not in attempt or pid == attempt["pid"]))
        result.append({**{k: event.get(k) for k in ("event_id", "ts", "mode", "action", "outcome")},
                       "pid": pid, "policy": policy, "sha256": sha256, "attributed": attributed})
    return result


def observation(mode, attempt, candidates):
    launched = attempt.get("result")
    # Successful --version output directly proves that Windows ran the fixture.
    # ETW would-block telemetry is possible even on an Enforce-configured device.
    if mode == "enforce" and launched == "ran":
        if any(e["outcome"] == "blocked" for e in candidates):
            return "unknown", "Blocked event conflicts with the fixture's version output"
        return "allowed", "Fixture printed its version and exited successfully"
    if len(candidates) != 1:
        return "unknown", f"Expected one decision during this launch, found {len(candidates)}"
    event = candidates[0]
    if not event["attributed"]:
        return "unknown", "Decision lacks matching policy, rule, file identity or launch PID"
    if mode == "audit" and event["mode"] == "audit" and launched == "ran":
        if (event["outcome"], event["action"]) == ("audited", "would_block"):
            return "blocked", "Signed Audit policy recorded would_block"
        if (event["outcome"], event["action"]) == ("allowed", "allow"):
            return "allowed", "Signed Audit policy recorded allow"
    if (mode == "enforce" and event["mode"] == "enforce" and event["outcome"] == "blocked"
            and launched == "launch_error" and attempt.get("winerror") in POLICY_ERRORS):
        return "blocked", "Windows refused process creation and the matching policy recorded a block"
    return "unknown", "Launch result and decision do not establish an outcome for this mode"


def score(rows):
    predicted = {role for role, row in rows.items() if row.get("audit") == "blocked"}
    actual = {role for role, row in rows.items() if row.get("enforce") == "blocked"}
    unknown = [role for role in FIXTURES if any(rows.get(role, {}).get(mode) not in ("blocked", "allowed")
                                               for mode in ("audit", "enforce"))]
    union = len(predicted | actual)
    matches = len(predicted & actual)
    complete = not unknown and set(rows) == set(FIXTURES)
    percent = 100 * matches / union if union and complete else None
    return {"planned_pairs": len(FIXTURES), "unknown_pairs": unknown,
            "audit_only": sorted(predicted - actual - set(unknown)),
            "enforce_only": sorted(actual - predicted - set(unknown)),
            "observed_intersection": matches, "observed_union": union, "blocked_set_percent": percent,
            "qualified": (percent is not None and 100 * matches >= 99 * union
                          and predicted == {"deny"} and actual == {"deny"})}


def public_summary(rows, phases, result):
    # Only derived fixture results leave the guest. Paths, journal records, process
    # output, policy documents and exception messages stay in the local report.
    summary = ["### Controlled-device Audit/Enforce parity (#71)", "",
               "| Fixture | Audit prediction | Enforce observation |",
               "| --- | --- | --- |"]
    for role in FIXTURES:
        cells = []
        for mode in ("audit", "enforce"):
            attempt = phases.get(mode, {}).get("attempts", {}).get(role, {})
            cells.append(f"{rows[role][mode]} ({attempt.get('reason', 'No observation')})")
        summary.append(f"| {role} | {' | '.join(cells)} |")
    percent = result["blocked_set_percent"]
    match = f"{percent:g}%" if percent is not None else "unmeasured"
    summary.extend([
        "", f"Qualification: {'passed' if result['qualified'] else 'failed'}. Blocked-set match: {match}.",
        f"Observed intersection: {result['observed_intersection']}. Observed union: {result['observed_union']}.",
        f"Audit only: {', '.join(result['audit_only']) or 'none'}.",
        f"Enforce only: {', '.join(result['enforce_only']) or 'none'}.",
        f"Unknown pairs: {', '.join(result['unknown_pairs']) or 'none'}.",
    ])
    return "\n".join(summary) + "\n"


def qualify(args, work):
    files = {}
    phases = {}
    rows = {role: {"audit": "unknown", "enforce": "unknown"} for role in FIXTURES}
    report = {"device": args.device, "files": files, "phases": phases, "observations": rows,
              "event_upload_wait_seconds": UPLOAD_WAIT_SECONDS}
    stage = "copy fixtures"
    try:
        for role, name in FIXTURES.items():
            source = args.pal.with_name(name)
            dest = work / name
            shutil.copyfile(source, dest)
            files[role] = {"path": str(dest), "sha256": digest(source), "banner": f"{dest.stem} "}
        for revision, mode in enumerate(("audit", "enforce"), 1):
            document = policy_for(files, mode, revision)
            phase = phases[mode] = {"document": document, "attempts": {}}
            stage = f"activate the {mode.title()} policy"
            phase["receipt"] = publish_and_wait(args, document, required_mode=mode)
            for role, file in files.items():
                stage = f"launch the {role} fixture in {mode.title()}"
                phase["attempts"][role] = launch(file)
            # Let post-start decisions drain under the policy that produced the launches.
            time.sleep(UPLOAD_WAIT_SECONDS)
    except Exception as error:
        report["trial_error"] = str(error)
        report["interrupted_stage"] = stage
        if isinstance(error, HTTPError):
            report["http_status"] = error.code
        raise
    finally:
        events = []
        try:
            with args.events.open("rb") as stream:
                paths = {path_key(file["path"]) for file in files.values()}
                events = [e for e in records(stream) if e.get("event_type") == "exec.decision"
                          and path_key(e.get("file", {}).get("path_normalised", "")) in paths]
        except (OSError, ValueError) as error:
            report["journal_error"] = str(error)
        for mode, phase in phases.items():
            for role, attempt in phase["attempts"].items():
                candidates = joined_events(events, files[role], phase["receipt"], attempt, RULES[role])
                attempt["events"] = candidates
                rows[role][mode], attempt["reason"] = observation(mode, attempt, candidates)
        report["score"] = score(rows)
        args.out.write_text(json.dumps(report, indent=2), encoding="utf-8")
        markdown = public_summary(rows, phases, report["score"])
        if "interrupted_stage" in report:
            markdown += f"The trial stopped while attempting to {report['interrupted_stage']}."
            if "http_status" in report:
                markdown += f" Server returned HTTP {report['http_status']}."
            markdown += "\n"
        args.out.with_suffix(".md").write_text(markdown, encoding="utf-8")
        print(markdown, flush=True)
    return report["score"]["qualified"]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ("pal", "ca", "server-log", "events", "out"):
        parser.add_argument("--" + option, type=Path, required=True)
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--device", required=True)
    args = parser.parse_args()
    if os.name != "nt":
        parser.error("Requires the enrolled service on a disposable Windows guest")
    args.out.unlink(missing_ok=True)
    args.out.with_suffix(".md").unlink(missing_ok=True)
    with tempfile.TemporaryDirectory() as work:
        try:
            return 0 if qualify(args, Path(work)) else 1
        except Exception as error:
            print(f"Parity trial failed ({type(error).__name__}). See guest report.", file=sys.stderr)
            return 1


if __name__ == "__main__":
    raise SystemExit(main())
