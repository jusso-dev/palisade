"""Drive one signed rollout through the installed service on a disposable Windows guest."""

import argparse
from datetime import datetime, timedelta
import hashlib
import io
import json
import os
from pathlib import Path
import re
import ssl
import subprocess
import tempfile
import time
from urllib.request import Request, urlopen


def digest(path, algorithm="sha256"):
    result = hashlib.new(algorithm)
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            result.update(chunk)
    return result.hexdigest()


def read(path):
    try:
        return json.loads(path.read_bytes())
    except FileNotFoundError:
        return {}


def timestamp(value):
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


# The package enables Windows Installer logging. Never copy a log or an MSI
# property into trial evidence: either can contain enrolment or unlock material.
MSI_ACTIONS = {
    "FindRelatedProducts", "LaunchConditions", "PreventDowngrade", "KeepServiceTransport",
    "AuthorizeRecoveryV2", "UnlockCustomStore", "AuthorizeDowngrade", "UnlockForUpgrade",
    "InstallValidate", "InstallInitialize", "RemoveExistingProducts", "UnlockForUninstall",
    "StopServices", "DeleteServices", "RemoveFiles", "InstallFiles", "InstallServices",
    "ConfigureRecovery", "ConfigureRecoveryFlag", "ConfigureWatchdogRecovery", "ConfigureWatchdogRecoveryFlag",
    "StartServices", "InstallFinalize", "ExecuteAction", "INSTALL",
}


def parse_recovery_msi_log(lines, source, transaction):
    matched = False
    actions = []
    policies = {}
    refusal = None
    for line in lines:
        line = line.strip()
        matched = matched or bool(source.fullmatch(line)) or (
            transaction is not None and line == f"Property(S): PALISADE_RECOVERY = {transaction}")
        action = re.fullmatch(r"Action ended [\d:]+: (\w+)\. Return value 3\.", line)
        if action and action[1] in MSI_ACTIONS and action[1] not in actions:
            actions.append(action[1])
        policy = re.fullmatch(
            r"MSI \([sc]\) \([^)]*\) \[[\d:.]+\]: Machine policy value "
            r"'(DisableMsi|DisableRollback|DisableUserInstalls)' is ([012])", line, re.I | re.ASCII)
        if policy:
            policies[policy[1].lower()] = int(policy[2])
        stage = re.fullmatch(r"Property\([SC]\): PalisadeRecoveryRefusal = "
                             r"(related-products|entry-properties|verifier-path|installed-verifier|verifier-launch)", line)
        if stage:
            refusal = stage[1]
    if matched:
        return {"log": "matched", "failed_actions": actions, "machine_policy": policies, "refusal": refusal}
    return None


def recovery_msi_diagnostics(folders, previous, since, transaction=None):
    source = re.compile(
        r"(?:\*{7} Product: |Property\([SC]\): OriginalDatabase = |"
        r"MSI \([sc]\) \([^)]*\) \[[\d:.]+\]: Original package ==> )"
        + re.escape(str(previous)), re.IGNORECASE)
    for folder in folders:
        for path in folder.glob("MSI*.LOG"):
            try:
                if path.stat().st_mtime < since:
                    continue
                with path.open("rb") as stream:
                    prefix = stream.read(2)
                    stream.seek(0)
                    encoding = "utf-8-sig"
                    if prefix in (b"\xff\xfe", b"\xfe\xff"):
                        encoding = "utf-16"
                    elif prefix.endswith(b"\0"):
                        encoding = "utf-16-le"
                    with io.TextIOWrapper(stream, encoding=encoding, errors="replace") as lines:
                        diagnostic = parse_recovery_msi_log(lines, source, transaction)
                    if diagnostic:
                        return diagnostic
            except OSError:
                continue
    return {"log": "unavailable"}


def fields(stream):
    """Leave a partially written event for the next poll."""
    while True:
        offset = stream.tell()
        line = stream.readline()
        if not line.endswith(b"\n"):
            stream.seek(offset)
            return
        record = json.loads(line)
        yield record.get("fields", record)


def snapshot_checks(snapshot, version, since, until, broken):
    if snapshot.get("agent_version") != version:
        return False
    written = timestamp(snapshot["written_at"])
    if not since <= written <= until:
        return False
    detail = snapshot["detail"]
    rows = {r["name"]: r for r in detail["subsystems"]}
    process = rows.get("process-monitor", {})
    if broken:
        return (detail["state"] == "degraded" and process.get("status") in ("warn", "fail")
                and "EtwSessionLost" in process.get("message", ""))
    checks = detail.get("selftest") or {}
    passed = {c["name"] for c in checks.get("checks", []) if c["status"] == "ok"}
    return (detail["state"] == "running" and process.get("status") == "ok"
            and all(r["status"] != "fail" for r in rows.values())
            and {"etw_liveness", "policy_vectors", "spool_rw"} <= passed
            and since <= timestamp(checks["ran_at"]) <= written)


def verify_deadline(record, installed_at, broken):
    commit_duration = timedelta(milliseconds=record["timings"]["commit_ms"])
    if broken:
        if "commit timed out: self-tests failed;" not in (record.get("reason") or ""):
            raise ValueError("rollback reason does not isolate the failed health check")
        # For rollback commit_ms measures the recovery of N, after the decision.
        decision = timestamp(record["finished_at"]) - commit_duration
    else:
        # Success records the monotonic wait directly, before copying the MSI.
        decision = installed_at + commit_duration
    elapsed = (decision - installed_at).total_seconds()
    if not (0 <= elapsed <= 185) or (broken and elapsed < 179):
        raise ValueError(f"watchdog decision outside the signed 180-second deadline: {elapsed}s")
    return decision + timedelta(milliseconds=1)  # timings are truncated to milliseconds


def verify_protection(paths):
    # Check effective DACL entries on the actual files, including inherited
    # entries, using SIDs so localized account names cannot change the result.
    script = r"""
$ErrorActionPreference = 'Stop'
foreach ($p in (ConvertFrom-Json $env:PALISADE_TRIAL_PATHS)) {
    $acl = Get-Acl -LiteralPath $p
    $descriptor = [System.Security.AccessControl.RawSecurityDescriptor]::new($acl.Sddl)
    if ($null -eq $descriptor.DiscretionaryAcl) { throw "Missing DACL on $p" }
    if ($acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value -notin
        @('S-1-5-18', 'S-1-5-32-544')) { throw "Unexpected owner on $p" }
    foreach ($r in $acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])) {
        if ($r.AccessControlType -eq 'Allow' -and $r.IdentityReference.Value -notin
            @('S-1-5-18', 'S-1-5-32-544')) { throw "Unexpected access on $p" }
    }
}
"""
    subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script],
                   check=True, env={**os.environ, "PALISADE_TRIAL_PATHS": json.dumps(list(map(str, paths)))})


def verify_services():
    subprocess.run(["powershell.exe", "-NoProfile", "-Command",
                    "$ErrorActionPreference='Stop'; "
                    "foreach ($s in Get-Service PalisadeAgent,PalisadeWatchdog) { "
                    "if ($s.Status -ne 'Running') { throw $s.Name } }"], check=True)


def trial(args, evidence):
    context = ssl.create_default_context(cafile=str(args.ca))

    def api(resource, body=None):
        request = Request(f"https://localhost:{args.port}/dev/v1/updates/{resource}",
                          data=json.dumps(body).encode() if body is not None else None,
                          headers={"Content-Type": "application/json"})
        with urlopen(request, context=context, timeout=10) as reply:
            return json.load(reply)

    old, target = (p.name.split("-")[1] for p in (args.current, args.next))
    arch = "aarch64" if args.current.name.endswith("-arm64.msi") else "x86_64"
    broken = args.scenario == "self-update-rollback"
    outcome = "rolled_back" if broken else "succeeded"
    active = old if broken else target
    data = Path(os.environ["ProgramData"]) / "Palisade" / "data"
    update = data / "update"
    program = Path(os.environ["ProgramFiles"]) / "Palisade"
    agent = program / "palisade-agent.exe"
    helper = program / "palisade-updater.exe"
    identity = data / "identity.bin"
    policy = data / "policy" / "active"
    verify_services()
    verify_protection([data, identity, policy])
    if broken and (data / "recovery-redemptions.sealed").exists():
        raise ValueError("trial requires a fresh recovery receipt store")
    if (update / "previous" / "previous.msi").exists():
        raise ValueError("expected an empty rollback cache on the initial release")
    policy_hash, helper_hash, target_hash, initial_hash = map(digest, (policy, helper, args.next, args.current))
    if subprocess.check_output([agent, "--version"], text=True).strip() != f"palisade-agent {old}":
        raise ValueError("installed service binary does not report N")

    def allow_service_stop():
        # Separate one-use operator STOP, through the installed guard. A v2
        # downgrade grant never opens a general service-control window.
        issued = subprocess.run([args.server, "dev-unlock", args.ca.parent, "--device", args.device,
                                 "--op", "stop"], capture_output=True, check=True, text=True)
        token = issued.stdout.strip()
        if not token or subprocess.run([agent, "--unlock-stop=" + token], capture_output=True).returncode:
            raise ValueError("installed service refused the signed stop authorization")

    allow_service_stop()
    approval = None
    with args.log.open("rb") as log:
        prior = list(fields(log))
        bundles = [f["bundle_hash"] for f in prior if f.get("event") == "agent.checkin"
                   and f.get("device") == args.device and f.get("policy_version") == 1
                   and f.get("signature_mode") == "Some(Enforce)"
                   and re.fullmatch(r"Some\(Hex\([0-9a-f]{64}\)\)", str(f.get("bundle_hash")))]
        if not bundles or sum(f.get("event") == "enrol.succeeded" for f in prior) != 1:
            raise ValueError("expected one enrolled device reporting the signed trial policy")
        rollout = api("rollouts", {
            "target_version": target, "arch": arch,
            "schedule": {"canary_percent": 100, "early_percent": 100, "broad_percent": 100},
            "health_gate": {"soak_hours": 0, "min_succeeded": 1, "max_failure_rate_bps": 0,
                            "halt_on_any_rollback": True},
        })["id"]
        if broken:
            request = Request(f"https://localhost:{args.port}/api/v1/devices/{args.device}/recovery-approvals",
                              data=json.dumps({"rollout": rollout, "arch": arch, "source_version": target,
                                               "destination_version": old, "reason": "installed rollback trial",
                                               "lifetime_secs": 1800}).encode(),
                              headers={"Content-Type": "application/json",
                                       "Authorization": "Bearer " + args.ca.with_name("recovery-admin.token").read_text().strip()})
            with urlopen(request, context=context, timeout=10) as reply:
                if reply.status != 201:
                    raise ValueError("trial requires an approved recovery grant")
                approval = json.load(reply)["record"]["recovery"]
            for field, version, msi in [("source", target, args.next), ("destination", old, args.current)]:
                if approval[field] != {"version": version, "sha256": digest(msi), "sha512": digest(msi, "sha512")}:
                    raise ValueError("issued recovery scope differs from qualification packages")
            if approval["arch"] != arch:
                raise ValueError("issued recovery architecture mismatch")
            evidence["recovery_transaction"] = approval["transaction"]
        evidence.update(device=args.device, rollout=rollout, source=old, target=target, sha256=target_hash)
        verification = None
        candidate_snapshot = candidate_checkin = None
        terminal = None
        after_terminal = False
        deadline = time.monotonic() + 900
        while time.monotonic() < deadline:
            for event in fields(log):
                if event.get("event") == "enrol.succeeded":
                    raise ValueError("device re-enrolled during trial")
                if (terminal and event.get("event") == "agent.checkin" and event.get("device") == args.device
                        and event.get("bundle_hash") == bundles[-1] and event.get("policy_version") == 1
                        and event.get("signature_mode") == "Some(Enforce)"):
                    after_terminal = True

            if not evidence.get("detached_plan"):
                for path in (update / "runner").glob("*/plan.json"):
                    plan = read(path)
                    if plan.get("expected_sha256") != target_hash:
                        continue
                    staged = path.with_name(helper.name)
                    verify_protection([update, path.parent, path, staged])
                    if digest(staged) != helper_hash:
                        raise ValueError("detached helper differs from signed installed helper")
                    if plan["commit_timeout_secs"] != 180 or plan.get("rollout") != rollout:
                        raise ValueError("detached helper plan lost the signed timeout or rollout ID")
                    release = plan.get("rollback_manifest", {})
                    if (release.get("version"), release.get("arch"), release.get("size"), release.get("sha256")) != (
                            old, arch, args.current.stat().st_size, initial_hash):
                        raise ValueError("detached helper plan does not bind rollback to the initial release MSI")
                    if broken:
                        if plan.get("recovery_scope") != approval:
                            raise ValueError("detached plan differs from approved recovery scope")
                        verify_protection([update / "recovery.grant"])
                    evidence["rollback_sha256"] = initial_hash
                    evidence["detached_plan"] = True
            journal = read(update / "transaction.json")
            if journal:
                phase = journal["phase"]
                evidence["last_phase"] = phase["phase"]
                if phase["phase"] == "verifying_commit" and journal["package_sha256"] == target_hash:
                    if broken and journal.get("recovery_scope") != approval:
                        raise ValueError("active journal differs from approved recovery scope")
                    verification = timestamp(phase["installed_at"])
            marker = read(update / "last-checkin.json")
            if verification:
                if candidate_checkin is None and marker.get("version") == target and timestamp(marker["at"]) >= verification:
                    candidate_checkin = timestamp(marker["at"])
                    evidence["candidate_checkin_at"] = marker["at"]
                    if broken:
                        allow_service_stop()
                snap = read(data / "health.json")
                if candidate_snapshot is None and snapshot_checks(snap, target, verification, datetime.now(verification.tzinfo), broken):
                    candidate_snapshot = timestamp(snap["written_at"])
                    evidence["candidate_health_at"] = snap["written_at"]

            for entry in read(update / "history.json").get("entries", []):
                if (entry.get("source"), entry.get("from_version"), entry.get("to_version"),
                    entry.get("package_sha256")) != ("self_update", old, target, target_hash):
                    continue
                state = entry["state"]
                if state in ("failed", "succeeded", "rolled_back"):
                    evidence["terminal"] = state
                    if state != outcome:
                        reason = entry.get("reason") or ""
                        if "commit timed out: self-tests failed;" in reason:
                            evidence["commit_timeout"] = "self_tests"
                        code = re.search(r"rollback incomplete: previous MSI msiexec failed with exit code (\d{1,5})\b", reason)
                        if code:
                            evidence["rollback_msi_exit"] = int(code[1])
                        raise ValueError(f"expected {outcome}, got {state}")
                    terminal = entry

            if terminal and after_terminal:
                finished = timestamp(terminal["finished_at"])
                if terminal.get("rollout") != rollout or not verification:
                    raise ValueError("missing current rollout or detached commit-window evidence")
                decision = verify_deadline(terminal, verification, broken)
                if not (evidence.get("detached_plan") and candidate_checkin and candidate_snapshot
                        and candidate_checkin <= decision and candidate_snapshot <= decision):
                    raise ValueError("missing candidate check-in, detached plan or pre-commit health evidence")
                if marker.get("version") == active and timestamp(marker["at"]) >= finished:
                    latest = api(f"rollouts/{rollout}")
                    evidence["ring"] = latest["ring"]
                    if broken:
                        gate = latest["ring"] == "canary" and latest["status"]["state"] == "halted"
                    else:
                        gate = latest["ring"] == "broad"
                    reports = api(f"devices/{args.device}/history")["history"]
                    if gate and latest[outcome] == 1 and any(
                            r["version"] == target and r["state"] == outcome for r in reports):
                        break
            time.sleep(1)
        else:
            raise TimeoutError(f"missing signed rollout evidence: {evidence}")

    if broken:
        verify_protection([data / "recovery-redemptions.sealed"])
    verify_protection([identity, policy, update / "history.json"])
    if digest(policy) != policy_hash:
        raise ValueError("active policy bytes changed")
    verify_services()
    if subprocess.check_output([agent, "--version"], text=True).strip() != f"palisade-agent {active}":
        raise ValueError("installed binary differs from the expected terminal version")
    evidence.update(result="passed", active=active)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("scenario", choices=["self-update-commit", "self-update-rollback"])
    for name in ["server", "current", "next"]:
        parser.add_argument(name, type=Path)
    parser.add_argument("port", type=int)
    parser.add_argument("ca", type=Path)
    parser.add_argument("device")
    parser.add_argument("log", type=Path)
    parser.add_argument("out", type=Path)
    args = parser.parse_args()
    evidence = {"scenario": args.scenario, "result": "failed"}
    started = time.time()
    try:
        trial(args, evidence)
    except Exception as error:
        if args.scenario == "self-update-rollback":
            windows = Path(os.environ["SystemRoot"])
            previous = Path(os.environ["ProgramData"]) / "Palisade/data/update/previous/previous.msi"
            diagnostic = recovery_msi_diagnostics(
                [windows / "Temp", windows / "SystemTemp", Path(tempfile.gettempdir())],
                previous, started, evidence.get("recovery_transaction"))
            evidence["recovery_msi"] = diagnostic
            print("Recovery MSI diagnostics", json.dumps(diagnostic), flush=True)
        evidence["error"] = type(error).__name__
        raise
    finally:
        (args.out / "installed-update.json").write_text(json.dumps(evidence, indent=2), encoding="utf-8")
