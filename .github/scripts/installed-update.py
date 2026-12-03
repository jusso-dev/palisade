"""Drive one signed rollout through the installed service on a disposable Windows guest."""

import argparse
from collections import deque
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
    "StartServices", "MsiConfigureServices", "RemoveFolders", "CreateFolders", "RemoveRegistryValues",
    "WriteRegistryValues", "RegisterProduct", "PublishProduct", "InstallFinalize", "ExecuteAction", "INSTALL",
}

# Compare product codes on the guest only. Nested removal reverses the
# install direction, so both codes are needed to exclude the forward upgrade.
MSI_GUID = r"\{[0-9A-Fa-f]{8}(?:-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}\}"
MSI_IDENTITY = re.compile(r"Property\(([SN])\): (ProductCode|UPGRADINGPRODUCTCODE|PALISADE_DOWNGRADE_DETECTED) = ("
                          + MSI_GUID + r")")
MSI_PREFIX = re.compile(r"MSI \([sc]\) \([0-9a-fA-F]+[:!][0-9a-fA-F]+\) \[[\d:.]+\]: ")
ENGINE_ERRORS = {1601, 1603, 1605, 1610, 1612, 1618, 1619, 1620, 1625, 1638}
MSI_ERRORS = ENGINE_ERRORS | {1303, 1304, 1305, 1306, 1310, 1321, 1402, 1406, 1708, 1714,
                             1721, 1722, 1723, 1920, 1921, 1922, 1923, 1926, 1939, 1943, 1944, 2203}
SERVICE_ERRORS = {5, 32, 1051, 1052, 1053, 1056, 1058, 1060, 1061, 1062, 1067, 1068, 1069, 1072, 1073}
MSI_STATE = r"(Unknown|Absent|Advertise|Local|Source|Default|Null|Reinstall)"
SERVICE_COST = re.compile(MSI_PREFIX.pattern + r"Component: (Agent|Watchdog); Installed: " + MSI_STATE
                          + r"; Request: " + MSI_STATE + r"; Action: " + MSI_STATE)


def msi_execution_event(line):
    """Project installer records to fixed names and codes. Drop their arguments."""
    prefix = MSI_PREFIX.match(line)
    if prefix:
        line = line[prefix.end():]
        action = re.match(r"Executing op: ActionStart\(Name=(\w+)[,)]", line)
        if action and action[1] in MSI_ACTIONS:
            return {"action": action[1]}
        scheduled = re.match(r"Executing op: CustomActionSchedule\(Action=(\w+),", line)
        if scheduled and scheduled[1] in MSI_ACTIONS:
            return {"deferred_action": scheduled[1]}
        service = re.fullmatch(r"Executing op: ServiceControl\(,Name=(PalisadeAgent|PalisadeWatchdog),"
                               r"Action=(1|2|8),(?:Wait=[01],)?,?\)", line)
        if service:
            return {"service": service[1], "control": int(service[2])}
        removal_error = re.fullmatch(r"Note: 1: 1714 2: Palisade 3: (\d{4})", line)
        if removal_error and int(removal_error[1]) in ENGINE_ERRORS:
            return {"msi_note": 1714, "removal_error": int(removal_error[1])}
        note = re.match(r"Note: 1: (\d{4})(?: |$)", line)
        if note and int(note[1]) in MSI_ERRORS:
            return {"msi_note": int(note[1])}
    custom = re.fullmatch(r"CustomAction (\w+) returned actual error code (\d{1,4})"
                          r"(?: \(note this may not be 100% accurate if translation happened inside sandbox\))?", line)
    if custom and custom[1] in MSI_ACTIONS and int(custom[2]) in SERVICE_ERRORS | ENGINE_ERRORS:
        return {"custom_action": custom[1], "return_code": int(custom[2])}
    error = re.match(r"(?:Product: Palisade -- )?Error (\d{4})\.(?: |$)", line)
    if error and int(error[1]) in MSI_ERRORS:
        return {"msi_error": int(error[1])}
    service_error = re.fullmatch(r"\[SC\] (?:ControlService|OpenService|StartService|DeleteService|"
                                 r"ChangeServiceConfig2) FAILED (\d{1,4}):", line)
    if service_error and int(service_error[1]) in SERVICE_ERRORS:
        return {"sc_error": int(service_error[1])}
    return None


def parse_recovery_msi_log(lines, source, transaction):
    matched = False
    actions = []
    policies = {}
    refusal = None
    identity = {"S": {}, "N": {}}
    recent = deque(maxlen=12)
    undoing = False
    removing = False
    first_failure = None
    engine_returns = []
    removal_status = []
    service_plan = {}
    for line in lines:
        line = line.strip()
        matched = matched or bool(source.fullmatch(line)) or (
            transaction is not None and line == f"Property(S): PALISADE_RECOVERY = {transaction}")
        prop = MSI_IDENTITY.fullmatch(line)
        if prop:
            identity[prop[1]][prop[2]] = prop[3].upper()
        removal = re.fullmatch(r"Property\(([SN])\): REMOVE = ALL", line)
        if removal:
            identity[removal[1]]["remove_all"] = True
        if first_failure is None:
            # InstallFinalize can run the undo script before it returns 3.
            if line.startswith("Rollback: "):
                undoing = True
            if not removing and not undoing:
                cost = SERVICE_COST.fullmatch(line)
                if cost:
                    component, installed, request, action = cost.groups()
                    service_plan[component] = {"installed": installed, "request": request, "action": action}
            event = None if undoing else msi_execution_event(line)
            if event and (not recent or recent[-1] != event):
                recent.append(event)
            if re.fullmatch(r"Action start [\d:]+: RemoveExistingProducts\.", line):
                removing = True
            elif re.fullmatch(r"Action ended [\d:]+: RemoveExistingProducts\. Return value \d+\.", line):
                removing = False
        engine = re.fullmatch(MSI_PREFIX.pattern + r"MainEngineThread is returning (\d{4})", line)
        if engine and int(engine[1]) in ENGINE_ERRORS and int(engine[1]) not in engine_returns:
            engine_returns.append(int(engine[1]))
        removed = re.fullmatch(MSI_PREFIX.pattern + r"Windows Installer removed the product\. Product Name: Palisade\. "
                               r"Product Version: [\d.]+\. Product Language: \d+\. Manufacturer: Palisade Project\. "
                               r"Removal success or error status: (0|\d{4})\.", line)
        if removed and int(removed[1]) in ENGINE_ERRORS | {0, 3010} and int(removed[1]) not in removal_status:
            removal_status.append(int(removed[1]))
        action = re.fullmatch(r"Action ended [\d:]+: ([\w.]+)\. Return value 3\.", line)
        if action and first_failure is None:
            first_failure = {"action": action[1] if action[1] in MSI_ACTIONS else "other",
                             "preceding_records": list(recent)}
            if removing:
                first_failure["during_remove_existing_products"] = True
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
    diagnostic = {"failed_actions": actions, "machine_policy": policies, "refusal": refusal}
    if first_failure:
        diagnostic["first_failure"] = first_failure
        if service_plan:
            diagnostic["service_component_plan"] = service_plan
    if engine_returns:
        diagnostic["engine_returns"] = engine_returns
    if removal_status:
        diagnostic["removal_status"] = removal_status
    return matched, identity, diagnostic


def recovery_msi_diagnostics(folders, previous, since, transaction=None):
    source = re.compile(
        r"(?:\*{7} Product: |Property\([SC]\): OriginalDatabase = |"
        r"MSI \([sc]\) \([^)]*\) \[[\d:.]+\]: Original package ==> )"
        + re.escape(str(previous)), re.IGNORECASE)
    parent = parent_pair = None
    removals = {}
    for folder in dict.fromkeys(folders):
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
                        matched, identity, diagnostic = parse_recovery_msi_log(lines, source, transaction)
            except OSError:
                continue
            if matched:
                if parent is None or ("first_failure" in diagnostic and "first_failure" not in parent):
                    parent = diagnostic
                    server = identity["S"]
                    parent_pair = (server.get("ProductCode"), server.get("PALISADE_DOWNGRADE_DETECTED"))
            elif "first_failure" in diagnostic or "engine_returns" in diagnostic or "removal_status" in diagnostic:
                # A separate nested log can use Property(N) or Property(S).
                # With both present the overall result belongs to the outer package.
                package = identity["S"] or identity["N"]
                if package.get("remove_all") and "UPGRADINGPRODUCTCODE" in package and "ProductCode" in package:
                    pair = (package["UPGRADINGPRODUCTCODE"], package["ProductCode"])
                    if removals.setdefault(pair, diagnostic) != diagnostic:
                        removals[pair] = {"log": "ambiguous"}
    if parent is None:
        return {"log": "unavailable"}
    if parent_pair in removals:
        parent["nested_removal"] = removals[parent_pair]
    return {"log": "matched", **parent}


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


CANDIDATE_CHECKS = ("etw_liveness", "policy_vectors", "spool_rw")
SUBSYSTEM_NAMES = {"config", "clock", "event-pipeline", "resources", "inventory", "policy_cache",
                   "mode", "health", "process-monitor", "comms", "ipc", "tamper", "audit_config"}


def candidate_health(snapshot, version, since, until):
    """Bounded evidence for the installed gate. Never export snapshot messages."""
    if not snapshot:
        return {"snapshot": "missing"}
    if snapshot.get("agent_version") != version:
        return {"snapshot": "wrong_version"}
    written = timestamp(snapshot["written_at"])
    if not since <= written <= until:
        return {"snapshot": "outside_window"}
    detail = snapshot["detail"]
    state = detail["state"]
    rows = detail["subsystems"]
    process = next((r for r in rows if r["name"] == "process-monitor"), {})
    summary = detail.get("selftest") or {}
    ran = timestamp(summary["ran_at"]) if summary.get("ran_at") else None
    freshness = "missing"
    if ran is not None:
        freshness = "fresh" if since <= ran <= written and until - ran < timedelta(seconds=120) else "outside_window"
    known_states = ("starting", "running", "degraded", "safe_mode", "updating", "stopping", "stopped", "fail_safe")

    def status(row):
        value = row.get("status")
        return value if value in ("ok", "warn", "fail") else "unknown"

    evidence = {"snapshot": "current", "state": state if state in known_states else "unknown",
                "process_monitor": status(process) if process else "missing",
                "failed_subsystems": sorted({r["name"] if r["name"] in SUBSYSTEM_NAMES else "other"
                                             for r in rows if r["status"] == "fail"}),
                "selftest": freshness}
    for name in CANDIDATE_CHECKS:
        matches = [r for r in summary.get("checks", []) if r["name"] == name]
        if len(matches) == 1:
            evidence[name] = status(matches[0])
            if name == "etw_liveness":
                # Counter samples distinguish historical loss from a saturated
                # session or a stalled decoder. Export only bounded numbers.
                note = matches[0].get("message") or ""
                metrics = {k: int(v) for k, v in re.findall(
                    r"\b(received|decoded|decode_errors|queue_dropped|sink_dropped|events_lost|"
                    r"realtime_buffers_lost|log_buffers_lost|buffers|free_buffers)=([0-9]{1,20})\b", note)}
                if metrics:
                    evidence["etw_counters"] = metrics
                rejected = re.search(r"\brejected=((?:process|file|classic-process|classic-image|other)/[0-9]{1,5}/[0-9]{1,3})\b", note)
                if rejected:
                    evidence["etw_rejected_descriptor"] = rejected[1]
        else:
            evidence[name] = "duplicate" if matches else "missing"

    # health_of emits only these counter labels. Surface the category even if
    # the message also contains a path or another uncontrolled string.
    message = process.get("message") or ""
    evidence["monitor_findings"] = [label for label in (
        "EtwSessionLost", "awaiting decoded ETW records", "events lost by the OS", "records dropped from the queue",
        "records not decoded", "events dropped by the sink") if label in message]
    return evidence


def snapshot_checks(observed, broken):
    if observed["snapshot"] != "current":
        return False
    if broken:
        return (observed["state"] == "degraded" and observed["process_monitor"] in ("warn", "fail")
                and "EtwSessionLost" in observed["monitor_findings"])
    return (observed["state"] == "running" and observed["process_monitor"] == "ok"
            and not observed["failed_subsystems"] and observed["selftest"] == "fresh"
            and all(observed[name] == "ok" for name in CANDIDATE_CHECKS))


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
                window_end = verification + timedelta(seconds=180)
                snap = read(data / "health.json")
                now = datetime.now(verification.tzinfo)
                observed = candidate_health(snap, target, verification, min(now, window_end))
                # A poll can race the terminal journal transition. Only a snapshot
                # written inside the signed window can then supply evidence.
                if now < window_end or observed["snapshot"] == "current":
                    if evidence.get("candidate_health") != observed:
                        evidence["candidate_health"] = observed
                        elapsed = int((now - verification).total_seconds() * 1000)
                        print(f"Candidate health observed at {elapsed} ms " + json.dumps(observed, sort_keys=True),
                              flush=True)
                    if candidate_snapshot is None and snapshot_checks(observed, broken):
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
