"""Signed policy activation and authenticated journal reads for hosted Windows trials."""

import json
import re
import ssl
import time
from urllib.request import Request, urlopen


def records(stream):
    """Consume complete JSONL records, leaving a concurrent partial append for the next poll."""
    while True:
        start = stream.tell()
        line = stream.readline()
        if not line.endswith(b"\n"):
            stream.seek(start)
            return
        yield json.loads(line)


def publish_and_wait(args, policy, *, required_mode):
    request = Request(f"https://localhost:{args.port}/dev/v1/policy",
                      data=json.dumps(policy).encode(), headers={"Content-Type": "application/json"})
    with urlopen(request, context=ssl.create_default_context(cafile=args.ca), timeout=30) as reply:
        published = json.load(reply)
    bundle = published["bundle_hash"]
    revision = policy["policy"]["revision"]
    if published["policy_version"] != revision or not re.fullmatch("[0-9a-f]{64}", bundle):
        raise RuntimeError("Unexpected signed policy publication receipt")
    deadline = time.monotonic() + 300
    last_mode = None
    with args.server_log.open("rb") as log:
        while time.monotonic() < deadline:
            for record in records(log):
                fields = record.get("fields", record)
                if (fields.get("event") == "agent.checkin" and fields.get("device") == args.device
                        and fields.get("policy_version") == revision
                        and fields.get("bundle_hash") == f"Some(Hex({bundle}))"
                        and fields.get("signature_mode") == "Some(Enforce)"):
                    mode = fields.get("device_mode")
                    if mode == f"Some({required_mode.title()})":
                        return {"revision": revision, "bundle_hash": bundle, "device": args.device,
                                "device_mode": required_mode}
                    last_mode = mode if mode in ("Some(Audit)", "Some(Enforce)", "Some(Disabled)",
                                                 "Some(Learning)") else "unreported"
            time.sleep(2)
    if last_mode is not None:
        raise RuntimeError(f"Installed service confirmed the signed bundle. Expected {required_mode} "
                           f"mode, last check-in reported {last_mode}")
    raise RuntimeError("Installed service did not report the signed bundle under signature enforcement "
                       f"with device mode {required_mode}")
