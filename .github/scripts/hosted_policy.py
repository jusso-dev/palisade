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


def publish_and_wait(args, policy, *, require_device_mode=False):
    request = Request(f"https://localhost:{args.port}/dev/v1/policy",
                      data=json.dumps(policy).encode(), headers={"Content-Type": "application/json"})
    with urlopen(request, context=ssl.create_default_context(cafile=args.ca), timeout=30) as reply:
        published = json.load(reply)
    bundle = published["bundle_hash"]
    revision = policy["policy"]["revision"]
    if published["policy_version"] != revision or not re.fullmatch("[0-9a-f]{64}", bundle):
        raise RuntimeError("Unexpected signed policy publication receipt")
    deadline = time.monotonic() + 300
    required_mode = policy["policy"]["mode"] if require_device_mode else None
    with args.server_log.open("rb") as log:
        while time.monotonic() < deadline:
            for record in records(log):
                fields = record.get("fields", record)
                if (fields.get("event") == "agent.checkin" and fields.get("device") == args.device
                        and fields.get("policy_version") == revision
                        and fields.get("bundle_hash") == f"Some(Hex({bundle}))"
                        and fields.get("signature_mode") == "Some(Enforce)"
                        and (required_mode is None or fields.get("device_mode") == f"Some({required_mode.title()})")):
                    receipt = {"revision": revision, "bundle_hash": bundle, "device": args.device}
                    if require_device_mode:
                        receipt["device_mode"] = required_mode
                    return receipt
            time.sleep(2)
    message = "Installed service did not report the signed bundle under signature enforcement"
    if require_device_mode:
        message += f" with device mode {required_mode}"
    raise RuntimeError(message)
