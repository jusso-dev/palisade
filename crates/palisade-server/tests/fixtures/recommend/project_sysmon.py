"""Project all process creations in the pinned Apache-2.0 evtx-baseline capture.

Run with evtx==0.15.0. Image-load signatures are hash-joined reference labels
only. They never become trusted Palisade repository identities.
"""
import hashlib
import json
import sys
from collections import defaultdict
from datetime import datetime
from pathlib import Path

from evtx import PyEvtxParser

path = Path(sys.argv[1])
with path.open("rb") as log:
    if hashlib.file_digest(log, "sha256").hexdigest() != (
        "efbc4d4cd450eddf7665f5965b0f6cfe30088f8f69225886e1d433329fb950cb"
    ):
        raise ValueError("unexpected Windows 10 Sysmon log")

runs = []
signatures = defaultdict(set)
for record in PyEvtxParser(str(path)).records_json():
    event = json.loads(record["data"])["Event"]
    system = event["System"]
    kind = system["EventID"]
    if kind not in (1, 7):
        continue
    data = event["EventData"]
    hashes = dict(h.split("=", 1) for h in data["Hashes"].split(",") if "=" in h)
    sha = hashes.get("SHA256", "").lower()
    if kind == 7:
        if sha:
            signatures[sha].add((data["Signed"], data["SignatureStatus"]))
        continue

    runs.append({
        "record": system["EventRecordID"],
        "device": system["Computer"],
        "time": datetime.fromisoformat(data["UtcTime"]).isoformat(timespec="microseconds") + "Z",
        "sha256": sha or None,
        "path": data["Image"],
        "product": data["Product"],
        "company": data["Company"],
        "version": data["FileVersion"],
        "original_name": data["OriginalFileName"],
    })

for run in sorted(runs, key=lambda r: r["record"]):
    labels = signatures.get(run["sha256"], set())
    run["signed"] = (
        True if labels == {("true", "Valid")}
        else False if labels == {("false", "Unavailable")}
        else None
    )
    sys.stdout.buffer.write(json.dumps(run, ensure_ascii=True).encode("ascii") + b"\n")
