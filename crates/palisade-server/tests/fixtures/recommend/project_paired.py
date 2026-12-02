"""Project Nextron v0.8.5 goodware starts and the public Palisade native pilot.

Usage: python project_paired.py INPUT_DIR > paired.json. Needs evtx==0.15.0.
All seven capture members and all three independent native inventories are
fixed before scoring. Label disagreement stays unknown. No executable input.
"""
import gzip
import hashlib
import json
import sys
from collections import defaultdict
from datetime import datetime
from pathlib import Path

from evtx import PyEvtxParser

INVENTORIES = {
    "native.jsonl.gz": "3a19922da29b3c5c72262fb2ab001e581932a11a652a7a1febb1dae767743123",
    "x64.jsonl.gz": "395535af345be5a98ccd4fb7a570b937c25327139f47bca2d07a97e8f988b0df",
    "arm64.jsonl.gz": "dc0b0cf6dc0954cfdc33466d83a6734d5ac3f5a358083a3211dfa37be5d3e957",
}


def checked(name, expected):
    path = Path(sys.argv[1]) / name
    with path.open("rb") as data:
        if hashlib.file_digest(data, "sha256").hexdigest() != expected:
            raise ValueError(f"unexpected input digest: {name}")
    return path


def project():
    identities = {}
    native_status = defaultdict(set)
    for name, digest in INVENTORIES.items():
        with gzip.open(checked(name, digest)) as source:
            for line in source:
                row = json.loads(line)
                if row["type"] != "file":
                    continue
                f = row["facts"]
                sha = f["sha256"]
                native_status[sha].add(f["signature_status"])
                identity = f.get("fileid")
                if identity is not None and identity["content_sha256"] != sha:
                    raise ValueError("native and inspected SHA-256 differ")
                if sha in identities and identity != identities[sha]:
                    identity = None
                identities[sha] = identity

    captures = {}
    archives = Path(__file__).with_name("paired-archives.tsv").read_text().splitlines()
    for archive in archives:
        name, _, digest = archive.split("\t")
        starts = []
        labels = defaultdict(set)
        path = checked(name + ".evtx", digest)
        for rec in PyEvtxParser(str(path)).records_json():
            event = json.loads(rec["data"])["Event"]
            system = event["System"]
            kind = system["EventID"]
            if kind not in (1, 7):
                continue
            data = event["EventData"]
            hashes = dict(h.split("=", 1) for h in data.get("Hashes", "").split(",") if "=" in h)
            sha = hashes.get("SHA256", "").lower()
            if kind == 7:
                if sha:
                    state = (data.get("Signed"), data.get("SignatureStatus"))
                    labels[sha].add({("true", "Valid"): "Valid", ("false", "Unavailable"): "NotSigned"}.get(state, "Unknown"))
                continue
            starts.append({
                "record": system["EventRecordID"], "device": system["Computer"],
                "time": datetime.fromisoformat(data["UtcTime"]).isoformat(timespec="microseconds") + "Z",
                "sha256": sha or None, "path": data["Image"],
                "product": data.get("Product"), "version": data.get("FileVersion"),
            })
        for start in starts:
            sha = start["sha256"]
            statuses = labels[sha] | native_status[sha]
            start["signed"] = True if statuses == {"Valid"} else False if statuses == {"NotSigned"} else None
        captures[name] = sorted(starts, key=lambda r: (r["time"], r["record"]))
    return {"captures": captures, "inventory": identities}


if __name__ == "__main__":
    sys.stdout.buffer.write(json.dumps(project(), sort_keys=True, separators=(",", ":")).encode("ascii") + b"\n")
