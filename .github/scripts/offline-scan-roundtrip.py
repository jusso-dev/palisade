"""Check packaged pal against a running development server's admin listener (#73)."""

import argparse
import hashlib
import json
from pathlib import Path
import ssl
import subprocess
import tempfile
from urllib.parse import urlsplit
from urllib.request import Request, urlopen


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pal", required=True, type=Path)
    parser.add_argument("--admin-url", required=True)
    parser.add_argument("--root-ca", required=True, type=Path)
    args = parser.parse_args()
    if urlsplit(args.admin_url).scheme != "https":
        parser.error("--admin-url must use HTTPS")
    tls = ssl.create_default_context(cafile=str(args.root_ca))

    def request(path, body=None):
        url = args.admin_url.rstrip("/") + "/dev/v1/" + path
        with urlopen(Request(url, data=body), context=tls, timeout=30) as response:
            return json.load(response)

    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        sample = root / "sample"
        sample.mkdir()
        (sample / "one.cmd").write_bytes(b"echo first\r\n")
        (sample / "two.ps1").write_bytes(b"Write-Output second\r\n")
        (sample / "notes.txt").write_bytes(b"notes")
        archive = root / "scan.palscan"
        scan = subprocess.run(
            [str(args.pal.resolve()), "scan", str(sample), "--device", "offline-test",
             "--out", str(archive)],
            check=True, capture_output=True, text=True, timeout=60,
        )
        wire = archive.read_bytes()
    fingerprints = dict(line.split(": ", 1) for line in scan.stderr.splitlines() if ": " in line)
    digest = hashlib.sha256(wire).hexdigest()
    assert fingerprints["Archive SHA-256"] == digest
    pin = fingerprints["Scan key SHA-256"]
    discovery = request(
        "discovery/imports?source=offline_scan&file_name=scan.palscan&scan_key_sha256=" + pin,
        wire,
    )["import"]
    assert discovery["source"] == "offline_scan" and discovery["sha256"] == digest
    assert discovery["items"] == 3 and discovery["rejected"] == 0
    baseline = request("baselines/import?name=offline-roundtrip&scan_key_sha256=" + pin, wire)["baseline"]
    assert baseline["source"] == "offline_scan" and baseline["confidence"] == 60
    assert baseline["source_ref"] == digest and not baseline["partial"]
    result = request(f"baselines/{baseline['id']}/recommendations?simulate=true")
    proposals = result["recommendations"]
    assert proposals
    for item in proposals:
        assert item["proposal"]["chosen"]["identity"] == "hash"
        assert not item["proposal"]["auto_approvable"]
        assert any(g["severity"] == "hold" for g in item["guardrails"])
    assert result["inventory_preview"] == {"would_allow": 2, "would_block": 0, "unsupported": 1}
    print(json.dumps({"archive_sha256": digest, "reviewed_proposals": len(proposals),
                      "inventory_preview": result["inventory_preview"]}))


if __name__ == "__main__":
    main()
