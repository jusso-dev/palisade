"""Check packaged pal against a running development server's admin listener (#73)."""

import argparse
import hashlib
import json
import os
import re
from pathlib import Path
import ssl
import subprocess
import tempfile
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import Request, urlopen


def capture_container(image, context, pal, sample, archive):
    def docker(*args):
        result = subprocess.run(["docker", "--context", context, *args], capture_output=True,
                                text=True, timeout=120)
        if result.returncode:
            raise RuntimeError(f"docker {args[0]} failed ({result.returncode}): "
                               f"{result.stderr.strip() or result.stdout.strip()}")
        return result.stdout + result.stderr if args[0] == "start" else result.stdout.strip()

    container = docker("create", "--pull", "never", "--isolation", "process", "--network", "none",
                       "--user", "ContainerAdministrator", image, "powershell.exe", "-NoProfile",
                       "-NonInteractive", "-File", "C:/capture.ps1")
    try:
        docker("cp", str(Path(__file__).with_name("capture-offline.ps1")), f"{container}:C:/capture.ps1")
        docker("cp", str(pal.resolve()), f"{container}:C:/pal.exe")
        docker("cp", str(sample), f"{container}:C:/sample")
        report = docker("start", "--attach", container)
        state = docker("inspect", "--format",
                       "{{.State.Status}} {{.State.ExitCode}} {{.HostConfig.NetworkMode}}", container)
        if state != "exited 0 none" or "Active non-loopback interfaces: 0" not in report.splitlines():
            raise ValueError("capture did not confirm an exited, network-disconnected container")
        docker("cp", f"{container}:C:/scan.palscan", str(archive))
        return report
    finally:
        docker("rm", "--force", container)


def fingerprint(report, label):
    values = re.findall(rf"^{label}: ([0-9a-f]{{64}})$", report, re.MULTILINE)
    if len(values) != 1:
        raise ValueError(f"expected one {label} from the scanner console")
    return values[0]


def verify(request, wire, console):
    digest = hashlib.sha256(wire).hexdigest()
    if fingerprint(console, "Archive SHA-256") != digest:
        raise ValueError("exported archive differs from scanner console digest")
    pin = fingerprint(console, "Scan key SHA-256")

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
    return {"archive_sha256": digest, "scan_key_sha256": pin, "reviewed_proposals": len(proposals),
            "inventory_preview": result["inventory_preview"]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pal", required=True, type=Path)
    parser.add_argument("--admin-url", required=True)
    parser.add_argument("--root-ca", required=True, type=Path)
    parser.add_argument("--server-core-image-file", type=Path,
                        default=os.environ.get("PALISADE_TEST_SCAN_IMAGE_FILE") or None,
                        help="also capture in the Windows image named by this digest-pinned file")
    parser.add_argument("--docker-context", default=os.environ.get("PALISADE_TEST_SCAN_CONTEXT"),
                        help="Docker context of the disposable Windows engine")
    parser.add_argument("--evidence-dir", type=Path,
                        default=os.environ.get("PALISADE_TEST_SCAN_EVIDENCE_DIR") or None,
                        help="retain the verified archives under their SHA-256")
    args = parser.parse_args()
    image = None
    if args.server_core_image_file:
        image = args.server_core_image_file.read_text().strip()
        if not re.fullmatch(r"[a-z0-9][a-zA-Z0-9._:/-]*@sha256:[0-9a-f]{64}", image) or not args.docker_context:
            parser.error("a digest-pinned image and an explicit --docker-context are required")
    if urlsplit(args.admin_url).scheme != "https":
        parser.error("--admin-url must use HTTPS")
    tls = ssl.create_default_context(cafile=str(args.root_ca))

    def request(path, body=None):
        url = args.admin_url.rstrip("/") + "/dev/v1/" + path
        try:
            with urlopen(Request(url, data=body), context=tls, timeout=30) as response:
                return json.load(response)
        except HTTPError as err:
            detail = err.read().decode("utf-8", errors="replace")
            raise RuntimeError(f"HTTP {err.code} for {url}: {detail}") from err

    # Keep scanned sample files outside %USERPROFILE% and %TEMP% so
    # `baselines/import`'s default capture filter (`exclude_user_profiles`,
    # `exclude_temp`) keeps the files on Windows runners.
    work_parent = args.evidence_dir if args.evidence_dir else Path.cwd()
    work_parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="palscan-", dir=work_parent) as temp:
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

        def accept(source, report):
            wire = archive.read_bytes()
            evidence = verify(request, wire, report)
            if args.evidence_dir:
                args.evidence_dir.mkdir(parents=True, exist_ok=True)
                name = evidence["archive_sha256"] + ".palscan"
                with tempfile.TemporaryDirectory(dir=args.evidence_dir) as staging:
                    staged = Path(staging) / name
                    staged.write_bytes(wire)
                    staged.replace(args.evidence_dir / name)
            print(json.dumps({"capture": source, **evidence}), flush=True)

        accept("host", scan.stderr)
        if image:
            archive.unlink()
            report = capture_container(image, args.docker_context, args.pal, sample, archive)
            accept({"image": image, "engine_network": "none", "active_non_loopback": 0}, report)


if __name__ == "__main__":
    main()
