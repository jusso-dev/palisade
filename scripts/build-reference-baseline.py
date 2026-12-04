#!/usr/bin/env python3
"""Reproducible builder for signed Palisade reference baselines (#77, #481).

Walks a clean image root directory deterministically, normalises file paths
using Palisade's baseline path variables, computes each entry's flat SHA-256
and the canonical baseline entry digest, and signs the resulting
`palisade.signed-baseline.v1` JSON envelope with RFC 8032 Ed25519 using only
the Python standard library.

Educational-purpose disclaimer:
Palisade is an educational, personal-development project. It is not a
replacement for commercial application control products and comes with no
support or warranty. Do not rely on it to protect production systems.
Community reference baselines are provided strictly for lab and educational
use; always verify signatures out-of-band or rebuild baselines reproducibly
from your own clean reference images.
"""

from __future__ import annotations

import argparse
import base64
import datetime as dt
import hashlib
import json
import os
import stat
import struct
import sys
import uuid
from pathlib import Path
from typing import Any

SIGNED_BASELINE_SCHEMA = "palisade.signed-baseline.v1"
DOMAIN_POLICY_PREFIX = b"palisade-policy-v1\0"
SIGNED_PAYLOAD_PREFIX = b"palisade.signed-baseline.v1\0"
ED25519_SPKI_PREFIX = bytes.fromhex("302a300506032b6570032100")
ED25519_PKCS8_SEED_MARKER = bytes.fromhex("300506032b657004220420")

# RFC 8032 Ed25519 curve constants.
_P = (1 << 255) - 19
_L = (1 << 252) + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _P - 2, _P)) % _P
_I = pow(2, (_P - 1) // 4, _P)


def _ed_recover_x(y: int) -> int:
    u = (y * y - 1) % _P
    v = (_D * y * y + 1) % _P
    x = (u * pow(v, 3, _P) * pow(u * pow(v, 7, _P), (_P - 5) // 8, _P)) % _P
    if (v * x * x) % _P == (-u) % _P:
        x = (x * _I) % _P
    if x & 1:
        x = _P - x
    return x


_BY = (4 * pow(5, _P - 2, _P)) % _P
_BX = _ed_recover_x(_BY)
_BASE = (_BX, _BY, 1, (_BX * _BY) % _P)
_IDENT = (0, 1, 1, 0)


def _ed_add(
    p1: tuple[int, int, int, int], p2: tuple[int, int, int, int]
) -> tuple[int, int, int, int]:
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a = ((y1 - x1) * (y2 - x2)) % _P
    b = ((y1 + x1) * (y2 + x2)) % _P
    c = (2 * _D * t1 * t2) % _P
    d = (2 * z1 * z2) % _P
    e = b - a
    f = d - c
    g = d + c
    h = b + a
    return ((e * f) % _P, (g * h) % _P, (f * g) % _P, (e * h) % _P)


def _ed_scalarmult(
    point: tuple[int, int, int, int], scalar: int
) -> tuple[int, int, int, int]:
    acc = _IDENT
    addend = point
    k = scalar
    while k > 0:
        if k & 1:
            acc = _ed_add(acc, addend)
        addend = _ed_add(addend, addend)
        k >>= 1
    return acc


def _ed_encode(point: tuple[int, int, int, int]) -> bytes:
    x, y, z, _ = point
    zinv = pow(z, _P - 2, _P)
    ax = (x * zinv) % _P
    ay = (y * zinv) % _P
    return (ay | ((ax & 1) << 255)).to_bytes(32, "little")


def _ed_derive(seed: bytes) -> tuple[int, bytes, bytes]:
    if len(seed) != 32:
        raise ValueError("Ed25519 seed must be exactly 32 bytes")
    digest = hashlib.sha512(seed).digest()
    a_bytes = bytearray(digest[:32])
    a_bytes[0] &= 248
    a_bytes[31] &= 127
    a_bytes[31] |= 64
    a = int.from_bytes(a_bytes, "little")
    prefix = digest[32:]
    pub = _ed_encode(_ed_scalarmult(_BASE, a))
    return a, prefix, pub


def ed25519_public_spki(seed: bytes) -> bytes:
    _, _, pub = _ed_derive(seed)
    return ED25519_SPKI_PREFIX + pub


def ed25519_sign(seed: bytes, message: bytes) -> bytes:
    a, prefix, pub = _ed_derive(seed)
    r = int.from_bytes(hashlib.sha512(prefix + message).digest(), "little") % _L
    r_enc = _ed_encode(_ed_scalarmult(_BASE, r))
    k = (
        int.from_bytes(hashlib.sha512(r_enc + pub + message).digest(), "little")
        % _L
    )
    s = (r + k * a) % _L
    return r_enc + s.to_bytes(32, "little")


def load_ed25519_seed(path: Path) -> bytes:
    raw = path.read_bytes()
    # Accept PEM-encoded PKCS#8 Ed25519 private keys.
    if b"-----BEGIN" in raw:
        lines = [
            line.strip()
            for line in raw.decode("ascii").splitlines()
            if line.strip() and not line.strip().startswith("-----")
        ]
        raw = base64.b64decode("".join(lines))
    # Accept raw 32-byte seed.
    if len(raw) == 32:
        return raw
    # Accept PKCS#8 DER Ed25519 private key.
    marker_idx = raw.find(ED25519_PKCS8_SEED_MARKER)
    if marker_idx != -1:
        start = marker_idx + len(ED25519_PKCS8_SEED_MARKER)
        seed = raw[start : start + 32]
        if len(seed) == 32:
            return seed
    # Accept 64-character hex seed file (with optional trailing newline).
    try:
        text = raw.decode("ascii").strip()
    except UnicodeDecodeError as exc:
        raise ValueError(
            f"unsupported Ed25519 key format in {path}"
        ) from exc
    if len(text) == 64:
        return bytes.fromhex(text)
    raise ValueError(
        f"signing key {path} must be a 32-byte seed, 64-char hex seed, or Ed25519 PKCS#8 DER/PEM"
    )


def _below(rest: str, prefix: str) -> str | None:
    if not rest.startswith(prefix):
        return None
    tail = rest[len(prefix) :]
    if tail == "" or tail.startswith("\\"):
        return tail
    return None


_VARIABLES = (
    ("\\windows\\system32", "%system32%"),
    ("\\windows\\syswow64", "%system32%"),
    ("\\windows", "%windir%"),
    ("\\program files (x86)", "%programfiles%"),
    ("\\program files", "%programfiles%"),
    ("\\programdata", "%programdata%"),
    ("\\users\\public", "%public%"),
    ("\\users", ""),
)


def normalise_path(raw: str) -> str:
    """Matches `palisade_server::baseline::normalise_path`."""
    p = raw.strip().replace("/", "\\")
    while "\\\\" in p[2:]:
        p = p[:2] + p[2:].replace("\\\\", "\\")
    p = p.lower()
    if len(p) < 3 or p[1] != ":" or p[2] != "\\":
        return p
    rest = p[2:]
    for prefix, var in _VARIABLES:
        tail = _below(rest, prefix)
        if tail is None:
            continue
        if var:
            return f"{var}{tail}"
        if not tail:
            return p
        user = tail[1:]
        slash = user.find("\\")
        after_user = user[slash:] if slash != -1 else ""
        for sub, sub_var in (
            ("\\appdata\\local\\temp", "%temp%"),
            ("\\appdata\\local", "%localappdata%"),
            ("\\appdata\\roaming", "%appdata%"),
        ):
            x = _below(after_user, sub)
            if x is not None:
                return f"{sub_var}{x}"
        return f"%userprofile%{after_user}"
    return p


def in_user_profile(path: str) -> bool:
    return any(
        _below(path, v) is not None
        for v in (
            "%userprofile%",
            "%appdata%",
            "%localappdata%",
            "%public%",
            "%temp%",
        )
    )


def in_temp(path: str) -> bool:
    return (
        _below(path, "%temp%") is not None
        or _below(path, "%windir%\\temp") is not None
        or "\\temp\\" in path
        or "\\tmp\\" in path
    )


def kind_from_path(path: str) -> tuple[str, str | None]:
    lower = path.lower()
    if "." not in lower:
        return ("other", None)
    ext = lower.rsplit(".", 1)[1]
    if ext in ("exe", "scr", "com"):
        return ("exe", None)
    if ext in ("dll", "ocx", "cpl", "pyd", "winmd"):
        return ("dll", None)
    if ext == "sys":
        return ("driver", None)
    if ext in ("msi", "msp", "mst", "msm"):
        return ("installer", None)
    if ext in ("msix", "appx", "msixbundle", "appxbundle"):
        return ("package", None)
    if ext in ("ps1", "psm1", "psd1"):
        return ("script", "power_shell")
    if ext in ("bat", "cmd"):
        return ("script", "batch")
    if ext in ("vbs", "vbe"):
        return ("script", "vb_script")
    if ext in ("js", "jse"):
        return ("script", "j_script")
    if ext == "wsf":
        return ("script", "wsf")
    if ext == "py":
        return ("script", "python")
    return ("other", None)


def entry_to_dict(
    *,
    sha256: str,
    path: str | None,
    kind: str,
    script_kind: str | None,
    signer: str | None,
    product: str | None,
    version_product: str | None,
    version: str | None,
    size: int | None,
    fixed_volume: bool | None,
    user_writable: bool | None,
    masquerade: int,
    authenticode_sha256: str | None = None,
) -> dict[str, Any]:
    """Builds a dict with exact `palisade_server::baseline::Entry` field order."""
    out: dict[str, Any] = {"sha256": sha256}
    if authenticode_sha256 is not None:
        out["authenticode_sha256"] = authenticode_sha256
    if path is not None:
        out["path"] = path
    out["kind"] = kind
    if script_kind is not None:
        out["script_kind"] = script_kind
    if signer is not None:
        out["signer"] = signer
    if product is not None:
        out["product"] = product
    if version_product is not None:
        out["version_product"] = version_product
    if version is not None:
        out["version"] = version
    if size is not None:
        out["size"] = size
    # Reserve canonical field order while merging physical copies. Unknown
    # location facts are omitted from the final signed entries.
    out["fixed_volume"] = fixed_volume
    out["user_writable"] = user_writable
    out["masquerade"] = masquerade
    return out


def compute_entries_digest(entries: list[dict[str, Any]]) -> bytes:
    """Matches `palisade_server::baseline::digest` byte-for-byte."""
    h = hashlib.sha256()
    for entry in entries:
        encoded = json.dumps(
            entry, separators=(",", ":"), ensure_ascii=False
        ).encode("utf-8")
        h.update(encoded)
        h.update(b"\n")
    return h.digest()


def parse_rfc3339_utc(raw: str) -> tuple[str, int]:
    text = raw.strip()
    if text.endswith("Z"):
        iso = text[:-1] + "+00:00"
    else:
        iso = text
    parsed = dt.datetime.fromisoformat(iso)
    if parsed.tzinfo is None:
        raise ValueError("timestamp must include UTC offset or trailing Z")
    utc = parsed.astimezone(dt.timezone.utc)
    epoch = dt.datetime(1970, 1, 1, tzinfo=dt.timezone.utc)
    delta = utc - epoch
    micros = (delta.days * 86400 + delta.seconds) * 1_000_000 + delta.microseconds
    canonical = utc.strftime("%Y-%m-%dT%H:%M:%S") + f".{utc.microsecond:06d}Z"
    return canonical, micros


def deterministic_uuid7(unix_micros: int, seed_digest: bytes) -> str:
    ms = unix_micros // 1000
    b = bytearray(16)
    b[0:6] = ms.to_bytes(6, "big")
    b[6:16] = seed_digest[:10]
    b[6] = 0x70 | (b[6] & 0x0F)
    b[8] = 0x80 | (b[8] & 0x3F)
    return str(uuid.UUID(bytes=bytes(b)))


def _push_str(buf: bytearray, s: str) -> None:
    encoded = s.encode("utf-8")
    buf.extend(struct.pack(">I", len(encoded)))
    buf.extend(encoded)


def _push_opt_str(buf: bytearray, s: str | None) -> None:
    if s is None:
        buf.append(0)
    else:
        buf.append(1)
        _push_str(buf, s)


def signing_payload(
    baseline: dict[str, Any],
    digest_bytes: bytes,
    created_at_micros: int,
    signed_at_micros: int,
) -> bytes:
    """Matches `palisade_server::baseline::signed::signing_payload` byte-for-byte."""
    buf = bytearray()
    buf.extend(SIGNED_PAYLOAD_PREFIX)
    buf.extend(struct.pack(">q", signed_at_micros))
    buf.extend(digest_bytes)
    buf.extend(uuid.UUID(baseline["id"]).bytes)
    _push_str(buf, baseline["name"])
    buf.extend(struct.pack(">I", baseline["version"]))
    _push_opt_str(buf, baseline.get("description"))
    _push_str(buf, baseline["source"])
    _push_str(buf, baseline["source_ref"])
    _push_opt_str(buf, baseline.get("os"))
    _push_opt_str(buf, baseline.get("os_build"))
    _push_opt_str(buf, baseline.get("arch"))
    tags: list[str] = baseline["tags"]
    buf.extend(struct.pack(">I", len(tags)))
    for tag in tags:
        _push_str(buf, tag)
    buf.extend(struct.pack(">q", created_at_micros))
    _push_str(buf, baseline["created_by"])
    buf.append(baseline["confidence"])
    buf.append(1 if baseline["partial"] else 0)
    flt = baseline["filter"]
    buf.append(1 if flt["exclude_user_profiles"] else 0)
    buf.append(1 if flt["exclude_temp"] else 0)
    buf.append(1 if flt["exclude_data"] else 0)
    kinds: list[str] = flt["kinds"]
    buf.extend(struct.pack(">I", len(kinds)))
    for kind in kinds:
        _push_str(buf, kind)
    prefixes: list[str] = flt["path_prefixes"]
    buf.extend(struct.pack(">I", len(prefixes)))
    for prefix in prefixes:
        _push_str(buf, prefix)
    return bytes(buf)


def sha256_file(path: Path) -> tuple[str, int]:
    h = hashlib.sha256()
    size = 0
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            size += len(chunk)
            h.update(chunk)
    return h.hexdigest(), size


def collect_entries(
    root: Path,
    path_prefix: str,
    exclude_user_profiles: bool,
    exclude_temp: bool,
    exclude_data: bool,
    metadata: dict[str, dict[str, Any]],
    source: str,
) -> list[dict[str, Any]]:
    prefix = path_prefix.rstrip("\\/")
    by_key: dict[tuple[str | None, str], dict[str, Any]] = {}
    root_resolved = root.resolve()

    def excluded(path: str) -> bool:
        return (
            (exclude_user_profiles and in_user_profile(path))
            or (exclude_temp and in_temp(path))
            or (exclude_data and _below(path, "%programdata%") is not None)
        )

    # Every included subtree must be readable before we sign a complete baseline.
    files: list[tuple[Path, str]] = []
    pending = [root_resolved]
    while pending:
        directory = pending.pop()
        for full in directory.iterdir():
            rel = full.relative_to(root_resolved)
            norm = normalise_path(f"{prefix}\\{rel.as_posix()}")
            if excluded(norm):
                continue
            info = full.lstat()
            if stat.S_ISDIR(info.st_mode):
                if os.name == "nt" and info.st_reparse_tag == stat.IO_REPARSE_TAG_MOUNT_POINT:
                    continue
                if not excluded(norm + "\\"):
                    pending.append(full)
            elif stat.S_ISREG(info.st_mode):
                files.append((rel, norm))

    files.sort(key=lambda item: (item[0].as_posix().lower(), item[0].as_posix()))

    agent_collected = source in ("device_snapshot", "template_image")

    for rel, norm in files:
        full = root_resolved / rel
        digest_hex, size = sha256_file(full)
        kind, script_kind = kind_from_path(norm)

        rel_posix = rel.as_posix()
        meta = metadata.get(rel_posix) or metadata.get(digest_hex) or {}
        if isinstance(meta.get("kind"), str):
            kind = meta["kind"]
        if kind == "script" and isinstance(meta.get("script_kind"), str):
            script_kind = meta["script_kind"]
        elif kind != "script":
            script_kind = None

        signer = meta.get("signer") if agent_collected else None
        product = meta.get("product")
        version_product = meta.get("version_product")
        version = meta.get("version")
        fixed_volume = meta.get("fixed_volume")
        user_writable = meta.get("user_writable")
        authenticode_sha256 = meta.get("authenticode_sha256")
        masquerade = int(meta.get("masquerade", 0))

        entry = entry_to_dict(
            sha256=digest_hex,
            authenticode_sha256=authenticode_sha256,
            path=norm,
            kind=kind,
            script_kind=script_kind,
            signer=signer,
            product=product,
            version_product=version_product,
            version=version,
            size=size,
            fixed_volume=fixed_volume,
            user_writable=user_writable,
            masquerade=masquerade,
        )
        key = (norm, digest_hex)
        if key not in by_key:
            by_key[key] = entry
        else:
            prior = by_key[key]
            for field, unsafe in (("fixed_volume", False), ("user_writable", True)):
                if prior[field] != entry[field]:
                    prior[field] = unsafe if unsafe in (prior[field], entry[field]) else None

    return [
        {field: value for field, value in by_key[key].items() if value is not None}
        for key in sorted(by_key)
    ]


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description=(
            "Build a deterministic, Ed25519-signed palisade.signed-baseline.v1 "
            "reference baseline JSON from an extracted image or directory root."
        )
    )
    p.add_argument("--root", type=Path, required=True, help="Directory / image root to scan")
    p.add_argument("--name", required=True, help="Baseline name")
    p.add_argument("--version", type=int, default=1, help="Baseline version (>= 1)")
    p.add_argument("--description", default=None, help="Optional baseline description")
    p.add_argument("--os", dest="os_name", default=None, help="Operating system name")
    p.add_argument("--os-build", default=None, help="Operating system build string")
    p.add_argument("--arch", default=None, help="CPU architecture (for example x64 or arm64)")
    p.add_argument(
        "--tag",
        action="append",
        default=[],
        help="Tag to attach (repeatable; deduplicated and sorted)",
    )
    p.add_argument(
        "--source",
        choices=("template_image", "device_snapshot", "offline_scan"),
        default="template_image",
        help="Baseline source label (default: template_image)",
    )
    p.add_argument(
        "--source-ref",
        default="community-reference-build",
        help="Source reference string recorded in the baseline",
    )
    p.add_argument(
        "--created-by",
        default="community-reference-builder",
        help="Creator label recorded in the baseline",
    )
    p.add_argument(
        "--path-prefix",
        default="C:\\",
        help="Windows drive/folder prefix mapped to --root (default: C:\\)",
    )
    p.add_argument(
        "--metadata",
        type=Path,
        default=None,
        help="Optional JSON mapping relative POSIX paths or SHA-256 hashes to file metadata",
    )
    p.add_argument(
        "--timestamp",
        default="2026-01-01T00:00:00Z",
        help="RFC 3339 UTC timestamp for created_at and signed_at (pinned for reproducibility)",
    )
    p.add_argument(
        "--baseline-id",
        default=None,
        help="Explicit UUIDv7 for baseline.id (default: deterministic UUIDv7 from timestamp + digest)",
    )
    p.add_argument(
        "--signing-key",
        type=Path,
        required=True,
        help="Path to Ed25519 signing key (32-byte seed, 64-hex seed, or PKCS#8 DER/PEM)",
    )
    p.add_argument(
        "--public-key-out",
        type=Path,
        default=None,
        help="Optional path to write the Ed25519 SubjectPublicKeyInfo DER public key",
    )
    p.add_argument(
        "--out",
        type=Path,
        default=None,
        help="Output path for signed JSON (default: stdout)",
    )
    p.add_argument(
        "--include-user-profiles",
        action="store_true",
        help="Do not exclude user profile folders",
    )
    p.add_argument(
        "--include-temp",
        action="store_true",
        help="Do not exclude temporary folders",
    )
    p.add_argument(
        "--exclude-data",
        action="store_true",
        help="Exclude %%programdata%%",
    )
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.version < 1:
        print("error: --version must be >= 1", file=sys.stderr)
        return 2
    if not args.root.is_dir():
        print(f"error: --root {args.root} is not a directory", file=sys.stderr)
        return 2

    metadata: dict[str, dict[str, Any]] = {}
    if args.metadata is not None:
        loaded = json.loads(args.metadata.read_text(encoding="utf-8"))
        if not isinstance(loaded, dict):
            print("error: --metadata JSON must be an object", file=sys.stderr)
            return 2
        metadata = loaded

    ts_str, ts_micros = parse_rfc3339_utc(args.timestamp)
    exclude_user_profiles = not args.include_user_profiles
    exclude_temp = not args.include_temp
    exclude_data = bool(args.exclude_data)

    try:
        entries = collect_entries(
            root=args.root,
            path_prefix=args.path_prefix,
            exclude_user_profiles=exclude_user_profiles,
            exclude_temp=exclude_temp,
            exclude_data=exclude_data,
            metadata=metadata,
            source=args.source,
        )
    except OSError as exc:
        print(f"error: incomplete reference baseline: {exc}", file=sys.stderr)
        return 1
    if not entries:
        print("error: no files remained after filtering", file=sys.stderr)
        return 1

    digest_bytes = compute_entries_digest(entries)
    digest_hex = digest_bytes.hex()
    baseline_id = (
        str(uuid.UUID(args.baseline_id))
        if args.baseline_id is not None
        else deterministic_uuid7(ts_micros, digest_bytes)
    )
    tags = sorted({t.strip() for t in args.tag if t.strip()})
    confidence = 100 if args.source in ("device_snapshot", "template_image") else 60

    baseline: dict[str, Any] = {
        "id": baseline_id,
        "name": args.name.strip(),
        "version": args.version,
    }
    if args.description is not None:
        baseline["description"] = args.description.strip()
    baseline["source"] = args.source
    baseline["source_ref"] = args.source_ref.strip()
    if args.os_name is not None:
        baseline["os"] = args.os_name.strip()
    if args.os_build is not None:
        baseline["os_build"] = args.os_build.strip()
    if args.arch is not None:
        baseline["arch"] = args.arch.strip()
    baseline["tags"] = tags
    baseline["created_at"] = ts_str
    baseline["created_by"] = args.created_by.strip()
    baseline["digest"] = digest_hex
    baseline["confidence"] = confidence
    baseline["partial"] = False
    baseline["filter"] = {
        "exclude_user_profiles": exclude_user_profiles,
        "exclude_temp": exclude_temp,
        "exclude_data": exclude_data,
        "kinds": [],
        "path_prefixes": [],
    }
    baseline["entries"] = entries

    seed = load_ed25519_seed(args.signing_key)
    spki_der = ed25519_public_spki(seed)
    kid = hashlib.sha256(spki_der).digest()[:16].hex()
    payload = signing_payload(baseline, digest_bytes, ts_micros, ts_micros)
    signature = ed25519_sign(seed, DOMAIN_POLICY_PREFIX + payload)

    envelope = {
        "schema_version": SIGNED_BASELINE_SCHEMA,
        "kid": kid,
        "algorithm": "ed25519",
        "signature": base64.b64encode(signature).decode("ascii"),
        "signed_at": ts_str,
        "baseline": baseline,
    }

    rendered = json.dumps(envelope, indent=2, ensure_ascii=False) + "\n"
    if args.public_key_out is not None:
        args.public_key_out.parent.mkdir(parents=True, exist_ok=True)
        args.public_key_out.write_bytes(spki_der)

    if args.out is not None:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(rendered, encoding="utf-8")
    else:
        sys.stdout.write(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
