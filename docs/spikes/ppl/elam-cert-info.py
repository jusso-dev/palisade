#!/usr/bin/env python3
"""Generate an ELAM driver's certificate-info resource script (#221, ADR 0021).

An antimalware protected service may only start if an early-launch antimalware
(ELAM) driver declares the certificate its binaries are signed with. The
declaration is a user-defined resource in the driver: a count, then for each
entry a hex certificate hash, the hash's algorithm ID and an optional list of
up to three EKU OIDs that the signing certificate must all carry.

This script reads one or more DER (or PEM) certificates and writes that
resource as an `.rc` script for the driver build. For each certificate it
hashes the DER `TBSCertificate` (the "to be signed" part) with the digest of
the certificate's own signature algorithm, the same TBS-hash convention code
integrity policies use for signers, and emits the matching algorithm ID:

    SHA-1 0x8004, SHA-256 0x800C, SHA-384 0x800D, SHA-512 0x800E

`--alg` forces one digest for every entry. The spike on a throwaway VM
confirms the hash: `InstallELAMCertificateInfo`, or the protected service's
start, fails if it does not match.

Only the Python standard library is used. Nothing here signs anything or
touches the machine it runs on.

    python3 -I elam-cert-info.py signer.cer [--eku 1.3.6.1.4.1.99999.1] -o palisade-elam.rc

Palisade is an educational, personal-development project. A test-signed ELAM
driver is not a deployable protection; see docs/spikes/ppl/README.md.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path

# The resource's name and type: fixed identifiers the OS looks up.
RESOURCE_NAME = "MicrosoftElamCertificateInfo"
RESOURCE_TYPE = "MSElamCertInfoID"

# Algorithm IDs (wincrypt.h CALG_*) by hashlib name.
ALGORITHM_IDS = {"sha1": 0x8004, "sha256": 0x800C, "sha384": 0x800D, "sha512": 0x800E}

# Signature algorithm OIDs to their digest. RSA PKCS#1 v1.5 and ECDSA.
SIGNATURE_DIGESTS = {
    "1.2.840.113549.1.1.5": "sha1",  # sha1WithRSAEncryption
    "1.2.840.113549.1.1.11": "sha256",  # sha256WithRSAEncryption
    "1.2.840.113549.1.1.12": "sha384",  # sha384WithRSAEncryption
    "1.2.840.113549.1.1.13": "sha512",  # sha512WithRSAEncryption
    "1.2.840.10045.4.1": "sha1",  # ecdsa-with-SHA1
    "1.2.840.10045.4.3.2": "sha256",  # ecdsa-with-SHA256
    "1.2.840.10045.4.3.3": "sha384",  # ecdsa-with-SHA384
    "1.2.840.10045.4.3.4": "sha512",  # ecdsa-with-SHA512
}

# The code-signing EKU. The signing chain must carry it, but the resource must
# not list it.
CODE_SIGNING_EKU = "1.3.6.1.5.5.7.3.3"
# Code integrity's limit for one OID string, including the terminating zero.
MAX_EKU_CHARS = 63
MAX_EKUS = 3
OID_RE = re.compile(r"^[0-2](\.(0|[1-9][0-9]*))+$")


class CertError(ValueError):
    """A certificate or argument that cannot be used."""


def _read_tlv(data: bytes, offset: int) -> tuple[int, int, int]:
    """Returns (tag, start of contents, end of contents) of the DER element at offset."""
    if offset + 2 > len(data):
        raise CertError("truncated DER element")
    tag = data[offset]
    length = data[offset + 1]
    pos = offset + 2
    if length & 0x80:
        count = length & 0x7F
        if count == 0 or count > 4 or pos + count > len(data):
            raise CertError("unsupported DER length")
        length = int.from_bytes(data[pos : pos + count], "big")
        pos += count
    end = pos + length
    if end > len(data):
        raise CertError("DER element runs past the end of the data")
    return tag, pos, end


def _decode_oid(body: bytes) -> str:
    if not body:
        raise CertError("empty OID")
    first = body[0]
    arcs = [min(first // 40, 2), first - 40 * min(first // 40, 2)]
    value = 0
    for byte in body[1:]:
        value = (value << 7) | (byte & 0x7F)
        if not byte & 0x80:
            arcs.append(value)
            value = 0
    return ".".join(str(a) for a in arcs)


@dataclass
class Certificate:
    """The parts of a certificate the resource needs."""

    tbs: bytes
    signature_oid: str

    @classmethod
    def from_der(cls, der: bytes) -> "Certificate":
        tag, start, end = _read_tlv(der, 0)
        if tag != 0x30 or end != len(der):
            raise CertError("not a DER certificate (outer SEQUENCE)")
        tbs_tag, _, tbs_end = _read_tlv(der, start)
        if tbs_tag != 0x30:
            raise CertError("not a DER certificate (TBSCertificate)")
        tbs = der[start:tbs_end]
        alg_tag, alg_start, _ = _read_tlv(der, tbs_end)
        if alg_tag != 0x30:
            raise CertError("not a DER certificate (signatureAlgorithm)")
        oid_tag, oid_start, oid_end = _read_tlv(der, alg_start)
        if oid_tag != 0x06:
            raise CertError("signatureAlgorithm has no OID")
        return cls(tbs=tbs, signature_oid=_decode_oid(der[oid_start:oid_end]))

    def digest_name(self, forced: str | None = None) -> str:
        if forced:
            return forced
        name = SIGNATURE_DIGESTS.get(self.signature_oid)
        if name is None:
            raise CertError(
                f"signature algorithm {self.signature_oid} has no supported digest; pass --alg"
            )
        return name

    def tbs_hash(self, forced: str | None = None) -> tuple[str, int]:
        name = self.digest_name(forced)
        return hashlib.new(name, self.tbs).hexdigest().upper(), ALGORITHM_IDS[name]


def load_certificate(data: bytes) -> Certificate:
    """Reads a DER certificate, or the first certificate in PEM text."""
    marker = b"-----BEGIN CERTIFICATE-----"
    if marker in data:
        body = data.split(marker, 1)[1].split(b"-----END CERTIFICATE-----", 1)[0]
        try:
            data = base64.b64decode(b"".join(body.split()), validate=True)
        except ValueError as e:
            raise CertError(f"bad PEM: {e}") from e
    return Certificate.from_der(data)


def check_ekus(ekus: list[str]) -> list[str]:
    if len(ekus) > MAX_EKUS:
        raise CertError(f"at most {MAX_EKUS} EKUs per entry")
    for eku in ekus:
        if not OID_RE.match(eku):
            raise CertError(f"{eku!r} is not a dotted OID")
        if len(eku) > MAX_EKU_CHARS:
            raise CertError(f"{eku} is longer than {MAX_EKU_CHARS} characters")
        if eku == CODE_SIGNING_EKU:
            raise CertError(
                "the code-signing EKU must be in the signing chain, not in the resource"
            )
    return ekus


@dataclass
class Entry:
    cert_hash: str
    algorithm: int
    ekus: list[str] = field(default_factory=list)


def render(entries: list[Entry]) -> str:
    """The `.rc` resource for `entries`."""
    if not entries:
        raise CertError("at least one certificate is needed")
    lines = [
        "// Generated by docs/spikes/ppl/elam-cert-info.py (#221, ADR 0021). Do not edit.",
        "// ELAM certificate-info resource: count, then per entry the certificate",
        "// TBS hash, its algorithm ID and the EKUs the signer must all carry.",
        "// A test-signed ELAM driver is not a deployable protection.",
        "",
        f"{RESOURCE_NAME} {RESOURCE_TYPE}",
        "{",
        f"    {len(entries)},",
    ]
    for entry in entries:
        lines.append(f'    L"{entry.cert_hash}\\0",')
        lines.append(f"    0x{entry.algorithm:04X},")
        lines.append(f'    L"{";".join(entry.ekus)}\\0",')
    lines[-1] = lines[-1].rstrip(",")
    lines.append("}")
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument("certs", nargs="+", type=Path, help="DER or PEM signing certificates")
    parser.add_argument(
        "--eku",
        action="append",
        default=[],
        help="an EKU OID the signer must carry (repeat up to 3 times; applies to every entry)",
    )
    parser.add_argument("--alg", choices=sorted(ALGORITHM_IDS), help="force the TBS digest")
    parser.add_argument("-o", "--output", type=Path, help="write here instead of stdout")
    args = parser.parse_args(argv)
    try:
        ekus = check_ekus(args.eku)
        entries = []
        for path in args.certs:
            cert = load_certificate(path.read_bytes())
            cert_hash, algorithm = cert.tbs_hash(args.alg)
            entries.append(Entry(cert_hash, algorithm, list(ekus)))
        text = render(entries)
    except (CertError, OSError) as e:
        print(f"elam-cert-info: {e}", file=sys.stderr)
        return 2
    if args.output:
        args.output.write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
