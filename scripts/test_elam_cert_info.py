"""The ELAM certificate-info generator (docs/spikes/ppl/elam-cert-info.py, #221)."""

import base64
import contextlib
import io
import runpy
import tempfile
import unittest
from pathlib import Path


generator = runpy.run_path(
    str(Path(__file__).resolve().parents[1] / "docs/spikes/ppl/elam-cert-info.py")
)

# A self-signed ECDSA P-384 / SHA-384 certificate with the code-signing EKU.
# Its key was discarded; it is only parsed and hashed. The expected TBS
# hashes were computed independently from `openssl asn1parse` offsets.
FIXTURE_PEM = """-----BEGIN CERTIFICATE-----
MIIB0DCCAVagAwIBAgIUMlQVhDRa4T7Q/NvQC49XCCL6d4MwCgYIKoZIzj0EAwMwJTEjMCEGA1UE
AwwaUGFsaXNhZGUgUFBMIHNwaWtlIGZpeHR1cmUwHhcNMjYxMjEwMTMxNDM4WhcNMzYxMjA3MTMx
NDM4WjAlMSMwIQYDVQQDDBpQYWxpc2FkZSBQUEwgc3Bpa2UgZml4dHVyZTB2MBAGByqGSM49AgEG
BSuBBAAiA2IABPQYW7n1ivInyZJZZy/c8ar3FDvpKPQUBq0hOSKFZGvTqfWoMsX716UkDTUIbdxh
mNM8ZM15DBYrXlnKJvwrReQTYp2sLs+0hwLrg74nOoAC90Qkvxe59Ymgbp99sPPZK6NHMEUwHQYD
VR0OBBYEFNFsm//SfT6yqUHrmzMkuuLoI6ctMA8GA1UdEwEB/wQFMAMBAf8wEwYDVR0lBAwwCgYI
KwYBBQUHAwMwCgYIKoZIzj0EAwMDaAAwZQIxAKbADQxY4aNpUzTBuWl0aAdUsfT+MNWkSj+rQRF3
1thVJZ9TpbD3Mw12g5ZPeZ9QbQIwd1dU0H3f/WdbKyaPSQo8uRqQyKd11teiyUhTYJjKA+eP/UyB
z6JbWqwktI6EtO8p
-----END CERTIFICATE-----
"""
TBS_SHA384 = (
    "3CFFAAA416E69A268039A751164BE114836DAAC586C328BE09937355B36AE2BB"
    "4DEDA1570CE4C58B01B6F213A3294537"
)
TBS_SHA256 = "7F659CDA21F6AA4F2EACC184C79C3FC1AD77095AE8090062D94A315CE1E9140B"


def fixture_der() -> bytes:
    body = FIXTURE_PEM.split("-----", 3)[2].split("-----END", 1)[0]
    return base64.b64decode("".join(body.split()))


class ElamCertInfo(unittest.TestCase):
    def test_hashes_the_tbs_with_the_signature_digest(self):
        cert = generator["load_certificate"](fixture_der())
        self.assertEqual(cert.signature_oid, "1.2.840.10045.4.3.3")
        self.assertEqual(cert.tbs_hash(), (TBS_SHA384, 0x800D))
        self.assertEqual(cert.tbs_hash("sha256"), (TBS_SHA256, 0x800C))

    def test_pem_and_der_agree(self):
        pem = generator["load_certificate"](FIXTURE_PEM.encode())
        der = generator["load_certificate"](fixture_der())
        self.assertEqual(pem.tbs, der.tbs)

    def test_algorithm_ids_are_the_documented_values(self):
        self.assertEqual(
            generator["ALGORITHM_IDS"],
            {"sha1": 0x8004, "sha256": 0x800C, "sha384": 0x800D, "sha512": 0x800E},
        )

    def test_renders_the_documented_layout(self):
        entry = generator["Entry"]
        text = generator["render"](
            [
                entry(TBS_SHA384, 0x800D, ["1.3.6.1.4.1.99999.1"]),
                entry(TBS_SHA256, 0x800C, []),
            ]
        )
        lines = [line.strip() for line in text.splitlines()]
        start = lines.index("MicrosoftElamCertificateInfo MSElamCertInfoID")
        self.assertEqual(
            lines[start:],
            [
                "MicrosoftElamCertificateInfo MSElamCertInfoID",
                "{",
                "2,",
                f'L"{TBS_SHA384}\\0",',
                "0x800D,",
                'L"1.3.6.1.4.1.99999.1\\0",',
                f'L"{TBS_SHA256}\\0",',
                "0x800C,",
                'L"\\0"',
                "}",
            ],
        )

    def test_rejects_bad_eku_lists(self):
        check = generator["check_ekus"]
        cert_error = generator["CertError"]
        self.assertEqual(check(["1.2.3", "1.2.4", "1.2.5"]), ["1.2.3", "1.2.4", "1.2.5"])
        for bad in (
            ["1.2.3", "1.2.4", "1.2.5", "1.2.6"],  # more than three
            ["1.3.6.1.5.5.7.3.3"],  # code signing belongs in the chain only
            ["not-an-oid"],
            ["1." + "1" * 63],  # longer than code integrity accepts
        ):
            with self.assertRaises(cert_error, msg=bad):
                check(bad)

    def test_rejects_what_is_not_a_certificate(self):
        load = generator["load_certificate"]
        cert_error = generator["CertError"]
        for bad in (b"", b"\x30", b"\x04\x00", fixture_der()[:-1], fixture_der() + b"\x00"):
            with self.assertRaises(cert_error, msg=bad[:4]):
                load(bad)
        with self.assertRaises(cert_error):
            generator["render"]([])

    def test_command_line_writes_the_resource(self):
        with tempfile.TemporaryDirectory() as temp:
            cert = Path(temp) / "signer.cer"
            cert.write_bytes(fixture_der())
            out = Path(temp) / "palisade-elam.rc"
            self.assertEqual(generator["main"]([str(cert), "-o", str(out)]), 0)
            text = out.read_text(encoding="utf-8")
            self.assertIn(f'L"{TBS_SHA384}\\0"', text)
            self.assertIn("0x800D", text)
            stderr = io.StringIO()
            with contextlib.redirect_stderr(stderr):
                code = generator["main"]([str(cert), "--eku", "1.3.6.1.5.5.7.3.3"])
            self.assertEqual(code, 2)
            self.assertIn("code-signing EKU", stderr.getvalue())


if __name__ == "__main__":
    unittest.main()
