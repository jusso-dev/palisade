"""Regenerate public offline attestation fixtures on Unix with Python 3 and OpenSSL 3+.

The subject is fileid's signed test MSI. All private keys live in a temporary
directory. This private test CA represents GitHub's certificate claims solely
inside these fixtures. Nothing is sent to GitHub or a timestamp service.
"""
import base64
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile

OUT = Path(__file__).resolve().parent
MSI = OUT.parents[3] / "palisade-fileid/tests/fixtures/installer/product-sha256.msi"
PACKAGE = "Palisade-0.2.0-x64.msi"
BOM = "palisade-0.2.0-x64.cdx.json"
REPO = "https://github.com/jusso-dev/palisade"
REF = "refs/tags/v0.2.0"
IDENTITY = f"{REPO}/.github/workflows/release.yml@{REF}"


def openssl(*args, data=None):
    return subprocess.run(["openssl", *args], input=data, stdout=subprocess.PIPE,
                          check=True).stdout


def b64(data):
    return base64.b64encode(data).decode("ascii")


def cert(name):
    return {"rawBytes": b64(openssl("x509", "-in", name + ".pem", "-outform", "DER"))}


def issue(name, extensions):
    openssl("req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
            "-nodes", "-keyout", name + ".key", "-subj", "/CN=Fixture " + name,
            "-out", name + ".csr")
    Path("extensions").write_text(extensions)
    openssl("x509", "-req", "-in", name + ".csr", "-CA", "ca.pem", "-CAkey", "ca.key",
            "-days", "2", "-extfile", "extensions", "-out", name + ".pem")


def subject(name, data):
    return {"name": name, "digest": {"sha256": hashlib.sha256(data).hexdigest()}}


def bundle(subjects, predicate_type, predicate):
    payload = json.dumps({"_type": "https://in-toto.io/Statement/v1", "subject": subjects,
                          "predicateType": predicate_type, "predicate": predicate}).encode()
    kind = "application/vnd.in-toto+json"
    pae = f"DSSEv1 {len(kind)} {kind} {len(payload)} ".encode() + payload
    signature = openssl("dgst", "-sha256", "-sign", "leaf.key", data=pae)
    request = openssl("ts", "-query", "-sha256", "-cert", "-data", "/dev/stdin", data=signature)
    timestamp = openssl("ts", "-reply", "-config", "tsa.cnf", "-queryfile", "/dev/stdin",
                        data=request)
    return {"mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
            "verificationMaterial": {"certificate": cert("leaf"), "timestampVerificationData": {
                "rfc3161Timestamps": [{"signedTimestamp": b64(timestamp)}]}},
            "dsseEnvelope": {"payloadType": kind, "payload": b64(payload),
                             "signatures": [{"sig": b64(signature)}]}}


def generate():
    openssl("req", "-new", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
            "-nodes", "-keyout", "ca.key", "-out", "ca.pem", "-days", "3",
            "-subj", "/O=Palisade test only/CN=Offline fixture CA",
            "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign")
    claims = {8: "https://token.actions.githubusercontent.com", 11: "github-hosted",
              12: REPO, 14: REF, 16: "https://github.com/jusso-dev"}
    extensions = "".join(f"1.3.6.1.4.1.57264.1.{i}=ASN1:UTF8String:{v}\n"
                         for i, v in claims.items())
    issue("leaf", f"extendedKeyUsage=codeSigning\nsubjectAltName=URI:{IDENTITY}\n" + extensions)
    issue("tsa", "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n"
                 "extendedKeyUsage=critical,timeStamping\n")
    Path("tsa.cnf").write_text("""[tsa]
default_tsa = responder
[responder]
serial = serial
signer_cert = tsa.pem
signer_key = tsa.key
certs = ca.pem
signer_digest = sha256
default_policy = 1.2.3.4
digests = sha256
other_policies = 1.2.3.5
accuracy = secs:1
ordering = no
tsa_name = yes
ess_cert_id_chain = no
ess_cert_id_alg = sha256
""")
    Path("serial").write_text("01\n")
    authority = {"certChain": {"certificates": [cert("ca")]}}
    tsa = {"certChain": {"certificates": [cert("tsa"), cert("ca")]}}
    root = {"mediaType": "application/vnd.dev.sigstore.trustedroot+json;version=0.1",
            "certificateAuthorities": [authority], "timestampAuthorities": [tsa]}
    (OUT / "trusted-root.jsonl").write_text(json.dumps(root) + "\n")
    bom = {"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
           "serialNumber": "urn:uuid:65765b05-a479-4778-a249-13726e7cb53e",
           "components": [{"type": "application", "name": "fixture", "version": "0.2.0"}]}
    raw_bom = (json.dumps(bom) + "\n").encode()
    (OUT / BOM).write_bytes(raw_bom)
    package = subject(PACKAGE, MSI.read_bytes())
    provenance = bundle([package, subject(BOM, raw_bom)], "https://slsa.dev/provenance/v1",
                        {"buildDefinition": {"buildType": "urn:palisade:test-fixture"}})
    sbom = bundle([package], "https://cyclonedx.org/bom", bom)
    wrong_bom = {**bom, "components": []}
    wrong = bundle([package], "https://cyclonedx.org/bom", wrong_bom)
    (OUT / "wrong-predicate.json").write_text(json.dumps(wrong) + "\n")
    (OUT / "package.jsonl").write_text(json.dumps(provenance) + "\n" + json.dumps(sbom) + "\n")
    other_identity = IDENTITY.replace("release.yml", "test.yml")
    issue("leaf", f"extendedKeyUsage=codeSigning\nsubjectAltName=URI:{other_identity}\n" +
          extensions)
    other = bundle([package], "https://cyclonedx.org/bom", bom)
    (OUT / "wrong-workflow.json").write_text(json.dumps(other) + "\n")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as work:
        os.chdir(work)
        generate()
