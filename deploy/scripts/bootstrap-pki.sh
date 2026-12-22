#!/usr/bin/env bash
# Generates an initial PKI hierarchy and high-entropy server secrets with strict
# 0600 permissions for dev/staging or air-gapped on-prem Palisade deployments.
#
# In production, replace the generated server leaf certificate with a certificate
# issued by your enterprise PKI (AD CS, HashiCorp Vault, cert-manager, or Azure
# Key Vault) covering both Admin and Agent public_url hostnames as SANs.
#
# Usage:
#   ./deploy/scripts/bootstrap-pki.sh \
#     --out-dir ./palisade-secrets \
#     --admin-host palisade-admin.corp.example \
#     --agent-host palisade-agent.corp.example \
#     [--extra-san IP:127.0.0.1]
set -euo pipefail

OUT_DIR=""
ADMIN_HOST=""
AGENT_HOST=""
EXTRA_SANS=()

while [[ $# -gt 0 ]]; do
  case "$1" in
    --out-dir) OUT_DIR="$2"; shift 2 ;;
    --admin-host) ADMIN_HOST="$2"; shift 2 ;;
    --agent-host) AGENT_HOST="$2"; shift 2 ;;
    --extra-san) EXTRA_SANS+=("$2"); shift 2 ;;
    *) echo "Unknown argument: $1" >&2; exit 2 ;;
  esac
done

[[ -n "$OUT_DIR" && -n "$ADMIN_HOST" && -n "$AGENT_HOST" ]] || {
  echo "Required: --out-dir <dir> --admin-host <fqdn> --agent-host <fqdn>" >&2
  exit 2
}
command -v openssl >/dev/null || { echo "openssl 3.x is required" >&2; exit 1; }

umask 077
mkdir -p "$OUT_DIR/tls" "$OUT_DIR/secrets"
chmod 0700 "$OUT_DIR" "$OUT_DIR/tls" "$OUT_DIR/secrets"

# 1. Root CA (ECDSA P-384, compliant with tls.profile = "asd-strict")
if [[ ! -f "$OUT_DIR/tls/root-ca.key" ]]; then
  openssl ecparam -name secp384r1 -genkey -noout -out "$OUT_DIR/tls/root-ca.key"
  chmod 0600 "$OUT_DIR/tls/root-ca.key"
  openssl req -new -x509 -sha384 -days 3650 \
    -key "$OUT_DIR/tls/root-ca.key" \
    -subj "/CN=Palisade Root CA" \
    -addext "basicConstraints=critical,CA:TRUE,pathlen:1" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -out "$OUT_DIR/tls/root-ca.crt"
fi

# 2. Agent Issuing CA (signed by Root CA)
if [[ ! -f "$OUT_DIR/tls/agent-ca.key" ]]; then
  openssl ecparam -name secp384r1 -genkey -noout -out "$OUT_DIR/tls/agent-ca.key"
  chmod 0600 "$OUT_DIR/tls/agent-ca.key"
  openssl req -new -sha384 \
    -key "$OUT_DIR/tls/agent-ca.key" \
    -subj "/CN=Palisade Agent Issuing CA" \
    -out "$OUT_DIR/tls/agent-ca.csr"
  openssl x509 -req -sha384 -days 1825 \
    -in "$OUT_DIR/tls/agent-ca.csr" \
    -CA "$OUT_DIR/tls/root-ca.crt" -CAkey "$OUT_DIR/tls/root-ca.key" -CAcreateserial \
    -extfile <(printf "basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\n") \
    -out "$OUT_DIR/tls/agent-ca.crt"
  rm -f "$OUT_DIR/tls/agent-ca.csr"
fi

# 3. Server TLS Leaf Certificate (SANs cover both admin_host and agent_host)
SAN_LIST="DNS:${ADMIN_HOST},DNS:${AGENT_HOST}"
for s in "${EXTRA_SANS[@]+"${EXTRA_SANS[@]}"}"; do
  SAN_LIST="${SAN_LIST},${s}"
done

if [[ ! -f "$OUT_DIR/tls/server.key" ]]; then
  openssl ecparam -name secp384r1 -genkey -noout -out "$OUT_DIR/tls/server.key"
  chmod 0600 "$OUT_DIR/tls/server.key"
  openssl req -new -sha384 \
    -key "$OUT_DIR/tls/server.key" \
    -subj "/CN=${ADMIN_HOST}" \
    -out "$OUT_DIR/tls/server.csr"
  openssl x509 -req -sha384 -days 397 \
    -in "$OUT_DIR/tls/server.csr" \
    -CA "$OUT_DIR/tls/root-ca.crt" -CAkey "$OUT_DIR/tls/root-ca.key" -CAcreateserial \
    -extfile <(printf "basicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=%s\n" "$SAN_LIST") \
    -out "$OUT_DIR/tls/server-leaf.crt"
  cat "$OUT_DIR/tls/server-leaf.crt" "$OUT_DIR/tls/root-ca.crt" > "$OUT_DIR/tls/server.crt"
  rm -f "$OUT_DIR/tls/server.csr" "$OUT_DIR/tls/server-leaf.crt"
fi

# 4. Cryptographic signing keys & DB passwords (all mode 0600)
gen_secret() {
  local path="$1"
  local bytes="${2:-32}"
  if [[ ! -f "$path" ]]; then
    openssl rand -base64 "$bytes" | tr -d '\n' > "$path"
    chmod 0600 "$path"
  fi
}

gen_ec_pkcs8() {
  local path="$1"
  if [[ ! -f "$path" ]]; then
    openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out "$path"
    chmod 0600 "$path"
  fi
}

gen_secret "$OUT_DIR/secrets/db-owner.password" 32
gen_secret "$OUT_DIR/secrets/db-runtime.password" 32
gen_secret "$OUT_DIR/secrets/enrol-pepper.key" 32
gen_secret "$OUT_DIR/secrets/escrow-kek.key" 32
# Encrypts the secrets in stored management state. Back it up: without it the
# server cannot read them and does not start.
gen_secret "$OUT_DIR/secrets/management-kek.key" 32
gen_ec_pkcs8 "$OUT_DIR/secrets/policy-signing.key"
gen_ec_pkcs8 "$OUT_DIR/secrets/unlock-signing.key"

CA_PIN="sha256/$(openssl x509 -in "$OUT_DIR/tls/root-ca.crt" -outform DER | openssl dgst -sha256 -binary | openssl base64 -A)"

echo "Generated PKI and 0600 secrets in: $OUT_DIR"
echo "Root CA pin for Windows agents:    $CA_PIN"
echo "SANs on tls/server.crt:            $SAN_LIST"
