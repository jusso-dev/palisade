#!/usr/bin/env bash
# Qualify the native signer against a newly initialized, disposable SoftHSM2.
set -euo pipefail
umask 077
if [[ -z ${PALISADE_SOFTHSM_MODULE:-} && $OSTYPE == darwin* ]]; then
    PALISADE_SOFTHSM_MODULE="$(brew --prefix softhsm)/lib/softhsm/libsofthsm2.so"
fi
: "${PALISADE_SOFTHSM_MODULE:?set to the absolute path of libsofthsm2}"
export PALISADE_SOFTHSM_MODULE
scratch=$(mktemp -d)
trap 'rm -rf -- "$scratch"' EXIT
export PALISADE_SOFTHSM_DIR="$scratch" SOFTHSM2_CONF="$scratch/softhsm2.conf"
mkdir "$scratch/tokens"
printf 'directories.tokendir = %s\n' "$scratch/tokens" > "$SOFTHSM2_CONF"
openssl rand -hex 12 > "$scratch/pin"
openssl rand -hex 12 > "$scratch/so-pin"

cargo test --locked -p palisade-proto --features pkcs11,issuance --test softhsm -- --ignored --exact disposable_token
args=(pki root sign-intermediate --pkcs11-module "$PALISADE_SOFTHSM_MODULE"
      --pkcs11-slot "$(cat "$scratch/slot")" --pkcs11-device-label palisade-disposable --pkcs11-label root
      --root-passphrase-file "$scratch/pin" --root-cert "$scratch/root.der"
      --subject-public-key "$scratch/subject.der" --now 2026-06-01T00:00:00.000000Z)
pal=(cargo run --quiet --locked -p palisade-cli --features pkcs11 --)
"${pal[@]}" "${args[@]}" --pkcs11-id 01 --out-dir "$scratch/issued"
openssl x509 -inform DER -in "$scratch/root.der" -out "$scratch/root.pem"
openssl verify -attime 1780272000 -CAfile "$scratch/root.pem" "$scratch/issued/issuing-ca.crt.pem"
if "${pal[@]}" "${args[@]}" --pkcs11-id 04 --out-dir "$scratch/rejected" 2>"$scratch/error"; then
    echo "unexpected success with a different root key" >&2
    exit 1
fi
grep -q 'does not match selected root key' "$scratch/error"
test ! -e "$scratch/rejected"
