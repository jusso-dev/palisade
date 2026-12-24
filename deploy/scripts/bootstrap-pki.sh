#!/usr/bin/env bash
# Makes the certificates, keys, secrets and server.toml of a new installation.
#
# The work is done by `palisade-server init`, which can be run directly, also
# on Windows. This finds the program: $PALISADE_SERVER, or `palisade-server` on
# the PATH, or the container image in $PALISADE_IMAGE.
#
# Usage:
#   ./deploy/scripts/bootstrap-pki.sh \
#     --out-dir ./palisade-secrets \
#     --admin-host palisade-admin.corp.example \
#     --agent-host palisade-agent.corp.example \
#     [--extra-san postgres]
set -euo pipefail

args=()
out_dir=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --out-dir) out_dir="${2:?--out-dir needs a directory}"; shift 2 ;;
    *) args+=("$1"); shift ;;
  esac
done
[[ -n "$out_dir" ]] || { echo "--out-dir is required" >&2; exit 2; }
mkdir -p "$out_dir"
out_dir="$(cd "$out_dir" && pwd)"

# Earlier versions of this script wrote the CA keys in an older format. The keys stay the same.
for key in "$out_dir/tls/root-ca.key" "$out_dir/tls/agent-ca.key" "$out_dir/tls/server.key"; do
  if grep -qs "BEGIN EC PRIVATE KEY" "$key"; then
    (umask 077 && openssl pkcs8 -topk8 -nocrypt -in "$key" -out "$key.pkcs8")
    mv "$key.pkcs8" "$key"
  fi
done

if server="$(command -v "${PALISADE_SERVER:-palisade-server}")"; then
  exec "$server" init --out-dir "$out_dir" ${args[@]+"${args[@]}"}
fi
if [[ -z "${PALISADE_IMAGE:-}" ]]; then
  echo "palisade-server is not on the PATH. Set PALISADE_SERVER to the program, or PALISADE_IMAGE to its container image." >&2
  exit 1
fi

engine="$(command -v podman || command -v docker)" || { echo "podman or docker is required to run $PALISADE_IMAGE" >&2; exit 1; }
as=(--user "$(id -u):$(id -g)")
# Rootless podman gives the caller another user ID inside the container, unless told to keep it.
if [[ "$(basename "$engine")" == podman && "$(id -u)" != 0 ]]; then
  as=(--userns=keep-id "${as[@]}")
fi
exec "$engine" run --rm --network none "${as[@]}" -v "$out_dir:/out" \
  "$PALISADE_IMAGE" init --out-dir /out ${args[@]+"${args[@]}"}
