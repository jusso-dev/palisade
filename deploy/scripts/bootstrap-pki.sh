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

if server="$(command -v "${PALISADE_SERVER:-palisade-server}")"; then
  exec "$server" init "$@"
fi
if [[ -z "${PALISADE_IMAGE:-}" ]]; then
  echo "palisade-server is not on the PATH. Set PALISADE_SERVER to the program, or PALISADE_IMAGE to its container image." >&2
  exit 1
fi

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
engine="$(command -v podman || command -v docker)" || { echo "podman or docker is required to run $PALISADE_IMAGE" >&2; exit 1; }
exec "$engine" run --rm --network none --user "$(id -u):$(id -g)" -v "$out_dir:/out" \
  "$PALISADE_IMAGE" init --out-dir /out "${args[@]}"
