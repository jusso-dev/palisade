#!/usr/bin/env bash
# Exports an offline air-gapped transfer bundle for Palisade:
#   - OCI image tarballs (palisade-server + postgres:16.6-alpine)
#   - Deployment manifests (deploy/on-prem/, deploy/kubernetes/, deploy/scripts/)
#   - SHA-256 manifest for media-transfer integrity verification
#
# Usage:
#   ./deploy/on-prem/compose/airgap-bundle.sh \
#     --server-image palisade-server:0.1.0 \
#     --postgres-image postgres:16.6-alpine \
#     --out-dir ./palisade-airgap-bundle
set -euo pipefail

SERVER_IMAGE="palisade-server:0.1.0"
PG_IMAGE="postgres:16.6-alpine"
OUT_DIR="./palisade-airgap-bundle"
RUNTIME="${CONTAINER_RUNTIME:-}"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --server-image) SERVER_IMAGE="$2"; shift 2 ;;
    --postgres-image) PG_IMAGE="$2"; shift 2 ;;
    --out-dir) OUT_DIR="$2"; shift 2 ;;
    --runtime) RUNTIME="$2"; shift 2 ;;
    *) echo "Unknown argument: $1" >&2; exit 2 ;;
  esac
done

if [[ -z "$RUNTIME" ]]; then
  if command -v podman >/dev/null 2>&1; then
    RUNTIME="podman"
  elif command -v docker >/dev/null 2>&1; then
    RUNTIME="docker"
  else
    echo "Neither podman nor docker found in PATH." >&2
    exit 1
  fi
fi

REPO_ROOT="$(cd "$(dirname "$0")/../../.." && pwd)"
mkdir -p "$OUT_DIR/images" "$OUT_DIR/manifests"

echo "Saving OCI images using $RUNTIME..."
"$RUNTIME" save -o "$OUT_DIR/images/palisade-server.tar" "$SERVER_IMAGE"
"$RUNTIME" save -o "$OUT_DIR/images/postgres-16.tar" "$PG_IMAGE"

echo "Copying deployment manifests and SQL bootstrap..."
cp -R "$REPO_ROOT/deploy/on-prem" "$OUT_DIR/manifests/"
cp -R "$REPO_ROOT/deploy/kubernetes" "$OUT_DIR/manifests/"
cp -R "$REPO_ROOT/deploy/scripts" "$OUT_DIR/manifests/"
cp "$REPO_ROOT/crates/palisade-server/sql/bootstrap.sql" "$OUT_DIR/manifests/"

echo "Generating SHA256SUMS..."
(
  cd "$OUT_DIR"
  if command -v sha256sum >/dev/null 2>&1; then
    find images manifests -type f | sort | xargs sha256sum > SHA256SUMS
  else
    find images manifests -type f | sort | xargs shasum -a 256 > SHA256SUMS
  fi
)

echo "Air-gap bundle ready at: $OUT_DIR"
echo "On the disconnected host, verify with 'sha256sum -c SHA256SUMS' then load images with '$RUNTIME load -i images/*.tar'."
