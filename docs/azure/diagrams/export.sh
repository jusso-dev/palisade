#!/usr/bin/env bash
# Regenerates docs/azure/diagrams/palisade-azure.drawio from build_drawio.py,
# then exports every page to SVG (with embedded official Azure icons) and 2x PNG
# using the draw.io desktop CLI.
#
# Usage: ./docs/azure/diagrams/export.sh
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
src="$here/palisade-azure.drawio"
out="$here/export"

drawio_bin="${DRAWIO:-}"
if [[ -z "$drawio_bin" ]]; then
  for c in drawio /Applications/draw.io.app/Contents/MacOS/draw.io /opt/drawio/drawio; do
    if command -v "$c" >/dev/null 2>&1; then
      drawio_bin="$c"
      break
    fi
  done
fi
[[ -n "$drawio_bin" ]] || { echo "draw.io desktop not found. Install it (macOS: brew install --cask drawio) or set DRAWIO=/path/to/drawio." >&2; exit 1; }

python3 "$here/build_drawio.py"
mkdir -p "$out"

names=(
  01-logical-architecture
  02-network-data-flows
  03-identity-access
  04-protected-network
  05-deployment-pipeline
  06-security-controls
  07-threat-model
)

for i in "${!names[@]}"; do
  page=$((i + 1))
  name="${names[$i]}"
  "$drawio_bin" --export --format svg --page-index "$page" --embed-svg-images --embed-svg-fonts false --output "$out/$name.svg" "$src" 2>/dev/null
  "$drawio_bin" --export --format png --page-index "$page" --scale 2 --border 16 --output "$out/$name.png" "$src" 2>/dev/null
  echo "exported page $page: $name"
done
