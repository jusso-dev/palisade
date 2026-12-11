#!/usr/bin/env bash
# Builds a Kelpie-branded Palisade hosting document (PDF and editable Word .docx)
# from a folder of Markdown files plus metadata.yaml, using docs/design/
# (template.html, style.css, docx.lua, make_reference_docx.py).
#
# Usage:
#   tools/docs/build-doc.sh <source-folder> <output-basename> <file1.md> [file2.md ...]
#
# Example:
#   tools/docs/build-doc.sh docs/azure Palisade-Azure-Hosting-Guide \
#     palisade-reference-architecture.md deployment-guide.md threat-model.md \
#     operations-runbook.md entra-authentication.md first-run-admin-bootstrap.md
#
# Writes <source-folder>/<output-basename>.pdf and <source-folder>/<output-basename>.docx.
set -euo pipefail

if [[ $# -lt 3 ]]; then
  echo "Usage: $0 <source-folder> <output-basename> <file1.md> [file2.md ...]" >&2
  exit 2
fi

repo="$(cd "$(dirname "$0")/../.." && pwd)"
src="$(cd "$1" && pwd)"
name="$2"
shift 2

design="$repo/docs/design"
pdf="$src/$name.pdf"
docx="$src/$name.docx"
meta="$src/metadata.yaml"
export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-1796860800}"

command -v pandoc >/dev/null || { echo "pandoc is required." >&2; exit 1; }
command -v weasyprint >/dev/null || { echo "WeasyPrint is required." >&2; exit 1; }
[[ -f "$meta" ]] || { echo "Missing metadata file: $meta" >&2; exit 1; }

# Ensure PNG logo exists for WeasyPrint and Word embedding
if [[ ! -f "$design/palisade-mark.png" ]] && command -v rsvg-convert >/dev/null 2>&1; then
  rsvg-convert -w 512 -h 512 "$design/palisade-mark.svg" -o "$design/palisade-mark.png"
fi

sources=()
for rel in "$@"; do
  [[ -f "$src/$rel" ]] || { echo "Missing source markdown: $src/$rel" >&2; exit 1; }
  sources+=("$src/$rel")
done

value() { sed -n "s/^$1: *\"\{0,1\}\([^\"]*\)\"\{0,1\} *$/\1/p" "$meta" | head -1; }

# Build HTML & PDF (WeasyPrint)
html="$design/.build-$name.html"
pandoc "${sources[@]}" \
  --from markdown+pipe_tables+raw_html+fenced_divs+bracketed_spans \
  --to html5 --standalone \
  --template "$design/template.html" \
  --metadata-file "$meta" \
  --number-sections --columns=10000 --toc --toc-depth 2 --section-divs=false --syntax-highlighting=none \
  --resource-path "$src:$design" \
  --embed-resources \
  --output "$html"
weasyprint --base-url "$design/" "$html" "$pdf"
rm -f "$html"
echo "Wrote $pdf"

# Build editable Word (.docx)
tmpdir="$(mktemp -d)"
trap 'rm -rf "$tmpdir"' EXIT
reference="$tmpdir/reference.docx"
PALISADE_REFERENCE_OUT="$reference" \
  PALISADE_DOC_TITLE="$(value running-title)" \
  PALISADE_DOC_VERSION="$(value version)" \
  PALISADE_DOC_DATE="$(value date)" \
  python3 "$design/make_reference_docx.py" >/dev/null

(cd "$design" && pandoc "${sources[@]}" \
  --from markdown+pipe_tables+fenced_divs+bracketed_spans \
  --to docx \
  --reference-doc "$reference" \
  --metadata-file "$meta" \
  --lua-filter "$design/docx.lua" \
  --number-sections \
  --resource-path "$src:$design" \
  --output "$docx")
echo "Wrote $docx"
