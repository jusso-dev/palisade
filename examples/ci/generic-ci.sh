#!/usr/bin/env bash
# Generic CI gate for a Palisade policy repository (#193).
#
# Usage: ./generic-ci.sh [POLICY_DIR] [SARIF_DIR]
#
# Validates and lints every policy in POLICY_DIR (default `policies`) and writes
# one SARIF report per policy to SARIF_DIR (default `palisade-reports`) for
# code-scanning tools. It checks every file before failing.
#
# Exit codes: 0 all checks passed, 1 at least one policy failed, 2 usage error.
#
# Deployment is not a CI step: register the repository as a GitOps source on the
# server (`POST /api/v1/gitops-sources`), which pulls, checks and publishes the
# merged policies itself.
set -euo pipefail

POLICY_DIR="${1:-policies}"
SARIF_DIR="${2:-palisade-reports}"

[[ -d "$POLICY_DIR" ]] || { echo "No such policy directory: $POLICY_DIR" >&2; exit 2; }
mkdir -p "$SARIF_DIR"

found=0
failed=0
while IFS= read -r -d '' policy; do
  found=1
  name="$(tr '/' '_' <<< "${policy#"$POLICY_DIR"/}")"
  echo "[palisade-ci] $policy"
  pal policy validate "$policy" || failed=1
  # The report is written whether or not the policy passes.
  pal policy lint --fail-on error --format sarif "$policy" > "$SARIF_DIR/$name.sarif" || {
    failed=1
    pal policy lint --fail-on error "$policy" >&2 || true
  }
done < <(find "$POLICY_DIR" -type f \( -name '*.yaml' -o -name '*.yml' -o -name '*.json' \) -print0)

# An empty directory is more likely a wrong path than a clean repository.
[[ "$found" == 1 ]] || { echo "No policies found in $POLICY_DIR" >&2; exit 2; }
exit "$failed"
