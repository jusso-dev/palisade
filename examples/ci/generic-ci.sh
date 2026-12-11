#!/usr/bin/env bash
# Generic CI/CD gate and GitOps plan/apply script for Palisade policy repos (#193).
#
# Usage:
#   # Pull-request / merge-request validation gate:
#   ./examples/ci/generic-ci.sh gate --base origin/main --head HEAD --out pr-report.md
#
#   # Merge-to-branch reconciliation (push mode):
#   ./examples/ci/generic-ci.sh deploy --env staging --rollout staged-default
#
# Documented exit codes honoured by this script:
#   0  = no changes / all checks passed
#   6  = stale plan (server revision changed since plan was generated)
#   10 = lint failure (for example PAL2001 user-writable allow or missing governance)
#   12 = policy test failure
#   13 = plan contains pending changes (--detailed-exitcode)
#   14 = simulation impact threshold exceeded

set -euo pipefail

MODE="${1:-gate}"
shift || true

BASE_REF="origin/main"
HEAD_REF="HEAD"
ENV_NAME="staging"
ROLLOUT_PLAN="staged-default"
REPORT_OUT="palisade-pr-report.md"
FORGE="${PAL_FORGE:-generic-webhook}"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --base) BASE_REF="$2"; shift 2 ;;
    --head) HEAD_REF="$2"; shift 2 ;;
    --env) ENV_NAME="$2"; shift 2 ;;
    --rollout) ROLLOUT_PLAN="$2"; shift 2 ;;
    --out) REPORT_OUT="$2"; shift 2 ;;
    --forge) FORGE="$2"; shift 2 ;;
    *)
      echo "Unknown argument: $1" >&2
      exit 2
      ;;
  esac
done

case "$MODE" in
  gate)
    echo "[palisade-ci] Checking formatting and schema validity..."
    pal policy fmt --check
    pal policy validate

    echo "[palisade-ci] Running linter..."
    pal policy lint --fail-on error --format sarif --out palisade-lint.sarif

    echo "[palisade-ci] Running policy tests..."
    pal policy test --junit palisade-tests.xml

    echo "[palisade-ci] Rendering Markdown PR report to ${REPORT_OUT}..."
    pal ci report \
      --base "${BASE_REF}" \
      --head "${HEAD_REF}" \
      --format markdown \
      --out "${REPORT_OUT}"

    echo "[palisade-ci] Posting/writing sticky comment via forge=${FORGE}..."
    pal ci comment \
      --forge "${FORGE}" \
      --body-file "${REPORT_OUT}" \
      --out "${REPORT_OUT}"
    ;;

  deploy)
    PLAN_FILE="plan-${ENV_NAME}.json"
    echo "[palisade-ci] Computing plan for env=${ENV_NAME}..."
    set +e
    pal policy plan --env "${ENV_NAME}" --detailed-exitcode --out "${PLAN_FILE}"
    PLAN_RC=$?
    set -e

    case "${PLAN_RC}" in
      0)
        echo "[palisade-ci] No policy changes for env=${ENV_NAME}."
        exit 0
        ;;
      13)
        echo "[palisade-ci] Applying plan ${PLAN_FILE} to env=${ENV_NAME}..."
        pal policy apply \
          --plan "${PLAN_FILE}" \
          --env "${ENV_NAME}" \
          --deploy \
          --rollout "${ROLLOUT_PLAN}"
        ;;
      6)
        echo "[palisade-ci] Refused stale plan (exit 6); re-run plan." >&2
        exit 6
        ;;
      10|12|14)
        echo "[palisade-ci] Gate blocked deployment (exit ${PLAN_RC})." >&2
        exit "${PLAN_RC}"
        ;;
      *)
        echo "[palisade-ci] Plan failed with unexpected exit code ${PLAN_RC}." >&2
        exit "${PLAN_RC}"
        ;;
    esac
    ;;

  *)
    echo "Usage: $0 <gate|deploy> [options]" >&2
    exit 2
    ;;
esac
