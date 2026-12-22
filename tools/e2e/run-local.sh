#!/usr/bin/env bash
# Runs the full browser + API user-journey E2E suite against an ephemeral local
# seeded `palisade-server` demo console. Optionally captures clean screenshots.
#
# Usage:
#   ./tools/e2e/run-local.sh
#   ./tools/e2e/run-local.sh --screenshots-dir docs/screenshots
set -euo pipefail

repo_root="$(cd "$(dirname "$0")/../.." && pwd)"
screenshots_dir=""
report_json=""
port="${PALISADE_DEMO_PORT:-18443}"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --screenshots-dir)
      screenshots_dir="$2"
      shift 2
      ;;
    --report-json)
      report_json="$2"
      shift 2
      ;;
    --port)
      port="$2"
      shift 2
      ;;
    *)
      echo "Unknown option: $1" >&2
      exit 2
      ;;
  esac
done

work_dir="$(mktemp -d "${TMPDIR:-/tmp}/palisade-e2e-local.XXXXXX")"
token_file="$work_dir/operator.token"
ready_log="$work_dir/server.stdout"
server_pid=""

cleanup() {
  if [[ -n "$server_pid" ]] && kill -0 "$server_pid" 2>/dev/null; then
    kill "$server_pid" 2>/dev/null || true
    wait "$server_pid" 2>/dev/null || true
  fi
  rm -rf "$work_dir"
}
trap cleanup EXIT

# Generate a throwaway per-run demo password in memory (never logged).
demo_pw="$(python3 -c 'import secrets; print("PalDemo-" + secrets.token_urlsafe(18))')"

echo "[e2e-local] Building palisade-server demo_console example..."
(cd "$repo_root" && cargo build --locked -p palisade-server --example demo_console)

target_dir="${CARGO_TARGET_DIR:-$repo_root/target}"
if [[ "$target_dir" != /* ]]; then
  target_dir="$repo_root/$target_dir"
fi
bin_path="$target_dir/debug/examples/demo_console"

echo "[e2e-local] Starting ephemeral seeded demo server on 127.0.0.1:${port}..."
PALISADE_DEMO_PORT="$port" \
PALISADE_DEMO_USER="alex.chen" \
PALISADE_DEMO_PASSWORD="$demo_pw" \
PALISADE_DEMO_TOKEN_FILE="$token_file" \
  "$bin_path" >"$ready_log" 2>"$work_dir/server.stderr" &
server_pid=$!

for _ in $(seq 1 50); do
  if grep -q '"ready":true' "$ready_log" 2>/dev/null; then
    break
  fi
  if ! kill -0 "$server_pid" 2>/dev/null; then
    echo "[e2e-local] demo_console exited prematurely:" >&2
    cat "$work_dir/server.stderr" >&2
    exit 1
  fi
  sleep 0.2
done

base_url="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["url"])' "$ready_log")"

node_args=(
  "$repo_root/tools/e2e/user_journeys.mjs"
  "--base-url" "$base_url"
  "--username" "alex.chen"
  "--token-file" "$token_file"
  "--write-journeys"
)
if [[ -n "$screenshots_dir" ]]; then
  node_args+=("--screenshots-dir" "$screenshots_dir")
fi
if [[ -n "$report_json" ]]; then
  node_args+=("--report-json" "$report_json")
fi

PALISADE_E2E_PASSWORD="$demo_pw" node "${node_args[@]}"
