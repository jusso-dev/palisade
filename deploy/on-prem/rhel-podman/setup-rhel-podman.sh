#!/usr/bin/env bash
# Provisions Palisade as rootless Podman Quadlet systemd units on RHEL 9.
#
# Run as the dedicated non-root `palisade` service account after an admin has:
#   1. Enabled linger:   sudo loginctl enable-linger palisade
#   2. Opened firewalld: sudo cp firewalld-palisade.xml /etc/firewalld/services/palisade.xml
#                        sudo firewall-cmd --reload
#                        sudo firewall-cmd --permanent --add-service=palisade && sudo firewall-cmd --reload
#   3. Verified SELinux: getenforce  # must return Enforcing
#
# Usage:
#   ./deploy/on-prem/rhel-podman/setup-rhel-podman.sh \
#     --secrets-dir ./palisade-secrets \
#     --admin-host palisade-admin.corp.example \
#     --agent-host palisade-agent.corp.example \
#     --image localhost/palisade-server:ubi9
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
SECRETS_DIR=""
ADMIN_HOST=""
AGENT_HOST=""
IMAGE="localhost/palisade-server:ubi9"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --secrets-dir) SECRETS_DIR="$2"; shift 2 ;;
    --admin-host) ADMIN_HOST="$2"; shift 2 ;;
    --agent-host) AGENT_HOST="$2"; shift 2 ;;
    --image) IMAGE="$2"; shift 2 ;;
    *) echo "Unknown argument: $1" >&2; exit 2 ;;
  esac
done

[[ -n "$SECRETS_DIR" && -n "$ADMIN_HOST" && -n "$AGENT_HOST" ]] || {
  echo "Required: --secrets-dir <dir> --admin-host <fqdn> --agent-host <fqdn>" >&2
  exit 2
}
command -v podman >/dev/null || { echo "podman is required on RHEL 9" >&2; exit 1; }
command -v systemctl >/dev/null || { echo "systemd is required" >&2; exit 1; }

BASE="$HOME/palisade"
QUADLET_DIR="$HOME/.config/containers/systemd"
mkdir -p "$BASE/config" "$BASE/tls" "$BASE/pgdata" "$BASE/pg-tls" "$QUADLET_DIR"
chmod 0700 "$BASE" "$BASE/pgdata" "$BASE/pg-tls"

# Copy non-secret certs & render server.toml
cp "$SECRETS_DIR/tls/server.crt" "$BASE/tls/server.crt"
cp "$SECRETS_DIR/tls/agent-ca.crt" "$BASE/tls/agent-ca.crt"
cp "$SECRETS_DIR/tls/root-ca.crt" "$BASE/tls/root-ca.crt"
cp "$SECRETS_DIR/tls/trust-set.bin" "$BASE/tls/trust-set.bin"
cp "$SECRETS_DIR/tls/root-ca.crt" "$BASE/tls/db-ca.crt"

sed -e "s|palisade-admin.corp.example|${ADMIN_HOST}|g" \
    -e "s|palisade-agent.corp.example|${AGENT_HOST}|g" \
    "$HERE/server.toml" > "$BASE/config/server.toml"
chmod 0640 "$BASE/config/server.toml"

# Register Podman secrets (replace existing safely)
put_secret() {
  local name="$1"
  local file="$2"
  podman secret rm "$name" >/dev/null 2>&1 || true
  podman secret create "$name" "$file" >/dev/null
}

put_secret palisade_tls_key "$SECRETS_DIR/tls/server.key"
put_secret palisade_db_runtime_pw "$SECRETS_DIR/secrets/db-runtime.password"
put_secret palisade_db_owner_pw "$SECRETS_DIR/secrets/db-owner.password"
put_secret palisade_management_kek "$SECRETS_DIR/secrets/management-kek.key"
put_secret palisade_issuing_key "$SECRETS_DIR/tls/agent-ca.key"
put_secret palisade_enrol_pepper "$SECRETS_DIR/secrets/enrol-pepper.key"
put_secret palisade_policy_key "$SECRETS_DIR/secrets/policy-signing.key"
put_secret palisade_unlock_key "$SECRETS_DIR/secrets/unlock-signing.key"
put_secret palisade_escrow_kek "$SECRETS_DIR/secrets/escrow-kek.key"

PG_ADMIN_FILE="$SECRETS_DIR/secrets/pg-bootstrap-admin.password"
if [[ ! -f "$PG_ADMIN_FILE" ]]; then
  umask 077
  openssl rand -base64 32 | tr -d '\n' > "$PG_ADMIN_FILE"
  chmod 0600 "$PG_ADMIN_FILE"
fi
put_secret palisade_pg_admin_pw "$PG_ADMIN_FILE"

# Install Quadlet units
cp "$HERE/palisade-net.network" "$QUADLET_DIR/"
cp "$HERE/palisade-postgres.container" "$QUADLET_DIR/"
sed "s|Image=localhost/palisade-server:ubi9|Image=${IMAGE}|g" \
  "$HERE/palisade-server.container" > "$QUADLET_DIR/palisade-server.container"

systemctl --user daemon-reload
systemctl --user enable --now palisade-postgres.service

echo "Waiting for palisade-postgres healthcheck..."
for _ in $(seq 1 30); do
  if podman exec palisade-postgres pg_isready -U postgres >/dev/null 2>&1; then
    break
  fi
  sleep 2
done

echo "Next steps:"
echo "  1. Bootstrap two-role PostgreSQL schema (palisade_owner + palisade_app) using deploy/scripts/bootstrap-postgres.sh"
echo "  2. Run migrations: podman run --rm --network palisade-net ... $IMAGE migrate up --config /etc/palisade/server.toml"
echo "  3. Start server:   systemctl --user enable --now palisade-server.service"
echo "  4. Create admin:   podman exec -it palisade-server palisade-server create-admin --config /etc/palisade/server.toml ..."
