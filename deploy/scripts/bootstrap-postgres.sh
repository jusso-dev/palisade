#!/usr/bin/env bash
# Idempotently bootstraps PostgreSQL 16+ for palisade-server with strict
# two-role separation (ADR 0006 / ADR 0016):
#   - palisade_runtime (NOLOGIN group role granted table privileges)
#   - palisade_owner   (migration/schema owner login, NOSUPERUSER NOBYPASSRLS)
#   - palisade_app     (runtime login, member of palisade_runtime, owns nothing)
#
# Passwords are read from restricted 0600 files (never passed on CLI args).
#
# Usage, for PostgreSQL on this machine, as root:
#   ./deploy/scripts/bootstrap-postgres.sh --local \
#     --owner-password-file /etc/palisade/secrets/db-owner.password \
#     --runtime-password-file /etc/palisade/secrets/db-runtime.password
#
# For a server elsewhere, connect as its administrator:
#   PGHOST=pg.internal PGUSER=pgadmin PGSSLMODE=verify-full \
#     ./deploy/scripts/bootstrap-postgres.sh \
#       --owner-password-file /run/secrets/db-owner.password \
#       --runtime-password-file /run/secrets/db-runtime.password \
#       [--database palisade] [--owner palisade_owner] [--runtime-user palisade_app]
set -euo pipefail

DATABASE="palisade"
OWNER_USER="palisade_owner"
RUNTIME_USER="palisade_app"
OWNER_PW_FILE=""
RUNTIME_PW_FILE=""
PSQL=(psql)

while [[ $# -gt 0 ]]; do
  case "$1" in
    # Root reads the password files, and psql runs as the database's own user.
    --local) PSQL=(runuser -u postgres -- psql); shift ;;
    --database) DATABASE="$2"; shift 2 ;;
    --owner) OWNER_USER="$2"; shift 2 ;;
    --runtime-user) RUNTIME_USER="$2"; shift 2 ;;
    --owner-password-file) OWNER_PW_FILE="$2"; shift 2 ;;
    --runtime-password-file) RUNTIME_PW_FILE="$2"; shift 2 ;;
    *) echo "Unknown argument: $1" >&2; exit 2 ;;
  esac
done

[[ -n "$OWNER_PW_FILE" && -f "$OWNER_PW_FILE" ]] || { echo "Missing --owner-password-file" >&2; exit 2; }
[[ -n "$RUNTIME_PW_FILE" && -f "$RUNTIME_PW_FILE" ]] || { echo "Missing --runtime-password-file" >&2; exit 2; }
command -v psql >/dev/null || { echo "psql is required" >&2; exit 1; }

# Enforce restricted secret file permissions (0600 or 0400) before reading.
check_mode() {
  local f="$1"
  local mode
  mode="$(stat -c '%a' "$f" 2>/dev/null || stat -f '%Lp' "$f")"
  if (( 8#$mode & 8#077 )); then
    echo "Refusing to read $f (mode $mode): must not grant group/other access (chmod 600)." >&2
    exit 1
  fi
}

check_mode "$OWNER_PW_FILE"
check_mode "$RUNTIME_PW_FILE"

OWNER_PW="$(tr -d '\r\n' < "$OWNER_PW_FILE")"
RUNTIME_PW="$(tr -d '\r\n' < "$RUNTIME_PW_FILE")"

echo "Bootstrapping PostgreSQL database '$DATABASE' with roles '$OWNER_USER' and '$RUNTIME_USER'..."

# Quotes a value for psql's \\set.
quote() {
  local v="${1//\\/\\\\}"
  printf "'%s'" "${v//\'/\'\'}"
}

# The passwords go in through standard input: arguments show in the process list.
cd /
{
  printf '\\set owner_pw %s\n' "$(quote "$OWNER_PW")"
  printf '\\set runtime_pw %s\n' "$(quote "$RUNTIME_PW")"
  cat <<'SQL'
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'palisade_runtime') THEN
    CREATE ROLE palisade_runtime NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
  END IF;
END
$$;

SELECT format(
  'CREATE ROLE %I LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD %L',
  :'owner', :'owner_pw'
)
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = :'owner') \gexec

SELECT format(
  'ALTER ROLE %I WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD %L',
  :'owner', :'owner_pw'
) \gexec

SELECT format(
  'CREATE ROLE %I LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD %L',
  :'runtime_user', :'runtime_pw'
)
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = :'runtime_user') \gexec

SELECT format(
  'ALTER ROLE %I WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD %L',
  :'runtime_user', :'runtime_pw'
) \gexec

GRANT palisade_runtime TO :"runtime_user";

-- Azure Database for PostgreSQL Flexible Server requires the admin user to hold
-- membership in the target role before assigning database ownership.
GRANT :"owner" TO CURRENT_USER;

SELECT format(
  'CREATE DATABASE %I OWNER %I ENCODING ''UTF8'' TEMPLATE template0',
  :'database', :'owner'
)
WHERE NOT EXISTS (SELECT 1 FROM pg_database WHERE datname = :'database') \gexec

REVOKE ALL ON DATABASE :"database" FROM PUBLIC;
GRANT CONNECT, TEMPORARY ON DATABASE :"database" TO :"owner";
GRANT CONNECT ON DATABASE :"database" TO palisade_runtime;

\connect :"database"
REVOKE ALL ON SCHEMA public FROM PUBLIC;
SQL
} | "${PSQL[@]}" -q -v ON_ERROR_STOP=1 \
  -v owner="$OWNER_USER" \
  -v runtime_user="$RUNTIME_USER" \
  -v database="$DATABASE" \
  postgres

unset OWNER_PW RUNTIME_PW
echo "PostgreSQL bootstrap complete. Next: run 'palisade-server migrate up --config <path>'."
