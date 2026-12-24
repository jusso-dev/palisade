# First-Run Admin Bootstrap (Azure)

Palisade intentionally ships with **zero default credentials** and **no public self-signup endpoint**. Bootstrapping a brand-new Azure deployment requires authenticated access to the private PostgreSQL 16 server via **Azure Bastion** (or a peered management VNet).

## Step 1: Bootstrap the two PostgreSQL roles (`palisade_owner` & `palisade_app`)

From your VNet jump host (with `psql` and `deploy/scripts/bootstrap-postgres.sh` available):

```bash
export PGHOST="palisade-prod-pg-<hash>.postgres.database.azure.com"
export PGUSER="pgbootstrapadmin"
export PGSSLMODE="verify-full"

./deploy/scripts/bootstrap-postgres.sh \
  --database palisade \
  --owner palisade_owner \
  --runtime-user palisade_app \
  --owner-password-file ./palisade-secrets/secrets/db-owner.password \
  --runtime-password-file ./palisade-secrets/secrets/db-runtime.password
```

This creates:
- `palisade_runtime` (`NOLOGIN NOSUPERUSER NOBYPASSRLS`)
- `palisade_owner` (owns the `palisade` database and schema; used only by `migrate up`)
- `palisade_app` (member of `palisade_runtime`, owns zero objects; used by running `admin` and `agent` containers)

## Step 2: Apply and verify all embedded migrations

```bash
palisade-server migrate up --config /etc/palisade/jump-owner.toml
palisade-server migrate verify --config /etc/palisade/jump-owner.toml
```

`migrate verify` checks every migration SHA-384 checksum, verifies `FORCE ROW LEVEL SECURITY` and `tenant_id` foreign keys on every tenant-owned table, and confirms `palisade_app` cannot bypass RLS.

## Step 3: Create the initial break-glass Super Admin

On a new installation, `create-admin` also creates the root tenant. The account goes into the root tenant
unless `--tenant` names another.

Write a 24+ character password to a `0600` temporary file (never pass passwords on command-line arguments) and run `create-admin`:

```bash
umask 077
openssl rand -base64 24 > /tmp/breakglass-admin.pw
chmod 0600 /tmp/breakglass-admin.pw

palisade-server create-admin \
  --config /etc/palisade/jump-runtime.toml \
  --username breakglass-admin \
  --email secops-breakglass@corp.example \
  --display-name "Break-Glass Super Admin" \
  --password-file /tmp/breakglass-admin.pw

shred -u /tmp/breakglass-admin.pw 2>/dev/null || rm -f /tmp/breakglass-admin.pw
```

## Step 4: Verify console login and lock down

1. Browse to `https://<adminPublicHostname>:8443/login` (port 443 behind Front Door or Application Gateway) and sign in as `breakglass-admin`.
2. Immediately enrol TOTP MFA for the break-glass account and store the recovery seed in your privileged vault.
3. Configure Microsoft Entra ID SSO and group-to-RBAC mappings ([entra-authentication.md](entra-authentication.md)), verify an Entra SSO login, then enable `sso_only = true` on the tenant.
4. Create initial computer groups (`pilot-workstations`, `production-workstations`, `servers`) in **Audit** mode. Then make an enrolment code in the console and install your first Windows agents with the command it shows, or with MSI/GPO/MDM (`docs/deployment.md`).
5. Run `./deploy/azure/verify.sh --resource-group rg-palisade-prod --environment prod` and archive the 14/14 pass output as part of your system accreditation evidence.
