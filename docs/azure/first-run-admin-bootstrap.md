# First-Run Admin Bootstrap (Azure)

Palisade has no default credentials and no sign-up page. `deploy.sh` creates the first administrator from
inside the private network, together with the database
([how](deployment-guide.md#how-the-database-is-set-up)).

## Step 1: Take the password

`deploy.sh` writes a random password to `secrets/breakglass-admin.password` in the secrets directory. Move
it to your password vault, and delete the file. Do the same with `secrets/pg-bootstrap-admin.password`, but
put that file back before you run `deploy.sh` again: without it, the script makes a new password and sets it
on the database server.

## Step 2: Verify console login and lock down

1. Browse to `https://<adminPublicHostname>:8443/login` (port 443 behind Front Door or Application Gateway) and sign in as `breakglass-admin`.
2. Immediately enrol TOTP MFA for the break-glass account and store the recovery seed in your privileged vault.
3. Configure Microsoft Entra ID SSO and group-to-RBAC mappings ([entra-authentication.md](entra-authentication.md)), verify an Entra SSO login, then enable `sso_only = true` on the tenant.
4. Create initial computer groups (`pilot-workstations`, `production-workstations`, `servers`) in **Audit** mode. Then make an enrolment code in the console and install your first Windows agents with the command it shows, or with MSI/GPO/MDM (`docs/deployment.md`).
5. Run `./deploy/azure/verify.sh --resource-group rg-palisade-prod --environment prod` and archive the 14/14 pass output as part of your system accreditation evidence.

## When another team runs the database

Pass `--skip-setup` to `deploy.sh`, and have these commands run where the database can be reached, before
the apps are deployed. `pg-nsg` admits only the apps subnet, so a jump host needs a rule of its own:

```bash
az network nsg rule create -g rg-palisade-prod --nsg-name palisade-prod-pg-nsg -n AllowJumpHost \
  --priority 200 --access Allow --protocol Tcp --source-address-prefixes <jump-host-ip>/32 \
  --destination-address-prefixes 10.70.2.0/24 --destination-port-ranges 5432
```

With a `server.toml` that has `[database]` and `[database.migration]`:

```bash
palisade-server create-database --admin-user pgbootstrapadmin --admin-password-file <path> --config server.toml
palisade-server migrate up --config server.toml
palisade-server create-admin --if-new --username breakglass-admin --email secops@corp.example \
  --password-file <path> --config server.toml
```

`deploy/scripts/bootstrap-postgres.sh` does the same as `create-database` with `psql`.
