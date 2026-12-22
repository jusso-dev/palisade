# Palisade on Windows virtual machines in Azure

How to run `palisade-server` on a Windows Server VM and use it from another one, with screenshots of
a run on 22 December 2026. Use it for a trial or a small installation. For production, prefer the
[container deployment](deployment-guide.md).

| | Server | Client |
|---|---|---|
| Name and address | `pal-server`, 10.20.0.10 | `pal-client`, 10.20.0.20 |
| System | Windows Server 2025 Datacenter: Azure Edition | The same |
| Runs | `palisade-server`, PostgreSQL 17 | Microsoft Edge |

Both VMs are `Standard_D4as_v5` in one virtual network. The network security group lets the network
reach ports 8443 (console) and 8444 (agents) on the server, and denies all other inbound traffic. A
private DNS zone gives the server the names `console.palisade.internal` and
`agents.palisade.internal`.

## Set up the server

1. **Install PostgreSQL 16 or later** as a Windows service. The PostgreSQL binaries need the Visual
   C++ runtime.
2. **Create the certificates and secrets** on a machine with Bash and OpenSSL, and copy the files
   that `server.toml` names to `C:\Palisade`:

   ```bash
   ./deploy/scripts/bootstrap-pki.sh --out-dir ./palisade-secrets \
     --admin-host console.palisade.internal --agent-host agents.palisade.internal
   ```

   Back up `secrets/management-kek.key`. The server cannot read its stored state without it.
3. **Restrict the secret files** to SYSTEM and Administrators
   ([rules](../../crates/palisade-server/README.md#secret-files)):

   ```powershell
   icacls C:\Palisade\secrets /setowner "*S-1-5-32-544" /T
   icacls C:\Palisade\secrets /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F"
   ```

4. **Create the database roles** with
   [`bootstrap.sql`](../../crates/palisade-server/sql/bootstrap.sql), and set their passwords.
5. **Write `server.toml`.** Start from
   [`server.example.toml`](../../crates/palisade-server/config/server.example.toml) and use Windows
   paths in single quotes, such as `kek_file = 'C:\Palisade\secrets\management-kek.key'`.
6. **Create the schema and the first administrator.** On a new installation, `--tenant` is an ID you
   choose (a UUIDv7), and it becomes the root tenant:

   ```powershell
   .\palisade-server.exe migrate up -c server.toml
   .\palisade-server.exe create-admin -c server.toml --tenant 01950000-0000-7000-8000-000000000001 `
     --username breakglass-admin --email secops@corp.example --password-file secrets\breakglass.password
   ```

   Delete the password file afterwards.
7. **Start it with Windows.** `palisade-server` does not register itself as a Windows service. This
   run used a scheduled task that starts at boot as SYSTEM and runs
   `palisade-server.exe serve -c C:\Palisade\server.toml`. Allow ports 8443 and 8444 in the Windows
   firewall.

The client only needs to trust the root certificate, `tls/root-ca.crt`, in the machine's Trusted Root
store.

## What the run showed

### The server serves the other machine

PostgreSQL and `palisade-server` run on `pal-server`, and the console connection comes from
`pal-client`.

![PowerShell on the server VM: the PostgreSQL service, the palisade-server process, its ports, and a connection from 10.20.0.20](../screenshots/azure-windows/server-before.png)

### An administrator signs in and publishes a policy

From Edge on `pal-client`, over a trusted TLS connection:

![The sign-in page in Edge on the client VM](../screenshots/azure-windows/client-01-sign-in.png)

![The dashboard after signing in](../screenshots/azure-windows/client-02-dashboard.png)

![A policy with one publisher rule, published as revision 1](../screenshots/azure-windows/client-03-policy-published.png)

The administrator also turned on MFA for the account.

### The server is killed and started again

`Stop-Process -Force` ends the process without a clean shutdown. The new process has a new ID. The
audit log is complete and its hash chain is valid.

![PowerShell on the server VM: the process is killed, started again, and the audit chain verifies](../screenshots/azure-windows/server-crash.png)

### Nothing was lost

The browser was not signed out, and the policy is there:

![The same policy after the restart, in the same browser session](../screenshots/azure-windows/client-04-policy-after-server-killed.png)

So is the record of who did what:

![The admin audit log with the sign-in, the policy changes and the MFA enrolment](../screenshots/azure-windows/client-05-audit-log.png)

After signing out, the password alone is not enough, because the server still knows about MFA:

![The sign-in page refuses a password without an authenticator code](../screenshots/azure-windows/client-06-password-alone-refused.png)

With the code, the administrator is back:

![The policy list after signing in with the password and the code](../screenshots/azure-windows/client-07-signed-in-with-mfa.png)

### The browser test suite passes

The [user-journey suite](../user-journeys.md) ran in Edge on `pal-client` against this server, as a
second administrator made with `create-admin`. All 14 journeys passed, in two runs. Journey 14, which
needs sample approvals, was left out. In an earlier run, the first journey timed out waiting for the
first page in a new Edge profile.

Requests from `pal-client`, one after another over one connection, in milliseconds:

| Request | Count | Median | 99th percentile |
|---|---|---|---|
| `GET /healthz`, which reads no state | 200 | 1.1 | 5.2 |
| `GET /api/v1/groups` | 200 | 1.4 | 5.2 |
| `POST /api/v1/groups`, saved with its audit record | 50 | 4.8 | 9.3 |

## What this run does not show

- **Agents.** No agent was enrolled. The console does not show enrolled devices or their events yet,
  so its fleet figures are zero
  ([known limits](../../crates/palisade-server/README.md#not-here-yet)).
- **A release build.** The server was built for this run from the source of this change with the GNU
  Windows toolchain. Releases do not include a Windows server yet.
- **Production database security.** PostgreSQL ran on the same machine without TLS. Across machines,
  keep `tls = "verify-full"`.
