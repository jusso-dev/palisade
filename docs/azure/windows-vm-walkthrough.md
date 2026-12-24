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
2. **Create the certificates, secrets and `server.toml`:**

   ```powershell
   .\palisade-server.exe init --out-dir C:\Palisade `
     --admin-host console.palisade.internal --agent-host agents.palisade.internal
   ```

   Back up `secrets\management-kek.key`. The server cannot read its stored state without it. Move
   `tls\root-ca.key` to offline storage.
3. **Restrict the secret files** to SYSTEM and Administrators
   ([rules](../../crates/palisade-server/README.md#secret-files)):

   ```powershell
   icacls C:\Palisade\secrets /setowner "*S-1-5-32-544" /T
   icacls C:\Palisade\secrets /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F"
   ```

4. **Create the database roles** with
   [`bootstrap.sql`](../../crates/palisade-server/sql/bootstrap.sql), and set their passwords.
5. **Check `server.toml`** with `.\palisade-server.exe check-config -c C:\Palisade\server.toml`. To change a
   setting, use Windows paths in single quotes, such as `ca_file = 'C:\Palisade\tls\db-ca.crt'`.
6. **Create the schema and the first administrator.** This also creates the root tenant:

   ```powershell
   .\palisade-server.exe migrate up -c server.toml
   .\palisade-server.exe create-admin -c server.toml --username breakglass-admin `
     --email secops@corp.example --password-file secrets\breakglass.password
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

## Windows 11 on x64 and ARM64

A run on 24 December 2026, with the server deployed by [`deploy.sh`](deployment-guide.md) and two clients
with Secure Boot on. Both ran the unsigned `main-snapshot` package of version 0.1.0 at first.

| | x64 | ARM64 |
|---|---|---|
| System | Windows 11 Enterprise 25H2 | The same |
| Size | `Standard_D4s_v6` | `Standard_D4ps_v7` |
| Install and enrol | 7 s | 5 s |
| From **Enforce** in the console to blocking | 26 s | 11 s |
| Upgrade to a later build while enforcing | 13 s | 9 s |
| Upgrade while the server cannot be reached | 10 s | Not tried |
| Quarantine, and release | 21 to 59 s, and 53 to 60 s | 22 s, and 44 s |
| Remove: without a token, and with one | Refused, and 5 s | Refused, and 7 s |

What ran and what did not, on both unless it says otherwise:

| Program | Audit | Enforce |
|---|---|---|
| Allowed by its SHA-256 hash | Runs | Runs |
| Allowed by its folder | Runs | Runs, once ordinary users could no longer write to the folder |
| Not allowed, unsigned | Runs, reported | Blocked |
| Not allowed, an x64 program on ARM64 | Runs, reported | Blocked |
| Not allowed, a .NET library | Loads, reported | Blocked |
| Not allowed, a PowerShell script | Full language, reported | Constrained language |
| Windows' own programs | Run | Run |

On ARM64, blocking was active again right after a restart, and everything ran again after the agent was
removed. The console and the agents used separate server processes, so a change waited for the agent's next
check-in, about a minute at most.

The run found three faults, which are fixed:

- An upgrade could hang for four minutes and roll back, because Windows took a slow stop of the agent for a
  crash and restarted it.
- The console did not say that a computer that enforces accepts a new installer only from the agent's
  `data\update` folder.
- With this database (`Standard_B2s`), the server could not store the x64 computer's first list of 29,000
  files within the 30 seconds that a request may take. It started over for 90 minutes, and changes of policy
  waited behind it. It now takes a few seconds.

## What this run does not show

- **Agents.** No agent was enrolled in the first run, so its fleet figures are zero. A later run enrolled two
  Windows Server 2025 machines with the installer, blocked programs on them, and moved, quarantined,
  upgraded and removed them from the console
  ([how it works](../architecture/console-fleet.md)). Windows 11 is [above](#windows-11-on-x64-and-arm64).
- **A release build.** The server was built for this run from the source of this change with the GNU
  Windows toolchain. Releases do not include a Windows server yet.
- **Production database security.** PostgreSQL ran on the same machine without TLS. Across machines,
  keep `tls = "verify-full"`.
