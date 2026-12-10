# Fleet lab

The fleet lab ([#240](https://github.com/jusso-dev/palisade/issues/240)) extends the
[Windows integration harness](testing.md#windows-integration-harness) (#26) from one VM to a
fleet. One command brings up N enrolled Windows VMs, and a console on another machine, across
the LAN or a private overlay network, manages them through the server API. This shows that
central management works for a fleet, not just for one machine.

Real VMs need a local hypervisor (QEMU/KVM on Linux, the Windows hypervisor, or the ARM64
desktop virtualization back end), a base image built with `cargo xtask vm image build`, and the
agent package from `cargo xtask dist --msi`. Hosted CI runners cannot do this, so CI runs
[the smoke test](#hosted-runner-smoke-test) with fake agents instead.

## Commands

```sh
cargo xtask dist --msi
cargo xtask fleet up --count 5 --msi target/dist/x64-0.1.0/Palisade-0.1.0-x64.msi
cargo xtask fleet status
cargo xtask fleet console-check
cargo xtask fleet exec fleet-block-fixture
cargo xtask fleet down
```

| Command | What it does |
|---|---|
| `fleet up --count N [--os win11-24h2[,server2025]] [--server local\|<url>] [--network nat\|bridged\|overlay]` | Clones N VMs from the harness image (the disk its `clean` snapshot was captured from) as copy-on-write overlays. Names them `pal-<tag>-01` to `pal-<tag>-NN`, where `<tag>` is six random hex digits unique to the lab, so two labs in one group never share a hostname. Installs the agent package silently, turns on its runtime event sink (`[local_events] enabled = true` in `agent.toml`) and enrols it with a lab registration code. Then waits until the API shows every device online (default `--timeout 900` seconds). `--os` takes a comma-separated list and assigns the images in turn |
| `fleet status` | A table of hostname, device ID, agent version, policy revision, mode, connected-via (network profile and the source address the server saw) and last check-in. It exits non-zero unless every device is online |
| `fleet exec <scenario>` | Runs a harness scenario (from `tests/vm/scenarios/`, or a YAML path) on every lab VM in parallel, in place. Writes `runs/<scenario>-<time>/report.md` (a new directory for every run) with the network profile, N, timings and a link to each VM's evidence folder. A member without a VM fails the run. `up`, `exec` and `down` hold `lab.lock` in the lab directory, so only one of them uses a lab at a time |
| `fleet down [--keep]` | First revokes the lab registration code it created and checks that it is no longer active, so no lab device can enrol after that. Then it deregisters the lab's own devices (`POST /api/v1/devices/{id}/revoke`, the same revocation the #57 uninstall flow ends in): the recorded device IDs, and later enrolments of a lab hostname (which carries the lab's tag) in the lab's group, never an older or another lab's device. Then it destroys the clones, stops a local server and deletes the lab's secret files. If a remote server cannot be reached, or a VM cannot be stopped or destroyed, it says so, exits non-zero and keeps `fleet.json` (and the operator token) so you can run it again. `--keep` stops the VMs but keeps their disks |
| `fleet console-check` | The remote console check ([below](#remote-console)) |
| `fleet smoke [--count N]` | The hosted-runner smoke test ([below](#hosted-runner-smoke-test)) |

Real VMs use the QEMU/KVM back end: it is the one that gives guests the lab's server forwards
and bridge, so `fleet up` refuses the other back ends.

The lab's state is in `--lab` (default `target/fleet-lab`): `fleet.json` lists the VMs, the
server, and the paths of the lab's secret files. It never holds a secret itself.

## Servers

`--server local` (the default) builds and starts `palisade-server dev-server` on this host with
a short check-in interval (15 s), so a lab converges in seconds. The lab then creates its own
registration code for the development group, limited to N enrolments and valid for a day.
`fleet down` revokes it.

`--server https://host:port` targets an existing server. Give it files, never values:

| Option | File holds |
|---|---|
| `--token-file` | An operator API token with `devices:read`, `devices:write`, `health:tenant_read` and `policy:read`, plus `enrol:read` and `enrol:write` with `--group` |
| `--ca-pin-file` | The server's CA pin, `sha256/...`, as agents pin it |
| `--ca-file` | The server's root CA certificate (PEM), when it is not in the system's roots |
| `--code-file` | A group-scoped registration code, which you created (#223) and later revoke yourself. Or omit it and give `--group <uuid>`, and the lab creates a code limited to N enrolments, then revokes it on `down` |

## Network profiles

| `--network` | Guests reach | Use it for |
|---|---|---|
| `nat` (default) | Only the local server's two ports. The hypervisor's restricted user network (`restrict=on`, no egress) forwards `palisade-lab:<port>` in the guest to the server on the host's loopback | One host. Only works with `--server local` |
| `bridged` | A host bridge (`--bridge br0`) on the LAN. Windows Firewall in each guest blocks every outbound connection except to the server's addresses and any `--allow-egress` networks. Outbound allow rules already in the image are disabled first, except DHCP and IPv6 neighbour discovery, and guest DNS is blocked: a hosts entry names the server, so the server's name must resolve on the host running `fleet up` (or use its IP address); `--allow-egress` networks are no substitute. Provisioning then checks the effective policy, Group Policy included, and stops if any profile allows outbound or any other outbound allow rule is in force. Each guest's bridge NIC gets its own random, locally administered MAC address, kept across restarts | A server or console on another machine. A local server needs `--bind <addr>` and `--server-name <name>` so other hosts can reach it by a name in its certificate |
| `overlay` | As `bridged`, on a bridge connected to an overlay network you have already set up, such as a WireGuard-based mesh VPN. Add the overlay's range with `--allow-egress 100.64.0.0/10` | A server reachable only on its overlay address |

`--bridge` is refused with `nat`, which joins no host network.

The lab never installs or configures a VPN client in a guest. When guests have to join the
overlay themselves, give `--guest-bootstrap <script.ps1>`. Each guest runs this PowerShell
script as an administrator before the egress rules and the agent are installed. The script
must join the guest to your overlay and must not print credentials. The lab copies the script
in, runs it and deletes it. Any credentials the script needs are your responsibility: fetch
them in the guest from your own secret store, and do not put them in the script file.

`fleet status` checks reachability from the server's side: the "connected via" column shows the
address of each device's latest check-in. To check from inside a guest, `pal agent diag
connectivity` (#239) works once that command ships.

## Remote console

`cargo xtask fleet console-check` is a scripted console. Run it on a second machine with the
server URL, a token file and, for a private CA, the root certificate. It does four things through
the server API and checks each against its target:

| Step | Target | Passes when |
|---|---|---|
| List devices | `--sla` (60 s) | `--expect` devices are online |
| Set group mode to audit | `--sla` | Every device reports the new revision, in audit |
| Publish a deny rule | `--sla` | Every device reports the next revision, in enforce. The rule denies the SHA-256 of the benign lab fixture |
| Remote check-in | 30 s | Every device runs the signed `ForceCheckIn` command that `POST /api/v1/devices/{id}/check-in` queues (the server nudges it over its push stream), and checks in after running it. The check follows each returned `command_id` with `GET /api/v1/devices/{id}/commands/{command_id}`: a check-in counts only once it is later than the server time the device acknowledged running the command, so a periodic check-in that happened first does not |

```sh
cargo xtask fleet console-check --server https://lab.example:8443 \
  --token-file ~/lab/operator.token --ca-file ~/lab/root.crt --expect 5 \
  --group <lab-group-uuid>
```

A machine with the lab's `fleet.json` reads the group from it. On any other machine,
`--group` is required unless the lab uses the development group: without it the check looks
at the development group and does not see the lab's devices.

The devices online at the first step are the ones every later step must reach: each must
converge, and each must run its check-in request and check in after it. A device missing from a
later listing fails the step: it is never dropped from the count.

On a development server, it publishes with `POST /api/v1/dev/policy`, which needs a
`policy:write` token and targets the development group only: for any other `--group` the
publish steps fail without publishing. The `fleet-admin.token` that `dev-server` writes has that scope, and the
unauthenticated `/dev/v1/*` routes answer loopback callers only. Against a production server,
publish from the web console. Then `fleet status` shows the new revision on every device.

The same steps in the web console: open **Devices** and check that all N lab devices are
online. Set the lab group's mode under **Groups**. Publish the policy with the deny rule under
**Policies**. Then request a check-in from a device's page, and watch its last check-in time
change.

Then `cargo xtask fleet exec fleet-block-fixture` runs on every VM. It drops the benign lab
fixture as a standard user, runs it and expects it to be blocked, with a `blocked` decision in
the agent's runtime event sink (`%ProgramData%\Palisade\events\events.jsonl`) and no marker
file. The sink records what the agent decided at run time; `pal agent events tail` lists only
`explain` traces, so it is not evidence that the fixture ran. The report links each VM's evidence: agent log, event queue and event logs.

## Hosted-runner smoke test

`cargo xtask fleet smoke --count 5` runs in the CI `e2e` job on `ubuntu-latest` (never on a
cloud build service). It starts a dev server and five fake agents
(`palisade-agent --console` with `COMPUTERNAME=pal-<tag>-NN`, enrolling through the same
environment the service gets). Mock VMs stand in for the guests. It then checks:

1. `up`: all five are online, with distinct device IDs.
2. `status`: every row is online.
3. `exec`: a scenario passes on all five mock VMs, each with evidence.
4. `console-check`: every step passes within its target.
5. `status`: every device runs the published revision.
6. `down`: no device is still enrolled, no lab code is active, and no lab secret file or disk is
   left. No collected file holds the token or the code.

`--out` (default `target/fleet-smoke`) must be empty, new, or an earlier smoke run's output,
which is replaced. Any other directory is refused, never deleted.

## Scale

The target for a real lab is 10 VMs on a 64 GiB workstation host, at the default 4 GiB per VM
(`--memory-mib`), with copy-on-write overlays on one base image. `--count` is capped at 64.

The enrolment limit is 10 per source address per minute (#223). Every `nat` guest enrols from the
host's address, so a local lab server raises it (`dev-server --enrol-rate`). Behind a NAT, a
production server needs the same change, or an operator who enrols guests in batches.

The 1,000-simulated-agent load (#29) on top of the VMs, and the 5-VM run in 15 minutes on a
real hypervisor, are local checks that have not been recorded here yet. Record them, with the
host and timings, in the `report.md` of a run.

## Safety

These rules come from the harness (#26):

- **No egress by default.** `nat` guests reach only the server's ports. `bridged` and `overlay`
  guests reach only the server's addresses and the networks you allow.
- **Benign fixtures only.** The lab fixture is a text marker, and the published rule denies only
  its hash.
- **No secret on a command line or in a log.** Operator tokens and registration codes are read
  from `*_file` paths and kept in mode-0600 files in the lab directory. They reach `curl` in a
  config on standard input, and a guest as a file that it deletes after reading. The registry
  environment that carries the code to the service is removed once the device has enrolled.
  The package is installed without `ENROLL_TOKEN`. Every collected file is scrubbed of the
  token and the code.
- **Disks are deleted** on `down` unless you give `--keep`.
