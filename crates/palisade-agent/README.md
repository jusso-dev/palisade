# palisade-agent

The Windows endpoint agent: a Windows service that collects execution events, caches policy locally and drives enforcement.

**Status:** the agent enrols, receives signed policy, watches the device and, on Windows 11 22H2 and Windows Server 2025 or later, enforces the policy with the operating system's own code integrity policy ([OS-native enforcement](#os-native-enforcement)). The kernel driver ([#8](https://github.com/jusso-dev/palisade/issues/8)) that would enforce what the OS format cannot express does not exist yet; those rules are reported as not enforced. Parent epic: [#4](https://github.com/jusso-dev/palisade/issues/4).

## Running

```sh
palisade-agent --console [--config <path>]   # foreground, any OS, stop with Ctrl-C
palisade-agent --service [--config <path>]   # Windows only, started by the service control manager
palisade-agent --simulate [--scenario <path>] # development builds only: the fake agent, see below
palisade-agent --stash-enroll-token=<token>  # Windows; run by the installer as SYSTEM (#57)
palisade-agent --seal-image                  # Windows; seal a golden image before capture (#68)
palisade-agent --remove-native-policy        # Windows; take away the OS policy the agent deployed
pal agent health [--json]                    # read the installed agent's latest health check (#67)
pal agent explain <file|pid> [--user <sid>] [--json] # evaluate a file or running Windows process
palisade-agent --show-config [--config <path>]          # the effective configuration, secrets redacted
pal agent diag collect --out <path>          # encrypted archive, prompts for a passphrase
```

`pal explain` and `pal agent explain` accept the same options. Pass
`--user S-1-5-21-1-2-3-1001` to preview the file for that SID. Other user
and session facts stay unknown. The preview uses the current policy and
leaves decision history untouched.

On Windows, a bare decimal selects a running PID. Use a path such as
`.\123` for a numeric filename. The PID command requires an enabled local
Administrators membership or SYSTEM. It evaluates the current file at the
process's OS-reported image path and labels the preview with PID and creation
time. It checks that identity again before returning. When available, the
process token supplies user and session facts. `--user` replaces those facts
with the supplied SID. Command-line facts require the installed policy's
capture setting. The command reads the current policy and keeps previews
separate from historical execution events.

Without `--config`, the agent reads `%ProgramData%\Palisade\agent.toml` on Windows if it exists, and uses built-in defaults otherwise. If the file exists but is invalid, the agent does not start. The OS-native policy keeps enforcing while it is down ([ADR 0012](../../docs/adr/0012-fail-open-vs-fail-closed-defaults.md)).

## Configuration

Strict TOML. Unknown keys, wrong types and out-of-range values are errors. The file is limited to 64 KiB.

```toml
fail_mode = "fail_open"               # or "fail_closed"; see below
safe_mode_behaviour = "audit_only"    # "enforce_cached" | "audit_only" | "disabled"

[runtime]
worker_threads = 4                    # 1..=64; default min(4, cores)
max_blocking_threads = 8              # 1..=256; file I/O and hashing pool

[log]
level = "info"                        # "error" | "warn" | "info" | "debug" | "trace"
files = 10                            # 1..=100; log files kept, the current one included
file_size_mib = 10                    # 1..=1024; size limit of one log file

[compliance]                          # install-time only; applies at restart
enabled = true                        # endpoint compliance probes (#210)
interval_hours = 12                   # 1..=168; also run at agent start
```

For server-requested diagnostics, provision a `[support_bundle]` table in the installed `agent.toml`. Set `tenant` to the enrolled tenant UUID and `public_key` to its X25519 support public key (`pal-support-pub1:<base64>`). Restart the agent after provisioning or rotation. A `CollectDiagnostics` request must carry that same key and the agent must be enrolled in that tenant. A missing or mismatched recipient produces a refusal before collection. Only the public key belongs on the endpoint.

On Windows the agent logs to standard error and to `%ProgramData%\Palisade\logs\agent.log`, which rotates by size to `agent.log.1` and onwards; with the defaults the log takes at most 100 MiB. The installer creates the directory with its ACL. If it is missing, the agent logs to standard error only. The level can change while the agent runs (on `PARAMCHANGE`); a change of rotation applies at the next start.

`fail_mode` defaults to `fail_open` for M1. That is a security trade-off: while the agent's decision engine is unavailable, agent-side decisions allow, and the kernel-enforced OS-native policy stays the baseline ([ADR 0002](../../docs/adr/0002-enforcement-strategy.md)). Enforcement components (#113) consume the setting.

The effective configuration has four layers, lowest priority first: built-in defaults, this file, the agent settings delivered with policy (#61), and local overrides in `%ProgramData%\Palisade\overrides.toml`. `settings::resolve` merges them and records where each value came from; `Effective::render` is the text `palctl config show` prints, with secret settings redacted. Overrides apply only while the policy sets `allow_local_overrides = true` and only if the file and every folder above it can be written by SYSTEM, Administrators and `TrustedInstaller` alone; otherwise they are ignored and reported. A policy layer or overrides file that would make the configuration invalid is dropped and reported, never fatal.

Advanced settings (`agent.advanced.*`, delivered with policy) are checked against `settings::ADVANCED_SCHEMA` (name, type, range, default, whether secret). Unknown keys are logged and ignored; a wrong type or out-of-range value is logged and replaced by the default. The policy cache (#61) supplies the policy layer when it lands; until then the agent runs on the first two layers.

## Design

- `subsystem`: the `Subsystem` trait (`name`, `criticality`, `dependencies`, `run`, `health`, `start_timeout`, `stop_timeout`). A run calls `set_ready` once initialised, works until `stopped()` resolves, and returns by the given deadline.
- `supervisor`: starts subsystems in dependency order, which must be acyclic. A subsystem's dependents wait until it is ready. A run that fails is restarted with exponential backoff from 1 s to 5 min. Failure means an error, an early exit, a panic or a start timeout. A panic is contained in that subsystem's task. Three panics within 10 minutes mark the subsystem `Failed`. Shutdown runs in reverse order within a budget, and subsystems that miss their deadline are aborted.
- `lifecycle`: the agent states (`Starting`, `Running`, `Degraded`, `SafeMode`, `Updating`, `Stopping`, `Stopped`, `FailSafe`) and the legal transitions between them. A permanently failed critical subsystem forces `FailSafe`, and only stopping leaves it.
- `host`: the tokio runtime (ADR 0009), logging to standard error with a level that can change at run time, the panic hook, the `config` subsystem and the console run loop.
- `clock`: the `clock` subsystem. It compares the wall clock with the monotonic clock every 30 s and on `TIMECHANGE`, and reports a disagreement of more than 5 minutes as a clock jump (ISM-0988). A suspend and resume starts a new baseline instead.
- `bootstrap`: the enrolment bootstrap the installer hands over (#57). `--stash-enroll-token=<token>`, which the installer runs as SYSTEM, and the handoff file `%ProgramData%\Palisade\enroll.token`, taken over at start, both end in one machine-scope DPAPI-protected copy in the SYSTEM-only data folder, and only if that folder (and the handoff file) can be written by SYSTEM and administrators alone; anything else is refused and deleted (ADR 0018). The token is never logged and is wiped from memory. `Bootstrap` (the install-time settings from `HKLM\SOFTWARE\Palisade\Agent`, and whether a token is waiting) is what enrolment (#223) starts from; it reads the token with `load_token` and deletes it with `consume_token`. See [docs/packaging.md](../../docs/packaging.md#enrolment-token).
- `profile`: the platform profile (#68): product type (client, server, domain controller), Server Core, session host role and multi-session client edition, read from the registry, and the device class (`Workstation`, `Server`, `MultiSession`) the budgets of #65 key on. Server Core turns off the interactive helpers (notifier, session helper). An unreadable fact never switches a feature off. Logged at service start.
- `image`: golden images and clones (#68). `--seal-image` removes the per-device identity and event queue and keeps the policy cache and inventory; `identity_state` compares the machine GUID with the seal and with the machine the identity was made on, and never lets an identity from another machine be used (`SealedTemplate`, `FirstBootClone`, `CopiedIdentity`, `Unknown`). See [docs/packaging.md](../../docs/packaging.md#golden-images-vdi-and-clones).
- `boot`: safe-mode detection, from `HKLM\SYSTEM\CurrentControlSet\Control\SafeBoot\Option`. In a safe-mode boot the agent reports `SafeMode` instead of `Running` or `Degraded`, and enforcement applies `safe_mode_behaviour`. A registry read that fails counts as a normal boot, since safe mode can only relax enforcement.
- `dev_posture`: developer-feature posture (#169): OS developer mode, and the running boot's test signing, kernel and boot debugging and disabled integrity checks (from `SystemStartOptions`), hypervisor-enforced code integrity and the vulnerable-driver blocklist, read from the registry. An unreadable setting is unknown, never off, so the E17 posture assessment flags it on non-developer devices.
- `facts`: the bridge from a file's `palisade_fileid` identity to the facts policy evaluates (#318, #328). `from_identity` maps hashes, every signature (embedded and catalog) with its chain's names, thumbprints, TBS and key hashes, EKUs, keys and digests, the version resource, PE and installer facts, and the final path with its volume and ACL facts, and reports which fact classes the record covered so the engine asks for the rest. It fails closed: a fact fileid did not compute is absent, a partial signature list is unknown rather than short, only a signer fileid counts usable is trusted (never one resting on SHA-1, revoked, or expired without a trusted timestamp), and a path is trusted only on a fixed local volume with proven ACLs. It lives here, not in `palisade-policy`, because fileid's graph reaches `windows-sys`, which policy may not depend on. The execution path that calls it comes with #58, #59 and #113.
- `inventory`: the file inventory model (#60). `InvEntry` records a file by volume serial and file ID, with its path and last 10 paths, an identity summary, first-seen, last-modified and last-executed times, how it was found, and its state. `InventoryStore` is the storage trait ADR 0007 asks for until its store spike, with a SQLite write-ahead log on installed Windows agents and `MemoryStore` in simulations. The database at `data/inventory/inventory.sqlite3` commits scan checkpoints and applied journal positions with their file entries. The agent keeps two daily compact snapshots. Recovery from a damaged database checks each snapshot, then reconciles every volume against the filesystem. `track` gathers changes per file for 2 s and until the file is closed (at most 60 s), applies them (new files, content changes, renames with history, deletes kept for the retention period, security changes) and says what each needs next. A change marks the entry stale, or its location unassessed, as soon as it is seen, so an old identity is never used while a file is rewritten. A location not assessed counts as user-writable. `changes_from_journal` maps change-journal records to changes. `engine` runs one volume: the initial scan in batches, keeping candidates (phase 1 drops content that cannot run code), saving a checkpoint every 10,000 files or 30 s so a restart resumes, and asking a `Throttle` before each batch (the #65 budgets plug in there); then journal polling from the saved cursor. A replaced or wrapped journal, or a lost cursor, reconciles the volume: a full rescan that marks files no longer listed as deleted and identifies known files again. The `inventory` subsystem (non-critical, after `config`) runs it on a blocking thread over every fixed NTFS or ReFS volume on Windows, reading each file by its ID and keeping an identity only if it describes that ID (T-agent-13). Its health is `Degraded("Baseline: scanning …")` until every volume's first scan is complete. Volumes without a journal are rescanned daily. Off Windows it has no volumes.
- `control`: OS notifications as `HostEvent`s (session, power, parameter and time changes, and `UnlockRequested`), which every subsystem can follow through `SubsystemContext::host_events`, and the `TamperGuard` trait that decides whether `STOP` is offered.
- `tamper` (#220, #222): stop protection and break-glass unlock. On an enrolled device the service uses `tamper::Guard`, which offers `STOP` only during an unlock session opened by a server-signed token (`palisade-agent --unlock-stop=<token>` or `--unlock-uninstall=<token>`, which the installer runs with `UNLOCK_TOKEN`). The token is verified offline against the trust set; its nonce and the session are written to the sealed break-glass state (`tamper.state`) before it takes effect, so it works once. The session is timed on the monotonic clock and ends on expiry, resume from sleep, or any restart; a session found open at start is reported as ended, never resumed. The same state keeps the trusted-time floor of ADR 0018 (raised only by counted monotonic time and server-anchored time), which every token's end must exceed. Before enrolment there is no trust set, so `STOP` stays allowed (`AllowStop`). While protection is on, the `tamper` subsystem also verifies the security of the install and data folders, the settings key and the two services at start and every 5 minutes, and repairs drift (`tamper::harden` has the rules: only SYSTEM, Administrators and `TrustedInstaller` may change the folders and the key, and Administrators may not reconfigure, pause or delete the services), plus the services' SID type, restart actions (1, 5 and 30 s, one-day reset) and non-crash failure flag. `tamper::keys` makes and seals the policy cache's record key. Tamper events (`tamper.maintenance.*`, `unlock.*`, `uninstall.blocked`, `tamper.detected`) go to a bounded `TamperSink`, as `agent.tamper`, until the event pipeline (#63) takes them.
- `service` (Windows): the service control manager integration. It handles `STOP` (20 s budget, offered only while the tamper guard allows it), the unlock signal (user control 200), `PRESHUTDOWN`/`SHUTDOWN` (10 s budget), and turns `POWEREVENT`, `SESSIONCHANGE`, `PARAMCHANGE` and `TIMECHANGE` into host events. `PARAMCHANGE` makes the `config` subsystem read the configuration again; a reload that fails keeps the current configuration.

### Policy cache

`policy_cache` (#61) decides which policy the agent enforces and activates new bundles, following ADR 0007 and ADR 0018. The decisions themselves (what loads at startup, whether a bundle is accepted, the anti-rollback record and staleness) are `palisade_proto::policy_bundle` (#304); this module does the file I/O in the required order and swaps the evaluator.

- Files: `active`, `previous` (last known good) and `pending` in the SYSTEM-only store directory, each written to a temporary file, flushed, then renamed over its target with write-through (`MoveFileExW` with `MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH` on Windows), and the anti-rollback record copies (`RecordStore`).
- At rest (#326): `PolicyStore::sealed` seals every cache file with AES-256-GCM (`palisade_proto::policy_bundle::at_rest`, through `ring`) under a data key. Its keyring is protected by a `Protector` (machine-scope DPAPI on Windows through `ffi`, `MemoryProtector` elsewhere) and persisted with its seal count before every seal. Nonces are random and drawn inside the seal call; each key seals at most 2^32 times, then rotates (ADR 0017). The opened bytes are still the signed envelope and are verified as before; a file that does not open is unreadable. A keyring that is lost or does not unprotect is replaced, so old files count as unreadable and the cache falls back without trusting them. `ProtectedRecordStore` keeps the record copies DPAPI-protected in separate `RecordSlot`s (a file and an `HKLM` registry value on Windows); a copy that does not unprotect reads as corrupt and is reported.
- Startup: deletes a leftover `pending`, loads `active` if it verifies and is at or above the floor, else `previous` under the one-step exception, else the built-in emergency policy once a policy was ever accepted (it allows only OS-publisher binaries in the protected OS locations, through the agent's `system_baseline`, and Palisade's own images pinned by hash and publisher, and blocks the rest; enforce mode, or audit mode with `PolicyEmergencyUnenforced` health under `native_only`; it never touches the installed native policies), else the first-install policy (audit mode). A bundle that does not decode, validate or compile is refused like an unsupported schema, and the next candidate is tried.
- Activation (`PolicyCache::activate`): verify and compile in memory, write `pending` and read it back, copy the verified bytes of the running `active` to `previous`, clear the record's fallback, rename `pending` over `active`, raise the floor, then swap. A failure before the rename leaves the running policy in force, on disk and in memory. A rollback is a new, higher version from the server (#225); there is no rollback flag.
- Evaluation: `PolicyCache::current()` returns the running `Active` from an `ArcSwap`. A decision holds it to the end, so a swap never mixes two policies, and the `Verdict` names the `policy_version` and bundle hash that decided.
- Offline: staleness (no bundle within `policy.stale_after`, 7 days by default, or past `expires_at`) is reported as `PolicyStale` health and never relaxes anything. `PolicyCache::mark_current` restarts the window on a check-in. Deltas are rebuilt into a full bundle envelope (`rebuild_from_delta`, through `envelope::rebuild`), which carries the delta's signatures and is verified as a whole before activation.
- Verification: each cache file is a signed bundle envelope (#325). `SignedEnvelopes` runs `palisade_proto::policy_bundle::envelope::verify` against the device's trust set (shared in an `ArcSwap`, so a trust-set update swaps it whole) at trusted time, before anything past the bundle header is decoded. An accepted bundle loads in one step (`palisade_policy::bundle::load`, then `Engine::from_loaded`) with its inlined library sets and, when the agent reports them, its `system_baseline` facts.
- Re-verification (`PolicyCache::reverify`, every 15 minutes by default): the running bundle's bytes in memory are checked against the hash they were loaded with, the envelope against the trust set at trusted time, and the cache file on disk against the bytes in memory. A bundle that no longer matches or passes is reloaded as at startup (failing closed onto `previous` or the emergency policy); a changed file is rewritten from the verified copy. Both raise `agent.tamper`.
- Events: activation, rejection, startup findings, the emergency policy (with whether it is enforced), staleness and tamper go to a `PolicyEventSink`. The host connects the cache to the event pipeline (`pipeline::intake::PolicySink`), which turns each one into its canonical event; `BoundedSink` remains for tests.
- Seams: enrolment (`comms`, #223) supplies the target and trust set, and #220's protected store the record key; until both are wired the host registers an unenrolled cache that runs the first-install policy. Encryption at rest, the emergency policy content and periodic re-verification are #326.

### OS-native enforcement

`native` enforces the active policy with the OS's code integrity policy ([ADR 0002](../../docs/adr/0002-enforcement-strategy.md), #88 to #91). The kernel applies it, so it blocks before a program starts and goes on while the agent is stopped. The `native_policy` subsystem (Windows, non-critical) compares the policy cache and the device's mode with the OS every 5 s:

| The agent has | The OS policy |
|---|---|
| a verified policy in `enforce` | blocks |
| a verified policy in `audit`, `learning` or `monitor` | audits: nothing is blocked, and the OS log shows what enforcing would block |
| a policy in `disabled`, no policy on a device that is not enrolled, or `policy.native = "off"` | is removed |
| a verified policy that cannot be deployed | stays the last one that could, and is still put back if someone removes it |
| the emergency policy, or a policy still being loaded | stays as it is (ADR 0018) |

- **Compiling** (`native::compile`). One base policy per Palisade policy, built by `palisade_policy::native`'s planner for the detected OS. It always allows the OS's own components, certified drivers and store applications by their signers, and Palisade's installed programs by hash and by the install and update folders, which only administrators can write, so an upgraded agent starts before its new hashes are known. A deny that would stop the machine or Palisade is left out and reported. Unknown files are blocked, allowed, or allowed only from folders users cannot write, as a catch-all rule or else `unknown` says. The kernel has one default for all user-mode files, so a catch-all rule with conditions, a scope, a time limit or only some object types is reported and never widened. Unknown drivers are blocked only with `unknown.driver_boot_policy = enforce`.
- **Folders** in path rules: the kernel knows `%OSDRIVE%`, `%WINDIR%` and `%SYSTEM32%`. `%PROGRAMFILES%`, `%PROGRAMDATA%` and `%PUBLIC%` are replaced by this device's folders, all of them where there are several. Variables that differ by user, such as `%USERPROFILE%`, are reported. The OS ignores an allow by path for a file in a folder that users can write.
- **Files a rule means** (`native::resolve`). An approval by `hash.sha256` names the whole file, but the kernel checks a program by its signed-image hash, and it knows publishers by certificate, not by name. The agent looks the files up in its inventory, and in what the OS just stopped, and puts the image hash or the publisher's certificate in the policy. A publisher counts only if its signature chains to a root in the policy's `settings.file_signing`; a file with several signatures counts for each. One compilation reads up to 512 files, and the next ones go on until all are known. An approved program the device has never seen is therefore blocked the first time it runs and allowed seconds later; `hash.authenticode_sha256` avoids that.
- **Software of the machine's host** needs rules like any other. A cloud VM's guest agent is signed by its vendor, not as an OS component: without a rule, parts of it are blocked, and remote commands through the cloud provider may stop working. Look at the audit events before enforcing.
- **What the OS cannot check** is reported, never dropped: parent process, command line, user, time limits, a path combined with a publisher, and so on. `pal agent health` lists each rule with the reason and the effect, the log has a `native.rule_not_enforced` line for each, and the subsystem is degraded while the policy enforces.
- **Scripts and installers** are enforced by their OS hosts under the same policy. PowerShell runs unapproved scripts and all interactive commands in Constrained Language Mode. If the policy does not enforce every script type, script enforcement is off for all: the OS has one switch.
- **Deploying** (`native::enforcer`). The OS policy tool activates a policy without a restart. The first 30 minutes of a new enforcing policy (`policy.native_soak_secs`, at least 120) are a trial: it stays once Palisade's programs start, the OS applies it, and the agent has reached the server at least a minute after the policy came into force. Otherwise the previous policy comes back: at once if it blocks Palisade or a file in the system folder, if the OS fell back to audit mode at start, or after three starts; and at the end of the trial if the server was never reached. The OS does not replace a policy by an older version of itself, so a rollback or repair removes a newer one first, and the bad policy goes even if the one before it does not come back at once. A policy that failed is tried again when it changes, or after an hour if only the server was missing. New files for the same rules need no new trial, but anything that makes the native policy stricter does, even in the same bundle. If the device had no server before that, a trial without faults is enough.
- **Boot safety.** Every policy sets the OS options for boot audit on failure and the advanced startup menu. With the first, a policy that blocks a driver the machine needs to start puts itself in audit mode for that start; the agent then rolls it back. An attacker who could use either could also delete the policy, which is unsigned.
- **State** is in `data/native`: what is deployed, the trial, and three previous policies. It is written before the OS changes, so a restart in the middle of a deployment finds a policy on trial and the one to go back to. A restart or reboot carries on from it. A policy file an administrator removed or changed is put back within a minute, with an `agent.tamper` event. Only policies that carry Palisade's mark, or that the state says Palisade deployed, are ever touched.
- **Uninstalling.** The agent's `--deregister-uninstall` checks the authorisation (an unlock token, or the server's release of the device), removes the policy, and only then tells the server. A lock in `data/native` keeps the service and the uninstall from changing policies at the same time. If the policy cannot be removed the uninstall stops, and the service carries on.
- **Events.** A block is an `exec.decision`, `library.decision`, `script.decision` and so on with outcome `blocked`, from the OS log, with the Palisade policy and the rule that denied it, or `implicit_deny` if nothing allowed it. The hash of the policy file in the OS record says which version decided; without it the event names the policy only. The agent's own evaluation stays silent about a decision only while the OS has the same version of the policy and its log is being read.

Older OS builds cannot load a policy without a restart, so one could not be rolled back. The agent does not enforce there, and says so in health. `palisade-agent --remove-native-policy` removes the policy by hand; see [If a policy locks you out](../../docs/dev/windows.md#if-a-policy-locks-you-out).

### Server communication

`comms` (#223 enrolment, #62 check-in) talks to the server with the messages in `palisade_proto::comms`, in the JSON encoding ADR 0015 names for the fallback. The optional gRPC `StreamPush` call delivers nudges over HTTP/2.

- TLS (`comms::tls`): the restricted `ring` provider, the same as the server's `default` profile (TLS 1.3 and 1.2, AES-GCM, X25519/P-256/P-384). The server is authenticated against pinned root keys, never the OS store. Before enrolment the pin is the installed `PALISADE_CA_PIN`. Afterwards each handshake uses the current signed trust set’s server pins, including pin removals. A chain must verify to a root whose SPKI SHA-256 is pinned, with the hostname always checked. Anything else fails as `transport.pin_mismatch` and is not retried on a weaker setting. The client certificate is signed by `LeafKey::sign_tls`, so the device key stays inside its type. #220's TPM-backed key replaces that behind the same call.
- The gRPC push channel starts when a successful authenticated check-in advertises it. Signed `comms.push_enabled` defaults to true. The service publishes a nudge on a new group policy or queued device command. The agent pulls through its ordinary authenticated check-in. After a dropped stream, polling continues while the stream reconnects with jittered backoff and a 30-second HTTP/2 keepalive.
- The HTTPS transport opens one pinned connection per request. Configure up to five routes in signed `policy.settings.comms.endpoints`. An `https://` URL names a direct server. An `http://host:port` URL names a CONNECT relay that tunnels to the enrolled server. Put the preferred route at the lowest `priority`; use `mode = "failover"` for policy order or `"loadbalance"` to sample peers and prefer the lowest observed latency. The next connection can retry a recovered higher-priority route after five seconds. Corporate TLS inspection needs a bypass for these server endpoints. `NO_PROXY` applies to enrolment and direct routes.
- Windows forward proxies can challenge CONNECT with Negotiate or NTLM. The agent prefers Negotiate and uses the service logon's outbound SSPI credentials. The installed LocalSystem service authenticates to the proxy as the computer account on a domain-joined machine. This applies to `PALISADE_PROXY` and proxies selected by WinHTTP, including signed policy's PAC URL. Relay URLs use anonymous CONNECT. After CONNECT succeeds, the agent validates the management server's hostname and tenant pins over the tunnel.
- To qualify NTLM on a domain-joined test VM, configure an existing NTLM-required proxy to allow the VM's computer account and the test tenant's HTTPS endpoint. Run the installed service for one check-in interval with the management endpoint reachable only through that proxy. Match the proxy's successful CONNECT audit event for the computer account to the server's authenticated device check-in. Record the scheme, time and outcome. Authentication headers are unnecessary for this check.
- Enrolment (`comms::enrol`): generates a P-384 device key and posts the signed request. Before storing anything it checks three things: the issued certificate certifies this key, the root key hashes to the installed pin, and the trust set verifies under that root. A rejected code, a source outside the restrictions or a hardware-key requirement stops enrolment until an administrator acts. Rate limits and network failures are retried with backoff.
- Identity (`comms::identity`): the device and tenant IDs, the chain, the pinned root, the two most recent accepted trust sets, the check-in URL and the device key's PKCS#8, sealed in one file by a `Protector` (machine-scope DPAPI on Windows). A missing file means not enrolled. A corrupt or foreign one is an error, never a silent re-enrolment.
- Check-in (`comms::checkin`): posts versions and health over mTLS at the server's interval with ±20% jitter. Failures back off from 1 s up to four intervals, and `Retry-After` is honoured. It fetches a newer trust set and accepts it only through `TrustAnchor::accept`, then persists it with its predecessor before reporting the new version or swapping the TLS and policy verifier pins and keys. On restart the sealed predecessor authenticates a delegated signature on the current set at its original acceptance time. It fetches a newer or different bundle and hands it to `PolicyCache::activate`. A `device_rejected` reply stops check-in and reports unhealthy. Signed `comms.checkin_interval_s` supports 10 to 86,400 seconds and `jitter_pct` controls the symmetric spread. Without signed settings the authenticated server supplies the interval.
- Event upload (`comms::events`): `EventUploader` posts a batch of canonical events to `/v1/events` over the same mTLS client and maps the reply onto the event pipeline's answers (`UpTo(seq)`, `Nothing`, `Throttle`), so the pipeline's `Uploader` (#63) plugs in on top. `deliver_all` sends a fixed list until the server acknowledges all of it; the fake agent uses it.
- File repository (`comms::repo`, [#64](https://github.com/jusso-dev/palisade/issues/64)): each check-in round handles the reply's commands, then negotiates and uploads file identities. The inventory offers the SHA-256 of each present executable it knows (`inventory::files`), and a record is computed only for hashes the server lacks. Only the content-derived part of the `fileid.v1` record goes to the shared repository; the path, owner and writability go apart as this device's observation. Never the file's contents. An uploaded set keyed by hash and library version stops repeated negotiation; the server can reset it. A metered (cellular) connection sends only what the server asked for. A device needs an active, verified policy before it can send binary contents. Retrieval pauses during policy recovery. Signed policies permit executable content by default. Set `policy.settings.file_upload.allowed` to `false` to disable retrieval, add drive-qualified prefixes to `exclude_paths`, or set `require_user_notice` to notify every active interactive Windows session before each verified attempt. A missing session or failed notice delivery refuses the request. Built-in exclusions always protect credential stores, browser profiles, profile dot-folders, registry hives and personal folders. The agent checks the hint, inventory path and final path of the open file, and refuses files with multiple hard links. It verifies the file hash and each chunk before transmission. The default limits are 32 MiB and 10 files per hour. Completed and refused requests are recorded as `repo.file.uploaded` and `repo.file.refused`. The server receives each refusal reason. An upload cut off mid-way is kept (up to 16) and resumes from where the server stands on later rounds, without a new command. A server reset keeps pending server requests uploadable. Identity batches are bounded by encoded size as well as count; identities the server refuses are not counted or marked as held; a refusal that cannot be delivered is reported again next round. The outbox and uploaded set live in memory until ADR 0007's store exists.
- Signed `comms.max_upload_kbps` caps aggregate compressed body bytes across the device in decimal kilobits per second (0 for unlimited). On a successful check-in an upgraded server advertises zstd; old servers continue to receive JSON. Events, inventory and repository POSTs share this negotiation. `heartbeat_only` pauses bulk uploads. On a metered link, `on_metered` accepts `normal`, `heartbeat_only` or `defer`. The server retains queued repository requests until the agent resumes. `inventory_upload_interval_s` and `identity_upload_interval_s` schedule background reconciliations independently.
- Subsystem (`comms::subsystem::CommsSubsystem`, non-critical): offline mode disables comms.
  For initial enrolment the host reads `PALISADE_SERVER`, `PALISADE_CA_PIN` and `PALISADE_REGCODE`.
  An explicit server still requires a valid pin. After enrolment the host can resume from
  `data/identity.bin` alone when MSI recreates the service. The sealed identity supplies the
  check-in URL and device key. Its verified trust set supplies the server pins. Signed policy
  can supply additional routes and PAC settings. The host takes offline mode from `agent.toml`,
  or from MSI's `SKIP_ENROLL` when that file is absent. MSI retains install properties such
  as `SERVER_URL`; this registry value alone cannot enrol a device. Importing a signed
  `CONFIGFILE` writes the agent configuration and stores its secrets separately under DPAPI.
  Its bootstrap URL and CA pin are not service environment variables.
  On upgrade, MSI migrates the service's explicit `PALISADE_PROXY` (HTTP host and port),
  `NO_PROXY`, `PALISADE_CRYPTO_PROFILE`, `PALISADE_TRANSPORT_TRUST`,
  `PALISADE_REQUIRE_HARDWARE_KEY` and absolute `PALISADE_DATA_DIR` into the protected
  64-bit `HKLM\SOFTWARE\Palisade\Agent` key under their original names. A credential-bearing proxy URL
  stops replacement before the old service is removed. At startup, process environment
  overrides the corresponding saved value. The crypto and trust defaults come from
  `[crypto].profile` and `[transport].trust` in the loaded configuration. Update or remove a
  saved value there to change the migrated setting. Health, watchdog and rollback recovery
  use the same store path as comms. Registration codes, bootstrap pins and identities are
  excluded from migration. MSI proxy credentials retain their existing DPAPI protection.
- Not yet: handing the enrolled target and record key to a policy cache built for this device, which needs #220's protected store (`CommsSubsystem::with_cache` takes them once it exists); the event pipeline delivering through `EventUploader` (#63); remaining unary gRPC methods and fallback triggers, relay hosting, signed commands, WPAD and network-change check-ins (#62); certificate renewal (#223).

### Self-update

`update` ([#66](https://github.com/jusso-dev/palisade/issues/66)) holds the portable decisions: the mode (`off`, `manual` by default until policy delivers `update.*`, `auto` with the rollout percentage), the signed metadata checks from `palisade_proto::update`, pre-flight (maintenance windows that may wrap past midnight, three times the package size free, battery floor unless on mains, no pending reboot, not in do-not-disturb), a resumable download that never goes past the manifest's size and deletes a package that does not hash right, a re-hash immediately before install, and the health-verified commit that rolls back when the new version is not running, checked in and self-tested within the commit window. The platform steps are the `Downloader`, `Staging` and `Installer` traits. No installer exists yet (`Unsupported` refuses every install), and nothing is wired into check-in: the updater helper, the MSI invocation under the watchdog, the tamper unlock, and the server's rollout and update endpoints are still to come.

### Health and local diagnostics (#67)

- Model (`health`): the supervisor's report and the policy status become a `HealthDetail` (`palisade_proto::comms::health`): the agent state and degraded reasons, one row per subsystem, up to 64 with the last standing for any beyond with their worst status (`ok`, `warn` when degraded, starting or restarting, `fail` when unhealthy or stopped by the circuit breaker, with its restart count), and a coarse `protection` status. Protection fails closed: `protected` only for an enforcing, current, active bundle; `audit_only` for the first-install defaults or a `monitor`, `audit` or `learning` policy; `out_of_date` for the emergency policy, a `previous` bundle or a stale one; `unprotected` when fail-safe, stopping or `disabled`; `unknown` otherwise.
- Check-in: the agent sends a coarse health summary on every check-in. It sends the first available detailed report as a full snapshot, then versioned deltas. A server resync request triggers another full snapshot. Diagnostics redact credentials and native-policy paths before transport or snapshot storage. Subsystems read the agent's health through `SubsystemContext::health_report`.
- Subsystem (`health::subsystem::HealthSubsystem`, non-critical): checks every 60 s, logs `health.changed` when the summary or protection changes, asks the comms loop for a priority check-in when it gets worse (no more often than every 5 s, and never inside a failed round's backoff or `Retry-After` wait), and rewrites `health.json` in the data directory (`PALISADE_DATA_DIR`, or `%ProgramData%\Palisade\data` on Windows; none elsewhere).
- Admin commands (`admin`): the existing CLI commands read the on-disk snapshots. `--status` prints the snapshot and exits 0 healthy, 1 degraded, 3 unhealthy or unprotected, 4 unknown (no snapshot, or one older than three minutes). `--status --json` returns the same exit code and a redacted snapshot. A missing or unreadable snapshot is `null`. `--show-config` prints the file-layer configuration through `Effective::render` (secret settings `<redacted>`) and the server settings with the registration code redacted and the server and proxy URLs shown only as the agent parses them, so credentials in either are never shown. `pal agent diag collect --out <path>` invokes `palisade-agent --support-bundle <path>` to write an encrypted archive. Supply `--encrypt-key <public-key-file>` or enter a passphrase of at least 12 characters at the hidden prompt. Automation can use `--password-file <path>` or `--password-file -` for stdin.
- `palisade-agent --inventory-stats` reads committed counts while the service runs or after it stops. It shows present, deleted, unreadable and deferred entries, volumes with a journal cursor, and volumes with a saved scan checkpoint. Add `--json` for automation. Exit codes are 0 for success, 4 before the inventory exists, and 1 if it cannot be read. On failure the JSON output is `null`. The output contains no file paths, hashes or volume IDs.
- `--explain <file> [--json]` evaluates the file against the active policy and includes up to five matching recent decisions. A support bundle includes retained, redacted decision traces in `decision-traces.jsonl`. Structured redaction preserves JSON syntax and replaces credential values, including nested objects. The manifest identifies unreadable inputs by error category. Collection limits the combined file contents, including the manifest, to 200,000,000 bytes. Versions, configuration, health and decision traces take priority, followed by logs from newest to oldest. A log must fit before and after redaction. The manifest names whole files omitted for size.
- The service can raise logging for one subsystem from an active signed policy. Under `policy.settings.advanced`, set `diagnostics.subsystem` to `clock`, `comms`, `health`, `inventory`, `perf`, `pipeline`, `policy_cache` or `telemetry`, and set `diagnostics.start_unix_secs` to the absolute UTC start in seconds. `diagnostics.level` defaults to `debug` and also accepts `trace`. `diagnostics.duration_secs` defaults to 3,600 and accepts 1–86,400. At the deadline, the service uses the latest configured level. Replacing the policy removes its window. After a restart or power resume, the service waits for an authenticated check-in to establish UTC before it applies a window. During a disconnection, elapsed monotonic time continues to bound it.
- The Windows SCM service exposes `\\.\pipe\palisade.agent.v1` for local diagnostics (#220). Local interactive clients can request the coarse agent state. Subsystem names, check results and restart counts require an elevated administrator or SYSTEM calling from the installed `pal.exe`. The service verifies SHA-2 Authenticode signatures against its own installed signing key and holds the verified CLI file open without write or delete sharing. Unsigned installations serve coarse status only.
- Wire types live in `palisade_proto::local`. A client opens the pipe with individual read-data, write-data, read-attributes, read-control and synchronize rights (0x00120083) and identification-level security QoS. The service grants local interactive users limited query access to its process so the operator CLI can pin the SCM-reported running agent process. The CLI compares its image’s SHA-2 signer with its own and checks the connected pipe’s server PID and SYSTEM owner before writing. Send one little-endian u32 length and one protobuf request per connection. Read the length-prefixed reply, then close. On `Reconnect`, the same process opens a new connection and repeats the request once. The service retains the first process handle across creation of the second pipe instance to rule out PID reuse. Limits are two requests per SID per 500 ms, eight concurrent handlers and three seconds per exchange.
- To run the seven self-tests through the Windows service, use the installed signed CLI from an elevated session with `pal agent selftest --live --json`. The on-demand service check currently uses the offline probes, so ETW liveness and the Code Integrity subscription report warnings even when the service is running. To run the checks in a local process, use `pal agent selftest --json` (optionally with `--config <path>`). Both forms return 0 when all checks pass, 1 for a warning, or 3 for a failed check. A live IPC error also returns 1 and writes the error to stderr. For a completed check, inspect `checks` in the JSON report for the individual results.

### Adding a subsystem

Implement `Subsystem`, give it a stable `name`, choose its `criticality` and list the names it depends on in `dependencies` (usually at least `config`). Construct it in `host::builtin_subsystems` with what it needs, such as a `ConfigSubsystem::subscribe` receiver, after the subsystems it depends on. In `run`, subscribe to `ctx.host_events()` if it needs OS notifications, call `ctx.set_ready()` once initialised, and return by the deadline `ctx.stopped()` gives.

## Process monitor (#59)

`telemetry` watches process starts and stops and image loads (executables, libraries and drivers) through a real-time ETW session, `Palisade-Agent-Trace`, with the kernel process provider bound by GUID. Console and service runs register it (`host::agent_supervisor`); `host::supervisor`, which tests use, does not, so tests never touch the machine-wide session.

- `telemetry::kernel` decodes the provider's records: process start versions 0 to 4, stop 0 to 2, image load and unload 0. It is portable and fuzzed (`crates/palisade-agent/fuzz`, target `kernel_records`). An unknown version, a short record, trailing bytes, a string without its terminator or text that is not valid UTF-16 is an error, never a guess.
- `telemetry::tree` is the process tree, keyed by process ID **and** creation time. A parent is linked only if its sequence number matches, or if it has the recorded parent ID, was created no later than the child and was still running then. A reused process ID is never read as the parent. Exited processes are kept for 10 minutes so late events can be correlated, and the tree holds at most 200,000 processes. When it is full, the process that exited first is evicted; a new process that still finds no room is counted, not recorded.
- `telemetry::cmdline` captures command lines (`capture_cmdline`, on by default). It redacts them with the decision-trace redactor, with default patterns for `password=`, `-p <x>` and similar that policy can add to but not remove, and then cuts them to 32,767 characters with a `truncated` flag.
- `telemetry::monitor` is the state machine. It runs a startup snapshot (`observed_start = false`), finds parents, reads command lines and tokens, and emits `ProcessStart`, `ProcessStop`, `ImageLoad` (drivers always; libraries per `dll_events`, where `untrusted_only` emits every library until identity results arrive) and an advisory `ParentSpoof` when the creator is not the recorded parent. A `PostStartAction` hook is off by default.
- `telemetry::eval::EvaluatingSink` forwards raw process starts to `process.created`, evaluates execution and image loads against the enrolled policy and forwards decision, learning and tamper events to the event pipeline (#63). The live evaluator shares the mode controller and authenticated server time with check-in. Cached identities require the exact path, a strong volume/file/journal stamp, policy revision and verification time. On volumes without a strong stamp it reads the file again. Process stops retire tracked evaluation context.
- On Windows, the ETW callback (`ffi::etw`) only copies records into a bounded queue (50,000). A worker thread decodes them. The subsystem's health reports events the OS lost, records dropped from the queue or not decoded, and events the sink refused, so no loss is silent. A stale session left by a crash is stopped and started again.

Apply the `etw-pilot` label before starting Windows CI to exercise 1,000 real child processes under a separate kernel trace. The test checks command lines, parent and grandparent identities, OS event loss and internal queue drops. Process and image-load decisions report denied observations as `audited` / `would_block`. An enforcing policy's post-start observation carries `mode=audit`. The engine retains its original decision. The file provider, legacy kernel logger fallback and additional token and directory facts remain tracked in #59.

The same pilot measures process-start evaluation from strong NTFS file-version lookup through T0–T3 identity and audit event construction for three installed executables. It reports nearest-rank p95 separately for cache hits and misses, including misses when the verification second changes. Run `cargo test -p palisade-agent --locked --test eval latency::native_identity_latency -- --exact --ignored --nocapture` on the reference host to check the 20 ms warm and 300 ms cold targets. Cold means an empty agent identity cache. The OS may already have the file in its page cache. The portable signed-PE test uses a synthetic file stamp and reports its timings separately.

## Event-log ingestion (#58)

`eventlog` turns the OS code integrity, legacy rule-collection and PowerShell logs into canonical events. Every step that reads record text is portable and fuzzed (target `eventlog_records`). `decode`, `correlate`, `os_ids` and the channel table live in `palisade_proto::eventlog` and are re-exported here, so the server's EVTX import (#73) runs the same decoders:

- `eventlog::decode` reads rendered event XML (`EvtRenderEventXml`) with the bounded XML reader from `palisade_fileid::package::xml`, which refuses DTDs, undefined entities and oversized input. It produces a `palisade_proto::mapping::Record`, with field names normalised to the mapping files' form (`SHA256 Flat Hash` becomes `SHA256FlatHash`). A record without a parseable event ID or time, or with a repeated field, is an error.
- `eventlog::correlate` holds each 3076/3077 (and each script host's 8028/8029) until the matching 3089 or 8038 records provide every indexed signature, up to 2 s. The OS writes a 3033 or 3034, for the signing level the file missed, just before a policy's own decision and in the same activity; it is held as well and dropped when the decision comes, so one block is one event, and reported with its own signatures when none does. The companion carries `TotalSignatureCount`. One zero-count companion confirms an unsigned file. It then releases the group, marked incomplete if signatures are missing. A token bucket bounds XML parsing to 2,000 records/s. Counters record rate-limited input, orphaned, malformed, duplicate or excess signatures, early evictions and incomplete groups.
- `eventlog::ingest` maps groups through the shipped mapping files and adds the process key, parent, grandparent and command line from the #59 process tree when the tree knew that process at the record's time. Rule-collection records accept both manifest buffer names and their rendered XML names for the collection, rule, package and paths. The ingest counters report malformed optional fields dropped during mapping.
- Every code-integrity and legacy rule-collection event ID listed in #58 has a mapping or a signature-companion decoder. Diagnostic records retain their source event ID and available OS fields. The fixture suite checks mapped events against the canonical schema.
- `eventlog::reconcile` samples native policies during the Windows health cycle. Check-in and local health report active GUIDs from the OS policy list, or installed GUID filenames from the active directory if the tool fails. If both sources fail, health reports the query as unavailable. Each GUID can carry the latest same-device 3099 observation, with its own timestamp, raw options and SHA-256. The journal retains up to 256 observations and counts evictions. Each health report carries up to 64 current GUIDs and an omitted count.
- `eventlog::CHANNEL_SUFFIXES` lists the channels by name suffix, marking which ones are optional (MSI and Script can be absent on Server Core).

On a Windows host with the OS policy management tool and retained 3099 records, `cargo test -p palisade-agent --test eventlog native_policy_activation_inventory -- --ignored --nocapture` compares decoded activation GUIDs with the active OS policy list. Set `PALISADE_TEST_NATIVE_POLICY_XML` to the deployed XML revision and run the ignored `native_activation_options_match_deployed_xml` test in that suite to compare seven named 3099 options by policy GUID. The portable XML test uses the repository’s synthetic 3099 fixture.

The Windows service enumerates channel names by suffix and subscribes to the operational code integrity and available legacy rule-collection channels. Set `eventlog.backfill_days` in the agent configuration to choose the first-start history. The default reads seven days. Zero subscribes to future events. A strict per-channel bookmark then resumes delivery. An optional rule-collection channel can disappear between discovery and subscription without preventing startup. An interruption of a previously live channel is counted once, and the monitor retries discovery every five seconds. Access and other subscription failures remain visible in health. The Server Core package smoke records the number of registered MSI and Script channels. When that count is zero it checks service startup, the native journal and pipeline health. A stale bookmark triggers a retained-history scan. A bounded replay index recognizes the most recent 65,536 record fingerprints across channels.

Set `powershell_operational = true` under `[eventlog]` to collect existing Windows PowerShell and PowerShell Core operational logs. Collection defaults to off. To stop new collection, set it to `false` in the effective configuration. After editing the local configuration, send the Windows service a `PARAMCHANGE` control or restart the service. Records already committed to the journal continue through the spool. The journal retains multipart event 4104 fragments across restarts and waits up to 30 seconds for missing parts. Complete blocks carry a content hash and script text subject to the configured redaction profile. Incomplete blocks retain their metadata and omit text and hash. Free-form PowerShell host context receives the command-line redaction patterns and is omitted when username hashing or any field drop is active. To omit script text from outgoing events, include `script.text` in the policy's `settings.events.drop_fields`.

The service commits rendered XML and its bookmark in the same SQLite transaction in `%ProgramData%\Palisade\eventlog.sqlite3`. Machine-bound protection seals XML and mapped events. A 64 MiB backlog pauses the affected subscription. Collection resumes from its last committed bookmark. Health reports interruptions, unavailable channel record IDs, malformed records, incomplete signature groups and spool loss. A prepared record retains its exact sequence, bytes and hash across a crash between segment sync and journal acknowledgement. If other events followed it before the journal could be updated, it is not stored twice, and if its number went to another event it gets a new one. The native path flushes summary-mode allowed records individually. Each record retains its captured owner. Historical records that predate the current credential binding use the unenrolled identity.

The portable restart test injects faults before bookmark commit and after segment sync. The Windows unit suite also resubscribes from a real System log bookmark. The unsigned-binary audit-policy test, live process-tree enrichment, optional verbose and analytic channel configuration, channel-size management and binary policy-header parsing remain tracked in #58.

The opt-in restart qualification replays 242 records from a Windows evaluation client's MSI and Script channel. It closes the SQLite journal and segment spool between decision 235 and companion 236, reopens both, and replays records 230–235 before continuing. A loopback server receives 234 allowed decisions and four audited installer decisions over enrolled mTLS. Each expected source record ID appears once. The four audits retain their Authenticode and catalog digests. Two companions lack a count and index, and two report one signature with empty signer fields. The journal counts two incomplete groups and two invalid companions. [Fixture and independent verification](../palisade-proto/tests/fixtures/native-import/README.md)

The test supplies bookmark XML and binds the replay timeline to the enrolled test device. Live Windows bookmark resumption has separate x64 and ARM64 coverage. The three-second unsigned-executable criterion still needs a live 3076 observation. The Server Core run registered one MSI and Script channel, so the absent-channel branch still needs a qualifying host. [Windows x64 bookmark test](https://github.com/jusso-dev/palisade/actions/runs/46892152779/job/143500165518) · [Windows ARM64 bookmark test](https://github.com/jusso-dev/palisade/actions/runs/46892152779/job/143500165397) · [Server Core channel count](https://github.com/jusso-dev/palisade/actions/runs/46892152779/job/143500165709)

Run from the workspace root. The test starts its own loopback server.

```sh
export CARGO_TARGET_DIR="$PWD/target"
cargo build --locked -p palisade-server
PALISADE_QUALIFICATION_SERVER="$CARGO_TARGET_DIR/debug/palisade-server" \
  cargo test --locked -p palisade-agent --lib recorded_installer_burst -- --ignored
```

## Event pipeline (#63, #197)

`pipeline` runs every event the agent produces through one path, in the `event-pipeline` subsystem on its own thread:

- `pipeline::intake` is the producers' handle: two bounded queues (10,000 priority, 50,000 bulk), so a flood of process or allowed events never blocks a tamper or block event. Offering never blocks; a refused event is counted and reported. The process monitor, event-log ingest and policy cache all offer through it.
- `pipeline::aggregate` classifies each event (diagnostic, summary, allowed, info, audit, blocked, security) and applies the allowed-events mode: `summary` (default: one summary per user, process, parent, object, outcome, rule and policy version per window, 1 hour by default, with partial summaries every 5 minutes, exact counts and up to 3 command-line samples), `first_seen`, `complete` or `off`. Blocked and audited decisions are de-duplicated within 10 minutes into the first event plus a repeat count; security and information events never are. A property test checks that every occurrence is counted exactly once.
- `pipeline::throttle` counts kept events per hour (50,000 by default). Above 80% allowed events are summarised whatever the mode (`agent.throttled`), until the count falls below 50%. Over the quota, allowed events in full and diagnostics are dropped and counted; blocked, audited, security and information events are always kept.
- `pipeline::chain` numbers events per device and chains them: `prev_hash` is the SHA-256 of the previous event's canonical JSON. The keyed chain and its server-side verification are #220 and #202.
- `pipeline::core::Pipeline` ties these together. Every loss (a full queue, the throttle, the spool's caps, a failed write, damage found on recovery) is reported as an `agent.dropped` event with `agent.losses` (class, reason, count, sequence range). Clock jumps from the `clock` subsystem stamp later events `clock_synced: false`.
- `pipeline::upload` sends batches of up to 1,000 events or 1 MiB per class through the enrolled mTLS client. Priority classes go first. The highest handled sequence advances the durable ACK. After startup or reconnect, the first successful receipt establishes the spool head through which bulk replay is limited to 2,000 events a second. The worker opens a bulk window at the normal interval or after a batch of new records reaches the spool (1,000 by default). A failed upload suspends early windows until a scheduled upload succeeds. Server `Throttle` applies to every class.

The spool is the durable part. The agent local store (ADR 0007) is still a proposal, so it is a small, auditable segment log behind the `pipeline::spool::Spool` trait, in `%ProgramData%\Palisade\spool` on Windows and in memory elsewhere:

- `pipeline::segment` is the file format: a magic, then records of `len`, CRC-32C and a body (`seq`, class, time, the event's chain value, the canonical event). The reader is written for untrusted bytes and fuzzed (target `spool_segment`). It returns every record up to the first incomplete or bad one, and the valid length, so recovery truncates there.
- `pipeline::storage` keeps segments as files (`FileStorage`, one directory, `<class>-<first seq>.seg`, and a `spool.state` file replaced atomically) or in memory (`MemoryStorage`, which also simulates crashes and full disks for tests).
- `pipeline::spool::SegmentSpool` keeps one chain of segments per class (diagnostic, summary, allowed, info, audit, blocked, security). Segments are 4 MiB and the spool is capped at 512 MiB by default. Unprotected classes may fill 95% of it; to make room the spool deletes whole segments, oldest first, of the lowest class, and blocked and security events go only when the spool is physically full of them. Events older than 30 days are deleted, except blocked and security events. Every deletion and refused record is returned as a `Dropped` with its class, reason and sequence numbers, for an `agent.dropped` event; nothing is lost silently. The uploader reads a class in order (`pending`) and acknowledges up to a sequence number (`ack`), and wholly acknowledged segments are deleted. Recovery cuts torn or damaged tails and reports them. The state file (acknowledgements and the chain head) has its own CRC and is written only after the segments are synced, so a sequence number is never issued twice.

Event intake captures the tenant and device attached to the mTLS client when each observation enters the queue. Before enrolment or after detachment, observations retain the reserved unenrolled IDs. An offline device with a loaded credential continues to identify its observations. Each summary retains its original identity even when it flushes after re-enrolment.

Delivery sends the original hash-chained bytes only to the matching authenticated device connection. Old spool records with unenrolled, foreign or unreadable IDs are rejected locally. The per-class spool cursor advances past that prefix, allowing subsequent records for the current device to upload. Server-rejected records also advance the cursor when the response acknowledges them. Subsystem health counts terminal rejections separately from accepted records. A receiver can see sequence gaps where an earlier record was rejected.

## Platform layer

The agent reads the OS only through the `palisade_core::platform` traits (#29), so its logic can be
tested on any OS against the mocks in `palisade_core::test_util`. `palisade_agent::platform` holds
the real implementations:

| Trait | Implementation | Status |
|---|---|---|
| `Clock` | `SystemClock` | Done. The one place that reads the wall clock (`clippy.toml` bans `SystemTime::now` elsewhere) |
| `FileSystem` | `StdFileSystem`; `windows::WindowsFileSystem` | Reads, size and times on every OS, opened so other processes can keep writing and deleting. On Windows, `WindowsFileSystem` adds the file ID, volume serial and USN (from the open handle), the owner SID, the security descriptor and the alternate data streams, through `palisade_fileid::win`; `StdFileSystem` reports those `Unsupported` |
| `Environment` | `StdEnvironment` | Variables, architecture and interface addresses everywhere; host name, domain and OS version from the OS on Windows. On Windows, the connection type is that of the interfaces the OS routes internet-bound IPv4 and IPv6 traffic through (`GetBestRoute2`, then `GetIfEntry2` by LUID), read on each call: wired, wireless or cellular only for an up, connected hardware interface that is not a tunnel and whose type and physical medium agree; VPN only for a virtual tunnel interface (it means some tunnel, not a trusted network, which is #38's question); offline only when neither family has a route; and `Unknown` otherwise and on other OSes |
| `Registry` | `windows::WindowsRegistry` | Done, on Windows |
| `IdentityProvider` | `windows::WindowsIdentity` | On Windows: a process's token (user, groups with deny-only flags, session ID and kind, integrity level, elevation type and state), account names, local group members by SID, and the directory group cache (filled by the directory sync, #38) |
| `ProcessInfo` | `windows::WindowsProcesses` | On Windows: process records keyed by process ID and creation time, with parent ID, image path and command line, read through one handle |
| `SignatureVerifier` | `FileidSignatures` | Every OS: embedded Authenticode signatures, chains, timestamps, expiry and revocation, and catalog lookups, all judged by `palisade_fileid`, against the trust, validity and revocation settings and the catalog store policy supplies |

The Windows identity and process backends fail closed
([ADR 0018](../../docs/adr/0018-fail-open-vs-fail-closed-defaults-revised.md)). A token is read
in full or not at all: if the OS refuses its user, groups, integrity level or elevation type, the
query fails instead of returning a token with a part guessed, so a failed elevation query never
reads as "not elevated". Only the session kind falls back: session 0 is always `Services`, whatever the protocol query says, and a non-zero session whose protocol cannot be read is `Unknown`, never `Console`. A
group that is in a token but not enabled is reported as deny-only, like a group UAC filtered,
since the OS does not use it to grant access. A process that has exited is `NotFound`, even
while a handle keeps its object alive, and a process key whose creation time does not match the
process now using its ID is `NotFound` too, so a reused process ID is never read as the process
it replaced. A local group's members are listed only if the SID names a local group whose name
resolves back to the same SID: the bare name the OS enumerates by must itself be a local group with that SID, so a local group that only shares a domain group's name is never listed in its place. The name is checked again after the members are read, and a group renamed meanwhile is an error, not another group's members (#60). A rename and restore inside that window still passes; only an administrator can rename a local group. An account name lookup that fails for any reason other than "no such account" is an error, not `None`.

The signature and file-system backends fail closed too. A file that cannot be read, or is larger
than the size limit (256 MiB by default), is an error, never "unsigned"; so is a file that
starts like a PE image but does not parse, or whose certificate table cannot be read
(`MalformedSignature`). A file whose hash is revoked (its flat or Authenticode SHA-256 or SHA-1)
is `RevokedByHash` on the embedded and the catalog path alike. A signature or catalog match that
relies on SHA-1 is `WeakHashAlgorithm` (ADR 0008). With no catalog store, or an incomplete one (a
load error or limit, an unreadable catalog, a truncated index), a catalog miss is an error, not
"no catalog signature", and a catalog whose expiry and revocation were never judged is not `Ok`.
Embedded signatures are judged on every call against the current settings and clock; a
catalog's own signature is judged when the store is built, so the store is rebuilt to re-judge
it, while the file's own revocation is checked on every call. The OS trust-verification API is
never consulted: it is a diagnostic cross-check (`palisade_fileid::win::trust`) and must not
decide. Owners and security descriptors are reported only on volumes where they can be relied on
(a local NTFS or ReFS physical disk), and `None` elsewhere, which writability checks read as
possibly writable; a descriptor is checked by `palisade_fileid`'s parser before it is returned; a
named stream has no file ID, volume serial or USN of its own; and a stream list the OS cut short
is `TooLarge`, never a complete list.

Each implementation passes the same contract checks as the mocks
(`palisade_core::test_util::contract`), in `tests/platform.rs`, on every CI runner. The Windows
registry, environment, identity, process and file-system tests run on the Windows runners,
against the test process itself, its token and files it creates. `tests/signatures.rs` runs the
signature backend on every OS against `palisade_fileid`'s fixtures, including the shared
`contract::signatures` check that `MockSignatures` also passes.

## The fake agent

`palisade-agent --simulate`, in a build with the `test-util` feature, replays a scripted scenario
on the mock platform and writes the agent's events to standard output, one canonical JSON event
per line. It runs on any OS, so server and console work needs no Windows machine
([docs/dev/unix.md](../../docs/dev/unix.md#the-fake-agent)).

```sh
cargo run -p palisade-agent --features test-util -- --simulate [--scenario <path>]
```

It emits `agent.started`, one `exec.decision` per step, then `agent.stopped`. The events are built
only through the platform traits: process, parent and grandparent (from the process-ID-reuse-safe
ancestry), user and session, image hash and signer, and the host. Every event passes
`Event::validate`, is numbered (`seq`) and linked to the previous one (`prev_hash`; a plain
SHA-256 placeholder until the keyed chain in #220 and #202), and the same scenario always gives the
same events. Decisions are scripted, not evaluated (evaluation comes with the policy cache, #61).

With `PALISADE_SERVER`, `PALISADE_CA_PIN` and `PALISADE_REGCODE` set, `--simulate` sends the events
to that server instead of standard output (`simulate::online`, #334): it enrols, checks in once,
replays the scenario with the device and tenant IDs the server assigned, and uploads the events
until all are acknowledged. It exits non-zero if the server rejects any of them.
`palisade-server dev-server` is the server to run it against, and `cargo xtask e2e` runs the two
together.

A scenario is strict TOML (unknown keys are errors, at most 1 MiB and 10,000 steps). The built-in
one is [`scenarios/default.toml`](scenarios/default.toml).

```toml
start = "2026-01-05T09:00:00.000000Z"   # the simulated wall clock at start
mode = "audit"                          # audit | monitor | learning | enforce

[device]
hostname = "SIM-0001"
domain = "example.test"                 # optional
os_version = "10.0.26100.2314"          # major.minor.build.revision
architecture = "x64"                    # x64 | arm64 | x86
tenant_id = "01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e61"   # UUIDv7
host_id = "01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e60"     # UUIDv7

[[user]]                                # every SID a process runs as
sid = "S-1-5-21-1111111111-2222222222-3333333333-1001"
name = "alice"
domain = "EXAMPLE"                      # optional
session = "console"                     # console | remote_desktop | services
elevated = false                        # optional; elevated users hold Administrators

[[running]]                             # processes running before the first step
pid = 5120
parent = 744                            # optional
image = 'C:\Windows\explorer.exe'
user = "S-1-5-21-1111111111-2222222222-3333333333-1001"

[[step]]                                # one process start each
after_ms = 1500                         # time since the previous step, at most a day
exited = []                             # process IDs that exit first (to reuse an ID)
pid = 6200
parent = 5120
image = 'C:\Windows\System32\cmd.exe'
command_line = "cmd.exe /c ver"         # optional
user = "S-1-5-21-1111111111-2222222222-3333333333-1001"
outcome = "allowed"                     # allowed | blocked | audited
signer = "Example OS Publisher"         # optional: the image's signature publisher
```

## Credential protection and lures (#181)

`credential` wires `palisade_policy::credential::CredentialGuard` findings to canonical events and runs the lure lifecycle.

- `credential::events` turns a finding into `credential.access.denied`, `credential.access.detected`, `credential.lsass_access` or `boot.tamper.denied`, with the group and rule as labels, and a lure use into `credential.lure.used` (severity 9, with the source IP, workstation and logon type).
- `credential::lures::LureManager::reconcile` creates, rotates (every `rotation_days`, 30 by default) and removes decoy local administrator accounts and a decoy browser credential through the `LureBackend` trait. Each lure account is in Administrators and denied every logon right, so a harvested password cannot log on. Passwords are 40 random characters from the OS random source, held in a `LockedSecret` and dropped. Only a salted SHA-256 verifier goes to the server, and the persisted records hold names and dates only. Lure accounts are left out of privileged-account reports (`without_lures`). Monitor-only hosts, such as domain controllers, deploy no lures and remove any they had.
- Decoy browser credentials are planted as a decoy file, not written into a browser's own store: browsers encrypt their stores with per-user keys and have no import path that is safe to automate, and writing to a user's real store risks the user's data. The decoy names a portal on an unused `corp.internal` hostname; a DNS query or connection to it (#176) is the tripwire.
- `credential::lures::LureDetector` recognises lure use in Security events 4624, 4625, 4648, 4768, 4769 and 4776, and in lookups of the decoy hostnames. `response_for` gives the optional `kill_process` and isolate (#177) responses.
- `credential::capability_report` says, per group, whether this agent can enforce it: groups that need the driver's file, registry and handle callbacks are unavailable on ARM64 and whenever the driver is not connected, and command-line groups are detect-only without the driver.

The driver callbacks (#8, #174) and the Windows account and user-rights APIs are wired in by their own issues. `InMemoryLureBackend` is the test double.

## Allowed dependencies

`palisade-core`, `palisade-fileid`, `palisade-policy`, `palisade-proto`. Must never depend on `palisade-server` or any HTTP server or database stack. The rules are enforced by `cargo xtask check-deps`.

Workspace: `palisade-fileid`, for SIDs, signature verification and catalog lookups, and on Windows with its `os-trust` feature, for account names and the file-system context (ADR 0003: the agent is the crate that enables it). `palisade-policy` (the bundle format and the engine) and `palisade-proto` (the event schema, and the anti-rollback, last-known-good and staleness decisions of #304), for the policy cache.

Third-party: `tokio` (the only async runtime, ADR 0009), `tracing` and `tracing-subscriber` (logging), `serde` and `toml` (configuration), `if-addrs` (interface addresses, as in the server), `rustls` and `tokio-rustls` (the TLS client for server communication, with the same `ring` provider as the server; no HTTP client crate), `serde_json` (the agent-server messages), `zeroize` (wiping the sealed identity's plaintext), `arc-swap` (the lock-free swap of the running policy, already in the tree through `palisade-policy`), and, on Windows only, `windows-service` (the safe service control manager API), `windows-registry` (safe registry reads), `windows-version` (the running OS version) and `windows-sys` (the process, token, session and local-group calls, and the policy cache's durable rename, in `ffi`). With `test-util` only: `sha2` (the simulator's placeholder chain).

## Unsafe code

Only in `ffi` (Windows only), the one file listed in [`unsafe-allowlist.txt`](../../unsafe-allowlist.txt) ([ADR 0011](../../docs/adr/0011-msrv-and-unsafe-code-policy.md)). It wraps the process, token, session, account and local-group calls, and `MoveFileExW` for the policy cache, once, each `unsafe` block with a `// SAFETY:` comment, owns every buffer it hands to the OS, closes every handle on drop, and returns raw bytes for variable-length records. The portable `platform::nt` decodes those records without `unsafe` code, checking every pointer inside a record against the record's bounds, and its tests run on every OS.

The library root cannot say `#![forbid(unsafe_code)]`, because `forbid` cannot be relaxed by `ffi`, so it keeps the workspace's `deny`, and every other module, and the binary root, forbids unsafe code itself. The service entry point is written by hand, not with the wrapper crate's macro, which expands to `unsafe`. The registry and OS version are read through safe wrapper crates.

## Platform support

The service host is platform-independent and builds and tests on Linux, other desktop OS and Windows. `--console` and `--simulate` work everywhere. `--service` and the registry, identity, process and file-system context backends are Windows only; elsewhere `--service` exits with an error.

## Feature flags

- `test-util`: the fake agent (`--simulate`) and the `simulate` module, built on `palisade-core`'s platform mocks. For development builds only, never a release build ([docs/workspace.md](../../docs/workspace.md#feature-flags)). Without it, `--simulate` exits with a message saying how to build it.
- `fault-inject`: deterministic fault-injection hooks (`enforcement::fault_inject`) for supervisor panic and restart resilience tests (#56). For development and test builds only, never enabled in release builds.
- `ppl`: optional protected process light ([ADR 0021](../../docs/adr/0021-protected-process-light.md), #221). Off by default and never in a published release. Only for organisations that sign their own early-launch antimalware driver; protection also needs the install property `PALISADE_ENABLE_PPL=1`. See the `ppl` module and [the spike notes](../../docs/spikes/ppl/README.md).

## Compliance probes (#210)

`probes` holds read-only checks of controls Palisade verifies but does not enforce:
UAC, PowerShell logging, Constrained Language Mode and legacy engines, process-creation
command-line auditing, virtualisation-based security, memory integrity, LSA protection,
credential isolation, remote credential protection, Secure Boot, the OS
attack-surface-reduction rules, per-user office suite macro and OLE packager settings,
local Administrators membership, and the security audit subcategories assessors check.
Each probe reports `pass`, `fail`, `not_applicable` or `error`, the observed and expected
values, the ISM controls it evidences, and the exact source it read (registry value,
`NetLocalGroupGetMembers`, `AuditQuerySystemPolicy`). Per-user probes read every loaded
user hive and report one result per user SID.

Most probes are data (`probes::registry::catalogue`): a registry path, a value name and
the expected value, so a new check needs no new code. The probes read the device only
through `Registry`, `IdentityProvider` and `AuditSubcategoryReader`, so the whole
catalogue is tested on mocks on every OS. On Windows the `compliance` subsystem runs them
at agent start and every `compliance.interval_hours`, and offers one
`compliance.probe.result` event per result to the event pipeline. On-demand runs are
not available in this release: no operator command triggers one yet.

`[compliance]` is install-time configuration, set only in `agent.toml`. Policy-delivered
agent settings cannot carry it, and a local `overrides.toml` that sets it is rejected as
invalid (none of its settings apply). A changed `agent.toml` takes effect when the agent
restarts; a configuration reload logs a warning and keeps the running schedule.

Results that read only a configuration request, not the running state, say so: the
legacy `__PSLockdownPolicy` setting (not the effective PowerShell language mode),
virtualisation-based security and memory integrity are reported as configuration
evidence. The attack-surface-reduction probes read the Group Policy rule states and
require the policy's rules switch to be on; rules set through device management or local
preferences are not read. Office suite application probes apply only where that
application is installed; shared settings apply wherever the suite is.

## Stability

Unstable and not published. Anything may change.

## Scoped learning

`learning::LearningRecorder` (#70) records what a learning window sees. For each execution or
image load in `learning` mode it asks the running policy whether the file is a learning candidate
(only the implicit deny would block it), applies the policy's learning scope and location rules
(`palisade_policy::learning`), and reports each distinct file once per window as a `learning.item`
event: learned (with whether a path rule is allowed) or not learned, with the reason
(`denied_location`, `unknown_location`, `no_identity`, `over_limit`), its location class, its
process ancestry and its user. A scope with triggers learns only after one fires, for
`post_trigger_secs` of trusted time. Libraries loaded by a learned process are captured when
`capture_modules` is on, still subject to the location rules. Items are bounded per window
(50,000) and per hour (5,000); past either, learning pauses for the window and health says so.
It only reports: no decision changes. Feeding it from the process monitor and the execution
decision path is #59 and #113.
