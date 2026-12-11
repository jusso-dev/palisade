# palisade-cli

The `pal` command-line tool for policy-as-code and administration.

**Status:** early. `pal fileid` (alias `pal file`) inspects file identities
([#55](https://github.com/jusso-dev/palisade/issues/55)), and `pal update` signs and checks update
manifests ([#226](https://github.com/jusso-dev/palisade/issues/226)). The first
management API commands, connection profiles and stable exit codes are in
([#189](https://github.com/jusso-dev/palisade/issues/189)); see
[Management API](#management-api). The remaining policy-as-code and administration
commands are tracked in [#15](https://github.com/jusso-dev/palisade/issues/15).

## Live agent diagnostics

On Windows, run `pal agent status [--json]` for the live service state. An
elevated administrator or LocalSystem can run the installed
`pal agent subsystems [--json]` for the current subsystem names, checks and
restart counts. A successful read returns 0, including a report of a degraded
service. A failed or denied read returns 1 and writes its error to stderr.

The client verifies the service and CLI signatures, the SCM process and the
owner of the connected pipe before sending a request. Unsigned development
installs and offline devices can use `pal agent health [--json]` or
`palisade-agent --status [--json]` to read the latest saved health snapshot
with its existing health exit code.

## Commands

```text
pal fileid inspect <path|dir> | --paths-from <list>
                              [--tiers all|t0..t5] [--json|--yaml|--table] [--recursive]
                              [--anchor <cert>]... [--anchor-dir <dir>]... [--well-known-root ID=HASH]... [--catroot <dir>]
pal fileid hash    <path> --alg sha256,authenticode-sha256,page-sha256,... [--json]
pal fileid certs   <path|dir|catalog> [--which all|leaf|root | --leaf | --root] --out <dir> [--pem]
pal fileid compare <a> <b> [--json] [--anchor <cert>]...
pal fileid explain <path> [--json] [--anchor <cert>]...
pal inbox --token-file <file> [--server <https-origin>] [--ca <root.crt>] list [--status open]
pal inbox --token-file <file> coverage [--tenant]
pal inbox --token-file <file> trend [--tenant]
pal inbox --token-file <file> show <item-uuid>
pal inbox --token-file <file> act --bulk-file <actions.json>
pal verify <release.msi> --key <update-signing.pem>... [--threshold N]
                         --bundle <attestations.jsonl> --trusted-root <trusted-root.jsonl> [--json]
pal evidence verify <pack.zip> [--key <evidence-signing.pem>]... [--require-signature] [--json]
pal update keygen  --private <file> --public <file.pem>
pal update sign    <dir> --version <v> --manifest-version <n> [--expires-days 7]
                         [--channel stable|lts|preview] [--min-from-version <v>]
                         [--requires-reboot] [--release-notes-url <https url>]
pal update verify  <manifest.json>... --key <update-signing.pem>... [--threshold N] [--require-all]
pal pki root init  --out-dir <dir> --passphrase-file <file|-> [--name <cn>] [--valid-days 3650]
pal pki root sign-intermediate --root-key <file.plsk> --root-cert <cert> --root-passphrase-file <file|->
                               --out-dir <dir> (--subject-public-key <pub> | --issuing-passphrase-file <file|->)
pal pki root sign-trustset --signer-key <file.plsk>... --passphrase-file <file|->... --trust-version <n>
                           --out <trust-set.bin> [--server-pin <pin|cert>]... [--policy-key <pub>]...
                           [--retiring-policy-key <pub>]... [--unlock-key <pub>]... [--retiring-unlock-key <pub>]...
pal pki keygen     --purpose <issuing-ca|trust-set|policy-signing|unlock-token> [--algorithm ecdsa-p384-sha384|ed25519]
                   --passphrase-file <file|-> --out-key <file.plsk> --out-public <file.pem>
pal pki emergency-rotate --scope issuing,policy,unlock --root-key <file.plsk> --root-cert <cert>
                         --root-passphrase-file <file|-> --out-dir <dir> [--previous-trust-set <bin>]
                         [--compromised-issuing-cert <cert>]
```

`pal evidence verify` checks an assessor evidence pack offline (#216): every file's SHA-256 and
size against `manifest.json`, that no file was added or removed, and the detached `manifest.sig`.
With `--key`, the signer must be one of the given keys, which you should obtain independently of
the pack. Any altered file fails verification.

`pal verify` checks a release MSI, signed update manifest, provenance and CycloneDX SBOM
offline. For required files and trust anchors see [Verifying a download](../../docs/releasing.md#offline-verification-of-a-release-msi).

`pal inbox` uses the admin HTTPS listener and the system `curl`. The development server
writes `inbox-admin.token` and `root.crt` in its state directory. Use both files for a local
session. List and show require `inbox:read`. Actions require `inbox:write`. For example,
an assignment file contains `{"items":["<item-uuid>"],"action":{"type":"assign","to":"operator"}}`.
The command prints JSON for each batch and exits with a failure if any item failed.

Use `list --view device --filter kind=would_block --status open` to see which devices have open would-block items. The `groups` object maps observed values to item IDs in priority order. `unreported` contains IDs with no observed value. Application, file, publisher and user views are also available. Use `--save-view <new.json>` and `--view-file <saved.json>` to save and reuse filters.
Supported filters are `group`, `kind`, `status`, `signed`, `reputation`, `category`, `location`, `since` and `until` (UTC timestamps overlapping the observed range), `hash`, `publisher`, `device` and `user`. The `not_learned` and `held_recommendation` kind filters include related files within existing application rows. The `linked` field carries their hashes, held review IDs and related end-user request IDs. Missing reputation evidence yields `unknown`. The default bulk selection omits known-malicious items.

Use `--filter signed=true` when every observed member must carry an embedded signature or be
listed in a signing catalog. Untrusted signatures count. Use `--filter signed=false` to find
applications with at least one confirmed unsigned member, including mixed applications. A row
with unknown evidence and no confirmed unsigned member appears only when you omit this filter.

Set `"preview": true` in an action file to preview per-item results without saving decisions. Approve and deny previews include a combined policy replay over group events.

Use `{"type":"request_file","max_bytes":1048576}` with a reason to request the single undecided file on each selected item. For multi-file items, select the `sha256`. Optionally supply an observed `device` ID. The repository command goes to an enrolled device in the group and the agent enforces its own file-collection policy. The preview shows the proposed request. Repeating an in-flight request preserves its ID and any uploaded bytes.

Rows expose file sightings, decisions, learning, approval requests, held reviews and catalogue matches as their evidence supports them. Use `--filter source=learning` or `--filter server_device=true` to narrow a view.

An approve action accepts an optional `identity` of `hash`, `publisher_product`, or `installer_product`. An installer product requires a trusted signer and an exact ProductCode from its signature-verified database. Supply an existing allowlist UUID in `allowlist` to place the proposed rules there. Preview, guardrail simulation and review use that same destination. For ignore actions, supply a reason. Omit `until` to ignore until an observed change, or also set `reopen_on_change: false` to ignore indefinitely. Ignored applications still count as unmanaged.

`pal update` writes, signs and checks the signed update manifests of a release, one per
architecture (`palisade-<version>-<x64|arm64>-update.json`), in the
`palisade_proto::update::SignedManifest` format the agent's self-update reads
([#226](https://github.com/jusso-dev/palisade/issues/226),
[#66](https://github.com/jusso-dev/palisade/issues/66); `docs/releasing.md#update-manifest`).
`sign` reads the key only from the `PALISADE_UPDATE_SIGNING_KEY` environment variable (base64
PKCS#8, P-384), never from a file or the command line. `verify` treats the `--key` files as the
update root (`--threshold` of them must sign) and exits non-zero on a bad or missing signature,
an expired manifest, or a package whose length, SHA-256 or SHA-512 differs.

- `inspect` prints the full `palisade_fileid::identity::FileIdentity`
  record (schema `fileid.v1`): one line per attribute by default, pretty
  JSON with `--json`, or YAML. For a directory it prints one record per
  file, and with `--json` one compact JSON object per line. `--recursive`
  walks subdirectories without following symbolic links.
- `--tiers` picks the computation tiers: `t0` stat, `t1` PE headers and
  version information, `t2` hashes, `t3` signatures, chains and catalogs,
  `t4` file system context, `t5` deep content. A range (`t0..t3`) or a list
  (`t0,t2`) works too.
- Trust comes only from the command line. With no `--anchor`, signatures
  are checked but no signer is trusted. `--anchor` adds a trust anchor
  certificate (DER or PEM) for code signers, catalog signers and
  timestamping authorities; `--anchor-dir` adds every certificate file in
  a folder. `--well-known-root` names an OS root by its
  TBS hash; protected binaries such as interpreters are expected to chain
  to one. `--catroot` loads every `*.cat` under a directory (such as the OS
  catalog root) and looks files up in it. On Windows, `inspect` with no anchors
  or catalog directory asks the system catalog database for the opened file's
  SHA-256 and SHA-1 candidates. It checks a catalog's signature and its member
  digest before reporting the signer. Granting trust still requires an anchor.
  Revocation is not fetched
  (offline).
- `inspect --paths-from <list>` inspects every file named in a text file,
  one path per line, loading the trust anchors and catalogs once; output is
  one record per line, with a failure record for a path that is not a
  readable file. `cargo xtask gen-fileid-fixtures` uses it for the OS-file
  corpus (#331).
- `inspect --include-ads` also identifies each alternate data stream that
  is not a well-known benign one, as its own record (`file:stream`). The
  streams are listed from the Windows file system; where they cannot be,
  the run fails rather than report none.
- `hash` prints only the selected digests. `msi-normalised` (an
  installer's timestamp-free hash) and `script-normalised` (a script's text
  without its signature block, byte order mark and line-ending
  differences) parse the file; for any other file they are not available
  and exit 1.
- `certs` writes each certificate of a signed PE file, cabinet, catalog or
  other PKCS#7 file (nested signatures included) to
  `<out>/<sha256 thumbprint>.der` (or `.pem`), once each, through
  `palisade_fileid::authenticode::extract_certificates`.
- `compare` lists the rule-relevant attributes in which two files differ,
  for example to check that an update keeps its publisher and product.
- `explain` lists every attribute with its identity strength and
  recommends a rule level, with the reasons and the levels it refused.

Every string from a file, in every format and in error messages, is
printed with control and bidirectional characters escaped (`\uXXXX` in JSON
and YAML, which parse back to the same string; `\u{...}` elsewhere), so a
crafted name cannot rewrite the terminal.

Exit codes: `0` success, `1` a file could not be read or a requested value
is not available, `2` a bad argument.

## Management API

These commands talk to the management server's REST API (#189). They share
global flags: `--profile`, `--server`, `--tenant`, `-o/--output
table|json|yaml|ndjson|csv|id`, `--fields`, `--filter`, `--sort`, `--limit`,
`-q/--quiet`, `-v/--verbose`, `-y/--yes`, `--dry-run`, `--timeout`,
`--ca-cert`, `--proxy` and `--no-input`.

```text
pal login --token-stdin --server <https-origin> [--tenant T] [-o json] [--insecure-file-store] [--set-current]
pal logout | pal whoami | pal auth token | pal version | pal completion <bash|zsh|fish|powershell|elvish>
pal profile list | show [name] | set <name> | use <name> | delete <name>
pal device (alias computer) list | health <id> | effective-policy <id> | quarantine <id> | unquarantine <id> | revoke <id> | cleanup-stale
pal policy list | get <id> | versions <id> | diff server:<id>@<a> server:<id>@<b> | rollback <id> --to-revision N --reason R | delete <id>
pal approval (alias request) list | get <id> | approve <id> | deny <id> | escalate <id> --comment C | expire <id>
pal deployment list | get | pause | resume | advance | abort <id>
pal job list | get <id> | wait <id> | cancel <id>
pal tenant list | get <id>
pal events search <pql> | tail [--follow] [--filter F=V] [--limit N]
pal audit list [--after SEQ] [--pql Q] | pull --checkpoint-file <path> | verify
pal compliance audit-chain | readiness --group <uuid> | report <id>
pal api <GET|POST|PUT|PATCH|DELETE> <path> [--data JSON|@file|@-] [--query K=V]...
```

**Configuration.** Profiles live in `$XDG_CONFIG_HOME/palisade/config.toml`
(`~/.config/palisade/config.toml` without it; `%APPDATA%\Palisade\config.toml`
on Windows; `PAL_CONFIG` overrides the path). A profile holds the server,
tenant, auth method, default output and CA certificate, never a secret.
`PAL_SERVER`, `PAL_TENANT`, `PAL_PROFILE` and `PAL_CA_CERT` override the
file, and flags override both. The token comes from `PAL_TOKEN`; `pal login
--insecure-file-store` instead keeps it in `credentials.toml` next to the
config, created owner-only (`0600`) and refused if anyone else can read it.
OS keychain storage and the OIDC device-code and client-credentials logins
are not implemented yet.

**Transport.** TLS is rustls with the OS trust store plus `--ca-cert`; there
is no option to turn verification off. Plain `http://` is accepted only for a
loopback server. `HTTPS_PROXY`/`NO_PROXY` are honoured and `--proxy`
overrides them. Redirects are not followed. Requests carry a
`Palisade-Request-Id`, the tenant as `Palisade-Tenant`, and mutations an
`Idempotency-Key`. 429 and 503 are retried three times with backoff,
honouring `Retry-After`; reads are also retried after 502, 504 and connection
failures. A mutation is never resent after an ambiguous failure: `pal` tells
you to re-read the resource first. A response that contains the token is not
printed.

**Output.** `-o json` and `-o yaml` print the raw API response, so scripts
see the documented shape; `--filter FIELD=VALUE|FIELD!=VALUE|FIELD~TEXT`,
`--sort [-]FIELD` and `--limit N` narrow only the list inside it. Tables show
the command's default columns (or `--fields`). CSV quotes fields and
prefixes text cells starting with `=`, `+`, `-` or `@` with `'`. Errors show
the problem title and detail, the request ID and any missing permission.

**Non-interactive use.** Destructive commands (`revoke`, `quarantine`,
`delete`, `abort`, `cancel`, `expire`, `cleanup-stale`, `api DELETE`) ask for
confirmation on a terminal. Without a terminal, or with `--no-input`, they
need `--yes` and otherwise exit 2 before sending anything. `--dry-run` prints
the HTTP request instead of sending it, with the token redacted.

`pal policy lint --format text|json|sarif --fail-on error|warning` writes
SARIF 2.1.0 for code-scanning tools. `--strict` is the same as `--fail-on
warning`.

### Exit codes

The management and policy commands use these codes. They are stable.

| Code | Meaning |
|---|---|
| 0 | success |
| 1 | generic error |
| 2 | usage error |
| 3 | auth error |
| 4 | forbidden |
| 5 | not found |
| 6 | conflict/precondition |
| 7 | rate-limited (after retries) |
| 8 | validation failed |
| 10 | lint errors |
| 11 | lint warnings with `--fail-on warning` |
| 12 | tests failed |
| 13 | plan has changes (with `--detailed-exitcode`) |
| 14 | simulation impact over threshold |
| 20 | server error |

`pal policy validate` exits 8 on an invalid policy. Codes 12 to 14 are
reserved for `pal policy test`, `plan` and `simulate`.

## Allowed dependencies

`palisade-core`, `palisade-fileid`, `palisade-policy`, `palisade-proto`. The rules are enforced by `cargo xtask check-deps`.
Third-party: `clap` (command line), `clap_complete` (shell completions),
`serde_json` (JSON output), `toml` (profiles), `ureq` with `rustls`, `ring`
and `rustls-native-certs` (the management API client) and, on Unix, `libc`
(for `O_NONBLOCK`). YAML is written by a small emitter here, so every
string is a double-quoted, escaped scalar; `yaml-rust2` is a dev-dependency
that parses it back in the tests.

## Platform support

All platforms. On Windows, `pal fileid` reads the known folders from the
environment for the path variables and the protected binaries' expected
locations. Commands that talk to a local agent will be Windows only.

## Feature flags

- `pkcs11` enables an HSM-held root key for `pal pki root sign-intermediate`.
  Select the key with `--pkcs11-module <absolute-path> --pkcs11-slot <decimal-id>
  --pkcs11-device-label <token-label> --pkcs11-label <object-label> [--pkcs11-id <hex>]`
  and supply the user PIN through `--root-passphrase-file <file|->`. The root
  certificate must match the selected key. The feature is off by default.

## Stability

Unstable and not published. Anything may change. The JSON form of
`inspect` follows the `fileid.v1` evolution rules: fields are only added.

## Offline discovery

`pal discover import-csv telemetry.csv --out discovery.json` validates the export locally.
The JSON bundle lists accepted items and reports rejected rows with their line numbers and
reasons. The built-in column mapping requires `Timestamp`, `ActionType` and either
`SHA256` or `AuthenticodeHash`. Supply a custom JSON mapping with `--profile mapping.json`,
for example `{"columns":{"When":"timestamp","Action":"action_type","Digest":"sha256"}}`.

To upload the same checked input to a running development server, replace `--out` with
`--server https://localhost:8443 --ca <dev-dir>/root.crt`. The server returns its import
ID, counts and rejected rows for each file. For the authenticated group endpoint, also pass
`--group <uuid> --token-file <path>` using an operator token with `inbox:write`.
The CLI checks every input before the first upload. If the parser leaves input unread,
inspect the local bundle's `truncated` flag and diagnostic before retrying the upload.
If a later file fails to upload, stdout contains the receipts for the files already accepted.

`pal scan C:\Apps --out image.palscan` writes a zstd-compressed inventory signed
with a fresh Ed25519 key generated in memory. It prints the archive SHA-256 and
the public key's SHA-256 fingerprint on standard error. Carry the fingerprint
separately when verifying the handoff. An output path ending in `.json` or the
default standard output writes the existing inventory JSON.

Upload the archive as the body of `POST /dev/v1/baselines/import?name=image&scan_key_sha256=<pin>`
or `POST /dev/v1/discovery/imports?source=offline_scan&file_name=image.palscan&scan_key_sha256=<pin>`.
Both routes reject an unsigned scan or a different key when pinned. Imported
identities keep offline confidence and require manual review.
