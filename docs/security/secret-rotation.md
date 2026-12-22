# Secret rotation runbook

This runbook covers routine and emergency rotation of operational secrets in a Palisade
deployment (#227). For compromise of the internal PKI signing keys (root CA, issuing CA,
policy-signing, unlock-token, server TLS or device keys), see the
[key compromise runbook](key-compromise-runbook.md).

## Principles

- **Never pass secrets on the command line.** Command-line arguments appear in process listings,
  audit logs and shell histories. Today `palisade-server` reads deployed secrets from owner-only
  files (`database.password_file` / `PALISADE_DATABASE__PASSWORD_FILE` and `tls.key_file` /
  `PALISADE_TLS__KEY_FILE`, mode `0600` or stricter on Unix). The shared secret-resolution helper
  (`palisade_server::secret::resolve_secret`) also supports `PALISADE_<NAME>_FILE`,
  `PALISADE_<NAME>` and a pluggable `SecretProvider` for future server subsystems.
- **Zero-downtime overlap where supported.** Rotating secrets that external callers verify
  (webhooks, integrations) or that wrap database columns (KEKs) keeps the previous secret active
  until every caller or row has moved over, then retires the old secret.
- **Backups and KEKs stay separate.** Database backups contain envelope-encrypted rows whose
  per-row DEKs are wrapped by the KEK. Back up the KEK (or its HSM/KMS recovery shares)
  separately from database backups; restoring a database backup without the KEK that wrapped its
  rows makes those columns unrecoverable, and storing the KEK inside the backup defeats encryption
  at rest.
- **Fail closed.** Missing or unreadable secret files (or Unix files with group/world permissions)
  refuse startup and name only the secret path or identifier, never its value. Where
  `resolve_secret` is used, empty or ambiguous (`PALISADE_<NAME>` and `PALISADE_<NAME>_FILE` both
  set) secrets also fail closed.

## Secret inventory and rotation procedures

| Secret | Storage / supply | Overlap mechanism | Recommended cadence |
|---|---|---|---|
| Database runtime & migration passwords | `database.password_file` / `PALISADE_DATABASE__PASSWORD_FILE` | Two database roles during switchover | 90 days, or on operator departure |
| Server TLS private key | `tls.key_file` / `PALISADE_TLS__KEY_FILE` (mode `0600`) | New leaf certificate signed by active issuing CA; reload listeners | Yearly (or per CA policy) |
| Encrypted `FileSigner` key passphrase | Passphrase file (`0600`) | Re-seal the `PLSK` file with a fresh salt and passphrase | Yearly, or on operator departure |
| Management state key | `management.kek_file` / `PALISADE_MANAGEMENT__KEK_FILE` (mode `0600`) | `management.previous_kek_file`; the server encrypts everything again at startup | Yearly, or on suspected leak |
| Row-encryption KEK *(planned integration)* | `KekProvider` (HSM / KMS / sealed key) | Multi-version `KekProvider` + background `EncryptedField::rewrap` | Yearly, or before 2^32 wraps (ADR 0017) |
| Admin API tokens (`pal_<env>_<id>_...`) *(planned integration)* | Stored as SHA-256 hash only | Issue replacement token, update caller, revoke old token | 90 days (set `expires_at`) |
| Registration-code pepper *(planned integration)* | Secret file (`0600`) | Issue fresh registration codes after rotation; revoke old codes | On suspected leak |
| Webhook & integration shared secrets *(planned integration)* | `DualSecret` (`current` + `previous`) | Stage new secret as `current`, keep old as `previous`, then retire | 90 days |

## Active procedures

### 1. Database passwords

1. Create a second least-privilege runtime database role with identical grants (keep migration
   and runtime roles separate per ADR 0016), or stage a new password on the target role.
2. Write the new password to the secret file with owner-only permissions (`chmod 0600`),
   coordinate updating `database.user` (or `PALISADE_DATABASE__USER`) to the second role's
   username alongside atomically replacing the file at `database.password_file` while preserving
   `0600` permissions.
3. Restart or roll server instances so every pool opens connections with the new role and
   credential.
4. Confirm readiness probes pass and no authentication errors appear in server logs.
5. Revoke or drop the old database role / credential.

### 2. Passphrase-sealed `FileSigner` key files

> **Important:** If an attacker may have obtained **both** the passphrase and a copy of the sealed
> `PLSK` file, re-sealing the same private key is **not** sufficient because the attacker can
> still decrypt the copied file. Treat that event as a full signing-key compromise and follow the
> [key compromise runbook](key-compromise-runbook.md) to revoke and replace the key pair.

For routine passphrase rotation where the `PLSK` file has not been exposed:

1. Open the existing `PLSK` file with the current passphrase in memory (decrypted PKCS#8 bytes are
   held in a `Zeroizing` buffer).
2. Seal the PKCS#8 key under the new passphrase with `sealed_key::seal_pkcs8`, which generates a
   fresh 16-byte random salt and 12-byte random nonce at at least 600,000 PBKDF2-HMAC-SHA256
   iterations.
3. Verify the new file opens and produces the same `Kid` before atomically replacing the file on
   disk with mode `0600`.
4. Update the passphrase secret file and destroy copies of the old passphrase.

## Planned integrations (library primitives built; server wiring pending)

The cryptographic and storage primitives for the three procedures below are implemented in
`palisade-proto` and `palisade-server`, but the background re-wrap job, persistent admin token
API and outbound webhook delivery subsystems are not yet deployed in `palisade-server serve`.

### 3. Row-encryption KEK rotation (background re-wrap)

*Status: `EncryptedField::rewrap` and `KekProvider` exist in `palisade-proto`; the server
background re-wrap job and encrypted columns are not yet wired into `palisade-server`.*

Each encrypted database column is sealed with a fresh per-row AES-256-GCM DEK bound to
`(tenant_id, table, column, row_id)` AAD. Rotating the KEK does not require re-encrypting the row
payload:

1. Provision a new KEK version (`kek_id`) in the configured `KekProvider` and mark it active while
   retaining the previous KEK version for unwrapping.
2. Back up the new KEK separately from database backups before re-wrapping production rows.
3. Run the background re-wrap job, which calls `EncryptedField::rewrap` for every row whose
   `kek_id` differs from the active KEK and writes the updated `PLEF` value back in a transaction.
4. Verify zero rows remain wrapped under the retired `kek_id`.
5. Retire the old KEK from the provider (`KekProvider` no longer unwraps with it). Retain an
   offline copy only as long as older database backups remain within the backup retention window.

### 4. Admin API tokens

*Status: token parsing, hashing and `MemoryTokenStore` exist in `palisade-proto` and
`palisade-server`; Postgres token persistence and authenticated admin API routes are not yet
shipped.*

1. Issue a replacement token with the minimum required scopes and an explicit `expires_at`.
   Record the full `pal_<env>_<id>_<secret>` value directly in the calling system's secret store;
   it is shown once and never stored in plaintext.
2. Update the calling automation or service and verify successful authenticated requests (check
   `last_used_at` on the new token's summary).
3. Revoke the superseded token immediately via its 8-character ID. Revocation takes effect on the
   next request.

### 5. Webhook and integration secrets (`DualSecret`)

*Status: `DualSecret` exists in `palisade-server::secret`; webhook signing and inbound
verification routes are not yet wired into `palisade-server`.*

1. Generate a fresh 32-byte random secret in the secret manager.
2. Configure the server with the new secret as `current` and the previous secret as `previous`
   (`DualSecret::rotate`). Outbound deliveries sign with `current`; inbound verification accepts
   both `current` and `previous` in constant time.
3. Update the remote webhook receiver or integration peer to use the new secret.
4. Confirm inbound requests match `SecretSlot::Current` only, then clear `previous`
   (`DualSecret::retire_previous`).

## Suspected secret exposure checklist

If any secret appears in logs, a crash dump, a support bundle, a commit or an unencrypted backup:

1. Treat the secret as compromised immediately; do not wait for the next scheduled rotation.
2. If a `FileSigner` passphrase **and** its `PLSK` file may both have been exposed, treat the
   signing key itself as compromised and follow the [key compromise runbook](key-compromise-runbook.md)
   rather than re-sealing the same key.
3. Otherwise revoke or rotate the affected secret using the matching procedure above.
4. Audit recent usage (token `last_used_at`, database connection logs, enrolment audit logs) over
   the exposure window.
5. Check why redaction did not catch the leak (log redaction rules in `palisade-server::redact`,
   `Secret<T>` wrappers, or support-bundle scrubbers) and add a canary regression test before
   closing the incident.
