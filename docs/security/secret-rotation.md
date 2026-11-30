# Secret rotation runbook

This runbook covers routine and emergency rotation of operational secrets in a Palisade
deployment (#227). For compromise of the internal PKI signing keys (root CA, issuing CA,
policy-signing, unlock-token, server TLS or device keys), see the
[key compromise runbook](key-compromise-runbook.md).

## Principles

- **Never pass secrets on the command line.** Command-line arguments appear in process listings,
  audit logs and shell histories. Supply server secrets through `PALISADE_<NAME>_FILE` (mode `0600`
  or stricter on Unix), `PALISADE_<NAME>` or a configured secret provider.
- **Zero-downtime overlap where supported.** Rotating secrets that external callers verify
  (webhooks, integrations) or that wrap database columns (KEKs) keeps the previous secret active
  until every caller or row has moved over, then retires the old secret.
- **Backups and KEKs stay separate.** Database backups contain envelope-encrypted rows whose
  per-row DEKs are wrapped by the KEK. Back up the KEK (or its HSM/KMS recovery shares)
  separately from database backups; restoring a database backup without the KEK that wrapped its
  rows makes those columns unrecoverable, and storing the KEK inside the backup defeats encryption
  at rest.
- **Fail closed.** Missing, empty or ambiguous (`PALISADE_<NAME>` and `PALISADE_<NAME>_FILE` both
  set) secrets refuse startup and name only the secret identifier, never its value.

## Secret inventory and rotation procedures

| Secret | Storage / supply | Overlap mechanism | Recommended cadence |
|---|---|---|---|
| Database runtime & migration passwords | `database.password_file` / `PALISADE_DB_PASSWORD_FILE` | Two database roles or dual credentials during switchover | 90 days, or on operator departure |
| Server TLS private key | `tls.key_file` (mode `0600`) | New leaf certificate signed by active issuing CA; reload listeners | Yearly (or per CA policy) |
| Encrypted `FileSigner` key passphrase | `PALISADE_<KEY>_PASSPHRASE_FILE` | Re-seal the `PLSK` file with a fresh salt and passphrase | Yearly, or on operator departure |
| Row-encryption KEK | `KekProvider` (HSM / KMS / sealed key) | Multi-version `KekProvider` + background `EncryptedField::rewrap` | Yearly, or before 2^32 wraps (ADR 0017) |
| Admin API tokens (`pal_<env>_<id>_...`) | Stored as SHA-256 hash only | Issue replacement token, update caller, revoke old token | 90 days (set `expires_at`) |
| Registration-code pepper | `PALISADE_REG_CODE_PEPPER_FILE` | Issue fresh registration codes after rotation; revoke old codes | On suspected leak |
| Webhook & integration shared secrets | `DualSecret` (`current` + `previous`) | Stage new secret as `current`, keep old as `previous`, then retire | 90 days |

## Step-by-step procedures

### 1. Database passwords

1. Create a new database credential (or stage a second runtime role with identical least-privilege
   grants; keep migration and runtime roles separate per ADR 0016).
2. Write the new password to the secret file with owner-only permissions (`chmod 0600`) and
   atomically replace the file path referenced by `database.password_file`.
3. Restart or roll server instances so every pool opens connections with the new credential.
4. Confirm readiness probes pass and no authentication errors appear in server logs.
5. Revoke the old database credential.

### 2. Row-encryption KEK rotation (background re-wrap)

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

### 3. Admin API tokens

1. Issue a replacement token with the minimum required scopes and an explicit `expires_at`.
   Record the full `pal_<env>_<id>_<secret>` value directly in the calling system's secret store;
   it is shown once and never stored in plaintext.
2. Update the calling automation or service and verify successful authenticated requests (check
   `last_used_at` on the new token's summary).
3. Revoke the superseded token immediately via its 8-character ID. Revocation takes effect on the
   next request.

### 4. Webhook and integration secrets (`DualSecret`)

1. Generate a fresh 32-byte random secret in the secret manager.
2. Configure the server with the new secret as `current` and the previous secret as `previous`
   (`DualSecret::rotate`). Outbound deliveries sign with `current`; inbound verification accepts
   both `current` and `previous` in constant time.
3. Update the remote webhook receiver or integration peer to use the new secret.
4. Confirm inbound requests match `SecretSlot::Current` only, then clear `previous`
   (`DualSecret::retire_previous`).

### 5. Passphrase-sealed `FileSigner` key files

1. Open the existing `PLSK` file with the current passphrase in memory (decrypted PKCS#8 bytes are
   held in a `Zeroizing` buffer).
2. Seal the PKCS#8 key under the new passphrase with `sealed_key::seal_pkcs8`, which generates a
   fresh 16-byte random salt and 12-byte random nonce at at least 600,000 PBKDF2-HMAC-SHA256
   iterations.
3. Verify the new file opens and produces the same `Kid` before replacing the file on disk with
   mode `0600`.
4. Update the passphrase secret file and destroy copies of the old passphrase.

## Suspected secret exposure checklist

If any secret appears in logs, a crash dump, a support bundle, a commit or an unencrypted backup:

1. Treat the secret as compromised immediately; do not wait for the next scheduled rotation.
2. Revoke or rotate the affected secret using the matching procedure above.
3. Audit recent usage (token `last_used_at`, database connection logs, enrolment audit logs) over
   the exposure window.
4. Check why redaction did not catch the leak (log redaction rules in `palisade-server::redact`,
   `Secret<T>` wrappers, or support-bundle scrubbers) and add a canary regression test before
   closing the incident.
